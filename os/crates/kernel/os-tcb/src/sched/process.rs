//! Data-Oriented SoA Process Arena (`ProcessArena<64>`, `#![forbid(unsafe_code)]`, arch-neutral).
//!
//! Splits hot 32-byte context-switch descriptors (`HotProcState`, 2 entries/cacheline) from
//! cold lifecycle metadata (`ColdProcMeta`) and manages PID allocation in `O(1)` via a 64-bit
//! `free_mask` with monotonic per-slot generation counters to prevent ABA reuse.

use os_abi::error::KernelErrorCode;

use super::runqueue::MAX_PRIORITY;

/// Page alignment constant (4 KiB, arch-neutral).
const PAGE_ALIGN_BYTES: u64 = 4096;

/// Lifecycle state stored compactly inside `HotProcState::state`.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcLifecycleState {
    Free = 0,
    Ready = 1,
    Running = 2,
    Blocked = 3,
    Zombie = 4,
}

/// Generation-checked zero-ABA process handle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ProcessHandle {
    pub pid: u16,
    pub generation: u32,
}

/// Hot 32-byte process scheduling & address-space header (`2` per 64-byte cache line).
#[repr(C, align(32))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HotProcState {
    pub vspace_id: u64,
    pub page_table_root_phys: u64,
    pub generation: u32,
    pub domain_id: u32,
    pub asid: u16,
    pub active_sc_idx: u16,
    pub home_cpu: u8,
    pub prio: u8,
    pub state: u8,
    pub flags: u8,
}

impl HotProcState {
    const fn empty() -> Self {
        Self {
            vspace_id: 0,
            page_table_root_phys: 0,
            generation: 1,
            domain_id: 0,
            asid: 0,
            active_sc_idx: 0,
            home_cpu: 0,
            prio: 0,
            state: ProcLifecycleState::Free as u8,
            flags: 0,
        }
    }
}

/// Cold per-process metadata touched only on spawn, termination, or auditing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ColdProcMeta {
    pub parent_pid: u16,
    pub live_threads: u16,
    pub parent_generation: u32,
    pub cspace_root_cap: u32,
    pub exit_code: i32,
    pub ipc_buffer_vaddr: u64,
    pub affinity_mask: u64,
}

/// Spawn parameters validated atomically by [`ProcessArena::spawn`].
#[derive(Debug, Clone, Copy)]
pub struct ProcSpawnSpec {
    pub vspace_id: u64,
    pub page_table_root_phys: u64,
    pub domain_id: u32,
    pub asid: u16,
    pub active_sc_idx: u16,
    pub home_cpu: u8,
    pub prio: u8,
    pub parent: Option<ProcessHandle>,
    pub cspace_root_cap: u32,
    pub ipc_buffer_vaddr: u64,
    pub affinity_mask: u64,
}

/// Context-switch plan emitted by [`ProcessArena::prepare_switch`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcSwitchPlan {
    pub to_pid: u16,
    pub to_vspace_id: u64,
    pub to_page_table_root_phys: u64,
    pub to_asid: u16,
    pub same_address_space: bool,
}

/// Flat zero-heap SoA process table (`1 <= MAX_PROCS <= 64`, `O(1)` spawn/switch/terminate).
#[repr(C, align(64))]
#[derive(Debug, Clone)]
pub struct ProcessArena<const MAX_PROCS: usize = 64> {
    free_mask: u64,
    live_mask: u64,
    hot: [HotProcState; MAX_PROCS],
    cold: [ColdProcMeta; MAX_PROCS],
}

impl<const MAX_PROCS: usize> Default for ProcessArena<MAX_PROCS> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_PROCS: usize> ProcessArena<MAX_PROCS> {
    #[must_use]
    pub const fn new() -> Self {
        let cap = if MAX_PROCS > 64 { 64 } else { MAX_PROCS };
        let free_mask = if cap == 64 {
            u64::MAX
        } else if cap == 0 {
            0
        } else {
            (1u64 << cap) - 1
        };
        Self {
            free_mask,
            live_mask: 0,
            hot: [const { HotProcState::empty() }; MAX_PROCS],
            cold: [const {
                ColdProcMeta {
                    parent_pid: 0,
                    live_threads: 0,
                    parent_generation: 0,
                    cspace_root_cap: 0,
                    exit_code: 0,
                    ipc_buffer_vaddr: 0,
                    affinity_mask: 0,
                }
            }; MAX_PROCS],
        }
    }

    #[inline(always)]
    #[must_use]
    pub const fn live_count(&self) -> usize {
        self.live_mask.count_ones() as usize
    }

    /// Spawn a process in `O(1)` via `trailing_zeros` without touching heap memory.
    #[inline]
    pub fn spawn(&mut self, spec: &ProcSpawnSpec) -> Result<ProcessHandle, KernelErrorCode> {
        if spec.vspace_id == 0
            || spec.page_table_root_phys == 0
            || !spec.page_table_root_phys.is_multiple_of(PAGE_ALIGN_BYTES)
            || spec.prio > MAX_PRIORITY
            || spec.home_cpu >= 64
            || spec.affinity_mask == 0
            || (spec.affinity_mask & (1u64 << spec.home_cpu)) == 0
        {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.free_mask == 0 {
            return Err(KernelErrorCode::QuotaExceeded);
        }
        let idx = self.free_mask.trailing_zeros() as usize;
        if idx >= MAX_PROCS {
            return Err(KernelErrorCode::QuotaExceeded);
        }
        let bit = 1u64 << idx;
        self.free_mask &= !bit;
        self.live_mask |= bit;
        let slot_gen = self.hot[idx].generation;
        self.hot[idx] = HotProcState {
            vspace_id: spec.vspace_id,
            page_table_root_phys: spec.page_table_root_phys,
            generation: slot_gen,
            domain_id: spec.domain_id,
            asid: spec.asid,
            active_sc_idx: spec.active_sc_idx,
            home_cpu: spec.home_cpu,
            prio: spec.prio,
            state: ProcLifecycleState::Ready as u8,
            flags: 0,
        };
        let (parent_pid, parent_generation) = match spec.parent {
            Some(p) => (p.pid, p.generation),
            None => (0, 0),
        };
        self.cold[idx] = ColdProcMeta {
            parent_pid,
            live_threads: 1,
            parent_generation,
            cspace_root_cap: spec.cspace_root_cap,
            exit_code: 0,
            ipc_buffer_vaddr: spec.ipc_buffer_vaddr,
            affinity_mask: spec.affinity_mask,
        };
        Ok(ProcessHandle {
            pid: idx as u16,
            generation: slot_gen,
        })
    }

    #[inline(always)]
    #[must_use]
    pub fn hot(&self, handle: ProcessHandle) -> Option<&HotProcState> {
        let idx = usize::from(handle.pid);
        if idx >= MAX_PROCS || idx >= 64 {
            return None;
        }
        if (self.live_mask & (1u64 << idx)) == 0 || self.hot[idx].generation != handle.generation {
            return None;
        }
        Some(&self.hot[idx])
    }

    #[inline(always)]
    #[must_use]
    pub fn cold(&self, handle: ProcessHandle) -> Option<&ColdProcMeta> {
        let idx = usize::from(handle.pid);
        if idx >= MAX_PROCS || idx >= 64 {
            return None;
        }
        if (self.live_mask & (1u64 << idx)) == 0 || self.hot[idx].generation != handle.generation {
            return None;
        }
        Some(&self.cold[idx])
    }

    /// Hot-path process switch preparation: touches ONLY the 32-byte `hot` array (never `cold`).
    /// Detects `same_address_space` so intra-process thread switches skip page-table reloads.
    #[inline]
    pub fn prepare_switch(
        &mut self,
        from: Option<ProcessHandle>,
        to: ProcessHandle,
    ) -> Result<ProcSwitchPlan, KernelErrorCode> {
        let to_idx = usize::from(to.pid);
        if to_idx >= MAX_PROCS
            || to_idx >= 64
            || (self.live_mask & (1u64 << to_idx)) == 0
            || self.hot[to_idx].generation != to.generation
        {
            return Err(KernelErrorCode::InvalidGeneration);
        }
        let to_state = self.hot[to_idx].state;
        if to_state != ProcLifecycleState::Ready as u8
            && to_state != ProcLifecycleState::Running as u8
        {
            return Err(KernelErrorCode::InvalidRequest);
        }
        let mut same_address_space = false;
        if let Some(prev) = from {
            let f_idx = usize::from(prev.pid);
            if f_idx < MAX_PROCS
                && f_idx < 64
                && (self.live_mask & (1u64 << f_idx)) != 0
                && self.hot[f_idx].generation == prev.generation
            {
                same_address_space = self.hot[f_idx].vspace_id == self.hot[to_idx].vspace_id
                    && self.hot[f_idx].page_table_root_phys
                        == self.hot[to_idx].page_table_root_phys;
                if f_idx != to_idx && self.hot[f_idx].state == ProcLifecycleState::Running as u8 {
                    self.hot[f_idx].state = ProcLifecycleState::Ready as u8;
                }
            }
        }
        self.hot[to_idx].state = ProcLifecycleState::Running as u8;
        let h = &self.hot[to_idx];
        Ok(ProcSwitchPlan {
            to_pid: to.pid,
            to_vspace_id: h.vspace_id,
            to_page_table_root_phys: h.page_table_root_phys,
            to_asid: h.asid,
            same_address_space,
        })
    }

    /// Terminate a process in `O(1)`, incrementing its generation to invalidate stale handles.
    #[inline]
    pub fn terminate(
        &mut self,
        handle: ProcessHandle,
        exit_code: i32,
    ) -> Result<ColdProcMeta, KernelErrorCode> {
        let idx = usize::from(handle.pid);
        if idx >= MAX_PROCS || idx >= 64 {
            return Err(KernelErrorCode::InvalidField);
        }
        let bit = 1u64 << idx;
        if (self.live_mask & bit) == 0 || self.hot[idx].generation != handle.generation {
            return Err(KernelErrorCode::InvalidGeneration);
        }
        self.cold[idx].exit_code = exit_code;
        self.cold[idx].live_threads = 0;
        let snapshot = self.cold[idx];
        let next_gen = self.hot[idx].generation.wrapping_add(1);
        self.hot[idx] = HotProcState::empty();
        self.hot[idx].generation = if next_gen == 0 { 1 } else { next_gen };
        self.live_mask &= !bit;
        self.free_mask |= bit;
        Ok(snapshot)
    }
}

const _: () = {
    assert!(core::mem::size_of::<HotProcState>() == 32);
    assert!(core::mem::align_of::<HotProcState>() == 32);
    assert!(core::mem::align_of::<ProcessArena<64>>() == 64);
};
