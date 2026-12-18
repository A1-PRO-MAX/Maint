//! Zircon-inspired hierarchical Ring 0 Job quota & atomic subtree-kill tree
//! (`KernelJobQuotaTree<CAP>`, `#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap).
//!
//! Guarantees:
//! - Bounded tree depth (`<= KERN_JOB_MAX_DEPTH = 4`).
//! - Child quotas can NEVER exceed parent quotas (anti-escalation) and Ring 2 cannot spawn Ring 1 jobs.
//! - Charging processes/pages validates EVERY ancestor before committing (atomic all-or-nothing).
//! - `kill_job_subtree` marks the entire job subtree dead via iterative bitmap BFS in O(K).

use os_abi::error::KernelErrorCode;
use os_abi::operation_abi::ProcessRealm;

/// Maximum hierarchical job nesting depth (`0..=4`).
pub const KERN_JOB_MAX_DEPTH: u8 = 4;

/// Generation-checked Ring 0 job handle (zero-ABA).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct JobHandle {
    pub slot: u16,
    pub generation: u32,
}

/// One node in the fixed-capacity Ring 0 job hierarchy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JobNode {
    pub active: bool,
    pub killed: bool,
    pub depth: u8,
    pub realm: ProcessRealm,
    pub generation: u32,
    pub parent_slot: u16,
    pub max_procs: u16,
    pub active_procs: u16,
    pub max_pages: u64,
    pub committed_pages: u64,
    pub child_mask: u32,
}

impl JobNode {
    const fn empty() -> Self {
        Self {
            active: false,
            killed: false,
            depth: 0,
            realm: ProcessRealm::UserApplication,
            generation: 0,
            parent_slot: u16::MAX,
            max_procs: 0,
            active_procs: 0,
            max_pages: 0,
            committed_pages: 0,
            child_mask: 0,
        }
    }
}

/// Deterministic summary emitted when an entire job subtree is terminated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct JobKillReport {
    pub killed_jobs: u16,
    pub killed_slot_mask: u32,
    pub affected_procs: u16,
    pub affected_pages: u64,
}

/// Fixed-capacity (`CAP <= 32`) zero-heap Ring 0 hierarchical Job quota tree.
#[derive(Debug, Clone)]
pub struct KernelJobQuotaTree<const CAP: usize = 32> {
    active_mask: u32,
    retired_mask: u32,
    nodes: [JobNode; CAP],
}

impl<const CAP: usize> Default for KernelJobQuotaTree<CAP> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const CAP: usize> KernelJobQuotaTree<CAP> {
    const VALID_MASK: u32 = {
        assert!(CAP > 0 && CAP <= 32);
        if CAP == 32 {
            u32::MAX
        } else {
            (1u32 << CAP) - 1
        }
    };

    #[must_use]
    pub const fn new() -> Self {
        let _ = Self::VALID_MASK;
        Self {
            active_mask: 0,
            retired_mask: 0,
            nodes: [const { JobNode::empty() }; CAP],
        }
    }

    #[must_use]
    pub const fn active_count(&self) -> usize {
        self.active_mask.count_ones() as usize
    }

    fn validate_handle(&self, handle: JobHandle) -> Result<usize, KernelErrorCode> {
        let idx = usize::from(handle.slot);
        if idx >= CAP {
            return Err(KernelErrorCode::SlotNotFound);
        }
        let n = &self.nodes[idx];
        if !n.active || n.generation != handle.generation {
            return Err(KernelErrorCode::InvalidGeneration);
        }
        Ok(idx)
    }

    #[must_use]
    pub fn inspect(&self, handle: JobHandle) -> Option<JobNode> {
        let idx = self.validate_handle(handle).ok()?;
        Some(self.nodes[idx])
    }

    /// Create a root job (`depth = 0`) with explicit process and physical-page ceilings.
    pub fn create_root_job(
        &mut self,
        realm: ProcessRealm,
        max_procs: u16,
        max_pages: u64,
    ) -> Result<JobHandle, KernelErrorCode> {
        if max_procs == 0 || max_pages == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        self.alloc_node(u16::MAX, 0, realm, max_procs, max_pages)
    }

    /// Create an attenuated child job under `parent` (`depth <= 4`, child ceilings <= parent).
    pub fn create_child_job(
        &mut self,
        parent: JobHandle,
        realm: ProcessRealm,
        max_procs: u16,
        max_pages: u64,
    ) -> Result<JobHandle, KernelErrorCode> {
        if max_procs == 0 || max_pages == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        let p_idx = self.validate_handle(parent)?;
        let p = self.nodes[p_idx];
        if p.killed {
            return Err(KernelErrorCode::CapRetired);
        }
        if p.depth >= KERN_JOB_MAX_DEPTH {
            return Err(KernelErrorCode::Overrun);
        }
        if max_procs > p.max_procs || max_pages > p.max_pages {
            return Err(KernelErrorCode::PolicyDowngradeDenied);
        }
        // Anti-escalation: a Ring 2 parent job can NEVER spawn a Ring 0 or Ring 1 child job.
        if p.realm.is_ring2_user() && !realm.is_ring2_user() {
            return Err(KernelErrorCode::PermissionDenied);
        }
        let child = self.alloc_node(parent.slot, p.depth + 1, realm, max_procs, max_pages)?;
        self.nodes[p_idx].child_mask |= 1u32 << child.slot;
        Ok(child)
    }

    fn alloc_node(
        &mut self,
        parent_slot: u16,
        depth: u8,
        realm: ProcessRealm,
        max_procs: u16,
        max_pages: u64,
    ) -> Result<JobHandle, KernelErrorCode> {
        let free = (!self.active_mask) & (!self.retired_mask) & Self::VALID_MASK;
        if free == 0 {
            return Err(KernelErrorCode::QuotaExceeded);
        }
        let slot = free.trailing_zeros() as usize;
        let next_gen = self.nodes[slot]
            .generation
            .checked_add(1)
            .ok_or(KernelErrorCode::CapRetired)?;
        self.active_mask |= 1u32 << slot;
        self.nodes[slot] = JobNode {
            active: true,
            killed: false,
            depth,
            realm,
            generation: next_gen,
            parent_slot,
            max_procs,
            active_procs: 0,
            max_pages,
            committed_pages: 0,
            child_mask: 0,
        };
        Ok(JobHandle {
            slot: slot as u16,
            generation: next_gen,
        })
    }

    /// Charge `delta_procs` and `delta_pages` atomically along the entire ancestor chain (`<= 5` hops).
    pub fn charge_resources(
        &mut self,
        handle: JobHandle,
        delta_procs: u16,
        delta_pages: u64,
    ) -> Result<(), KernelErrorCode> {
        let start = self.validate_handle(handle)?;
        // Pass 1: verify every ancestor without mutating.
        let mut cur = start;
        let mut hops = 0u8;
        loop {
            let n = &self.nodes[cur];
            if !n.active || n.killed {
                return Err(KernelErrorCode::CapRetired);
            }
            let next_p = n
                .active_procs
                .checked_add(delta_procs)
                .ok_or(KernelErrorCode::BudgetExhausted)?;
            let next_m = n
                .committed_pages
                .checked_add(delta_pages)
                .ok_or(KernelErrorCode::BudgetExhausted)?;
            if next_p > n.max_procs || next_m > n.max_pages {
                return Err(KernelErrorCode::BudgetExhausted);
            }
            if n.parent_slot == u16::MAX {
                break;
            }
            cur = usize::from(n.parent_slot);
            hops += 1;
            if cur >= CAP || hops > KERN_JOB_MAX_DEPTH {
                return Err(KernelErrorCode::InternalCorruption);
            }
        }
        // Pass 2: commit atomically.
        let mut cur = start;
        loop {
            let n = &mut self.nodes[cur];
            n.active_procs += delta_procs;
            n.committed_pages += delta_pages;
            if n.parent_slot == u16::MAX {
                break;
            }
            cur = usize::from(n.parent_slot);
        }
        Ok(())
    }

    /// Release `delta_procs` and `delta_pages` along the ancestor chain.
    pub fn release_resources(
        &mut self,
        handle: JobHandle,
        delta_procs: u16,
        delta_pages: u64,
    ) -> Result<(), KernelErrorCode> {
        let mut cur = self.validate_handle(handle)?;
        let mut hops = 0u8;
        loop {
            let n = &mut self.nodes[cur];
            n.active_procs = n.active_procs.saturating_sub(delta_procs);
            n.committed_pages = n.committed_pages.saturating_sub(delta_pages);
            if n.parent_slot == u16::MAX {
                break;
            }
            cur = usize::from(n.parent_slot);
            hops += 1;
            if cur >= CAP || hops > KERN_JOB_MAX_DEPTH {
                break;
            }
        }
        Ok(())
    }

    /// Atomically mark `handle` and every descendant job killed via iterative bitmap BFS (`0` recursion).
    pub fn kill_job_subtree(
        &mut self,
        handle: JobHandle,
    ) -> Result<JobKillReport, KernelErrorCode> {
        let root = self.validate_handle(handle)?;
        let mut frontier: u32 = 1u32 << root;
        let mut visited: u32 = 0;
        let mut report = JobKillReport::default();

        while frontier != 0 {
            let idx = frontier.trailing_zeros() as usize;
            let bit = 1u32 << idx;
            frontier &= !bit;
            if (visited & bit) != 0 || idx >= CAP {
                continue;
            }
            visited |= bit;
            let n = &mut self.nodes[idx];
            if !n.active {
                continue;
            }
            n.killed = true;
            report.killed_jobs = report.killed_jobs.saturating_add(1);
            report.killed_slot_mask |= bit;
            report.affected_procs = report.affected_procs.saturating_add(n.active_procs);
            report.affected_pages = report.affected_pages.saturating_add(n.committed_pages);
            frontier |= n.child_mask & !visited & Self::VALID_MASK;
        }
        Ok(report)
    }

    /// Reclaim a killed, empty job node once all its processes have exited.
    pub fn reap_killed_job(&mut self, handle: JobHandle) -> Result<(), KernelErrorCode> {
        let idx = self.validate_handle(handle)?;
        let n = self.nodes[idx];
        if !n.killed || n.active_procs != 0 || n.child_mask != 0 {
            return Err(KernelErrorCode::InvalidRequest);
        }
        if n.parent_slot != u16::MAX && usize::from(n.parent_slot) < CAP {
            self.nodes[usize::from(n.parent_slot)].child_mask &= !(1u32 << idx);
        }
        self.active_mask &= !(1u32 << idx);
        if n.generation == u32::MAX {
            self.retired_mask |= 1u32 << idx;
        }
        self.nodes[idx].active = false;
        self.nodes[idx].killed = false;
        self.nodes[idx].committed_pages = 0;
        Ok(())
    }
}
