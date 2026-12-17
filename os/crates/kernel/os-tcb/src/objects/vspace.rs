//! VSpace: DOD SoA bitmask-indexed W^X page mappings driven through `ArchPort` with an
//! explicit 3-state release machine (`Empty -> Mapped -> UnmappedPendingFlush -> Empty`).
//!
//! Hot `occupied_mask` / `live_mask` / `pending_mask` (`u64`) and parallel `vaddrs` / `lens`
//! keep overlap checks, lookups, counts (`count_ones`), and slot allocation (`trailing_zeros`)
//! strictly off cold `MapEntry` metadata lines.

use os_abi::arch_port::{ArchPort, FrameId, PagePerms, VSpaceId};
use os_abi::error::KernelErrorCode;

/// Explicit mapping lifecycle state preventing premature slot reuse on failed TLB shootdown.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MapState {
    Empty = 0,
    Mapped = 1,
    UnmappedPendingFlush = 2,
}

/// Summary returned by batch unmap/quarantine operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct BatchUnmapReport {
    pub completed: usize,
    pub pending_flush: usize,
    pub failed_unmap: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MapEntry {
    pub vaddr: u64,
    pub frame: FrameId,
    pub page_shift: u8,
    pub len: u64,
    pub perms: PagePerms,
    pub frame_cap_id: u32,
    pub frame_cap_generation: u32,
    pub state: MapState,
    pub pending_tlb_cpus: u64,
}

impl Default for MapEntry {
    fn default() -> Self {
        Self::empty()
    }
}

impl MapEntry {
    const fn empty() -> Self {
        Self {
            vaddr: 0,
            frame: FrameId(0),
            page_shift: 12,
            len: 0,
            perms: PagePerms::NONE,
            frame_cap_id: 0,
            frame_cap_generation: 0,
            state: MapState::Empty,
            pending_tlb_cpus: 0,
        }
    }

    #[must_use]
    pub const fn is_live(&self) -> bool {
        matches!(self.state, MapState::Mapped)
    }

    #[must_use]
    pub const fn is_occupied(&self) -> bool {
        !matches!(self.state, MapState::Empty)
    }
}

#[derive(Debug, Clone)]
pub struct VSpace<P: ArchPort, const MAX_MAPS: usize> {
    pub id: VSpaceId,
    pub asid: u16,
    occupied_mask: u64,
    live_mask: u64,
    pending_mask: u64,
    vaddrs: [u64; MAX_MAPS],
    lens: [u64; MAX_MAPS],
    entries: [MapEntry; MAX_MAPS],
    arch: P,
    tlb_epoch: u64,
    active_cpu_mask: u64,
    local_cpu_id: u8,
}

impl<P: ArchPort, const MAX_MAPS: usize> VSpace<P, MAX_MAPS> {
    #[must_use]
    pub const fn new(id: VSpaceId, arch: P) -> Self {
        assert!(MAX_MAPS <= 64);
        Self {
            id,
            asid: 0,
            occupied_mask: 0,
            live_mask: 0,
            pending_mask: 0,
            vaddrs: [0u64; MAX_MAPS],
            lens: [0u64; MAX_MAPS],
            entries: [const { MapEntry::empty() }; MAX_MAPS],
            arch,
            tlb_epoch: 0,
            active_cpu_mask: 1,
            local_cpu_id: 0,
        }
    }

    #[must_use]
    pub const fn active_cpu_mask(&self) -> u64 {
        self.active_cpu_mask
    }

    /// Configure the SMP CPU bitmask executing in this VSpace (non-zero; bit `i` = CPU `i`).
    pub fn set_active_cpu_mask(&mut self, cpu_mask: u64) -> Result<(), KernelErrorCode> {
        if cpu_mask == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        self.active_cpu_mask = cpu_mask;
        Ok(())
    }

    /// Configure the local CPU ID performing synchronous `tlb_invalidate_range` (`0..64`).
    pub fn set_local_cpu_id(&mut self, cpu_id: u8) -> Result<(), KernelErrorCode> {
        if cpu_id >= 64 {
            return Err(KernelErrorCode::InvalidField);
        }
        self.local_cpu_id = cpu_id;
        Ok(())
    }

    #[inline(always)]
    fn clear_slot(&mut self, idx: usize) {
        let bit = 1u64 << idx;
        self.occupied_mask &= !bit;
        self.live_mask &= !bit;
        self.pending_mask &= !bit;
        self.vaddrs[idx] = 0;
        self.lens[idx] = 0;
        self.entries[idx] = MapEntry::empty();
    }

    #[inline(always)]
    fn mark_pending_flush(&mut self, idx: usize) {
        let bit = 1u64 << idx;
        self.live_mask &= !bit;
        self.pending_mask |= bit;
        self.entries[idx].state = MapState::UnmappedPendingFlush;
        self.entries[idx].perms = PagePerms::NONE;
        self.entries[idx].pending_tlb_cpus = self.active_cpu_mask;
    }

    /// Record a remote CPU's SMP TLB shootdown acknowledgement for a pending unmap.
    /// Returns `Ok(true)` once the last pending CPU acks and the slot is safely released.
    pub fn ack_tlb_flush(&mut self, vaddr: u64, cpu_id: u8) -> Result<bool, KernelErrorCode> {
        if cpu_id >= 64 {
            return Err(KernelErrorCode::InvalidField);
        }
        let mut mask = self.pending_mask;
        let mut found = None;
        while mask != 0 {
            let idx = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            if self.vaddrs[idx] == vaddr {
                found = Some(idx);
                break;
            }
        }
        let Some(idx) = found else {
            return Err(KernelErrorCode::ResourceNotFound);
        };
        self.entries[idx].pending_tlb_cpus &= !(1u64 << cpu_id);
        if self.entries[idx].pending_tlb_cpus == 0 {
            self.clear_slot(idx);
            self.tlb_epoch = self.tlb_epoch.saturating_add(1);
            Ok(true)
        } else {
            Ok(false)
        }
    }

    #[must_use]
    pub const fn arch(&self) -> &P {
        &self.arch
    }

    pub fn arch_mut(&mut self) -> &mut P {
        &mut self.arch
    }

    #[must_use]
    pub const fn tlb_epoch(&self) -> u64 {
        self.tlb_epoch
    }

    /// Count of active queryable (`MapState::Mapped`) mappings in `O(1)`.
    #[inline(always)]
    #[must_use]
    pub const fn live_mappings(&self) -> usize {
        self.live_mask.count_ones() as usize
    }

    /// Count of mappings unmapped in page tables but still awaiting TLB shootdown in `O(1)`.
    #[inline(always)]
    #[must_use]
    pub const fn pending_flush_mappings(&self) -> usize {
        self.pending_mask.count_ones() as usize
    }

    #[inline]
    fn overlaps(&self, vaddr: u64, len: u64) -> bool {
        let Some(end) = vaddr.checked_add(len) else {
            return true;
        };
        let mut mask = self.occupied_mask;
        while mask != 0 {
            let idx = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            let ev = self.vaddrs[idx];
            let Some(e_end) = ev.checked_add(self.lens[idx]) else {
                return true;
            };
            if vaddr < e_end && ev < end {
                return true;
            }
        }
        false
    }

    #[inline(always)]
    fn alloc_free_slot(&self) -> Option<usize> {
        let full = if MAX_MAPS == 64 {
            u64::MAX
        } else if MAX_MAPS == 0 {
            0
        } else {
            (1u64 << MAX_MAPS) - 1
        };
        let free = (!self.occupied_mask) & full;
        if free == 0 {
            None
        } else {
            Some(free.trailing_zeros() as usize)
        }
    }

    /// Map a single page (`1 << page_shift` bytes) with W^X enforcement.
    /// Rejects overlaps against both `Mapped` and `UnmappedPendingFlush` slots.
    pub fn map_page(
        &mut self,
        vaddr: u64,
        frame: FrameId,
        page_shift: u8,
        perms: PagePerms,
        frame_cap_id: u32,
        frame_cap_generation: u32,
    ) -> Result<(), KernelErrorCode> {
        if !perms.is_valid() || perms.has_write_exec() {
            return Err(KernelErrorCode::PermissionDenied);
        }
        if !(12..=30).contains(&page_shift) {
            return Err(KernelErrorCode::InvalidField);
        }
        let len = 1u64
            .checked_shl(u32::from(page_shift))
            .ok_or(KernelErrorCode::InvalidField)?;
        if vaddr == 0 || !vaddr.is_multiple_of(len) || frame.0 == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.overlaps(vaddr, len) {
            return Err(KernelErrorCode::InvalidField);
        }
        let Some(idx) = self.alloc_free_slot() else {
            return Err(KernelErrorCode::QuotaExceeded);
        };
        if self
            .arch
            .map_frame(self.id, vaddr, frame, page_shift, perms)
            .is_err()
        {
            return Err(KernelErrorCode::InternalCorruption);
        }
        let bit = 1u64 << idx;
        self.occupied_mask |= bit;
        self.live_mask |= bit;
        self.vaddrs[idx] = vaddr;
        self.lens[idx] = len;
        self.entries[idx] = MapEntry {
            vaddr,
            frame,
            page_shift,
            len,
            perms,
            frame_cap_id,
            frame_cap_generation,
            state: MapState::Mapped,
            pending_tlb_cpus: 0,
        };
        Ok(())
    }

    fn send_remote_shootdown_ipis(&mut self, pending_mask: u64) {
        let mut remaining = pending_mask;
        while remaining != 0 {
            let cpu = remaining.trailing_zeros() as u16;
            self.arch.ipi_send(cpu);
            remaining &= remaining - 1;
        }
    }

    /// Unmap a page (or retry pending TLB shootdown for `UnmappedPendingFlush` without
    /// re-invoking `arch.unmap_range`). Only releases the slot after local TLB flush AND
    /// every remote CPU in `active_cpu_mask` acknowledges via `ack_tlb_flush`.
    pub fn unmap_page(&mut self, vaddr: u64) -> Result<u64, KernelErrorCode> {
        let mut mask = self.occupied_mask;
        let mut found = None;
        while mask != 0 {
            let idx = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            if self.vaddrs[idx] == vaddr {
                found = Some(idx);
                break;
            }
        }
        let Some(idx) = found else {
            return Err(KernelErrorCode::ResourceNotFound);
        };
        let entry = self.entries[idx];
        if entry.state == MapState::Mapped {
            if self
                .arch
                .unmap_range(self.id, entry.vaddr, entry.len)
                .is_err()
            {
                return Err(KernelErrorCode::InternalCorruption);
            }
            self.mark_pending_flush(idx);
        }
        let local_bit = 1u64 << self.local_cpu_id;
        if (self.entries[idx].pending_tlb_cpus & local_bit) != 0 {
            if self
                .arch
                .tlb_invalidate_range(self.id, self.asid, entry.vaddr, entry.len)
                .is_err()
            {
                return Err(KernelErrorCode::InternalCorruption);
            }
            self.entries[idx].pending_tlb_cpus &= !local_bit;
        }
        let remaining = self.entries[idx].pending_tlb_cpus;
        if remaining == 0 {
            self.clear_slot(idx);
            self.tlb_epoch = self.tlb_epoch.saturating_add(1);
        } else {
            self.send_remote_shootdown_ipis(remaining);
        }
        Ok(entry.len)
    }

    #[inline]
    #[must_use]
    pub fn lookup(&self, vaddr: u64) -> Option<&MapEntry> {
        let mut mask = self.live_mask;
        while mask != 0 {
            let idx = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            let base = self.vaddrs[idx];
            if vaddr >= base && vaddr < base.saturating_add(self.lens[idx]) {
                return Some(&self.entries[idx]);
            }
        }
        None
    }

    /// Unmap and shoot down every occupied mapping with exact per-entry accounting.
    pub fn unmap_all_report(&mut self) -> BatchUnmapReport {
        let mut report = BatchUnmapReport::default();
        let local_bit = 1u64 << self.local_cpu_id;
        let mut mask = self.occupied_mask;
        while mask != 0 {
            let idx = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            let entry = self.entries[idx];
            if entry.state == MapState::Mapped {
                if self
                    .arch
                    .unmap_range(self.id, entry.vaddr, entry.len)
                    .is_err()
                {
                    report.failed_unmap += 1;
                    continue;
                }
                self.mark_pending_flush(idx);
            }
            if (self.entries[idx].pending_tlb_cpus & local_bit) != 0 {
                if self
                    .arch
                    .tlb_invalidate_range(self.id, self.asid, entry.vaddr, entry.len)
                    .is_ok()
                {
                    self.entries[idx].pending_tlb_cpus &= !local_bit;
                } else {
                    report.pending_flush += 1;
                    continue;
                }
            }
            let remaining = self.entries[idx].pending_tlb_cpus;
            if remaining == 0 {
                self.clear_slot(idx);
                report.completed += 1;
            } else {
                self.send_remote_shootdown_ipis(remaining);
                report.pending_flush += 1;
            }
        }
        if report.completed > 0 {
            self.tlb_epoch = self.tlb_epoch.saturating_add(1);
        }
        report
    }

    /// Unmap every live mapping (returns count fully unmapped AND TLB-flushed).
    pub fn unmap_all(&mut self) -> usize {
        self.unmap_all_report().completed
    }
}
