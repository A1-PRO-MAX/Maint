//! Cacheline-compact O(log N) VMA interval index (`VmaRangeIndex<CAP>`, `#![no_std]`, 0 heap).
//!
//! Maintains active non-overlapping virtual address intervals sorted by `(domain_id, base_vaddr)`
//! so both page-fault containment lookups and VMA overlap checks execute in `O(log N)` binary
//! search touching at most `1.5 KiB` (`64 * 24 B`), replacing `O(N)` full-table scans.

use os_abi::error::KernelErrorCode;

/// Compact 24-byte sorted VMA interval entry (`[base_vaddr, end_vaddr)` half-open).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct VmaRangeEntry {
    pub domain_id: u32,
    pub slot: u16,
    pub reserved: u16,
    pub base_vaddr: u64,
    pub end_vaddr: u64,
}

const _: () = {
    assert!(core::mem::size_of::<VmaRangeEntry>() == 24);
};

/// Sorted contiguous O(log N) VMA interval index (`CAP <= 64`, 0 heap).
#[derive(Debug, Clone)]
pub struct VmaRangeIndex<const CAP: usize = 64> {
    len: usize,
    entries: [VmaRangeEntry; CAP],
}

impl<const CAP: usize> Default for VmaRangeIndex<CAP> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const CAP: usize> VmaRangeIndex<CAP> {
    #[must_use]
    pub const fn new() -> Self {
        assert!(CAP > 0 && CAP <= 64);
        Self {
            len: 0,
            entries: [const {
                VmaRangeEntry {
                    domain_id: 0,
                    slot: 0,
                    reserved: 0,
                    base_vaddr: 0,
                    end_vaddr: 0,
                }
            }; CAP],
        }
    }

    #[inline(always)]
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    #[inline(always)]
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[inline]
    fn lower_bound(&self, domain_id: u32, vaddr: u64) -> usize {
        let mut lo = 0usize;
        let mut hi = self.len;
        while lo < hi {
            let mid = lo + ((hi - lo) >> 1);
            let e = self.entries[mid];
            if e.domain_id < domain_id || (e.domain_id == domain_id && e.base_vaddr < vaddr) {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        lo
    }

    #[inline]
    fn upper_bound(&self, domain_id: u32, vaddr: u64) -> usize {
        let mut lo = 0usize;
        let mut hi = self.len;
        while lo < hi {
            let mid = lo + ((hi - lo) >> 1);
            let e = self.entries[mid];
            if e.domain_id < domain_id || (e.domain_id == domain_id && e.base_vaddr <= vaddr) {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        lo
    }

    /// O(log N) check whether `[base_vaddr, end_vaddr)` overlaps any active VMA in `domain_id`.
    #[inline]
    #[must_use]
    pub fn has_overlap(&self, domain_id: u32, base_vaddr: u64, end_vaddr: u64) -> bool {
        if base_vaddr >= end_vaddr {
            return true;
        }
        let idx = self.lower_bound(domain_id, base_vaddr);
        if idx > 0 {
            let prev = self.entries[idx - 1];
            if prev.domain_id == domain_id && prev.end_vaddr > base_vaddr {
                return true;
            }
        }
        if idx < self.len {
            let next = self.entries[idx];
            if next.domain_id == domain_id && next.base_vaddr < end_vaddr {
                return true;
            }
        }
        false
    }

    /// O(log N) lookup of the VMA slot containing `vaddr` within `domain_id`.
    #[inline]
    #[must_use]
    pub fn find_containing(&self, domain_id: u32, vaddr: u64) -> Option<u16> {
        let idx = self.upper_bound(domain_id, vaddr);
        if idx == 0 {
            return None;
        }
        let cand = self.entries[idx - 1];
        if cand.domain_id == domain_id && vaddr >= cand.base_vaddr && vaddr < cand.end_vaddr {
            Some(cand.slot)
        } else {
            None
        }
    }

    /// Insert a disjoint `[base_vaddr, end_vaddr)` interval while preserving sorted order.
    pub fn insert(
        &mut self,
        domain_id: u32,
        base_vaddr: u64,
        end_vaddr: u64,
        slot: u16,
    ) -> Result<(), KernelErrorCode> {
        if base_vaddr >= end_vaddr {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.len >= CAP {
            return Err(KernelErrorCode::QuotaExceeded);
        }
        let idx = self.lower_bound(domain_id, base_vaddr);
        if idx > 0 {
            let prev = self.entries[idx - 1];
            if prev.domain_id == domain_id && prev.end_vaddr > base_vaddr {
                return Err(KernelErrorCode::ProviderConflict);
            }
        }
        if idx < self.len {
            let next = self.entries[idx];
            if next.domain_id == domain_id && next.base_vaddr < end_vaddr {
                return Err(KernelErrorCode::ProviderConflict);
            }
        }
        let mut k = self.len;
        while k > idx {
            self.entries[k] = self.entries[k - 1];
            k -= 1;
        }
        self.entries[idx] = VmaRangeEntry {
            domain_id,
            slot,
            reserved: 0,
            base_vaddr,
            end_vaddr,
        };
        self.len += 1;
        Ok(())
    }

    /// Remove an interval by `(domain_id, base_vaddr, slot)` in O(log N) search + compact shift.
    pub fn remove(&mut self, domain_id: u32, base_vaddr: u64, slot: u16) -> bool {
        let idx = self.lower_bound(domain_id, base_vaddr);
        if idx >= self.len {
            return false;
        }
        let e = self.entries[idx];
        if e.domain_id != domain_id || e.base_vaddr != base_vaddr || e.slot != slot {
            return false;
        }
        let mut k = idx;
        while k + 1 < self.len {
            self.entries[k] = self.entries[k + 1];
            k += 1;
        }
        self.len -= 1;
        true
    }

    /// Remove all intervals belonging to `domain_id` in one sequential pass.
    pub fn remove_domain(&mut self, domain_id: u32) -> usize {
        let mut write = 0usize;
        let mut removed = 0usize;
        for read in 0..self.len {
            if self.entries[read].domain_id == domain_id {
                removed += 1;
            } else {
                if write != read {
                    self.entries[write] = self.entries[read];
                }
                write += 1;
            }
        }
        self.len = write;
        removed
    }
}
