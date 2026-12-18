//! Tock-inspired `CallerGrantRegion`: caller-owned fixed-quota subscription/state buffers.
//!
//! Instead of allocating kernel heap when a caller registers subscriptions or shared buffers,
//! each grant is accounted against the caller's own bounded page quota and deterministically
//! reclaimed in O(SLOTS) when the caller domain restarts or exits.

use os_abi::error::KernelErrorCode;

const PAGE_BYTES: u32 = os_abi::constants::RING0_PAGE_BYTES as u32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CallerGrantEntry {
    pub owner_domain_id: u32,
    pub owner_generation: u32,
    pub grant_id: u32,
    pub vaddr: u64,
    pub len_bytes: u32,
    pub pages: u16,
    pub writable: bool,
    pub active: bool,
}

impl CallerGrantEntry {
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            owner_domain_id: 0,
            owner_generation: 0,
            grant_id: 0,
            vaddr: 0,
            len_bytes: 0,
            pages: 0,
            writable: false,
            active: false,
        }
    }
}

/// Fixed-capacity kernel table tracking caller-owned grant regions with zero heap allocation.
#[derive(Debug, Clone)]
pub struct CallerGrantRegion<const SLOTS: usize> {
    slots: [CallerGrantEntry; SLOTS],
    max_pages_per_domain: u16,
    active_count: usize,
}

impl<const SLOTS: usize> CallerGrantRegion<SLOTS> {
    #[must_use]
    pub const fn new(max_pages_per_domain: u16) -> Self {
        Self {
            slots: [CallerGrantEntry::empty(); SLOTS],
            max_pages_per_domain,
            active_count: 0,
        }
    }

    #[must_use]
    pub const fn active_count(&self) -> usize {
        self.active_count
    }

    #[must_use]
    pub fn pages_used_by(&self, owner_domain_id: u32) -> u16 {
        let mut total = 0u16;
        let mut i = 0usize;
        while i < SLOTS {
            let s = &self.slots[i];
            if s.active && s.owner_domain_id == owner_domain_id {
                total = total.saturating_add(s.pages);
            }
            i += 1;
        }
        total
    }

    /// Register a caller-owned memory grant, charged strictly against `owner_domain_id`'s quota.
    pub fn allow(
        &mut self,
        owner_domain_id: u32,
        owner_generation: u32,
        grant_id: u32,
        vaddr: u64,
        len_bytes: u32,
        writable: bool,
    ) -> Result<usize, KernelErrorCode> {
        if owner_domain_id == 0
            || owner_generation == 0
            || grant_id == 0
            || vaddr == 0
            || len_bytes == 0
            || vaddr.checked_add(u64::from(len_bytes)).is_none()
        {
            return Err(KernelErrorCode::InvalidField);
        }
        let pages_u32 = len_bytes.div_ceil(PAGE_BYTES);
        let Ok(pages) = u16::try_from(pages_u32) else {
            return Err(KernelErrorCode::QuotaExceeded);
        };
        let used = self.pages_used_by(owner_domain_id);
        let Some(next_used) = used.checked_add(pages) else {
            return Err(KernelErrorCode::QuotaExceeded);
        };
        if next_used > self.max_pages_per_domain {
            return Err(KernelErrorCode::QuotaExceeded);
        }
        // Reject duplicate (owner_domain_id, grant_id) and find first empty slot.
        let mut empty_slot: Option<usize> = None;
        let mut i = 0usize;
        while i < SLOTS {
            let s = &self.slots[i];
            if s.active {
                if s.owner_domain_id == owner_domain_id && s.grant_id == grant_id {
                    return Err(KernelErrorCode::ProviderConflict);
                }
            } else if empty_slot.is_none() {
                empty_slot = Some(i);
            }
            i += 1;
        }
        let Some(idx) = empty_slot else {
            return Err(KernelErrorCode::CapTableFull);
        };
        self.slots[idx] = CallerGrantEntry {
            owner_domain_id,
            owner_generation,
            grant_id,
            vaddr,
            len_bytes,
            pages,
            writable,
            active: true,
        };
        self.active_count += 1;
        Ok(idx)
    }

    #[must_use]
    pub fn lookup(
        &self,
        owner_domain_id: u32,
        owner_generation: u32,
        grant_id: u32,
    ) -> Option<&CallerGrantEntry> {
        let mut i = 0usize;
        while i < SLOTS {
            let s = &self.slots[i];
            if s.active
                && s.owner_domain_id == owner_domain_id
                && s.owner_generation == owner_generation
                && s.grant_id == grant_id
            {
                return Some(s);
            }
            i += 1;
        }
        None
    }

    /// Revoke all grants owned by `owner_domain_id` (zero-leak cleanup on domain restart/fault).
    pub fn revoke_domain(&mut self, owner_domain_id: u32) -> usize {
        let mut freed = 0usize;
        let mut i = 0usize;
        while i < SLOTS {
            if self.slots[i].active && self.slots[i].owner_domain_id == owner_domain_id {
                self.slots[i] = CallerGrantEntry::empty();
                self.active_count = self.active_count.saturating_sub(1);
                freed += 1;
            }
            i += 1;
        }
        freed
    }
}
