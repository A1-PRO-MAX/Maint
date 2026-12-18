//! Two-Phase Private / Committed / Shared Memory Controller (`MemoryCommitController`).
//!
//! Strictly `#![no_std]`, `#![forbid(unsafe_code)]`, arch-neutral, zero heap:
//! - Phase 1 (`reserve_vma`): allocates non-overlapping W^X virtual spans consuming **0** physical pages.
//! - Phase 2 (`commit_pages` / `cow_break_page`): binds physical pages under `StrictNoOvercommit`
//!   or `BoundedReclaimable` (deterministic `ReclaimableCache` shedding; `Pinned` never evicted).
//! - Shared backing regions & deterministic teardown live in `shared_ops.rs`.

use os_abi::arch_port::PagePerms;
use os_abi::bitset_pool::valid_mask_u64;
use os_abi::error::KernelErrorCode;

use super::types::{
    CommitPolicy, DomainMemoryLedger, GlobalMemoryAccounting, MemoryClass, PAGE_BYTES,
    SharedRegionEntry, VmaEntry, VmaHandle, va_ranges_overlap,
};

/// Fixed-capacity arch-neutral Private / Committed / Shared memory conservation controller.
#[derive(Debug, Clone)]
pub struct MemoryCommitController<
    const DOMAINS: usize = 16,
    const VMAS: usize = 64,
    const SHARED: usize = 32,
> {
    pub(super) total_physical_pages: u64,
    pub(super) policy: CommitPolicy,
    pub(super) total_private_pages: u64,
    pub(super) total_pinned_pages: u64,
    pub(super) total_shared_pages: u64,
    pub(super) total_reclaimable_pages: u64,
    pub(super) total_reserved_virtual_pages: u64,
    pub(super) total_reclaimed_events: u64,
    pub(super) active_vma_mask: u64,
    pub(super) retired_vma_mask: u64,
    pub(super) active_shared_mask: u64,
    pub(super) retired_shared_mask: u64,
    pub(super) domain_active_mask: u64,
    pub(super) domain_ids: [u32; DOMAINS],
    pub(super) domains: [DomainMemoryLedger; DOMAINS],
    pub(super) vmas: [VmaEntry; VMAS],
    pub(super) shared: [SharedRegionEntry; SHARED],
}

impl<const DOMAINS: usize, const VMAS: usize, const SHARED: usize>
    MemoryCommitController<DOMAINS, VMAS, SHARED>
{
    pub(super) const DOMAIN_VALID_MASK: u64 = valid_mask_u64(DOMAINS);
    pub(super) const VMA_VALID_MASK: u64 = valid_mask_u64(VMAS);
    pub(super) const SHARED_VALID_MASK: u64 = valid_mask_u64(SHARED);

    pub const fn new(
        total_physical_pages: u64,
        policy: CommitPolicy,
    ) -> Result<Self, KernelErrorCode> {
        let _ = (
            Self::DOMAIN_VALID_MASK,
            Self::VMA_VALID_MASK,
            Self::SHARED_VALID_MASK,
        );
        if total_physical_pages == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        Ok(Self {
            total_physical_pages,
            policy,
            total_private_pages: 0,
            total_pinned_pages: 0,
            total_shared_pages: 0,
            total_reclaimable_pages: 0,
            total_reserved_virtual_pages: 0,
            total_reclaimed_events: 0,
            active_vma_mask: 0,
            retired_vma_mask: 0,
            active_shared_mask: 0,
            retired_shared_mask: 0,
            domain_active_mask: 0,
            domain_ids: [0u32; DOMAINS],
            domains: [const { DomainMemoryLedger::empty() }; DOMAINS],
            vmas: [const { VmaEntry::empty() }; VMAS],
            shared: [const { SharedRegionEntry::empty() }; SHARED],
        })
    }

    #[inline(always)]
    #[must_use]
    pub const fn policy(&self) -> CommitPolicy {
        self.policy
    }

    #[inline(always)]
    #[must_use]
    pub const fn total_committed_pages(&self) -> u64 {
        self.total_private_pages
            + self.total_pinned_pages
            + self.total_shared_pages
            + self.total_reclaimable_pages
    }

    #[inline(always)]
    #[must_use]
    pub const fn free_physical_pages(&self) -> u64 {
        self.total_physical_pages
            .saturating_sub(self.total_committed_pages())
    }

    #[must_use]
    pub const fn snapshot_accounting(&self) -> GlobalMemoryAccounting {
        GlobalMemoryAccounting {
            total_physical_pages: self.total_physical_pages,
            total_private_pages: self.total_private_pages,
            total_pinned_pages: self.total_pinned_pages,
            total_shared_pages: self.total_shared_pages,
            total_reclaimable_pages: self.total_reclaimable_pages,
            free_physical_pages: self.free_physical_pages(),
            total_reserved_virtual_pages: self.total_reserved_virtual_pages,
            total_reclaimed_events: self.total_reclaimed_events,
        }
    }

    #[inline]
    pub(super) fn find_domain_idx(&self, domain_id: u32) -> Option<usize> {
        let mut mask = self.domain_active_mask & Self::DOMAIN_VALID_MASK;
        while mask != 0 {
            let i = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            if self.domain_ids[i] == domain_id {
                return Some(i);
            }
        }
        None
    }

    #[must_use]
    pub fn domain_ledger(&self, domain_id: u32) -> Option<DomainMemoryLedger> {
        let idx = self.find_domain_idx(domain_id)?;
        Some(self.domains[idx])
    }

    /// Register a domain with explicit per-class physical memory ceilings (`O(1)` bit-scan).
    pub fn register_domain(
        &mut self,
        domain_id: u32,
        max_private_pages: u64,
        max_pinned_pages: u64,
        max_shared_pages: u64,
    ) -> Result<usize, KernelErrorCode> {
        if domain_id == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.find_domain_idx(domain_id).is_some() {
            return Err(KernelErrorCode::ProviderConflict);
        }
        let free = (!self.domain_active_mask) & Self::DOMAIN_VALID_MASK;
        if free == 0 {
            return Err(KernelErrorCode::QuotaExceeded);
        }
        let i = free.trailing_zeros() as usize;
        self.domain_active_mask |= 1u64 << i;
        self.domain_ids[i] = domain_id;
        self.domains[i] = DomainMemoryLedger {
            active: true,
            domain_id,
            max_private_pages,
            max_pinned_pages,
            max_shared_pages,
            reserved_virtual_pages: 0,
            private_committed_pages: 0,
            pinned_committed_pages: 0,
            shared_owned_pages: 0,
            shared_mapped_pages: 0,
            reclaimable_committed_pages: 0,
        };
        Ok(i)
    }

    pub(super) fn ensure_physical_capacity(&mut self, needed: u64) -> Result<(), KernelErrorCode> {
        if self.free_physical_pages() >= needed {
            return Ok(());
        }
        if self.policy != CommitPolicy::BoundedReclaimable {
            return Err(KernelErrorCode::BudgetExhausted);
        }
        let deficit = needed.saturating_sub(self.free_physical_pages());
        if self.total_reclaimable_pages < deficit {
            return Err(KernelErrorCode::BudgetExhausted);
        }
        let mut remaining = deficit;
        let mut scan = self.active_vma_mask;
        while scan != 0 && remaining > 0 {
            let i = scan.trailing_zeros() as usize;
            scan &= scan - 1;
            if self.vmas[i].class == MemoryClass::ReclaimableCache
                && self.vmas[i].committed_pages > 0
            {
                let take = self.vmas[i].committed_pages.min(remaining);
                self.vmas[i].committed_pages -= take;
                self.total_reclaimable_pages -= take;
                if let Some(d_idx) = self.find_domain_idx(self.vmas[i].domain_id) {
                    self.domains[d_idx].reclaimable_committed_pages -= take;
                }
                remaining -= take;
                self.total_reclaimed_events = self.total_reclaimed_events.saturating_add(1);
            }
        }
        if self.free_physical_pages() >= needed {
            Ok(())
        } else {
            Err(KernelErrorCode::BudgetExhausted)
        }
    }

    pub(super) fn check_va_non_overlap(
        &self,
        domain_id: u32,
        base_vaddr: u64,
        page_count: u64,
        perms: PagePerms,
    ) -> Result<usize, KernelErrorCode> {
        if base_vaddr < PAGE_BYTES
            || !base_vaddr.is_multiple_of(PAGE_BYTES)
            || page_count == 0
            || !perms.is_valid()
            || perms.has_write_exec()
        {
            return Err(KernelErrorCode::InvalidField);
        }
        if page_count
            .checked_mul(PAGE_BYTES)
            .and_then(|bytes| base_vaddr.checked_add(bytes))
            .is_none()
        {
            return Err(KernelErrorCode::InvalidLength);
        }
        let free_mask = (!self.active_vma_mask) & (!self.retired_vma_mask) & Self::VMA_VALID_MASK;
        if free_mask == 0 {
            return Err(KernelErrorCode::QuotaExceeded);
        }
        let mut scan = self.active_vma_mask;
        while scan != 0 {
            let i = scan.trailing_zeros() as usize;
            scan &= scan - 1;
            if self.vmas[i].domain_id == domain_id
                && va_ranges_overlap(
                    base_vaddr,
                    page_count,
                    self.vmas[i].base_vaddr,
                    self.vmas[i].reserved_pages,
                )
            {
                return Err(KernelErrorCode::ProviderConflict);
            }
        }
        Ok(free_mask.trailing_zeros() as usize)
    }

    pub(super) fn validate_vma(&self, handle: VmaHandle) -> Result<usize, KernelErrorCode> {
        let idx = usize::from(handle.slot);
        if idx >= VMAS {
            return Err(KernelErrorCode::SlotNotFound);
        }
        let v = &self.vmas[idx];
        if !v.active || v.generation != handle.generation || v.domain_id != handle.domain_id {
            return Err(KernelErrorCode::InvalidGeneration);
        }
        Ok(idx)
    }

    /// Phase 1 (`Reserve`): allocate a W^X virtual address range consuming **0** physical pages.
    pub fn reserve_vma(
        &mut self,
        domain_id: u32,
        base_vaddr: u64,
        page_count: u64,
        class: MemoryClass,
        perms: PagePerms,
    ) -> Result<VmaHandle, KernelErrorCode> {
        if class == MemoryClass::Shared {
            return Err(KernelErrorCode::InvalidRequest);
        }
        let d_idx = self
            .find_domain_idx(domain_id)
            .ok_or(KernelErrorCode::ResourceNotFound)?;
        let slot = self.check_va_non_overlap(domain_id, base_vaddr, page_count, perms)?;
        let next_gen = self.vmas[slot]
            .generation
            .checked_add(1)
            .ok_or(KernelErrorCode::CapRetired)?;
        self.active_vma_mask |= 1u64 << slot;
        self.vmas[slot] = VmaEntry {
            active: true,
            generation: next_gen,
            domain_id,
            base_vaddr,
            reserved_pages: page_count,
            committed_pages: 0,
            class,
            perms,
            shared_slot: u16::MAX,
            shared_gen: 0,
        };
        self.domains[d_idx].reserved_virtual_pages = self.domains[d_idx]
            .reserved_virtual_pages
            .saturating_add(page_count);
        self.total_reserved_virtual_pages =
            self.total_reserved_virtual_pages.saturating_add(page_count);
        Ok(VmaHandle {
            slot: slot as u16,
            generation: next_gen,
            domain_id,
        })
    }

    /// Phase 2 (`Commit`): bind `pages` of physical memory against domain & global zero-overcommit limits.
    pub fn commit_pages(&mut self, handle: VmaHandle, pages: u64) -> Result<u64, KernelErrorCode> {
        if pages == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        let idx = self.validate_vma(handle)?;
        let v = self.vmas[idx];
        if matches!(v.class, MemoryClass::Shared | MemoryClass::PrivateCow) {
            return Err(KernelErrorCode::InvalidRequest);
        }
        let next_vma = v
            .committed_pages
            .checked_add(pages)
            .ok_or(KernelErrorCode::InvalidLength)?;
        if next_vma > v.reserved_pages {
            return Err(KernelErrorCode::Overrun);
        }
        let d_idx = self
            .find_domain_idx(v.domain_id)
            .ok_or(KernelErrorCode::ResourceNotFound)?;
        match v.class {
            MemoryClass::Private => {
                let next_priv = self.domains[d_idx]
                    .private_committed_pages
                    .checked_add(pages)
                    .ok_or(KernelErrorCode::BudgetExhausted)?;
                if next_priv > self.domains[d_idx].max_private_pages {
                    return Err(KernelErrorCode::BudgetExhausted);
                }
                self.ensure_physical_capacity(pages)?;
                self.domains[d_idx].private_committed_pages = next_priv;
                self.total_private_pages += pages;
            }
            MemoryClass::Pinned => {
                let next_pin = self.domains[d_idx]
                    .pinned_committed_pages
                    .checked_add(pages)
                    .ok_or(KernelErrorCode::BudgetExhausted)?;
                if next_pin > self.domains[d_idx].max_pinned_pages {
                    return Err(KernelErrorCode::BudgetExhausted);
                }
                self.ensure_physical_capacity(pages)?;
                self.domains[d_idx].pinned_committed_pages = next_pin;
                self.total_pinned_pages += pages;
            }
            MemoryClass::ReclaimableCache => {
                if self.free_physical_pages() < pages {
                    return Err(KernelErrorCode::BudgetExhausted);
                }
                self.domains[d_idx].reclaimable_committed_pages += pages;
                self.total_reclaimable_pages += pages;
            }
            MemoryClass::PrivateCow | MemoryClass::Shared => {
                return Err(KernelErrorCode::InvalidRequest);
            }
        }
        self.vmas[idx].committed_pages = next_vma;
        Ok(next_vma)
    }

    /// Break `pages` of a `PrivateCow` mapping into exclusive `Private` committed pages.
    pub fn cow_break_page(
        &mut self,
        handle: VmaHandle,
        pages: u64,
    ) -> Result<u64, KernelErrorCode> {
        if pages == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        let idx = self.validate_vma(handle)?;
        let v = self.vmas[idx];
        if v.class != MemoryClass::PrivateCow {
            return Err(KernelErrorCode::InvalidRequest);
        }
        let next_vma = v
            .committed_pages
            .checked_add(pages)
            .ok_or(KernelErrorCode::InvalidLength)?;
        if next_vma > v.reserved_pages {
            return Err(KernelErrorCode::Overrun);
        }
        let d_idx = self
            .find_domain_idx(v.domain_id)
            .ok_or(KernelErrorCode::ResourceNotFound)?;
        let next_priv = self.domains[d_idx]
            .private_committed_pages
            .checked_add(pages)
            .ok_or(KernelErrorCode::BudgetExhausted)?;
        if next_priv > self.domains[d_idx].max_private_pages {
            return Err(KernelErrorCode::BudgetExhausted);
        }
        self.ensure_physical_capacity(pages)?;
        self.domains[d_idx].private_committed_pages = next_priv;
        self.total_private_pages += pages;
        self.vmas[idx].committed_pages = next_vma;
        Ok(next_vma)
    }

    /// Decommit `pages` from a non-shared VMA, immediately returning physical pages to the global pool.
    pub fn decommit_pages(
        &mut self,
        handle: VmaHandle,
        pages: u64,
    ) -> Result<u64, KernelErrorCode> {
        if pages == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        let idx = self.validate_vma(handle)?;
        let v = self.vmas[idx];
        if v.class == MemoryClass::Shared || pages > v.committed_pages {
            return Err(KernelErrorCode::InvalidRequest);
        }
        let d_idx = self
            .find_domain_idx(v.domain_id)
            .ok_or(KernelErrorCode::ResourceNotFound)?;
        match v.class {
            MemoryClass::Private | MemoryClass::PrivateCow => {
                self.domains[d_idx].private_committed_pages -= pages;
                self.total_private_pages -= pages;
            }
            MemoryClass::Pinned => {
                self.domains[d_idx].pinned_committed_pages -= pages;
                self.total_pinned_pages -= pages;
            }
            MemoryClass::ReclaimableCache => {
                self.domains[d_idx].reclaimable_committed_pages -= pages;
                self.total_reclaimable_pages -= pages;
            }
            MemoryClass::Shared => return Err(KernelErrorCode::InvalidRequest),
        }
        self.vmas[idx].committed_pages -= pages;
        Ok(self.vmas[idx].committed_pages)
    }
}
