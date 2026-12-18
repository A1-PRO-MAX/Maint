//! Shared physical backing regions (single global charge, zero private double-charging)
//! and deterministic VMA / domain zero-leak teardown for [`MemoryCommitController`].

use os_abi::arch_port::PagePerms;
use os_abi::error::KernelErrorCode;

use super::commit_pool::MemoryCommitController;
use super::types::{
    MemoryClass, PAGE_BYTES, SharedRegionEntry, SharedRegionHandle, VmaEntry, VmaHandle,
};

impl<const DOMAINS: usize, const VMAS: usize, const SHARED: usize>
    MemoryCommitController<DOMAINS, VMAS, SHARED>
{
    /// Create a refcounted shared physical backing region charged ONCE to `total_shared_pages`.
    pub fn create_shared_region(
        &mut self,
        owner_domain_id: u32,
        pages: u64,
    ) -> Result<SharedRegionHandle, KernelErrorCode> {
        if pages == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        let d_idx = self
            .find_domain_idx(owner_domain_id)
            .ok_or(KernelErrorCode::ResourceNotFound)?;
        let next_owned = self.domains[d_idx]
            .shared_owned_pages
            .checked_add(pages)
            .ok_or(KernelErrorCode::BudgetExhausted)?;
        if next_owned > self.domains[d_idx].max_shared_pages {
            return Err(KernelErrorCode::BudgetExhausted);
        }
        let free_mask =
            (!self.active_shared_mask) & (!self.retired_shared_mask) & Self::SHARED_VALID_MASK;
        if free_mask == 0 {
            return Err(KernelErrorCode::QuotaExceeded);
        }
        let slot = free_mask.trailing_zeros() as usize;
        let next_gen = self.shared[slot]
            .generation
            .checked_add(1)
            .ok_or(KernelErrorCode::CapRetired)?;
        self.ensure_physical_capacity(pages)?;
        self.active_shared_mask |= 1u64 << slot;
        self.shared[slot] = SharedRegionEntry {
            active: true,
            generation: next_gen,
            owner_domain_id,
            owner_held: true,
            pages,
            refcount: 1,
        };
        self.domains[d_idx].shared_owned_pages = next_owned;
        self.total_shared_pages += pages;
        Ok(SharedRegionHandle {
            slot: slot as u16,
            generation: next_gen,
        })
    }

    /// Attach a shared backing region into `target_domain`: increments refcount, charges **0**
    /// additional physical pages and **0** private commit (zero double-charging).
    pub fn attach_shared_vma(
        &mut self,
        region: SharedRegionHandle,
        target_domain_id: u32,
        base_vaddr: u64,
        perms: PagePerms,
    ) -> Result<VmaHandle, KernelErrorCode> {
        let s_idx = usize::from(region.slot);
        if s_idx >= SHARED
            || !self.shared[s_idx].active
            || self.shared[s_idx].generation != region.generation
        {
            return Err(KernelErrorCode::InvalidGeneration);
        }
        let pages = self.shared[s_idx].pages;
        let d_idx = self
            .find_domain_idx(target_domain_id)
            .ok_or(KernelErrorCode::ResourceNotFound)?;
        let next_shared_mapped = self.domains[d_idx]
            .shared_mapped_pages
            .checked_add(pages)
            .ok_or(KernelErrorCode::BudgetExhausted)?;
        if next_shared_mapped > self.domains[d_idx].max_shared_pages {
            return Err(KernelErrorCode::BudgetExhausted);
        }
        let v_slot = self.check_va_non_overlap(target_domain_id, base_vaddr, pages, perms)?;
        let next_rc = self.shared[s_idx]
            .refcount
            .checked_add(1)
            .ok_or(KernelErrorCode::Overrun)?;
        self.shared[s_idx].refcount = next_rc;
        self.domains[d_idx].shared_mapped_pages = next_shared_mapped;
        self.domains[d_idx].reserved_virtual_pages = self.domains[d_idx]
            .reserved_virtual_pages
            .saturating_add(pages);
        self.total_reserved_virtual_pages = self.total_reserved_virtual_pages.saturating_add(pages);
        let v_gen = self.vmas[v_slot]
            .generation
            .checked_add(1)
            .ok_or(KernelErrorCode::CapRetired)?;
        let end_vaddr = base_vaddr.saturating_add(pages.saturating_mul(PAGE_BYTES));
        self.vma_index
            .insert(target_domain_id, base_vaddr, end_vaddr, v_slot as u16)?;
        self.active_vma_mask |= 1u64 << v_slot;
        self.vmas[v_slot] = VmaEntry {
            active: true,
            generation: v_gen,
            domain_id: target_domain_id,
            base_vaddr,
            reserved_pages: pages,
            committed_pages: pages,
            class: MemoryClass::Shared,
            perms,
            shared_slot: region.slot,
            shared_gen: region.generation,
        };
        Ok(VmaHandle {
            slot: v_slot as u16,
            generation: v_gen,
            domain_id: target_domain_id,
        })
    }

    pub(super) fn dec_shared_ref(&mut self, s_idx: usize, expected_gen: u32) -> u64 {
        if s_idx >= SHARED
            || !self.shared[s_idx].active
            || self.shared[s_idx].generation != expected_gen
        {
            return 0;
        }
        self.shared[s_idx].refcount = self.shared[s_idx].refcount.saturating_sub(1);
        if self.shared[s_idx].refcount == 0 {
            let pages = self.shared[s_idx].pages;
            let owner = self.shared[s_idx].owner_domain_id;
            if let Some(o_idx) = self.find_domain_idx(owner) {
                self.domains[o_idx].shared_owned_pages =
                    self.domains[o_idx].shared_owned_pages.saturating_sub(pages);
            }
            self.total_shared_pages -= pages;
            self.active_shared_mask &= !(1u64 << s_idx);
            if self.shared[s_idx].generation == u32::MAX {
                self.retired_shared_mask |= 1u64 << s_idx;
            }
            self.shared[s_idx].active = false;
            self.shared[s_idx].owner_held = false;
            self.shared[s_idx].pages = 0;
            return pages;
        }
        0
    }

    fn release_vma_inner(
        &mut self,
        handle: VmaHandle,
        update_index: bool,
    ) -> Result<u64, KernelErrorCode> {
        let idx = self.validate_vma(handle)?;
        let v = self.vmas[idx];
        let d_idx = self
            .find_domain_idx(v.domain_id)
            .ok_or(KernelErrorCode::ResourceNotFound)?;
        let freed_phys = match v.class {
            MemoryClass::Private | MemoryClass::PrivateCow => {
                self.domains[d_idx].private_committed_pages -= v.committed_pages;
                self.total_private_pages -= v.committed_pages;
                v.committed_pages
            }
            MemoryClass::Pinned => {
                self.domains[d_idx].pinned_committed_pages -= v.committed_pages;
                self.total_pinned_pages -= v.committed_pages;
                v.committed_pages
            }
            MemoryClass::ReclaimableCache => {
                self.domains[d_idx].reclaimable_committed_pages -= v.committed_pages;
                self.total_reclaimable_pages -= v.committed_pages;
                v.committed_pages
            }
            MemoryClass::Shared => {
                self.domains[d_idx].shared_mapped_pages -= v.reserved_pages;
                self.dec_shared_ref(usize::from(v.shared_slot), v.shared_gen)
            }
        };
        self.domains[d_idx].reserved_virtual_pages -= v.reserved_pages;
        self.total_reserved_virtual_pages -= v.reserved_pages;
        if update_index {
            self.vma_index.remove(v.domain_id, v.base_vaddr, idx as u16);
        }
        self.active_vma_mask &= !(1u64 << idx);
        if self.vmas[idx].generation == u32::MAX {
            self.retired_vma_mask |= 1u64 << idx;
        }
        self.vmas[idx].active = false;
        self.vmas[idx].committed_pages = 0;
        self.vmas[idx].reserved_pages = 0;
        Ok(freed_phys)
    }

    /// Release one VMA and return the exact count of physical pages freed back to the global pool.
    pub fn release_vma(&mut self, handle: VmaHandle) -> Result<u64, KernelErrorCode> {
        self.release_vma_inner(handle, true)
    }

    /// Deterministic domain teardown: releases every VMA and owner-held shared reference of
    /// `domain_id`, returning total physical pages reclaimed (zero-leak guarantee).
    pub fn release_domain_all(&mut self, domain_id: u32) -> Result<u64, KernelErrorCode> {
        let d_idx = self
            .find_domain_idx(domain_id)
            .ok_or(KernelErrorCode::ResourceNotFound)?;
        let mut freed = 0u64;
        let mut scan_v = self.active_vma_mask;
        while scan_v != 0 {
            let i = scan_v.trailing_zeros() as usize;
            scan_v &= scan_v - 1;
            if self.vmas[i].domain_id == domain_id {
                let h = VmaHandle {
                    slot: i as u16,
                    generation: self.vmas[i].generation,
                    domain_id,
                };
                freed += self.release_vma_inner(h, false)?;
            }
        }
        let mut scan_s = self.active_shared_mask;
        while scan_s != 0 {
            let s = scan_s.trailing_zeros() as usize;
            scan_s &= scan_s - 1;
            if self.shared[s].owner_domain_id == domain_id && self.shared[s].owner_held {
                self.shared[s].owner_held = false;
                let g = self.shared[s].generation;
                freed += self.dec_shared_ref(s, g);
            }
        }
        self.domains[d_idx].active = false;
        self.domain_active_mask &= !(1u64 << d_idx);
        self.domain_ids[d_idx] = 0;
        let _ = self.vma_index.remove_domain(domain_id);
        Ok(freed)
    }

    /// O(log N) virtual-address-to-VMA lookup backed by [`super::vma_index::VmaRangeIndex`].
    #[must_use]
    pub fn lookup_vma_by_vaddr(&self, domain_id: u32, vaddr: u64) -> Option<VmaHandle> {
        let slot = self.vma_index.find_containing(domain_id, vaddr)?;
        let v = &self.vmas[usize::from(slot)];
        if v.active && v.domain_id == domain_id {
            Some(VmaHandle {
                slot,
                generation: v.generation,
                domain_id,
            })
        } else {
            None
        }
    }

    /// Atomically commit a batch of `(VmaHandle, pages)` requests; rolls back earlier entries on error.
    pub fn commit_batch(&mut self, reqs: &[(VmaHandle, u64)]) -> Result<u64, KernelErrorCode> {
        let mut total = 0u64;
        for (idx, &(handle, pages)) in reqs.iter().enumerate() {
            match self.commit_pages(handle, pages) {
                Ok(n) => total = total.saturating_add(n),
                Err(err) => {
                    for &(prev_h, prev_p) in reqs[..idx].iter().rev() {
                        let _ = self.decommit_pages(prev_h, prev_p);
                    }
                    return Err(err);
                }
            }
        }
        Ok(total)
    }
}
