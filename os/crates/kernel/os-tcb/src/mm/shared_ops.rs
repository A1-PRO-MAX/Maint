//! Shared physical backing regions (single global charge, zero private double-charging)
//! and deterministic VMA / domain zero-leak teardown for [`MemoryCommitController`].

use os_abi::arch_port::PagePerms;
use os_abi::error::KernelErrorCode;

use super::commit_pool::MemoryCommitController;
use super::types::{MemoryClass, SharedRegionEntry, SharedRegionHandle, VmaEntry, VmaHandle};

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
        if pages > self.domains[d_idx].max_shared_pages {
            return Err(KernelErrorCode::BudgetExhausted);
        }
        let mut free_slot = None;
        let mut i = 0usize;
        while i < SHARED {
            if !self.shared[i].active {
                free_slot = Some(i);
                break;
            }
            i += 1;
        }
        let slot = free_slot.ok_or(KernelErrorCode::QuotaExceeded)?;
        self.ensure_physical_capacity(pages)?;
        let next_gen = self.shared[slot].generation.wrapping_add(1).max(1);
        self.shared[slot] = SharedRegionEntry {
            active: true,
            generation: next_gen,
            owner_domain_id,
            owner_held: true,
            pages,
            refcount: 1,
        };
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
        let v_gen = self.vmas[v_slot].generation.wrapping_add(1).max(1);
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
            self.total_shared_pages -= pages;
            self.shared[s_idx].active = false;
            self.shared[s_idx].owner_held = false;
            self.shared[s_idx].pages = 0;
            return pages;
        }
        0
    }

    /// Release one VMA and return the exact count of physical pages freed back to the global pool.
    pub fn release_vma(&mut self, handle: VmaHandle) -> Result<u64, KernelErrorCode> {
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
        self.vmas[idx].active = false;
        self.vmas[idx].committed_pages = 0;
        self.vmas[idx].reserved_pages = 0;
        Ok(freed_phys)
    }

    /// Deterministic domain teardown: releases every VMA and owner-held shared reference of
    /// `domain_id`, returning total physical pages reclaimed (zero-leak guarantee).
    pub fn release_domain_all(&mut self, domain_id: u32) -> Result<u64, KernelErrorCode> {
        let d_idx = self
            .find_domain_idx(domain_id)
            .ok_or(KernelErrorCode::ResourceNotFound)?;
        let mut freed = 0u64;
        let mut i = 0usize;
        while i < VMAS {
            if self.vmas[i].active && self.vmas[i].domain_id == domain_id {
                let h = VmaHandle {
                    slot: i as u16,
                    generation: self.vmas[i].generation,
                    domain_id,
                };
                freed += self.release_vma(h)?;
            }
            i += 1;
        }
        let mut s = 0usize;
        while s < SHARED {
            if self.shared[s].active
                && self.shared[s].owner_domain_id == domain_id
                && self.shared[s].owner_held
            {
                self.shared[s].owner_held = false;
                let g = self.shared[s].generation;
                freed += self.dec_shared_ref(s, g);
            }
            s += 1;
        }
        self.domains[d_idx].active = false;
        Ok(freed)
    }
}
