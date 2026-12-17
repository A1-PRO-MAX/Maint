//! Pure `#![forbid(unsafe_code)]` sharded slab engine (`ShardedSlabCore`) combining:
//! - `mimalloc` 3-list per-page sharding (`local_free` + `deferred_free` + lock-free `remote_free`)
//!   with temporal-cadence batch harvesting (zero global locks, zero atomics on local fast path).
//! - `snmalloc` domain treasury backing & empty-page hysteresis decommit.
//! - Mandatory `SLAB_NO_MERGE` (`ArenaTag` strict compartment isolation; rejects Linux SLUB merging).

use core::sync::atomic::Ordering;

use os_abi::error::KernelErrorCode;

use crate::page_meta::{
    ArenaTag, DomainTreasuryPort, FREE_LIST_EMPTY, SlabPageMeta, pack_remote_head,
    unpack_remote_head,
};
use crate::size_class::{NUM_SIZE_CLASSES, SIZE_CLASS_BYTES, size_to_class_idx};

/// Opaque typed handle identifying one allocated slot inside [`ShardedSlabCore`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SlabAllocHandle {
    pub page_idx: u16,
    pub slot_idx: u16,
    pub size_class: u8,
    pub arena_tag: ArenaTag,
    pub byte_offset: usize,
    pub slot_va: u64,
}

/// Telemetry counters for allocation throughput, remote harvests, and decommits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AllocStats {
    pub active_pages: usize,
    pub live_objects: usize,
    pub local_allocs: u64,
    pub remote_frees: u64,
    pub remote_harvest_batches: u64,
    pub pages_decommitted: u64,
}

/// Zero-unsafe sharded slab engine verifiable by Kani & Miri Tree Borrows.
pub struct ShardedSlabCore<const PAGES: usize = 32, const SLOTS: usize = 64> {
    pages: [SlabPageMeta; PAGES],
    next_links: [[u16; SLOTS]; PAGES],
    live_bitmap: [[u64; 1]; PAGES],
    empty_page_hysteresis: usize,
    pages_decommitted: u64,
    total_remote_frees: u64,
}

impl<const PAGES: usize, const SLOTS: usize> Default for ShardedSlabCore<PAGES, SLOTS> {
    fn default() -> Self {
        Self::new(2)
    }
}

impl<const PAGES: usize, const SLOTS: usize> ShardedSlabCore<PAGES, SLOTS> {
    #[must_use]
    pub const fn new(empty_page_hysteresis: usize) -> Self {
        assert!(SLOTS > 0 && SLOTS <= 64);
        Self {
            pages: [const { SlabPageMeta::empty() }; PAGES],
            next_links: [[FREE_LIST_EMPTY; SLOTS]; PAGES],
            live_bitmap: [[0u64; 1]; PAGES],
            empty_page_hysteresis,
            pages_decommitted: 0,
            total_remote_frees: 0,
        }
    }

    #[must_use]
    pub const fn page_meta(&self, page_idx: usize) -> Option<&SlabPageMeta> {
        if page_idx < PAGES {
            Some(&self.pages[page_idx])
        } else {
            None
        }
    }

    /// Find an active page owned by `(thread_id, arena_tag, class_idx)` that has local or
    /// harvestable capacity. Strict `SLAB_NO_MERGE`: NEVER matches a different `arena_tag`.
    fn find_usable_page(
        &mut self,
        thread_id: u16,
        arena_tag: ArenaTag,
        class_idx: u8,
    ) -> Option<usize> {
        for i in 0..PAGES {
            let p = &self.pages[i];
            if !p.active
                || p.owner_thread != thread_id
                || p.arena_tag != arena_tag
                || p.size_class != class_idx
            {
                continue;
            }
            if p.local_free_head != FREE_LIST_EMPTY {
                return Some(i);
            }
            // Temporal cadence: refill `local_free_head` from `deferred_free_head` + `remote_free_head`.
            if p.deferred_free_head != FREE_LIST_EMPTY
                || unpack_remote_head(p.load_remote_packed()).1 != FREE_LIST_EMPTY
            {
                self.harvest_page_cadence(i);
                if self.pages[i].local_free_head != FREE_LIST_EMPTY {
                    return Some(i);
                }
            }
        }
        None
    }

    /// Harvest `deferred_free` and atomically swap `remote_free` into `local_free` in one cadence step.
    pub fn harvest_page_cadence(&mut self, page_idx: usize) {
        if page_idx >= PAGES || !self.pages[page_idx].active {
            return;
        }
        if self.pages[page_idx].local_free_head == FREE_LIST_EMPTY
            && self.pages[page_idx].deferred_free_head != FREE_LIST_EMPTY
        {
            self.pages[page_idx].local_free_head = self.pages[page_idx].deferred_free_head;
            self.pages[page_idx].deferred_free_head = FREE_LIST_EMPTY;
        }
        let (remote_head, remote_cnt) = self.pages[page_idx].harvest_remote_list();
        if remote_head != FREE_LIST_EMPTY {
            // Splice harvested remote chain onto the front of `local_free_head`.
            let mut tail = usize::from(remote_head);
            let mut hops = 0usize;
            while hops < SLOTS && self.next_links[page_idx][tail] != FREE_LIST_EMPTY {
                tail = usize::from(self.next_links[page_idx][tail]);
                hops += 1;
            }
            self.next_links[page_idx][tail] = self.pages[page_idx].local_free_head;
            self.pages[page_idx].local_free_head = remote_head;
            self.pages[page_idx].used_count = self.pages[page_idx]
                .used_count
                .saturating_sub(remote_cnt.min(u32::from(u16::MAX)) as u16);
            self.pages[page_idx].remote_harvests =
                self.pages[page_idx].remote_harvests.saturating_add(1);
        }
    }

    fn init_fresh_page<T: DomainTreasuryPort>(
        &mut self,
        thread_id: u16,
        arena_tag: ArenaTag,
        class_idx: u8,
        zero_on_free: bool,
        treasury: &mut T,
    ) -> Result<usize, KernelErrorCode> {
        let Some(idx) = self.pages.iter().position(|p| !p.active) else {
            return Err(KernelErrorCode::QuotaExceeded);
        };
        let base_va = treasury.commit_slab_page()?;
        let cap = SLOTS;
        for (s, link) in self.next_links[idx].iter_mut().enumerate().take(cap) {
            *link = if s + 1 < cap {
                (s + 1) as u16
            } else {
                FREE_LIST_EMPTY
            };
        }
        self.live_bitmap[idx][0] = 0;
        self.pages[idx] = SlabPageMeta {
            active: true,
            zero_on_free,
            size_class: class_idx,
            reserved0: 0,
            owner_thread: thread_id,
            arena_tag,
            capacity: cap as u16,
            used_count: 0,
            local_free_head: 0,
            deferred_free_head: FREE_LIST_EMPTY,
            remote_free_head: core::sync::atomic::AtomicU32::new(pack_remote_head(
                0,
                FREE_LIST_EMPTY,
            )),
            remote_pending_count: core::sync::atomic::AtomicU32::new(0),
            page_base_va: base_va,
            local_allocs: 0,
            remote_harvests: 0,
            reserved1: [0; 2],
        };
        Ok(idx)
    }

    /// Thread-local O(1) lock-free allocation (zero atomics when `local_free_head` is non-empty).
    pub fn alloc_local<T: DomainTreasuryPort>(
        &mut self,
        thread_id: u16,
        arena_tag: ArenaTag,
        size: usize,
        align: usize,
        treasury: &mut T,
    ) -> Result<SlabAllocHandle, KernelErrorCode> {
        if thread_id == 0 || arena_tag.0 == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        let class_idx = size_to_class_idx(size, align).ok_or(KernelErrorCode::InvalidLength)?;
        let class_u8 = class_idx as u8;
        let page_idx = match self.find_usable_page(thread_id, arena_tag, class_u8) {
            Some(i) => i,
            None => self.init_fresh_page(
                thread_id,
                arena_tag,
                class_u8,
                arena_tag == ArenaTag::SECRET_ZEROIZE,
                treasury,
            )?,
        };
        let slot = self.pages[page_idx].local_free_head;
        if slot == FREE_LIST_EMPTY || usize::from(slot) >= SLOTS {
            return Err(KernelErrorCode::InternalCorruption);
        }
        let slot_usize = usize::from(slot);
        let bit = 1u64 << slot_usize;
        if (self.live_bitmap[page_idx][0] & bit) != 0 {
            return Err(KernelErrorCode::InternalCorruption);
        }
        self.live_bitmap[page_idx][0] |= bit;
        self.pages[page_idx].local_free_head = self.next_links[page_idx][slot_usize];
        self.next_links[page_idx][slot_usize] = FREE_LIST_EMPTY;
        self.pages[page_idx].used_count = self.pages[page_idx].used_count.saturating_add(1);
        self.pages[page_idx].local_allocs = self.pages[page_idx].local_allocs.saturating_add(1);

        let stride = SIZE_CLASS_BYTES[class_idx];
        let byte_offset = slot_usize * stride;
        let slot_va = self.pages[page_idx]
            .page_base_va
            .saturating_add(byte_offset as u64);
        Ok(SlabAllocHandle {
            page_idx: page_idx as u16,
            slot_idx: slot,
            size_class: class_u8,
            arena_tag,
            byte_offset,
            slot_va,
        })
    }

    /// Free an object from either its owning thread (0 atomics) or a foreign thread (lock-free CAS).
    pub fn free<T: DomainTreasuryPort>(
        &mut self,
        caller_thread: u16,
        handle: SlabAllocHandle,
        treasury: &mut T,
    ) -> Result<(), KernelErrorCode> {
        let pidx = usize::from(handle.page_idx);
        let sidx = usize::from(handle.slot_idx);
        if pidx >= PAGES || sidx >= SLOTS {
            return Err(KernelErrorCode::InvalidField);
        }
        let p = &self.pages[pidx];
        if !p.active || p.arena_tag != handle.arena_tag || p.size_class != handle.size_class {
            return Err(KernelErrorCode::OwnerMismatch);
        }
        let bit = 1u64 << sidx;
        if (self.live_bitmap[pidx][0] & bit) == 0 {
            return Err(KernelErrorCode::InvalidRequest);
        }
        self.live_bitmap[pidx][0] &= !bit;

        if p.owner_thread == caller_thread {
            self.next_links[pidx][sidx] = self.pages[pidx].deferred_free_head;
            self.pages[pidx].deferred_free_head = handle.slot_idx;
            self.pages[pidx].used_count = self.pages[pidx].used_count.saturating_sub(1);
            self.maybe_decommit_empty_page(pidx, treasury)?;
        } else {
            // Lock-free remote push with 16-bit ABA generation bump (bounded CAS loop).
            let mut spins = 0u32;
            loop {
                let cur = self.pages[pidx].remote_free_head.load(Ordering::Acquire);
                let (gen_tag, old_head) = unpack_remote_head(cur);
                self.next_links[pidx][sidx] = old_head;
                let next_packed = pack_remote_head(gen_tag.wrapping_add(1), handle.slot_idx);
                if self.pages[pidx]
                    .remote_free_head
                    .compare_exchange_weak(cur, next_packed, Ordering::AcqRel, Ordering::Relaxed)
                    .is_ok()
                {
                    let _ = self.pages[pidx]
                        .remote_pending_count
                        .fetch_add(1, Ordering::AcqRel);
                    self.total_remote_frees = self.total_remote_frees.saturating_add(1);
                    break;
                }
                spins += 1;
                if spins > 64 {
                    return Err(KernelErrorCode::Overrun);
                }
            }
        }
        Ok(())
    }

    fn maybe_decommit_empty_page<T: DomainTreasuryPort>(
        &mut self,
        pidx: usize,
        treasury: &mut T,
    ) -> Result<(), KernelErrorCode> {
        if self.pages[pidx].used_count != 0
            || self.pages[pidx]
                .remote_pending_count
                .load(Ordering::Acquire)
                != 0
        {
            return Ok(());
        }
        let empty_pages = self
            .pages
            .iter()
            .filter(|p| p.active && p.used_count == 0)
            .count();
        if empty_pages > self.empty_page_hysteresis {
            let va = self.pages[pidx].page_base_va;
            self.pages[pidx] = SlabPageMeta::empty();
            treasury.decommit_slab_page(va)?;
            self.pages_decommitted = self.pages_decommitted.saturating_add(1);
        }
        Ok(())
    }

    #[must_use]
    pub fn stats(&self) -> AllocStats {
        let mut st = AllocStats {
            pages_decommitted: self.pages_decommitted,
            remote_frees: self.total_remote_frees,
            ..AllocStats::default()
        };
        for p in &self.pages {
            if p.active {
                st.active_pages += 1;
                st.live_objects += usize::from(p.used_count);
                st.local_allocs = st.local_allocs.saturating_add(p.local_allocs);
                st.remote_harvest_batches =
                    st.remote_harvest_batches.saturating_add(p.remote_harvests);
            }
        }
        st
    }

    /// True if all active pages strictly preserve `SLAB_NO_MERGE` (1 arena_tag + 1 size_class/page).
    #[must_use]
    pub fn verify_no_merge_invariant(&self) -> bool {
        self.pages
            .iter()
            .filter(|p| p.active)
            .all(|p| p.arena_tag.0 != 0 && usize::from(p.size_class) < NUM_SIZE_CLASSES)
    }
}
