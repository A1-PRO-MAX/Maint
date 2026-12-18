//! Audited minimal `GlobalAlloc` adapter bridging [`ShardedSlabCore`] to bare-metal CPL3
//! `extern crate alloc` services (`<= 6` audited `unsafe` blocks, tracked by `os-gates` Gate #15).

use core::alloc::{GlobalAlloc, Layout};
use core::cell::UnsafeCell;
use core::ptr::null_mut;
use core::sync::atomic::{AtomicBool, Ordering};

use os_abi::error::KernelErrorCode;

use crate::page_meta::{ArenaTag, DomainTreasuryPort};
use crate::sharded_core::{ShardedSlabCore, SlabAllocHandle};
use crate::size_class::{SIZE_CLASS_BYTES, size_to_class_idx};

const SHIM_PAGES: usize = 8;
const SHIM_SLOTS: usize = 64;
const SHIM_PAGE_BYTES: usize = 65_536;
const SHIM_TOTAL_BYTES: usize = SHIM_PAGES * SHIM_PAGE_BYTES;

#[repr(C, align(64))]
struct AlignedBacking([u8; SHIM_TOTAL_BYTES]);

/// Bitmap-backed static 8-page treasury that recycles decommitted backing pages across cycles.
struct StaticShimTreasury {
    allocated_mask: u8,
}

impl StaticShimTreasury {
    const fn new() -> Self {
        Self { allocated_mask: 0 }
    }
}

impl DomainTreasuryPort for StaticShimTreasury {
    fn commit_slab_page(&mut self) -> Result<u64, KernelErrorCode> {
        let free = !self.allocated_mask;
        if free == 0 {
            return Err(KernelErrorCode::BudgetExhausted);
        }
        let idx = free.trailing_zeros() as usize;
        if idx >= SHIM_PAGES {
            return Err(KernelErrorCode::BudgetExhausted);
        }
        self.allocated_mask |= 1u8 << idx;
        Ok((idx * SHIM_PAGE_BYTES) as u64)
    }

    fn decommit_slab_page(&mut self, page_va: u64) -> Result<(), KernelErrorCode> {
        if !page_va.is_multiple_of(SHIM_PAGE_BYTES as u64) {
            return Err(KernelErrorCode::InvalidField);
        }
        let idx = (page_va as usize) / SHIM_PAGE_BYTES;
        if idx >= SHIM_PAGES {
            return Err(KernelErrorCode::InvalidField);
        }
        let bit = 1u8 << idx;
        if (self.allocated_mask & bit) == 0 {
            return Err(KernelErrorCode::InvalidRequest);
        }
        self.allocated_mask &= !bit;
        Ok(())
    }
}

struct ShimMeta {
    core: ShardedSlabCore<SHIM_PAGES, SHIM_SLOTS>,
    treasury: StaticShimTreasury,
}

/// Bounded CPL3 `#[global_allocator]` backed by `ShardedSlabCore` (zero OS `std`, zero global heap leak).
pub struct OsDomainAllocator {
    lock: AtomicBool,
    meta: UnsafeCell<ShimMeta>,
    backing: UnsafeCell<AlignedBacking>,
}

// SAFETY: Access to `meta` and slot sub-ranges of `backing` is serialized by `self.lock` (`Acquire`/`Release`).
unsafe impl Sync for OsDomainAllocator {}

impl OsDomainAllocator {
    // ALLOW_REASON: Static `#![no_std]` `#[global_allocator]` backing array is constructed in BSS/const static, never on a call stack.
    #[allow(clippy::large_stack_arrays)]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            lock: AtomicBool::new(false),
            meta: UnsafeCell::new(ShimMeta {
                core: ShardedSlabCore::new(2),
                treasury: StaticShimTreasury::new(),
            }),
            backing: UnsafeCell::new(AlignedBacking([0u8; SHIM_TOTAL_BYTES])),
        }
    }

    #[inline]
    fn acquire_lock(&self) {
        while self
            .lock
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
    }

    #[inline]
    fn release_lock(&self) {
        self.lock.store(false, Ordering::Release);
    }
}

impl Default for OsDomainAllocator {
    fn default() -> Self {
        Self::new()
    }
}

// SAFETY: `alloc` returns properly aligned pointers to disjoint backing slots via raw `UnsafeCell::get()`
// (no `&mut` over `backing`, preserving Tree Borrows provenance across concurrent allocations); `dealloc`
// validates page/slot geometry before releasing.
unsafe impl GlobalAlloc for OsDomainAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if layout.size() == 0 {
            return null_mut();
        }
        self.acquire_lock();
        // SAFETY: `self.lock` guarantees exclusive mutable access to `self.meta`; `self.backing.get()`
        // yields raw provenance without creating `&mut` over sibling live allocations.
        let ptr = unsafe {
            let st = &mut *self.meta.get();
            match st.core.alloc_local(
                1,
                ArenaTag::GENERAL,
                layout.size(),
                layout.align(),
                &mut st.treasury,
            ) {
                Ok(h) => {
                    let off = h.slot_va as usize;
                    if off
                        .checked_add(layout.size())
                        .is_some_and(|end| end <= SHIM_TOTAL_BYTES)
                    {
                        self.backing.get().cast::<u8>().add(off)
                    } else {
                        let _ = st.core.free(1, h, &mut st.treasury);
                        null_mut()
                    }
                }
                Err(_) => null_mut(),
            }
        };
        self.release_lock();
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if ptr.is_null() || layout.size() == 0 {
            return;
        }
        let Some(class_idx) = size_to_class_idx(layout.size(), layout.align()) else {
            return;
        };
        self.acquire_lock();
        // SAFETY: `self.lock` guarantees exclusive access to `self.meta`; address arithmetic uses raw
        // `self.backing.get()` pointer without creating references over live allocations.
        unsafe {
            let st = &mut *self.meta.get();
            let base = self.backing.get() as usize;
            let addr = ptr as usize;
            if addr >= base && addr < base + SHIM_TOTAL_BYTES {
                let rel = addr - base;
                let page_va = (rel / SHIM_PAGE_BYTES) * SHIM_PAGE_BYTES;
                let in_page = rel % SHIM_PAGE_BYTES;
                let stride = SIZE_CLASS_BYTES[class_idx];
                if in_page.is_multiple_of(stride) {
                    let slot = (in_page / stride) as u16;
                    for pidx in 0..SHIM_PAGES {
                        if let Some(meta) = st.core.page_meta(pidx)
                            && meta.active
                            && meta.page_base_va == page_va as u64
                        {
                            let h = SlabAllocHandle {
                                page_idx: pidx as u16,
                                slot_idx: slot,
                                size_class: class_idx as u8,
                                arena_tag: ArenaTag::GENERAL,
                                byte_offset: in_page,
                                slot_va: rel as u64,
                            };
                            let _ = st.core.free(1, h, &mut st.treasury);
                            break;
                        }
                    }
                }
            }
        }
        self.release_lock();
    }
}
