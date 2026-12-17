//! Audited minimal `GlobalAlloc` adapter bridging [`ShardedSlabCore`] to bare-metal CPL3
//! `extern crate alloc` services (`<= 6` audited `unsafe` blocks, tracked by `os-gates` Gate #15).

use core::alloc::{GlobalAlloc, Layout};
use core::cell::UnsafeCell;
use core::ptr::null_mut;
use core::sync::atomic::{AtomicBool, Ordering};

use crate::page_meta::{ArenaTag, BoundedMockTreasury};
use crate::sharded_core::{ShardedSlabCore, SlabAllocHandle};
use crate::size_class::{SIZE_CLASS_BYTES, size_to_class_idx};

const SHIM_PAGES: usize = 8;
const SHIM_SLOTS: usize = 64;
const SHIM_PAGE_BYTES: usize = 65_536;
const SHIM_TOTAL_BYTES: usize = SHIM_PAGES * SHIM_PAGE_BYTES;

#[repr(C, align(64))]
struct AlignedBacking([u8; SHIM_TOTAL_BYTES]);

struct ShimInner {
    core: ShardedSlabCore<SHIM_PAGES, SHIM_SLOTS>,
    treasury: BoundedMockTreasury,
    backing: AlignedBacking,
}

/// Bounded CPL3 `#[global_allocator]` backed by `ShardedSlabCore` (zero OS `std`, zero global heap leak).
pub struct OsDomainAllocator {
    lock: AtomicBool,
    inner: UnsafeCell<ShimInner>,
}

// SAFETY: Access to `inner` is serialized by `self.lock` (`Acquire`/`Release` spinlock).
unsafe impl Sync for OsDomainAllocator {}

impl OsDomainAllocator {
    // ALLOW_REASON: Static `#![no_std]` `#[global_allocator]` backing array is constructed in BSS/const static, never on a call stack.
    #[allow(clippy::large_stack_arrays)]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            lock: AtomicBool::new(false),
            inner: UnsafeCell::new(ShimInner {
                core: ShardedSlabCore::new(2),
                treasury: BoundedMockTreasury::new(0, SHIM_PAGE_BYTES as u64, SHIM_PAGES),
                backing: AlignedBacking([0u8; SHIM_TOTAL_BYTES]),
            }),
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

// SAFETY: `alloc` returns properly aligned pointers inside `inner.backing` and `dealloc` validates
// page/slot geometry before releasing; zero cross-tag merging and bounded backing memory.
unsafe impl GlobalAlloc for OsDomainAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        self.acquire_lock();
        // SAFETY: `self.lock` guarantees exclusive mutable access to `self.inner`.
        let ptr = unsafe {
            let st = &mut *self.inner.get();
            match st.core.alloc_local(
                1,
                ArenaTag::GENERAL,
                layout.size(),
                layout.align(),
                &mut st.treasury,
            ) {
                Ok(h) => {
                    let off = (h.slot_va as usize).min(SHIM_TOTAL_BYTES);
                    if off + layout.size() <= SHIM_TOTAL_BYTES {
                        st.backing.0.as_mut_ptr().add(off)
                    } else {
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
        if ptr.is_null() {
            return;
        }
        let Some(class_idx) = size_to_class_idx(layout.size(), layout.align()) else {
            return;
        };
        self.acquire_lock();
        // SAFETY: `self.lock` guarantees exclusive mutable access to `self.inner`; `ptr` came from `alloc`.
        unsafe {
            let st = &mut *self.inner.get();
            let base = st.backing.0.as_ptr() as usize;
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
