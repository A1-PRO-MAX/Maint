//! Global `CountingAlloc` wrapper enforcing `alloc_calls == 0` on all timed hot paths.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

static TRACKING: AtomicBool = AtomicBool::new(false);
static ALLOC_CALLS: AtomicU64 = AtomicU64::new(0);

pub struct CountingAlloc;

// SAFETY: Delegates directly to `std::alloc::System` without altering alignment, size, or pointer provenance.
unsafe impl GlobalAlloc for CountingAlloc {
    // SAFETY: Forwarded unchanged to `std::alloc::System::alloc`.
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if TRACKING.load(Ordering::Relaxed) {
            ALLOC_CALLS.fetch_add(1, Ordering::Relaxed);
        }
        // SAFETY: `layout` satisfies `GlobalAlloc::alloc` preconditions from the caller.
        unsafe { System.alloc(layout) }
    }

    // SAFETY: Forwarded unchanged to `std::alloc::System::dealloc`.
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: `ptr` and `layout` came from `System::alloc`.
        unsafe { System.dealloc(ptr, layout) }
    }
}

pub fn begin_zero_alloc_window() {
    ALLOC_CALLS.store(0, Ordering::SeqCst);
    TRACKING.store(true, Ordering::SeqCst);
}

pub fn end_zero_alloc_window() -> u64 {
    TRACKING.store(false, Ordering::SeqCst);
    ALLOC_CALLS.load(Ordering::SeqCst)
}
