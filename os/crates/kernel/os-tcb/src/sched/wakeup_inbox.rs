//! Cache-line-isolated wait-free cross-CPU wakeup bitmask mailbox (`PerCpuWakeupInbox`,
//! `#![no_std]`, `#![forbid(unsafe_code)]`, zero heap, strictly arch-neutral).

use core::sync::atomic::{AtomicU64, Ordering};

use os_abi::error::KernelErrorCode;

/// Cache-line-isolated wait-free cross-CPU wakeup bitmask mailbox (`align(64)`).
///
/// Senders coalesce multiple wakeups into a single atomic `fetch_or(Release)` and only emit
/// a hardware reschedule IPI when transitioning the inbox from empty (`0`) to non-empty.
#[repr(C, align(64))]
#[derive(Debug)]
pub struct PerCpuWakeupInbox {
    pending_tcb_mask: AtomicU64,
    wakeups_coalesced: AtomicU64,
}

const _: () = {
    assert!(core::mem::align_of::<PerCpuWakeupInbox>() == 64);
    assert!(core::mem::size_of::<PerCpuWakeupInbox>() == 64);
};

impl Default for PerCpuWakeupInbox {
    fn default() -> Self {
        Self::new()
    }
}

impl PerCpuWakeupInbox {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            pending_tcb_mask: AtomicU64::new(0),
            wakeups_coalesced: AtomicU64::new(0),
        }
    }

    /// Enqueue a wait-free wakeup for `tcb_idx` (`0..64`).
    /// Returns `Ok(true)` iff the inbox transitioned from empty -> non-empty (caller should send IPI).
    #[inline(always)]
    pub fn send_wakeup(&self, tcb_idx: u16) -> Result<bool, KernelErrorCode> {
        if tcb_idx >= 64 {
            return Err(KernelErrorCode::InvalidField);
        }
        let bit = 1u64 << tcb_idx;
        let prev = self.pending_tcb_mask.fetch_or(bit, Ordering::Release);
        if prev != 0 {
            self.wakeups_coalesced.fetch_add(1, Ordering::Relaxed);
        }
        Ok(prev == 0)
    }

    /// Atomically drain all pending wakeup bits (`swap(0, Acquire)` — wait-free, single op).
    #[inline(always)]
    #[must_use]
    pub fn drain_mask(&self) -> u64 {
        self.pending_tcb_mask.swap(0, Ordering::Acquire)
    }

    /// Peek pending wakeup bitmask without draining.
    #[inline(always)]
    #[must_use]
    pub fn peek_mask(&self) -> u64 {
        self.pending_tcb_mask.load(Ordering::Acquire)
    }

    /// Cumulative count of cross-CPU wakeups that coalesced without emitting an extra IPI.
    #[inline]
    #[must_use]
    pub fn wakeups_coalesced(&self) -> u64 {
        self.wakeups_coalesced.load(Ordering::Relaxed)
    }
}
