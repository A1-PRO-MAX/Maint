//! Pure `#![no_std]` `#![forbid(unsafe_code)]` SPSC ring-buffer cursor state machine.
//!
//! Separates atomic index arithmetic and wraparound invariants from raw slot storage so that
//! both Miri (Tree Borrows / weak memory model) and Kani symbolic verification can prove
//! index safety across `usize::MAX -> 0` wraparound without OS dependencies.

use core::sync::atomic::{AtomicUsize, Ordering};

/// Cache-line padded wrapper preventing false sharing between producer/consumer cursors.
#[repr(align(64))]
#[derive(Debug)]
struct CachePadded<T>(T);

/// Pure value-state model of a power-of-two SPSC ring cursor for symbolic proof & simulation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpscCursorModel<const CAP: usize> {
    head: usize,
    tail: usize,
}

impl<const CAP: usize> SpscCursorModel<CAP> {
    const ASSERT_POW2: () = assert!(CAP > 0 && CAP.is_power_of_two());

    #[must_use]
    pub const fn new() -> Self {
        let () = Self::ASSERT_POW2;
        Self { head: 0, tail: 0 }
    }

    #[must_use]
    pub const fn from_raw(head: usize, tail: usize) -> Self {
        let () = Self::ASSERT_POW2;
        Self { head, tail }
    }

    #[inline]
    #[must_use]
    pub const fn len(&self) -> usize {
        self.head.wrapping_sub(self.tail)
    }

    #[inline]
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.head == self.tail
    }

    #[inline]
    #[must_use]
    pub const fn is_full(&self) -> bool {
        self.len() >= CAP
    }

    #[inline]
    #[must_use]
    pub fn try_push_slot(&mut self) -> Option<usize> {
        if self.head.wrapping_sub(self.tail) >= CAP {
            return None;
        }
        let idx = self.head & (CAP - 1);
        self.head = self.head.wrapping_add(1);
        Some(idx)
    }

    #[inline]
    #[must_use]
    pub fn try_pop_slot(&mut self) -> Option<usize> {
        if self.tail == self.head {
            return None;
        }
        let idx = self.tail & (CAP - 1);
        self.tail = self.tail.wrapping_add(1);
        Some(idx)
    }
}

impl<const CAP: usize> Default for SpscCursorModel<CAP> {
    fn default() -> Self {
        Self::new()
    }
}

/// Wait-free cache-line-isolated SPSC atomic cursor pair (`CAP` must be a non-zero power of two).
#[derive(Debug)]
pub struct SpscRingCursor<const CAP: usize> {
    head: CachePadded<AtomicUsize>,
    tail: CachePadded<AtomicUsize>,
}

impl<const CAP: usize> SpscRingCursor<CAP> {
    const ASSERT_POW2: () = assert!(CAP > 0 && CAP.is_power_of_two());

    #[must_use]
    pub const fn new() -> Self {
        let () = Self::ASSERT_POW2;
        Self {
            head: CachePadded(AtomicUsize::new(0)),
            tail: CachePadded(AtomicUsize::new(0)),
        }
    }

    #[inline]
    #[must_use]
    pub const fn capacity(&self) -> usize {
        CAP
    }

    /// Approximate queued item count guaranteed never to underflow or exceed `CAP`.
    ///
    /// Loads `tail` before `head` so monotonic advancement of `head` can never cause
    /// `head.wrapping_sub(tail)` to wrap below zero under concurrent SPSC execution,
    /// and clamps to `CAP` if producer+consumer lap between the two atomic reads.
    #[inline]
    #[must_use]
    pub fn len(&self) -> usize {
        let t = self.tail.0.load(Ordering::Acquire);
        let h = self.head.0.load(Ordering::Acquire);
        let diff = h.wrapping_sub(t);
        if diff > CAP { CAP } else { diff }
    }

    #[inline]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Producer side: reserve the next writable slot `(head_seq, slot_idx)` or `None` if full.
    #[inline]
    #[must_use]
    pub fn try_reserve_push(&self) -> Option<(usize, usize)> {
        let h = self.head.0.load(Ordering::Relaxed);
        let t = self.tail.0.load(Ordering::Acquire);
        if h.wrapping_sub(t) >= CAP {
            return None;
        }
        Some((h, h & (CAP - 1)))
    }

    /// Producer side: publish a completed write at `reserved_head` with `Release` ordering.
    #[inline]
    pub fn commit_push(&self, reserved_head: usize) {
        self.head
            .0
            .store(reserved_head.wrapping_add(1), Ordering::Release);
    }

    /// Consumer side: reserve the next readable slot `(tail_seq, slot_idx)` or `None` if empty.
    #[inline]
    #[must_use]
    pub fn try_reserve_pop(&self) -> Option<(usize, usize)> {
        let t = self.tail.0.load(Ordering::Relaxed);
        let h = self.head.0.load(Ordering::Acquire);
        if t == h {
            return None;
        }
        Some((t, t & (CAP - 1)))
    }

    /// Consumer side: release a consumed slot at `reserved_tail` with `Release` ordering.
    #[inline]
    pub fn commit_pop(&self, reserved_tail: usize) {
        self.tail
            .0
            .store(reserved_tail.wrapping_add(1), Ordering::Release);
    }
}

impl<const CAP: usize> Default for SpscRingCursor<CAP> {
    fn default() -> Self {
        Self::new()
    }
}
