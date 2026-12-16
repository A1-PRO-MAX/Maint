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

    /// Construct a cursor at explicit raw sequence counters (for wraparound verification).
    #[must_use]
    pub const fn from_raw(head: usize, tail: usize) -> Self {
        let () = Self::ASSERT_POW2;
        Self {
            head: CachePadded(AtomicUsize::new(head)),
            tail: CachePadded(AtomicUsize::new(tail)),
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

    /// Producer side (Rigtorp shadow tail): checks caller-local `cached_tail` first and
    /// issues a cross-core `Acquire` load of `tail` only when the cached view appears full.
    #[inline]
    #[must_use]
    pub fn try_reserve_push_cached(&self, cached_tail: &mut usize) -> Option<(usize, usize)> {
        let h = self.head.0.load(Ordering::Relaxed);
        if h.wrapping_sub(*cached_tail) >= CAP {
            let fresh_tail = self.tail.0.load(Ordering::Acquire);
            *cached_tail = fresh_tail;
            if h.wrapping_sub(fresh_tail) >= CAP {
                return None;
            }
        }
        Some((h, h & (CAP - 1)))
    }

    /// Producer side: reserve up to `max_count` writable slots using shadow tail caching,
    /// returning `(start_head_seq, granted_count)`.
    #[inline]
    #[must_use]
    pub fn try_reserve_push_batch_cached(
        &self,
        cached_tail: &mut usize,
        max_count: usize,
    ) -> Option<(usize, usize)> {
        if max_count == 0 {
            return None;
        }
        let h = self.head.0.load(Ordering::Relaxed);
        let mut used = h.wrapping_sub(*cached_tail);
        if used >= CAP {
            let fresh_tail = self.tail.0.load(Ordering::Acquire);
            *cached_tail = fresh_tail;
            used = h.wrapping_sub(fresh_tail);
            if used >= CAP {
                return None;
            }
        }
        Some((h, (CAP - used).min(max_count)))
    }

    /// Producer side: publish `count` completed writes starting at `reserved_head`.
    #[inline]
    pub fn commit_push_n(&self, reserved_head: usize, count: usize) {
        self.head
            .0
            .store(reserved_head.wrapping_add(count), Ordering::Release);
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

    /// Consumer side (Rigtorp shadow head): checks caller-local `cached_head` first and
    /// issues a cross-core `Acquire` load of `head` only when the cached view appears empty.
    #[inline]
    #[must_use]
    pub fn try_reserve_pop_cached(&self, cached_head: &mut usize) -> Option<(usize, usize)> {
        let t = self.tail.0.load(Ordering::Relaxed);
        if t == *cached_head {
            let fresh_head = self.head.0.load(Ordering::Acquire);
            *cached_head = fresh_head;
            if t == fresh_head {
                return None;
            }
        }
        Some((t, t & (CAP - 1)))
    }

    /// Consumer side: reserve up to `max_count` readable slots using shadow head caching,
    /// returning `(start_tail_seq, granted_count)`.
    #[inline]
    #[must_use]
    pub fn try_reserve_pop_batch_cached(
        &self,
        cached_head: &mut usize,
        max_count: usize,
    ) -> Option<(usize, usize)> {
        if max_count == 0 {
            return None;
        }
        let t = self.tail.0.load(Ordering::Relaxed);
        let mut avail = cached_head.wrapping_sub(t);
        if avail == 0 {
            let fresh_head = self.head.0.load(Ordering::Acquire);
            *cached_head = fresh_head;
            avail = fresh_head.wrapping_sub(t);
            if avail == 0 {
                return None;
            }
        }
        Some((t, avail.min(max_count)))
    }

    /// Consumer side: release `count` consumed slots starting at `reserved_tail`.
    #[inline]
    pub fn commit_pop_n(&self, reserved_tail: usize, count: usize) {
        self.tail
            .0
            .store(reserved_tail.wrapping_add(count), Ordering::Release);
    }
}

impl<const CAP: usize> Default for SpscRingCursor<CAP> {
    fn default() -> Self {
        Self::new()
    }
}
