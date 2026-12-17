//! Per-CPU O(1) 64-priority runqueue (`BitSet64` `leading_zeros` pick, 64 B aligned) and
//! ordered MCS `RefillQueue` driven strictly by the `ActiveOnly` monotonic clock.

use os_abi::arch_port::{ArchPort, MonotonicClockKind};
use os_abi::error::KernelErrorCode;

use crate::objects::SchedulingContext;

/// Highest valid priority level (`0..=63`).
pub const MAX_PRIORITY: u8 = 63;
/// Sentinel indicating an empty intrusive list link or no TCB.
pub const NO_TCB: u16 = u16::MAX;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RunSlot {
    next: u16,
    prev: u16,
    prio: u8,
    queued: bool,
    sc_idx: u16,
    affinity_mask: u64,
}

impl RunSlot {
    const fn empty() -> Self {
        Self {
            next: NO_TCB,
            prev: NO_TCB,
            prio: 0,
            queued: false,
            sc_idx: NO_TCB,
            affinity_mask: 0,
        }
    }
}

/// Cache-line aligned per-CPU O(1) priority runqueue (zero heap, SMP false-sharing free).
#[repr(C, align(64))]
#[derive(Debug, Clone)]
pub struct PerCpuRunQueue<const MAX_TCBS: usize = 64> {
    ready_mask: u64,
    cpu_id: u16,
    runnable_count: u16,
    current_tcb: u16,
    _pad0: u16,
    heads: [u16; 64],
    tails: [u16; 64],
    slots: [RunSlot; MAX_TCBS],
}

const _: () = {
    assert!(core::mem::align_of::<PerCpuRunQueue<64>>() == 64);
};

impl<const MAX_TCBS: usize> PerCpuRunQueue<MAX_TCBS> {
    #[must_use]
    pub const fn new(cpu_id: u16) -> Self {
        assert!(cpu_id < 64);
        assert!(MAX_TCBS <= (NO_TCB as usize));
        Self {
            ready_mask: 0,
            cpu_id,
            runnable_count: 0,
            current_tcb: NO_TCB,
            _pad0: 0,
            heads: [NO_TCB; 64],
            tails: [NO_TCB; 64],
            slots: [const { RunSlot::empty() }; MAX_TCBS],
        }
    }

    #[inline]
    #[must_use]
    pub const fn cpu_id(&self) -> u16 {
        self.cpu_id
    }

    #[inline]
    #[must_use]
    pub const fn ready_mask(&self) -> u64 {
        self.ready_mask
    }

    #[inline]
    #[must_use]
    pub const fn runnable_count(&self) -> usize {
        self.runnable_count as usize
    }

    #[inline]
    #[must_use]
    pub const fn current_tcb(&self) -> Option<u16> {
        if self.current_tcb == NO_TCB {
            None
        } else {
            Some(self.current_tcb)
        }
    }

    #[inline]
    #[must_use]
    pub const fn highest_ready_priority(&self) -> Option<u8> {
        if self.ready_mask == 0 {
            None
        } else {
            Some(63 - (self.ready_mask.leading_zeros() as u8))
        }
    }

    /// Enqueue `tcb_idx` at priority `prio` (`0..=63`) in O(1) time.
    /// Enforces CPU affinity mask membership and rejects double-enqueue.
    pub fn enqueue(
        &mut self,
        tcb_idx: u16,
        prio: u8,
        affinity_mask: u64,
        sc_idx: u16,
    ) -> Result<(), KernelErrorCode> {
        let idx = usize::from(tcb_idx);
        if idx >= MAX_TCBS || prio > MAX_PRIORITY {
            return Err(KernelErrorCode::InvalidField);
        }
        if (affinity_mask & (1u64 << self.cpu_id)) == 0 {
            return Err(KernelErrorCode::PermissionDenied);
        }
        if self.slots[idx].queued {
            return Err(KernelErrorCode::InvalidRequest);
        }
        let p = usize::from(prio);
        let old_tail = self.tails[p];
        self.slots[idx] = RunSlot {
            next: NO_TCB,
            prev: old_tail,
            prio,
            queued: true,
            sc_idx,
            affinity_mask,
        };
        if old_tail == NO_TCB {
            self.heads[p] = tcb_idx;
            self.tails[p] = tcb_idx;
            self.ready_mask |= 1u64 << p;
        } else {
            self.slots[usize::from(old_tail)].next = tcb_idx;
            self.tails[p] = tcb_idx;
        }
        self.runnable_count = self.runnable_count.saturating_add(1);
        Ok(())
    }

    /// O(1) pick and dequeue of the highest-priority runnable TCB (`leading_zeros` single op).
    #[inline]
    pub fn pick_next(&mut self) -> Option<(u16, u8)> {
        if self.ready_mask == 0 {
            self.current_tcb = NO_TCB;
            return None;
        }
        let prio = 63 - (self.ready_mask.leading_zeros() as usize);
        let head = self.heads[prio];
        if head == NO_TCB {
            self.ready_mask &= !(1u64 << prio);
            self.current_tcb = NO_TCB;
            return None;
        }
        let h_idx = usize::from(head);
        let next = self.slots[h_idx].next;
        self.heads[prio] = next;
        if next == NO_TCB {
            self.tails[prio] = NO_TCB;
            self.ready_mask &= !(1u64 << prio);
        } else {
            self.slots[usize::from(next)].prev = NO_TCB;
        }
        self.slots[h_idx].next = NO_TCB;
        self.slots[h_idx].prev = NO_TCB;
        self.slots[h_idx].queued = false;
        self.runnable_count = self.runnable_count.saturating_sub(1);
        self.current_tcb = head;
        Some((head, prio as u8))
    }

    /// O(1) removal of a queued TCB (e.g., on block, suspend, or migration).
    pub fn remove(&mut self, tcb_idx: u16) -> Result<(), KernelErrorCode> {
        let idx = usize::from(tcb_idx);
        if idx >= MAX_TCBS || !self.slots[idx].queued {
            return Err(KernelErrorCode::ResourceNotFound);
        }
        let prio = usize::from(self.slots[idx].prio);
        let prev = self.slots[idx].prev;
        let next = self.slots[idx].next;
        if prev == NO_TCB {
            self.heads[prio] = next;
        } else {
            self.slots[usize::from(prev)].next = next;
        }
        if next == NO_TCB {
            self.tails[prio] = prev;
        } else {
            self.slots[usize::from(next)].prev = prev;
        }
        if self.heads[prio] == NO_TCB {
            self.ready_mask &= !(1u64 << prio);
        }
        self.slots[idx].next = NO_TCB;
        self.slots[idx].prev = NO_TCB;
        self.slots[idx].queued = false;
        self.runnable_count = self.runnable_count.saturating_sub(1);
        Ok(())
    }

    /// Re-enqueue `tcb_idx` at the tail of its priority bucket (round-robin timeslice yield).
    pub fn yield_current(
        &mut self,
        tcb_idx: u16,
        prio: u8,
        affinity_mask: u64,
        sc_idx: u16,
    ) -> Result<(), KernelErrorCode> {
        if self.current_tcb == tcb_idx {
            self.current_tcb = NO_TCB;
        }
        self.enqueue(tcb_idx, prio, affinity_mask, sc_idx)
    }
}

/// Pending MCS budget replenishment entry for a budget-depleted TCB.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RefillEntry {
    pub tcb_idx: u16,
    pub prio: u8,
    pub sc_idx: u16,
    pub affinity_mask: u64,
    pub next_refill_tick: u64,
}

impl RefillEntry {
    const fn empty() -> Self {
        Self {
            tcb_idx: NO_TCB,
            prio: 0,
            sc_idx: NO_TCB,
            affinity_mask: 0,
            next_refill_tick: u64::MAX,
        }
    }
}

/// Bounded sorted MCS refill queue driven strictly by `MonotonicClockKind::ActiveOnly`.
#[derive(Debug, Clone)]
pub struct RefillQueue<const R: usize = 32> {
    entries: [RefillEntry; R],
    len: usize,
}

impl<const R: usize> Default for RefillQueue<R> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const R: usize> RefillQueue<R> {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: [const { RefillEntry::empty() }; R],
            len: 0,
        }
    }

    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Insert a depleted TCB ordered by ascending `next_refill_tick`.
    pub fn schedule_refill(&mut self, entry: RefillEntry) -> Result<(), KernelErrorCode> {
        if entry.tcb_idx == NO_TCB || entry.prio > MAX_PRIORITY {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.len >= R {
            return Err(KernelErrorCode::QuotaExceeded);
        }
        let mut pos = self.len;
        while pos > 0 && self.entries[pos - 1].next_refill_tick > entry.next_refill_tick {
            self.entries[pos] = self.entries[pos - 1];
            pos -= 1;
        }
        self.entries[pos] = entry;
        self.len += 1;
        Ok(())
    }

    /// Replenish all entries due at `active_tick` and re-enqueue ready TCBs into `rq`.
    pub fn drain_due_refills<const MAX_TCBS: usize>(
        &mut self,
        active_tick: u64,
        rq: &mut PerCpuRunQueue<MAX_TCBS>,
        sc_table: &mut [SchedulingContext],
    ) -> usize {
        let mut due = 0usize;
        while due < self.len && self.entries[due].next_refill_tick <= active_tick {
            let e = self.entries[due];
            if let Some(sc) = sc_table.get_mut(usize::from(e.sc_idx)) {
                sc.refill_if_elapsed(active_tick);
                if !sc.revoked && sc.remaining_ticks > 0 {
                    let _ = rq.enqueue(e.tcb_idx, e.prio, e.affinity_mask, e.sc_idx);
                }
            }
            due += 1;
        }
        if due > 0 {
            let remaining = self.len - due;
            let mut i = 0usize;
            while i < remaining {
                self.entries[i] = self.entries[i + due];
                i += 1;
            }
            while i < self.len {
                self.entries[i] = RefillEntry::empty();
                i += 1;
            }
            self.len = remaining;
        }
        due
    }

    /// Sample strictly `MonotonicClockKind::ActiveOnly` from `arch` and drain due refills.
    pub fn tick_active_only<P: ArchPort, const MAX_TCBS: usize>(
        &mut self,
        arch: &mut P,
        rq: &mut PerCpuRunQueue<MAX_TCBS>,
        sc_table: &mut [SchedulingContext],
    ) -> usize {
        let active_tick = arch.monotonic_ticks_kind(MonotonicClockKind::ActiveOnly);
        self.drain_due_refills(active_tick, rq, sc_table)
    }
}
