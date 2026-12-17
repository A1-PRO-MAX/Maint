//! Lock-free cross-CPU wakeup mailbox (`PerCpuWakeupInbox`) and O(1) idle-mask /
//! affinity-checked work-stealing SMP scheduler coordinator (`#![forbid(unsafe_code)]`).

use core::sync::atomic::{AtomicU64, Ordering};

use os_abi::error::KernelErrorCode;

use super::runqueue::PerCpuRunQueue;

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

/// Lock-free SMP scheduling coordinator (`CPUS <= 64`, `0` unsafe, `0` heap).
///
/// Tracks `online_cpu_mask` and `idle_cpu_mask` atomically so task placement selects an idle
/// affinity-permitted CPU in `O(1)` (`trailing_zeros`) without locking remote runqueues.
#[derive(Debug)]
pub struct SmpScheduler<const CPUS: usize = 8> {
    online_cpu_mask: u64,
    idle_cpu_mask: AtomicU64,
    inboxes: [PerCpuWakeupInbox; CPUS],
}

impl<const CPUS: usize> SmpScheduler<CPUS> {
    /// Construct an SMP coordinator with `online_cpus` (`1..=CPUS`) initially online and idle.
    #[must_use]
    pub const fn new(online_cpus: usize) -> Self {
        let clamped = if online_cpus > CPUS {
            CPUS
        } else if online_cpus > 64 {
            64
        } else {
            online_cpus
        };
        let mask = if clamped == 64 {
            u64::MAX
        } else if clamped == 0 {
            0
        } else {
            (1u64 << clamped) - 1
        };
        Self {
            online_cpu_mask: mask,
            idle_cpu_mask: AtomicU64::new(mask),
            inboxes: [const { PerCpuWakeupInbox::new() }; CPUS],
        }
    }

    #[inline(always)]
    #[must_use]
    pub const fn online_cpu_mask(&self) -> u64 {
        self.online_cpu_mask
    }

    #[inline(always)]
    #[must_use]
    pub fn idle_cpu_mask(&self) -> u64 {
        self.idle_cpu_mask.load(Ordering::Acquire)
    }

    /// Mark `cpu_id` idle (`idle = true`) or busy (`idle = false`) atomically.
    #[inline(always)]
    pub fn set_cpu_idle(&self, cpu_id: u16, idle: bool) -> Result<(), KernelErrorCode> {
        let idx = usize::from(cpu_id);
        if idx >= CPUS || idx >= 64 || (self.online_cpu_mask & (1u64 << idx)) == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        let bit = 1u64 << idx;
        if idle {
            self.idle_cpu_mask.fetch_or(bit, Ordering::Release);
        } else {
            self.idle_cpu_mask.fetch_and(!bit, Ordering::Release);
        }
        Ok(())
    }

    /// O(1) cache-affinity-aware target CPU selection:
    /// 1. `preferred_cpu` if online, permitted, and idle (preserves L1/L2 cache warmth).
    /// 2. Lowest online, permitted, idle CPU (instant load balance with zero runqueue locks).
    /// 3. `preferred_cpu` if online and permitted (avoid unnecessary migration).
    /// 4. Lowest online permitted CPU.
    #[inline]
    #[must_use]
    pub fn select_target_cpu(&self, preferred_cpu: u16, affinity_mask: u64) -> Option<u16> {
        let allowed = affinity_mask & self.online_cpu_mask;
        if allowed == 0 {
            return None;
        }
        let idle = self.idle_cpu_mask.load(Ordering::Acquire);
        let pref_bit = if preferred_cpu < 64 {
            1u64 << preferred_cpu
        } else {
            0
        };
        if (allowed & idle & pref_bit) != 0 {
            return Some(preferred_cpu);
        }
        let idle_allowed = allowed & idle;
        if idle_allowed != 0 {
            return Some(idle_allowed.trailing_zeros() as u16);
        }
        if (allowed & pref_bit) != 0 {
            return Some(preferred_cpu);
        }
        Some(allowed.trailing_zeros() as u16)
    }

    /// Push a wait-free cross-CPU wakeup for `tcb_idx` to `target_cpu`'s inbox.
    /// Returns `Ok(true)` iff an IPI should be raised to wake `target_cpu`.
    #[inline]
    pub fn wake_remote(&self, target_cpu: u16, tcb_idx: u16) -> Result<bool, KernelErrorCode> {
        let idx = usize::from(target_cpu);
        if idx >= CPUS || idx >= 64 || (self.online_cpu_mask & (1u64 << idx)) == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        self.inboxes[idx].send_wakeup(tcb_idx)
    }

    /// Drain all pending wakeups for `cpu_id`.
    #[inline]
    pub fn drain_inbox(&self, cpu_id: u16) -> Result<u64, KernelErrorCode> {
        let idx = usize::from(cpu_id);
        if idx >= CPUS || idx >= 64 {
            return Err(KernelErrorCode::InvalidField);
        }
        Ok(self.inboxes[idx].drain_mask())
    }

    /// Affinity-checked work-stealing: find the busiest online donor with `runnable_count >= 2`
    /// and steal one cache-cold tail task permitted by `affinity_masks` to execute on `thief_cpu`.
    pub fn try_steal_work<const MAX_TCBS: usize>(
        thief_cpu: u16,
        queues: &mut [PerCpuRunQueue<MAX_TCBS>],
        affinity_masks: &[u64],
    ) -> Option<(u16, u8, u64, u16)> {
        let thief_idx = usize::from(thief_cpu);
        if thief_idx >= queues.len() || thief_cpu >= 64 {
            return None;
        }
        let mut best_donor: Option<usize> = None;
        let mut best_load = 1usize; // Require >= 2 runnable tasks before stealing.
        let mut i = 0usize;
        while i < queues.len() {
            if i != thief_idx {
                let load = queues[i].runnable_count();
                if load > best_load {
                    best_load = load;
                    best_donor = Some(i);
                }
            }
            i += 1;
        }
        let donor = best_donor?;
        queues[donor].steal_tail(thief_cpu, affinity_masks)
    }
}

const _: () = {
    assert!(core::mem::align_of::<PerCpuWakeupInbox>() == 64);
    assert!(core::mem::size_of::<PerCpuWakeupInbox>() == 64);
};
