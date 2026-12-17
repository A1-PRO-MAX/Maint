//! Lock-free Quiescent-State-Based Reclamation (QSBR) epoch tracker
//! (`#![no_std]`, `#![forbid(unsafe_code)]`, zero heap, strictly arch-neutral).

use core::sync::atomic::{AtomicU64, Ordering};

use os_abi::error::KernelErrorCode;

/// Lock-free QSBR epoch tracker across up to 64 CPUs (`align(64)`).
#[repr(C, align(64))]
#[derive(Debug)]
pub struct SharedEpochTracker {
    global_epoch: AtomicU64,
    cpu_epochs: [AtomicU64; 64],
}

impl Default for SharedEpochTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl SharedEpochTracker {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            global_epoch: AtomicU64::new(1),
            cpu_epochs: [const { AtomicU64::new(0) }; 64],
        }
    }

    #[inline(always)]
    #[must_use]
    pub fn current_epoch(&self) -> u64 {
        self.global_epoch.load(Ordering::Acquire)
    }

    /// Advance global reclamation epoch when scheduling deferred thread/object drains.
    #[inline(always)]
    pub fn advance_global_epoch(&self) -> u64 {
        self.global_epoch
            .fetch_add(1, Ordering::AcqRel)
            .saturating_add(1)
    }

    /// Record that `cpu_id` passed through a quiescent state (context switch / syscall exit).
    #[inline(always)]
    pub fn enter_quiescent(&self, cpu_id: u16) -> Result<u64, KernelErrorCode> {
        let idx = usize::from(cpu_id);
        if idx >= 64 {
            return Err(KernelErrorCode::InvalidField);
        }
        let g = self.global_epoch.load(Ordering::Acquire);
        self.cpu_epochs[idx].store(g, Ordering::Release);
        Ok(g)
    }

    /// Compute the minimum observed quiescent epoch across all CPUs set in `online_mask`.
    /// Any object retired at `retire_epoch <= min_active_epoch` is guaranteed unreachable.
    #[inline]
    #[must_use]
    pub fn min_active_epoch(&self, mut online_mask: u64) -> u64 {
        if online_mask == 0 {
            return self.current_epoch();
        }
        let mut min_ep = u64::MAX;
        while online_mask != 0 {
            let idx = online_mask.trailing_zeros() as usize;
            online_mask &= online_mask - 1;
            let ep = self.cpu_epochs[idx].load(Ordering::Acquire);
            if ep < min_ep {
                min_ep = ep;
            }
        }
        min_ep
    }
}
