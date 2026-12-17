//! Dual monotonic clock (`ActiveOnly` vs `IncludeSleep`) with backward-jump clamping (zero unsafe).

use os_abi::arch_port::MonotonicClockKind;

/// Tracks both active-only monotonic ticks (CPU/MCS budgets) and sleep-inclusive monotonic ticks
/// (lease/approval TTLs and audit timestamps) with strict non-decreasing guarantees.
#[derive(Debug, Clone, Copy, Default)]
pub struct DualMonotonicClock {
    active_offset: u64,
    last_active: u64,
    sleep_accumulated: u64,
}

impl DualMonotonicClock {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            active_offset: 0,
            last_active: 0,
            sleep_accumulated: 0,
        }
    }

    /// Observe raw monotonic hardware counter (e.g. invariant TSC) and return clamped active ticks.
    pub fn sample_active(&mut self, raw_counter: u64) -> u64 {
        let candidate = raw_counter.wrapping_add(self.active_offset);
        if candidate < self.last_active {
            self.last_active
        } else {
            self.last_active = candidate;
            candidate
        }
    }

    /// Record elapsed platform sleep duration from an always-on timer (HPET / RTC / ACPI PM)
    /// upon resume so `IncludeSleep` leases & approvals expire accurately across S3/S0ix sleep.
    pub fn account_sleep_delta(&mut self, sleep_ticks: u64) {
        self.sleep_accumulated = self.sleep_accumulated.saturating_add(sleep_ticks);
    }

    #[must_use]
    pub fn read_kind(&mut self, raw_counter: u64, kind: MonotonicClockKind) -> u64 {
        let active = self.sample_active(raw_counter);
        match kind {
            MonotonicClockKind::ActiveOnly => active,
            MonotonicClockKind::IncludeSleep => active.saturating_add(self.sleep_accumulated),
        }
    }
}
