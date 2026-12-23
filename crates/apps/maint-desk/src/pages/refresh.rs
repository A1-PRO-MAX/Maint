//! Visible-page refresh gating shared by M1 data pages.

use std::time::{Duration, Instant};

/// Minimum time between requests for the same data (cache TTL floor).
pub const MIN_DATA_INTERVAL: Duration = Duration::from_secs(5);
/// Automatic refresh cadence while the page remains visible.
pub const AUTO_REFRESH_AFTER: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, Copy)]
pub struct RefreshGate {
    min_interval: Duration,
    last_started: Option<Instant>,
    in_flight: bool,
}

impl Default for RefreshGate {
    fn default() -> Self {
        Self::new(MIN_DATA_INTERVAL)
    }
}

impl RefreshGate {
    #[must_use]
    pub fn new(min_interval: Duration) -> Self {
        Self {
            min_interval,
            last_started: None,
            in_flight: false,
        }
    }

    #[must_use]
    pub fn in_flight(&self) -> bool {
        self.in_flight
    }

    #[must_use]
    pub fn last_started(&self) -> Option<Instant> {
        self.last_started
    }

    #[must_use]
    pub fn can_begin(&self, now: Instant) -> bool {
        !self.in_flight
            && self
                .last_started
                .is_none_or(|started| now.duration_since(started) >= self.min_interval)
    }

    /// Claim a request slot; false means in-flight or within the TTL floor.
    pub fn begin(&mut self, now: Instant) -> bool {
        if !self.can_begin(now) {
            return false;
        }
        self.in_flight = true;
        self.last_started = Some(now);
        true
    }

    pub fn finish(&mut self) {
        self.in_flight = false;
    }
}

/// Auto-refresh only when there is no data yet or the visible page's data is stale.
#[must_use]
pub fn auto_refresh_due(last_success: Option<Instant>, now: Instant) -> bool {
    last_success.is_none_or(|last| now.duration_since(last) >= AUTO_REFRESH_AFTER)
}
