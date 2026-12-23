//! Lightweight in-memory engine metrics for startup, refresh, and reconnect work.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

const NOT_RECORDED: u64 = u64::MAX;

/// A snapshot of the engine actor's lightweight counters and timing summaries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct EngineMetricsSnapshot {
    pub startup_ms: Option<u64>,
    pub refresh_count: u64,
    pub last_refresh_ms: Option<u64>,
    pub average_refresh_ms: Option<u64>,
    pub reconnect_count: u64,
}

/// Lock-free counters shared by the actor handle and its thread.
#[derive(Debug)]
pub struct EngineMetrics {
    started_at: Instant,
    startup_ms: AtomicU64,
    refresh_count: AtomicU64,
    total_refresh_ms: AtomicU64,
    last_refresh_ms: AtomicU64,
    reconnect_count: AtomicU64,
}

impl Default for EngineMetrics {
    fn default() -> Self {
        Self::new()
    }
}

impl EngineMetrics {
    #[must_use]
    pub fn new() -> Self {
        Self {
            started_at: Instant::now(),
            startup_ms: AtomicU64::new(NOT_RECORDED),
            refresh_count: AtomicU64::new(0),
            total_refresh_ms: AtomicU64::new(0),
            last_refresh_ms: AtomicU64::new(0),
            reconnect_count: AtomicU64::new(0),
        }
    }

    /// Record the first successful snapshot as the startup completion point.
    pub fn record_startup(&self) {
        let elapsed = self
            .started_at
            .elapsed()
            .as_millis()
            .min(u128::from(u64::MAX)) as u64;
        let _ = self.startup_ms.compare_exchange(
            NOT_RECORDED,
            elapsed,
            Ordering::Relaxed,
            Ordering::Relaxed,
        );
    }

    #[must_use]
    pub fn startup_completed(&self) -> bool {
        self.startup_ms.load(Ordering::Relaxed) != NOT_RECORDED
    }

    pub fn record_refresh(&self, elapsed: Duration) {
        let elapsed_ms = elapsed.as_millis().min(u128::from(u64::MAX)) as u64;
        self.refresh_count.fetch_add(1, Ordering::Relaxed);
        self.total_refresh_ms
            .fetch_add(elapsed_ms, Ordering::Relaxed);
        self.last_refresh_ms.store(elapsed_ms, Ordering::Relaxed);
    }

    pub fn record_reconnect(&self) {
        self.reconnect_count.fetch_add(1, Ordering::Relaxed);
    }

    #[must_use]
    pub fn snapshot(&self) -> EngineMetricsSnapshot {
        let startup = self.startup_ms.load(Ordering::Relaxed);
        let refresh_count = self.refresh_count.load(Ordering::Relaxed);
        let total = self.total_refresh_ms.load(Ordering::Relaxed);
        EngineMetricsSnapshot {
            startup_ms: (startup != NOT_RECORDED).then_some(startup),
            refresh_count,
            last_refresh_ms: (refresh_count > 0)
                .then(|| self.last_refresh_ms.load(Ordering::Relaxed)),
            average_refresh_ms: (refresh_count > 0).then(|| total / refresh_count),
            reconnect_count: self.reconnect_count.load(Ordering::Relaxed),
        }
    }

    #[must_use]
    pub fn summary(&self) -> String {
        let snapshot = self.snapshot();
        format!(
            "startupMs={} refreshCount={} lastRefreshMs={} avgRefreshMs={} reconnectCount={}",
            optional_ms(snapshot.startup_ms),
            snapshot.refresh_count,
            optional_ms(snapshot.last_refresh_ms),
            optional_ms(snapshot.average_refresh_ms),
            snapshot.reconnect_count
        )
    }
}

fn optional_ms(value: Option<u64>) -> String {
    value.map_or_else(|| "-".to_owned(), |milliseconds| milliseconds.to_string())
}
