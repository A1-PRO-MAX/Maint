use std::sync::{Mutex, OnceLock};
use std::time::Instant;

struct StormSlot {
    key: u64,
    window_start_secs: u64,
    last_seen_seq: u64,
    suppressed: u64,
}

#[derive(Default)]
pub(crate) struct LogStormGuard {
    /// Sorted by `key` for deterministic O(log N) lookup, compact memory, and Kani-verifiable bounds.
    slots: Vec<StormSlot>,
    seq: u64,
}

fn monotonic_secs() -> u64 {
    static START: OnceLock<Instant> = OnceLock::new();
    START.get_or_init(Instant::now).elapsed().as_secs()
}

/// Zero-allocation FNV-1a 64-bit hash over storm deduplication key segments.
#[inline]
pub(super) fn storm_key_hash(parts: &[&str]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for part in parts {
        for &b in part.as_bytes() {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
        h ^= u64::from(b'|');
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

impl LogStormGuard {
    #[must_use]
    pub(crate) fn new() -> Self {
        Self::default()
    }

    #[cfg(any(test, kani))]
    #[must_use]
    pub(crate) fn len(&self) -> usize {
        self.slots.len()
    }

    /// Deterministic clock-injected storm deduplication & bounded LRU eviction.
    pub(crate) fn check_and_record(
        &mut self,
        key: u64,
        now_secs: u64,
        window_secs: u64,
        max_slots: usize,
    ) -> (bool, Option<u64>) {
        if window_secs == 0 {
            return (true, None);
        }
        self.seq = self.seq.saturating_add(1);
        let seq = self.seq;
        if let Ok(idx) = self.slots.binary_search_by_key(&key, |s| s.key) {
            let slot = &mut self.slots[idx];
            slot.last_seen_seq = seq;
            if now_secs.saturating_sub(slot.window_start_secs) < window_secs {
                slot.suppressed = slot.suppressed.saturating_add(1);
                return (false, None);
            }
            let prev = slot.suppressed;
            slot.window_start_secs = now_secs;
            slot.suppressed = 0;
            return (true, (prev > 0).then_some(prev));
        }
        let cap = max_slots.clamp(1, 1024);
        if self.slots.len() >= cap {
            self.slots
                .retain(|v| now_secs.saturating_sub(v.window_start_secs) < window_secs);
            // LRU eviction of oldest-seen entry instead of clearing the entire active window map.
            while self.slots.len() >= cap {
                let oldest = self
                    .slots
                    .iter()
                    .enumerate()
                    .min_by_key(|(_, v)| v.last_seen_seq)
                    .map(|(idx, _)| idx);
                let Some(victim_idx) = oldest else {
                    break;
                };
                self.slots.remove(victim_idx);
            }
        }
        let insert_idx = self
            .slots
            .binary_search_by_key(&key, |s| s.key)
            .unwrap_or_else(|pos| pos);
        self.slots.insert(
            insert_idx,
            StormSlot {
                key,
                window_start_secs: now_secs,
                last_seen_seq: seq,
                suppressed: 0,
            },
        );
        (true, None)
    }

    pub(super) fn check(
        &mut self,
        key: u64,
        window_secs: u64,
        max_slots: usize,
    ) -> (bool, Option<u64>) {
        self.check_and_record(key, monotonic_secs(), window_secs, max_slots.clamp(8, 1024))
    }
}

fn storm_guard() -> &'static Mutex<LogStormGuard> {
    static GUARD: OnceLock<Mutex<LogStormGuard>> = OnceLock::new();
    GUARD.get_or_init(|| Mutex::new(LogStormGuard::new()))
}

pub(super) fn check_storm_dedup(
    key: u64,
    window_secs: u64,
    max_slots: usize,
) -> (bool, Option<u64>) {
    let mut guard = storm_guard().lock().unwrap_or_else(|e| e.into_inner());
    guard.check(key, window_secs, max_slots)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn storm_guard_evicts_lru_without_wiping_active_slots() {
        let mut g = LogStormGuard::new();
        for i in 0..8u64 {
            let (allow, _) = g.check(i + 1, 60, 8);
            assert!(allow);
        }
        // Hit k-8 again so k-1 becomes LRU victim; burst must stay suppressed after k-9 inserts.
        assert_eq!(g.check(8, 60, 8), (false, None));
        let (allow_new, _) = g.check(9, 60, 8);
        assert!(allow_new);
        assert_eq!(g.len(), 8);
        assert!(g.slots.binary_search_by_key(&1, |s| s.key).is_err());
        assert!(g.slots.binary_search_by_key(&8, |s| s.key).is_ok());
        assert_eq!(g.check(8, 60, 8), (false, None));

        let mut det = LogStormGuard::new();
        assert_eq!(det.check_and_record(10, 100, 60, 2), (true, None));
        assert_eq!(det.check_and_record(10, 110, 60, 2), (false, None));
        assert_eq!(det.check_and_record(20, 120, 60, 2), (true, None));
        assert_eq!(det.check_and_record(30, 130, 60, 2), (true, None));
        assert!(det.len() <= 2);
        assert_eq!(det.check_and_record(30, 200, 60, 2), (true, None));
    }
}
