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
    /// Compact flat slot buffer with O(1) `swap_remove` eviction (zero `memmove`, Kani-friendly).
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
        if let Some(slot) = self.slots.iter_mut().find(|s| s.key == key) {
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
            let mut i = 0;
            while i < self.slots.len() {
                if now_secs.saturating_sub(self.slots[i].window_start_secs) >= window_secs {
                    self.slots.swap_remove(i);
                } else {
                    i += 1;
                }
            }
            // LRU eviction of oldest-seen entry without shifting remaining slots.
            while self.slots.len() >= cap {
                let mut victim_idx = 0;
                let mut oldest_seq = self.slots[0].last_seen_seq;
                let mut j = 1;
                while j < self.slots.len() {
                    if self.slots[j].last_seen_seq < oldest_seq {
                        oldest_seq = self.slots[j].last_seen_seq;
                        victim_idx = j;
                    }
                    j += 1;
                }
                self.slots.swap_remove(victim_idx);
            }
        }
        self.slots.push(StormSlot {
            key,
            window_start_secs: now_secs,
            last_seen_seq: seq,
            suppressed: 0,
        });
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
        assert!(!g.slots.iter().any(|s| s.key == 1));
        assert!(g.slots.iter().any(|s| s.key == 8));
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
