//! Formal verification harnesses (`#[cfg(kani)]`) and zero-dependency randomized property-based
//! invariant tests (`#[cfg(test)]`) covering Maint's security, concurrency, and calendar kernels.

#[cfg(test)]
mod property_tests {
    use crate::config::prefix_trie::PathPrefixTrie;
    use crate::lifecycle::{
        CircuitBreaker, CircuitBreakerPolicyCfg, CircuitStateKind, DagNodeInput, DependencyDag,
        DependencyKind, DependencySpec, ManagedUnitKind,
    };
    use crate::pool::ConfigSnapshotCache;
    use crate::redaction::redact_text_cow;
    use crate::utc_time::{UtcTimestamp, parse_rfc3339};
    use std::path::Path;

    struct SplitMix64(u64);

    impl SplitMix64 {
        fn new(seed: u64) -> Self {
            Self(seed)
        }

        fn next_u64(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        }

        fn gen_range(&mut self, upper: usize) -> usize {
            if upper == 0 {
                0
            } else {
                (self.next_u64() as usize) % upper
            }
        }

        fn gen_alnum(&mut self, len: usize) -> String {
            const ALPHA: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
            let mut s = String::with_capacity(len);
            for _ in 0..len {
                let idx = self.gen_range(ALPHA.len());
                s.push(char::from(ALPHA[idx]));
            }
            s
        }
    }

    fn prop_cases() -> usize {
        std::env::var("MAINT_PROP_CASES")
            .ok()
            .and_then(|s| s.parse::<usize>().ok())
            .map_or(256, |n| n.clamp(32, 4096))
    }

    #[test]
    fn prop_prefix_trie_monotonic_and_zero_bypass() {
        let mut rng = SplitMix64::new(0x51A7_CAFE_0001);
        let bases = [
            "C:\\Windows".to_owned(),
            "C:\\Program Files".to_owned(),
            "C:\\Maintenance".to_owned(),
        ];
        let trie = PathPrefixTrie::compile(&bases);
        let cases = prop_cases();
        for _ in 0..cases {
            let root = &bases[rng.gen_range(bases.len())];
            let depth = 1 + rng.gen_range(4);
            let mut p = if rng.gen_range(2) == 0 {
                format!("\\\\?\\{root}")
            } else {
                root.clone()
            };
            // Randomize ASCII case and slash style to attempt prefix bypass.
            if rng.gen_range(2) == 0 {
                p = p.to_ascii_lowercase();
            } else if rng.gen_range(2) == 0 {
                p = p.to_ascii_uppercase();
            }
            let sep = if rng.gen_range(2) == 0 { "\\" } else { "/" };
            for _ in 0..depth {
                p.push_str(sep);
                let seg_len = 1 + rng.gen_range(10);
                p.push_str(&rng.gen_alnum(seg_len));
            }
            assert!(
                trie.contains_or_is_descendant(Path::new(&p)),
                "protected descendant bypassed PathPrefixTrie: `{p}`"
            );

            // Sibling prefix sharing name prefix without path separator must NOT false-match.
            let sibling = format!("{root}_extra\\{}", rng.gen_alnum(6));
            assert!(
                !trie.contains_or_is_descendant(Path::new(&sibling)),
                "sibling directory falsely matched PathPrefixTrie: `{sibling}`"
            );
        }
    }

    #[test]
    fn prop_redact_text_idempotent_and_zero_secret_leak() {
        let mut rng = SplitMix64::new(0x51A7_CAFE_0002);
        let cases = prop_cases();
        for _ in 0..cases {
            let tok_len = 28 + rng.gen_range(24);
            let tok = rng.gen_alnum(tok_len);
            let kind = rng.gen_range(3);
            let sample = match kind {
                0 => format!("Authorization: Bearer {tok} status=200"),
                1 => format!("token=sk-{tok} env=prod"),
                _ => format!("ghp_{tok} done"),
            };
            let once = redact_text_cow(&sample).into_owned();
            let twice = redact_text_cow(&once).into_owned();
            assert_eq!(once, twice, "redact_text_cow must be idempotent");
            assert!(
                !once.contains(&tok),
                "raw secret leaked after redaction: `{once}`"
            );
        }
    }

    #[test]
    fn prop_config_snapshot_cache_monotonic_generation() {
        let mut rng = SplitMix64::new(0x51A7_CAFE_0003);
        let Ok(td) = tempfile::tempdir() else {
            return;
        };
        let cfg_file = td.path().join("sample.json");
        assert!(std::fs::write(&cfg_file, "{}\n").is_ok());

        let cache: ConfigSnapshotCache<u64> = ConfigSnapshotCache::new(8);
        let mut last_gen = 0u64;
        let cases = prop_cases();
        for step in 0..cases {
            let op = rng.gen_range(3);
            if op == 0 {
                cache.invalidate(&cfg_file);
            } else {
                let res = cache
                    .get_or_load_with(&cfg_file, &[cfg_file.as_path()], false, || Ok(step as u64));
                assert!(res.is_ok());
                if let Ok(snap) = res {
                    assert!(
                        snap.generation >= last_gen,
                        "generation regressed: {} < {last_gen}",
                        snap.generation
                    );
                    last_gen = snap.generation;
                }
            }
        }
    }

    #[test]
    fn prop_circuit_breaker_and_dag_invariants() {
        let mut rng = SplitMix64::new(0x51A7_CAFE_0004);
        let policy = CircuitBreakerPolicyCfg {
            enabled: true,
            failure_threshold: 3,
            cooldown_base_sec: 10,
            cooldown_max_sec: 80,
            backoff_factor: 2,
            half_open_success_threshold: 2,
            success_reset_sec: 60,
            jitter_pct: 0,
        };
        let mut cb = CircuitBreaker::default();
        let mut now = 1_000u64;
        let cases = prop_cases();
        for _ in 0..cases {
            now = now.saturating_add(1 + (rng.gen_range(25) as u64));
            let allow = cb.allow_attempt(&policy, now);
            if !allow {
                assert_eq!(cb.state, CircuitStateKind::Open);
                continue;
            }
            if rng.gen_range(2) == 0 {
                let _ = cb.record_failure(&policy, now, rng.next_u64());
                assert!(cb.consecutive_failures >= 1);
            } else {
                let _ = cb.record_success(&policy, now);
                assert_eq!(cb.consecutive_failures, 0);
            }
        }

        // Verify DependencyDag deterministically rejects injected cycles across random graph sizes.
        for n in 2..=8usize {
            let mut nodes = Vec::with_capacity(n);
            for i in 0..n {
                let next = (i + 1) % n;
                nodes.push(DagNodeInput {
                    id: format!("unit-{i}"),
                    kind: ManagedUnitKind::Companion,
                    owner: "test".to_owned(),
                    dependencies: vec![DependencySpec {
                        target: DependencyKind::CompanionHealthy {
                            id: format!("unit-{next}"),
                        },
                        required: true,
                        startup_only: false,
                    }],
                });
            }
            assert!(
                DependencyDag::build(&nodes).is_err(),
                "cyclic graph of size {n} was not rejected"
            );
        }
    }

    #[test]
    fn prop_utc_time_civil_calendar_bijection() {
        let mut rng = SplitMix64::new(0x51A7_CAFE_0005);
        // Span 1970-01-01T00:00:00Z .. 2099-12-31T23:59:59Z
        const MAX_SECS: u64 = 4_102_444_799;
        let cases = prop_cases();
        for _ in 0..cases {
            let secs = (rng.next_u64() % MAX_SECS) as i64;
            let ts = UtcTimestamp::from_secs(secs);
            let iso = ts.to_iso_z();
            let parsed = parse_rfc3339(&iso);
            assert_eq!(
                parsed.map(UtcTimestamp::timestamp),
                Some(secs),
                "UTC calendar bijection failed for secs={secs} iso=`{iso}`"
            );
        }
    }
}

#[cfg(kani)]
mod kani_proofs {
    use crate::config::governance_cfg::CompareOp;
    use crate::lifecycle::{CircuitBreaker, CircuitBreakerPolicyCfg, CircuitStateKind};
    use crate::logging::storm_guard::LogStormGuard;
    use crate::math::BoundedRing;
    use crate::utc_time::{UtcTimestamp, parse_rfc3339};

    #[kani::proof]
    fn proof_circuit_breaker_transition_invariants() {
        let policy = CircuitBreakerPolicyCfg {
            enabled: true,
            failure_threshold: 2,
            cooldown_base_sec: 10,
            cooldown_max_sec: 40,
            backoff_factor: 2,
            half_open_success_threshold: 1,
            success_reset_sec: 60,
            jitter_pct: 0,
        };
        let mut cb = CircuitBreaker::default();
        let t1: u64 = kani::any();
        kani::assume(t1 < 1_000_000);
        let _ = cb.record_failure(&policy, t1, 0);
        assert!(cb.state == CircuitStateKind::Closed);
        let _ = cb.record_failure(&policy, t1 + 1, 0);
        assert!(cb.state == CircuitStateKind::Open);
        assert!(!cb.allow_attempt(&policy, t1 + 5));
        assert!(cb.allow_attempt(&policy, t1 + 15));
    }

    #[kani::proof]
    #[kani::unwind(24)]
    fn proof_utc_civil_calendar_roundtrip() {
        let secs: i64 = kani::any();
        kani::assume((0..=4_102_444_799).contains(&secs));
        let ts = UtcTimestamp::from_secs(secs);
        let mut buf = [0u8; 20];
        let s = ts.format_iso_z_stack(&mut buf);
        let parsed = parse_rfc3339(s);
        assert!(parsed.is_some());
        if let Some(p) = parsed {
            assert!(p.timestamp() == secs);
        }
    }

    #[kani::proof]
    #[kani::unwind(4)]
    fn proof_log_storm_guard_bounded_slots() {
        let mut guard = LogStormGuard::new();
        let k1: u64 = kani::any();
        let k2: u64 = kani::any();
        let k3: u64 = kani::any();
        let _ = guard.check_and_record(k1, 100, 60, 2);
        let _ = guard.check_and_record(k2, 101, 60, 2);
        let _ = guard.check_and_record(k3, 102, 60, 2);
        assert!(guard.len() <= 2);
    }

    #[kani::proof]
    fn proof_declarative_compare_op_determinism() {
        let a: i32 = kani::any();
        let b: i32 = kani::any();
        kani::assume((-10_000..=10_000).contains(&a) && (-10_000..=10_000).contains(&b));
        let af = f64::from(a);
        let bf = f64::from(b);
        assert!(CompareOp::Lt.eval(af, bf) == (a < b));
        assert!(CompareOp::Lte.eval(af, bf) == (a <= b));
        assert!(CompareOp::Gt.eval(af, bf) == (a > b));
        assert!(CompareOp::Gte.eval(af, bf) == (a >= b));
    }

    #[kani::proof]
    #[kani::unwind(10)]
    fn proof_bounded_ring_len_and_wraparound_invariants() {
        let n: usize = kani::any();
        kani::assume(n <= 8);
        let mut ring = BoundedRing::<u32, 3>::new();
        let mut last = 0u32;
        for i in 0..n {
            let v: u32 = kani::any();
            ring.push(v);
            last = v;
            assert!(ring.len() == (i + 1).min(3));
            assert!(ring.back() == Some(&last));
        }
        assert!(ring.len() == n.min(3));
        assert!(ring.is_empty() == (n == 0));
    }
}
