//! Migrated deterministic property & DST suites from `formal_proofs.rs` across primitives, core, data, and governance.

use maint_core::ClockPort;
use maint_core::config::Policy;
use maint_core::config::prefix_trie::PathPrefixTrie;
use maint_core::lifecycle::{
    CircuitBreaker, CircuitBreakerPolicyCfg, CircuitStateKind, DagNodeInput, DependencyDag,
    DependencyKind, DependencySpec, ManagedUnitKind,
};
use maint_core::pool::ConfigSnapshotCache;
use maint_core::redaction::redact_text_cow;
use maint_core::utc_time::{UtcTimestamp, parse_rfc3339};
use maint_core::{ExecutionContext, ExposurePolicy, ExposureTier};
use maint_data::atomic_json::AtomicJsonStore;
use maint_data::framing::{decode_framed_records_recovering, encode_framed_record};
use maint_data::lkg_ring::LkgRingStore;
use maint_governance::{
    BlastRadiusBudget, GovernanceKernel, GovernanceRequest, IdempotencyLedger, IdempotencyLookup,
    OcapAuthorizationMeta, PrincipalContext, PrincipalKind, canonical_args_sha256,
    compute_governance_merkle_head, governance_decisions_path, verify_governance_ledger_chain,
};
use maint_primitives::bounds::OptF32;
use maint_primitives::radix_rules::CidrPrefix;
use maint_primitives::stats::{DdSketch, EwmaTracker};
use maint_testkit::{FaultInjectFs, FaultSchedule, VirtualClock};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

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
fn prop_ddsketch_quantile_monotonic_and_merge_count_conservation() {
    let mut rng = SplitMix64::new(0x3130_0001);
    for _ in 0..32 {
        let mut a = DdSketch::new(0.02);
        let mut b = DdSketch::new(0.02);
        for _ in 0..24 {
            let va = ((rng.next_u64() % 10_000) as f64) * 0.1;
            let vb = ((rng.next_u64() % 10_000) as f64) * 0.1;
            a.add(va);
            b.add(vb);
        }
        let expected_count = a.count() + b.count();
        assert!(a.merge(&b).is_ok());
        assert_eq!(a.count(), expected_count);
        let q10 = a.quantile(0.10).unwrap_or(0.0);
        let q50 = a.quantile(0.50).unwrap_or(0.0);
        let q95 = a.quantile(0.95).unwrap_or(0.0);
        let q99 = a.quantile(0.99).unwrap_or(0.0);
        assert!(q10 <= q50 && q50 <= q95 && q95 <= q99);
    }
}

#[test]
fn prop_ewma_tracker_non_negative_variance_and_finite_guard() {
    let mut rng = SplitMix64::new(0x3130_0002);
    let mut tracker = EwmaTracker::new(0.25);
    assert!(tracker.observe(f64::NAN).is_none());
    assert!(tracker.observe(f64::INFINITY).is_none());
    for _ in 0..64 {
        let sample = ((rng.next_u64() % 5000) as f64) - 2500.0;
        let st = tracker.observe(sample);
        assert!(st.is_some());
        if let Some(s) = st {
            assert!(s.mean.is_finite());
            assert!(s.std_dev.is_finite() && s.std_dev >= 0.0);
            assert!(s.z_score.is_finite());
        }
    }
}

#[test]
fn prop_cidr_invalid_prefix_lengths_never_panic_and_opt_f32_nan_safe() {
    for plen in [33u8, 64, 129, 255] {
        let bad4 = CidrPrefix::V4 {
            net: 0x0A00_0001,
            prefix_len: plen,
        };
        assert!(!bad4.contains(&bad4));
        let bad6 = CidrPrefix::V6 {
            net: 1,
            prefix_len: plen.max(129),
        };
        assert!(!bad6.contains(&bad6));
    }
    assert!(OptF32::from_f32(f32::NAN).is_none());
    assert_eq!(OptF32::from_f32(-0.0).get_f32(), Some(-0.0));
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
            let res =
                cache.get_or_load_with(&cfg_file, &[cfg_file.as_path()], false, || Ok(step as u64));
            assert!(res.is_ok());
            if let Ok(snap) = res {
                assert!(snap.generation >= last_gen);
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
        assert!(DependencyDag::build(&nodes).is_err());
    }
}

#[test]
fn prop_utc_time_civil_calendar_bijection() {
    let mut rng = SplitMix64::new(0x51A7_CAFE_0005);
    const MAX_SECS: u64 = 4_102_444_799;
    let cases = prop_cases();
    for _ in 0..cases {
        let secs = (rng.next_u64() % MAX_SECS) as i64;
        let ts = UtcTimestamp::from_secs(secs);
        let iso = ts.to_iso_z();
        let parsed = parse_rfc3339(&iso);
        assert_eq!(parsed.map(UtcTimestamp::timestamp), Some(secs));
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct SimConfigDoc {
    rev: u32,
    tag: String,
}

#[test]
fn dst_lkg_ring_and_atomic_json_200_seeds() {
    let ring = LkgRingStore::<SimConfigDoc>::in_dir(PathBuf::from("/sim/lkg"), "policy", 3);
    let atomic = AtomicJsonStore::<SimConfigDoc>::new(PathBuf::from("/sim/state/doc.json"));

    #[cfg(miri)]
    const MAX_SEEDS: u64 = 6;
    #[cfg(not(miri))]
    const MAX_SEEDS: u64 = 200;

    for seed in 1..=MAX_SEEDS {
        let fs = FaultInjectFs::new(FaultSchedule {
            seed,
            torn_write_pct: 35,
            bitflip_pct: 0,
            io_denied_pct: 20,
        });
        let mut initialized_lkg = false;
        let mut initialized_atomic = false;

        for rev in 1..=12_u32 {
            let doc = SimConfigDoc {
                rev,
                tag: format!("seed-{seed}-rev-{rev}"),
            };
            if ring.commit_with_fs(&fs, &doc).is_ok() {
                initialized_lkg = true;
            }
            if initialized_lkg {
                let loaded = ring.load_latest_valid_with_fs(&fs);
                assert!(loaded.is_some());
                if let Some(v) = loaded {
                    assert!(v.rev >= 1 && v.rev <= rev);
                }
            }
            if atomic.save_with_fs(&fs, &doc).is_ok() {
                initialized_atomic = true;
            }
            if initialized_atomic {
                let loaded = atomic.load_optional_with_fs(&fs);
                assert!(loaded.is_some());
                if let Some(v) = loaded {
                    assert!(v.rev >= 1 && v.rev <= rev);
                }
            }
        }
    }
}

#[test]
fn dst_lkg_ring_recovers_previous_generation_under_primary_bitflip() {
    let ring = LkgRingStore::<SimConfigDoc>::in_dir(PathBuf::from("/sim/lkg"), "network", 3);
    let fs = FaultInjectFs::new(FaultSchedule::clean(7));
    assert!(
        ring.commit_with_fs(
            &fs,
            &SimConfigDoc {
                rev: 1,
                tag: "v1".to_owned()
            }
        )
        .is_ok()
    );
    assert!(
        ring.commit_with_fs(
            &fs,
            &SimConfigDoc {
                rev: 2,
                tag: "v2".to_owned()
            }
        )
        .is_ok()
    );
    assert!(
        fs.write_raw(&ring.latest_path(), b"{corrupted-by-bitflip")
            .is_ok()
    );
    assert_eq!(ring.load_latest_valid_with_fs(&fs).map(|d| d.rev), Some(1));
}

#[test]
fn fuzz_seed_regression_smoke() {
    let valid = encode_framed_record(1, br#"{"ok":true}"#).unwrap_or_default();
    let seeds: &[&[u8]] = &[
        b"",
        b"MFR",
        b"MFR1\x00\x00\x01\x00\xff\xff\xff\xff",
        b"BAD!\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00",
        &valid,
    ];
    for seed in seeds {
        let rec = decode_framed_records_recovering(seed);
        assert_eq!(
            rec.valid_prefix_bytes + rec.truncated_tail_bytes,
            seed.len()
        );
    }
}

#[test]
fn prop_governance_never_mints_permit_when_dry_run_or_unapproved() {
    let policy = Policy::default();
    let mut rng = SplitMix64::new(0x3000_0001);
    let tiers = [ExposureTier::T1Reversible, ExposureTier::T2Elevated];
    for i in 0..120 {
        let tier = tiers[(rng.next_u64() as usize) % tiers.len()];
        let (dry_run, approve) = match i % 3 {
            0 => (true, false),
            1 => (true, true),
            _ => (false, false),
        };
        let req = GovernanceRequest {
            op_id: "prop-op",
            action_name: "prop.mutate",
            required_tier: tier,
            dry_run,
            approve,
            target_paths: &[],
            requires_safelist: false,
            requires_delete_tree_guard: false,
        };
        assert!(GovernanceKernel::authorize_standalone(&policy, None, &req).is_err());
    }
}

#[test]
fn prop_governance_rejects_protected_paths_and_variants() {
    let policy = Policy {
        protected_prefixes: vec![
            r"C:\Windows".to_owned(),
            r"C:\Program Files".to_owned(),
            r"D:\ProtectedArchive".to_owned(),
        ],
        ..Default::default()
    };
    let hostile = [
        r"C:\Windows\System32\cmd.exe",
        r"c:/windows/system32/drivers",
        r"\\?\C:\Windows\Temp",
        r"C:\Program Files\Common Files",
        r"D:\ProtectedArchive\archive.zip",
        r"d:/protectedarchive/sub/file.bin",
        r"C:\",
    ];
    for raw in hostile {
        let targets = [PathBuf::from(raw)];
        let req = GovernanceRequest {
            op_id: "prop-prot",
            action_name: "clean.delete",
            required_tier: ExposureTier::T2Elevated,
            dry_run: false,
            approve: true,
            target_paths: &targets,
            requires_safelist: true,
            requires_delete_tree_guard: true,
        };
        assert!(GovernanceKernel::authorize_standalone(&policy, None, &req).is_err());
    }
}

#[test]
fn governance_ledger_hash_chain_verifies_and_detects_tampering() {
    let Ok(td) = tempfile::tempdir() else { return };
    let policy = Policy {
        protected_prefixes: vec![r"C:\Windows".to_owned()],
        ..Default::default()
    };
    let safe_target = [td.path().join("quarantine").join("plan-20261201T000000Z-1")];
    let allow_req = GovernanceRequest {
        op_id: "op-allow-1",
        action_name: "plan.purge",
        required_tier: ExposureTier::T2Elevated,
        dry_run: false,
        approve: true,
        target_paths: &safe_target,
        requires_safelist: true,
        requires_delete_tree_guard: true,
    };
    assert!(GovernanceKernel::authorize_standalone(&policy, Some(td.path()), &allow_req).is_ok());

    let deny_req = GovernanceRequest {
        op_id: "op-deny-2",
        action_name: "plan.purge",
        required_tier: ExposureTier::T2Elevated,
        dry_run: false,
        approve: false,
        target_paths: &safe_target,
        requires_safelist: true,
        requires_delete_tree_guard: true,
    };
    assert!(GovernanceKernel::authorize_standalone(&policy, Some(td.path()), &deny_req).is_err());

    let audit = verify_governance_ledger_chain(td.path());
    assert!(audit.ok);
    assert_eq!(audit.total_records, 2);

    let ledger_p = governance_decisions_path(td.path());
    let raw = std::fs::read_to_string(&ledger_p).unwrap_or_default();
    assert!(std::fs::write(&ledger_p, raw.replacen("\"DENY\"", "\"ALLOW\"", 1)).is_ok());
    let bad_audit = verify_governance_ledger_chain(td.path());
    assert!(!bad_audit.ok && bad_audit.tampered_hashes >= 1);
}

#[test]
fn linear_governance_permit_consume_once_enforces_action_and_merkle_checkpoint() {
    let Ok(td) = tempfile::tempdir() else { return };
    let policy = Policy {
        protected_prefixes: vec![r"C:\Windows".to_owned()],
        ..Default::default()
    };
    let req = GovernanceRequest {
        op_id: "op-linear-1",
        action_name: "clean",
        required_tier: ExposureTier::T1Reversible,
        dry_run: false,
        approve: true,
        target_paths: &[],
        requires_safelist: true,
        requires_delete_tree_guard: false,
    };
    let first = GovernanceKernel::authorize_standalone(&policy, Some(td.path()), &req);
    assert!(first.is_ok(), "expected permit");
    if let Ok(permit) = first {
        assert!(permit.consume_once("plan.apply").is_err());
    }
    if let Ok(permit) = GovernanceKernel::authorize_standalone(&policy, Some(td.path()), &req) {
        assert!(permit.consume_once("clean").is_ok());
    }
    let head = compute_governance_merkle_head(td.path());
    assert_eq!(head.tree_size, 2);
    assert_eq!(head.root_hex.len(), 64);
}

#[test]
fn dst_permit_expiry_virtual_clock_and_tampered_ledger_fail_closed() {
    let Ok(td) = tempfile::tempdir() else { return };
    let policy = Policy {
        protected_prefixes: vec![r"C:\Windows".to_owned()],
        ..Default::default()
    };
    let req = GovernanceRequest {
        op_id: "op-dst-ttl-1",
        action_name: "clean",
        required_tier: ExposureTier::T1Reversible,
        dry_run: false,
        approve: true,
        target_paths: &[],
        requires_safelist: true,
        requires_delete_tree_guard: false,
    };
    if let Ok(p) = GovernanceKernel::authorize_standalone(&policy, Some(td.path()), &req) {
        let clk = VirtualClock::new(p.expires_at_epoch_sec());
        assert!(!p.is_expired_at(clk.now_utc().timestamp()));
        clk.advance_secs(1);
        assert!(p.is_expired_at(clk.now_utc().timestamp()));
        let _ = p.consume_once("clean");
    }
    let ledger_p = governance_decisions_path(td.path());
    let orig = std::fs::read(&ledger_p).unwrap_or_default();
    for probe_idx in [2usize, orig.len() / 2, orig.len().saturating_sub(3)] {
        let mut mutated = orig.clone();
        mutated[probe_idx] ^= 0x01;
        assert!(std::fs::write(&ledger_p, &mutated).is_ok());
        assert!(!verify_governance_ledger_chain(td.path()).ok);
    }
}

#[test]
fn ocap_attenuation_toctou_cas_idempotency_and_fail_closed_ledger() {
    let policy = Policy {
        protected_prefixes: vec![r"C:\Windows".to_owned()],
        ..Default::default()
    };
    let ctx = ExecutionContext::enter(
        None,
        None,
        None,
        ExposurePolicy {
            tier: ExposureTier::T2Elevated,
            dry_run: false,
            approve: true,
            ..Default::default()
        },
        None,
    );
    let t1 = PathBuf::from(r"R:\sandbox\a");
    let t2 = PathBuf::from(r"R:\sandbox\b");
    let t_out = PathBuf::from(r"R:\sandbox\outside");
    let targets = [t1.clone(), t2];
    let args_hash = canonical_args_sha256("clean.apply", r#"{"targets":["a","b"]}"#);
    let req = GovernanceRequest {
        op_id: "op-ocap-1",
        action_name: "clean.apply",
        required_tier: ExposureTier::T2Elevated,
        dry_run: false,
        approve: true,
        target_paths: &targets,
        requires_safelist: true,
        requires_delete_tree_guard: true,
    };
    let bad_cas = OcapAuthorizationMeta {
        principal: PrincipalContext {
            principal_id: "agent-main".to_owned(),
            kind: PrincipalKind::AiAgentMcp,
            ..Default::default()
        },
        budget: BlastRadiusBudget::zero_pty_bounded(4, 1024 * 1024, 4),
        args_sha256: Some(&args_hash),
        precondition_etag: Some("etag-v1"),
        actual_etag: Some("etag-v2"),
        ..Default::default()
    };
    assert!(GovernanceKernel::authorize_ocap_port(&ctx, &policy, None, &req, &bad_cas).is_err());

    let over_budget = OcapAuthorizationMeta {
        budget: BlastRadiusBudget::zero_pty_bounded(1, 1024, 1),
        ..bad_cas.clone()
    };
    assert!(
        GovernanceKernel::authorize_ocap_port(&ctx, &policy, None, &req, &over_budget).is_err()
    );

    let good_meta = OcapAuthorizationMeta {
        precondition_etag: Some("etag-v1"),
        actual_etag: Some("etag-v1"),
        idempotency_key: Some("idem-1"),
        ..bad_cas
    };
    if let Ok(p) = GovernanceKernel::authorize_ocap_port(&ctx, &policy, None, &req, &good_meta) {
        assert!(
            p.attenuate(
                std::slice::from_ref(&t1),
                BlastRadiusBudget::zero_pty_bounded(8, 1024 * 1024, 4),
                30,
                "subagent-1",
            )
            .is_err()
        );
    }
    if let Ok(p) = GovernanceKernel::authorize_ocap_port(&ctx, &policy, None, &req, &good_meta) {
        assert!(
            p.attenuate(
                std::slice::from_ref(&t_out),
                BlastRadiusBudget::zero_pty_bounded(1, 1024, 1),
                30,
                "subagent-1",
            )
            .is_err()
        );
    }
    if let Ok(p) = GovernanceKernel::authorize_ocap_port(&ctx, &policy, None, &req, &good_meta)
        && let Ok(c) = p.attenuate(
            std::slice::from_ref(&t1),
            BlastRadiusBudget::zero_pty_bounded(1, 512 * 1024, 1),
            30,
            "subagent-1",
        )
    {
        assert_eq!(c.principal().delegation_depth, 1);
        assert_eq!(c.principal().delegated_from.as_deref(), Some("agent-main"));
        if let Ok(r) = c.consume_for_execution("clean.apply", Some(&args_hash), Some(&t1)) {
            let mut idem = IdempotencyLedger::with_capacity(32);
            assert_eq!(idem.lookup("idem-1", &args_hash), IdempotencyLookup::Fresh);
            idem.record("idem-1".to_owned(), args_hash.clone(), r.clone());
            assert_eq!(
                idem.lookup("idem-1", &args_hash),
                IdempotencyLookup::Replay(r)
            );
            assert!(matches!(
                idem.lookup("idem-1", "different-hash"),
                IdempotencyLookup::Conflict { .. }
            ));
        }
    }
    if let Ok(td) = tempfile::tempdir() {
        let dir_as_file = td.path().join("cannot_write_dir_as_ledger");
        assert!(std::fs::create_dir_all(&dir_as_file).is_ok());
        assert!(
            GovernanceKernel::authorize_ocap_port(
                &ctx,
                &policy,
                Some(&dir_as_file),
                &req,
                &good_meta
            )
            .is_err()
        );
    }
}

#[test]
fn formal_kernel_wire_and_dedup_bounds_smoke() {
    use maint_governance_core::{ApprovalFlags, ExposureTier, check_mutation_approval_gate};
    use maint_remediate::dedup::{EdgeCacheRecord, build_edge_bucket_bounds};
    use maint_ring0_wire::{CAP_RIGHT_ALL, CAP_RIGHT_READ, CapHandle};

    assert!(!check_mutation_approval_gate(
        ExposureTier::T1Reversible,
        ApprovalFlags {
            dry_run: true,
            approve: true
        },
        ApprovalFlags {
            dry_run: false,
            approve: true
        },
    ));
    let h = CapHandle::new(1, 1, CAP_RIGHT_ALL, 4096, "application/json");
    let c = h.attenuate_rights(CAP_RIGHT_READ);
    assert_eq!(c.rights, CAP_RIGHT_READ);

    let rec = EdgeCacheRecord {
        path_hash128: [7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        len: 16,
        mtime_ft: 0,
        edge_blake3: [0u8; 32],
    };
    let bounds = build_edge_bucket_bounds(&[rec]);
    assert_eq!(bounds[0], 0);
    assert_eq!(bounds[7], 0);
    assert_eq!(bounds[8], 1);
    assert_eq!(bounds[256], 1);
}

#[test]
fn miri_spsc_ring_cursor_wraparound_and_limited_writer_invariants() {
    use maint_primitives::ring_cursor::SpscCursorModel;
    use maint_protocol::LimitedStringWriter;

    let mut cursor = SpscCursorModel::<8>::from_raw(usize::MAX - 3, usize::MAX - 3);
    let mut seq = Vec::new();
    for i in 0..8usize {
        assert_eq!(
            cursor.try_push_slot(),
            Some((usize::MAX - 3).wrapping_add(i) & 7)
        );
        seq.push(i);
    }
    assert_eq!(cursor.try_push_slot(), None);
    for i in seq {
        assert_eq!(
            cursor.try_pop_slot(),
            Some((usize::MAX - 3).wrapping_add(i) & 7)
        );
    }
    assert!(cursor.is_empty());

    for max_b in 0..=16usize {
        let mut w = LimitedStringWriter::new(max_b);
        let sample = "RustOS🦀中文ASCII";
        let fit = w.push_str_bounded(sample);
        assert!(w.as_str().len() <= max_b);
        assert!(std::str::from_utf8(w.as_str().as_bytes()).is_ok());
        assert_eq!(fit, sample.len() <= max_b);
        assert!(sample.starts_with(w.as_str()));
    }
}

#[test]
fn dst_rolling_store_compact_and_crash_recovery_200_seeds() {
    #[cfg(miri)]
    const MAX_SEEDS: u64 = 8;
    #[cfg(not(miri))]
    const MAX_SEEDS: u64 = 200;

    for seed in 0..MAX_SEEDS {
        let mut rng = SplitMix64::new(0xD570_0001 ^ seed.wrapping_mul(0x9E37_79B9));
        let max_prev = 1 + rng.gen_range(12);
        let line_count = rng.gen_range(32);
        let mut buf = Vec::new();
        if rng.gen_range(3) == 0 {
            buf.extend_from_slice(b"\xEF\xBB\xBF");
        }
        for i in 0..line_count {
            let row = format!("{{\"seq\":{i},\"tag\":\"{}\"}}", rng.gen_alnum(6));
            buf.extend_from_slice(row.as_bytes());
            if i + 1 < line_count || rng.gen_range(2) == 0 {
                buf.push(b'\n');
            }
        }
        let (tail, kept) = maint_core::store::compact_tail_slice(&buf, max_prev);
        let expected_kept = line_count.min(max_prev);
        assert_eq!(kept, expected_kept, "seed={seed}");
        assert!(tail.len() <= buf.len(), "seed={seed}");
        if expected_kept > 0 {
            let text = std::str::from_utf8(tail).unwrap_or("");
            let last_expected = format!("\"seq\":{}", line_count - 1);
            assert!(text.contains(&last_expected), "seed={seed} lost latest row");
            assert_eq!(text.lines().count(), expected_kept, "seed={seed}");
        }
    }
}

#[test]
fn dst_mded06_bitflip_and_truncation_200_seeds() {
    use maint_remediate::dedup::{EdgeCacheRecord, parse_mded06_edge_cache, save_edge_cache};

    #[cfg(miri)]
    const MAX_SEEDS: u64 = 8;
    #[cfg(not(miri))]
    const MAX_SEEDS: u64 = 200;

    let Ok(td) = tempfile::tempdir() else { return };
    let recs: Vec<EdgeCacheRecord> = (0u8..8)
        .map(|i| EdgeCacheRecord {
            path_hash128: [i, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, i],
            len: u64::from(i) * 4096 + 128,
            mtime_ft: 1000 + i64::from(i),
            edge_blake3: [i.wrapping_add(0x11); 32],
        })
        .collect();
    let live_keys: maint_core::FastHashSet<[u8; 16]> =
        recs.iter().map(|r| r.path_hash128).collect();
    save_edge_cache(Some(td.path()), Vec::new(), recs.clone(), &live_keys);
    let cache_path = td
        .path()
        .join(maint_core::config::catalog::FILE_DEDUP_EDGE_CACHE_BLAKE3_BIN);
    let Ok(valid_bytes) = std::fs::read(&cache_path) else {
        return;
    };
    let clean = parse_mded06_edge_cache(&valid_bytes);
    assert_eq!(clean.len(), recs.len());

    for seed in 0..MAX_SEEDS {
        let mut rng = SplitMix64::new(0xD570_0002 ^ seed.wrapping_mul(0xBF58_476D));
        let mut mutated = valid_bytes.clone();
        if rng.gen_range(2) == 0 {
            // Single-bit flip anywhere in header, payload, or CRC32C trailer.
            let byte_idx = rng.gen_range(mutated.len());
            let bit = 1u8 << (rng.gen_range(8) as u8);
            mutated[byte_idx] ^= bit;
        } else {
            // Power-loss truncation at arbitrary byte offset.
            let cut = rng.gen_range(mutated.len());
            mutated.truncate(cut);
        }
        let recovered = parse_mded06_edge_cache(&mutated);
        assert!(
            recovered.is_empty(),
            "seed={seed}: corrupted/truncated MDED06 MUST fail closed to empty index"
        );
    }
}

#[test]
fn dst_plan9_kernel_router_cap_ns_idempotency_200_seeds() {
    use maint_governance_core::{
        ApprovalFlags, BlastRadiusBudget, ExposureTier, IdempotencyLedger, IdempotencyLookup,
        KernelGovernancePdp, KernelPolicyDenial, KernelPolicyPort, KernelRequest,
        MemoryGovernanceLedger, OcapRequestMeta, PrincipalContext, PrincipalKind, StaticClock,
    };
    use maint_ring0_abi::CAP_KIND_FID_9P;
    use maint_ring0_wire::{
        CAP_RIGHT_ALL, CAP_RIGHT_READ, CapTable, ForkNamespaceMode, MountBinding, MountFlags,
        MountOrder, NamespaceMountTable,
    };

    struct SimPolicy;
    impl KernelPolicyPort for SimPolicy {
        fn policy_fingerprint(&self) -> String {
            "dst-plan9-policy".to_owned()
        }
        fn require_mutation_safelist(&self) -> Result<(), KernelPolicyDenial> {
            Ok(())
        }
        fn check_target_allowed(
            &self,
            uri: &str,
            _destructive: bool,
        ) -> Result<(), KernelPolicyDenial> {
            if uri.starts_with("kern.vfs://boot") {
                Err(KernelPolicyDenial::ProtectedTarget {
                    uri: uri.to_owned(),
                })
            } else {
                Ok(())
            }
        }
    }

    #[cfg(miri)]
    const MAX_SEEDS: u64 = 8;
    #[cfg(not(miri))]
    const MAX_SEEDS: u64 = 200;

    for seed in 0..MAX_SEEDS {
        let mut rng = SplitMix64::new(0xD570_0003 ^ seed.wrapping_mul(0x94D0_49BB));
        let mut clock = StaticClock(1_796_800_000 + (seed as i64) * 60);
        let ledger = MemoryGovernanceLedger::new();
        let mut idem = IdempotencyLedger::with_capacity(16);
        let mut caps = CapTable::with_capacity(8);
        let mut ns = NamespaceMountTable::new_restricted();
        let _ = ns.bind(MountBinding {
            mount_prefix: "kern.proc://self".to_owned(),
            provider_domain: "kern.proc".to_owned(),
            target_root: "/self".to_owned(),
            order: MountOrder::Replace,
            flags: MountFlags::ALL,
            cap_id: None,
        });

        let root_cap = caps
            .mint_root(
                0x1000,
                64,
                CAP_RIGHT_ALL,
                1,
                1,
                CAP_KIND_FID_9P,
                "application/json",
            )
            .ok();
        let child_cap = root_cap
            .as_ref()
            .and_then(|r| caps.walk(r, CAP_RIGHT_READ, None).ok());

        let child_ns = ns.rfork(&ForkNamespaceMode::CloneAttenuated {
            allowed_prefixes: vec!["kern.proc://self".to_owned()],
            max_flags: MountFlags::READ,
        });
        assert!(
            child_ns
                .resolve("kern.proc://self/ctl", MountFlags::WRITE_CTL)
                .is_err()
        );

        let uri = if rng.gen_range(4) == 0 {
            "kern.vfs://boot/kernel.elf".to_owned()
        } else {
            "kern.proc://self/ctl".to_owned()
        };
        let principal = PrincipalContext {
            principal_id: format!("agent:dst-{seed}"),
            kind: PrincipalKind::AiAgentMcp,
            session_id: Some(format!("sess-{seed}")),
            delegation_depth: 0,
            delegated_from: None,
        };
        let op_id = format!("op-{seed}");
        let req = KernelRequest {
            decision_id: "dec",
            op_id: &op_id,
            trace_id: "tr",
            action_name: "proc.ctl",
            required_tier: ExposureTier::T1Reversible,
            session_max_tier: ExposureTier::T2Elevated,
            req_flags: ApprovalFlags {
                dry_run: false,
                approve: true,
            },
            session_flags: ApprovalFlags {
                dry_run: false,
                approve: true,
            },
            target_uris: std::slice::from_ref(&uri),
            destructive: false,
            requires_safelist: true,
        };
        let meta = OcapRequestMeta {
            principal,
            budget: BlastRadiusBudget::zero_pty_bounded(2, 4096, 2),
            args_sha256: Some("sha-fixed"),
            precondition_etag: None,
            actual_etag: None,
            estimated_bytes: 128,
            estimated_deletes: 0,
            requested_subprocesses: 0,
            enforce_zero_pty: true,
            allow_empty_targets: false,
            cap_binding: None,
            permit_ttl_secs: Some(15),
        };
        let auth = KernelGovernancePdp::authorize(&SimPolicy, &ledger, &clock, &req, &meta);
        if uri.starts_with("kern.vfs://boot") {
            assert!(auth.is_err(), "seed={seed}: protected URI must deny");
        } else if let Ok(permit) = auth {
            // Simulate clock drift past expiry on half the seeds.
            if rng.gen_range(2) == 0 {
                clock.0 += 30;
                assert!(
                    permit
                        .consume_for_execution("proc.ctl", Some("sha-fixed"), Some(&uri), &clock)
                        .is_err(),
                    "seed={seed}: expired permit must fail closed"
                );
            } else if let Ok(receipt) =
                permit.consume_for_execution("proc.ctl", Some("sha-fixed"), Some(&uri), &clock)
            {
                idem.record(op_id.clone(), "sha-fixed".to_owned(), receipt.clone());
                assert_eq!(
                    idem.lookup(&op_id, "sha-fixed"),
                    IdempotencyLookup::Replay(receipt)
                );
                assert!(matches!(
                    idem.lookup(&op_id, "sha-tampered"),
                    IdempotencyLookup::Conflict { .. }
                ));
            }
        }

        if let (Some(r), Some(c)) = (root_cap, child_cap) {
            assert_eq!(caps.clunk(r.id), Ok(2));
            assert!(caps.validate(&c, CAP_RIGHT_READ).is_err());
        }
        // Ledger SHA-256 chain MUST remain 100% intact across all interleaved operations.
        assert!(ledger.verify_chain());
    }
}

#[test]
fn series3_extreme_perf_and_ring0_formal_invariants_suite() {
    use maint_core::pal::PortOutcome;
    use maint_core::{TypedIoCqe, TypedIoSqe, TypedSubmissionRingPort};
    use maint_data_core::{crc32c_scalar_ref, crc32c_slicing8};
    use maint_governance_core::merkle::{
        FlatMerkleTree, IncrementalMerkleAcc, hash_leaf, verify_inclusion_proof,
    };
    use maint_governance_core::{
        ApprovalFlags, BlastRadiusBudget, ExposureTier, FixedRingNumericLedger,
        KernelGovernancePdp, KernelPolicyDenial, KernelPolicyPort, KernelRequest,
        MemoryGovernanceLedger, NumericKernelRequest, NumericOcapMeta, OcapRequestMeta,
        PrincipalContext, PrincipalKind, StaticClock,
    };
    use maint_primitives::{CACHE_LINE_BYTES_X86_RISCV, CachePadded, GermanStringArena};
    use maint_protocol::operation_ir::{
        OPERATION_REGISTRY, OperationId, lookup_operation_by_id, lookup_operation_by_name,
    };
    use maint_ring0_abi::{
        ARCH_X86_64, BOOT_SEC_SECURE_BOOT, CLOCK_FLAG_INVARIANT_TSC, DIAG_SEV_WARN,
        DMA_DIR_FROM_DEVICE, DMA_DIR_TO_DEVICE, DmaSgEntryV1, FW_ATTEST_MAGIC, FW_KIND_UEFI_2_10,
        FirmwareAttestDescV1, GLOBAL_OBJ_REF_MAGIC, GlobalObjectRefV1, HW_TOPO_MAGIC,
        HwTopologyDescV1, IOMMU_MODE_AMD_VI, ISA_X86_SSE42, MEM_ENC_AMD_SEV_SNP,
        MUTABILITY_APPEND_ONLY_LOG, NvmeFdpZoneDescV1, OBJ_KIND_9P_CTL, OBJ_RIGHT_ALL,
        REPLICA_TIER_R2_DUAL, RUSTOS_ABI_VERSION_V1, STRUCT_DIAG_MAGIC, ShmRingHeaderV1,
        StructuredDiagFrameV1, ZnsObjectZoneHintV1, crc32c_abi, crc32c_abi_bitwise_ref,
    };
    use maint_testkit::{FakeTypedSubmissionRingPort, PortableFixtureMode};

    // #50 GermanString16 inline + arena ordering & prefix short-circuit
    let mut arena = GermanStringArena::with_capacity(256);
    let s_inline = arena.push("audit.quick");
    let s_long = arena.push("kern.gov://policy/status/live");
    assert!(s_inline.is_inline());
    assert!(!s_long.is_inline());
    assert!(arena.eq_str(s_inline, "audit.quick"));
    assert!(arena.eq_str(s_long, "kern.gov://policy/status/live"));
    assert_eq!(
        arena.cmp_pair(s_inline, s_long),
        "audit.quick".cmp("kern.gov://policy/status/live")
    );

    // #51 Const OperationId bijection & O(log N) lookup
    for desc in OPERATION_REGISTRY {
        assert_eq!(OperationId(desc.op_code.as_u16()), desc.op_code);
        assert_eq!(
            lookup_operation_by_id(desc.op_code).map(|d| d.op_code),
            Some(desc.op_code)
        );
        assert_eq!(
            lookup_operation_by_name(desc.id).map(|d| d.op_code),
            Some(desc.op_code)
        );
    }

    // #52 CachePadded & ShmRingHeaderV1 cacheline isolation
    assert_eq!(CACHE_LINE_BYTES_X86_RISCV, 64);
    assert_eq!(std::mem::align_of::<CachePadded<u64>>(), 64);
    assert!(
        std::mem::offset_of!(ShmRingHeaderV1, consumer)
            - std::mem::offset_of!(ShmRingHeaderV1, producer)
            >= 64
    );

    // #53 & #54 Non-POSIX GlobalObjectRefV1, StructuredDiagFrameV1, HwTopologyDescV1, FirmwareAttestDescV1, DmaSgEntryV1, NvmeFdpZoneDescV1
    let mut obj = GlobalObjectRefV1 {
        magic: GLOBAL_OBJ_REF_MAGIC,
        abi_version: RUSTOS_ABI_VERSION_V1,
        object_kind: OBJ_KIND_9P_CTL,
        namespace_epoch: 7,
        domain_id: 2,
        cap_id: 9,
        cap_generation: 3,
        access_rights: OBJ_RIGHT_ALL,
        reserved_0: 0,
        object_uri_hash: 0xDEAD_BEEF_CAFE_0001,
        byte_offset: 0,
        byte_len: 4096,
        ref_crc32c: 0,
        reserved_1: 0,
    };
    obj.seal();
    assert!(obj.validate());
    assert_eq!(GlobalObjectRefV1::from_le_bytes(&obj.to_le_bytes()), obj);

    let mut diag = StructuredDiagFrameV1 {
        magic: STRUCT_DIAG_MAGIC,
        abi_version: RUSTOS_ABI_VERSION_V1,
        op_code: 0x0501,
        error_code: 0,
        severity: DIAG_SEV_WARN,
        reserved_0: 0,
        domain_id: 1,
        monotonic_tick: 123_456,
        trace_id_hash: 0x1122_3344,
        payload_cap_id: 42,
        inline_kv_hash: 0x9988_7766,
        seq: 1,
        diag_crc32c: 0,
        reserved_1: 0,
    };
    diag.seal();
    assert!(diag.validate());

    let mut topo = HwTopologyDescV1 {
        magic: HW_TOPO_MAGIC,
        abi_version: RUSTOS_ABI_VERSION_V1,
        arch_id: ARCH_X86_64,
        numa_node_count: 1,
        logical_cpu_count: 16,
        l1d_line_bytes: 64,
        l2_line_bytes: 64,
        l3_line_bytes: 64,
        iommu_mode: IOMMU_MODE_AMD_VI,
        mem_enc_mode: MEM_ENC_AMD_SEV_SNP,
        clock_flags: CLOCK_FLAG_INVARIANT_TSC,
        isa_feature_mask: ISA_X86_SSE42,
        tsc_or_cntvct_hz: 3_600_000_000,
        phys_ram_bytes: 32 * 1024 * 1024 * 1024,
        cxl_pool_bytes: 0,
        vendor_sig: *b"AuthenticAMD\0\0\0\0",
        reserved: [0u8; 48],
        topo_crc32c: 0,
        reserved_tail: 0,
    };
    topo.seal();
    assert!(topo.validate());

    let mut fw = FirmwareAttestDescV1 {
        magic: FW_ATTEST_MAGIC,
        abi_version: RUSTOS_ABI_VERSION_V1,
        firmware_kind: FW_KIND_UEFI_2_10,
        boot_security_flags: BOOT_SEC_SECURE_BOOT,
        acpi_or_dtb_len: 8192,
        acpi_rsdp_or_dtb_phys: 0x000E_0000,
        smbios_board_hash: 0x55AA_1234,
        tpm2_pcr_root: [0x3C; 32],
        reserved: [0u8; 56],
        attest_crc32c: 0,
        reserved_tail: 0,
    };
    fw.seal();
    assert!(fw.validate());

    let mut dma = DmaSgEntryV1 {
        iova_addr: 0x0010_0000,
        cap_id: 7,
        byte_len: 8192,
        iommu_domain_id: 2,
        pcie_bdf: 0x0100,
        page_shift: 12,
        dma_dir_flags: DMA_DIR_TO_DEVICE | DMA_DIR_FROM_DEVICE,
        entry_crc32c: 0,
    };
    dma.seal();
    assert!(dma.validate());

    let fdp = NvmeFdpZoneDescV1::from_zone_hint(
        ZnsObjectZoneHintV1 {
            owner_principal_hash: 77,
            ttl_epoch_secs: 3600,
            gen_epoch: 1,
            placement_handle: 2,
            replica_tier: REPLICA_TIER_R2_DUAL,
            mutability: MUTABILITY_APPEND_ONLY_LOG,
            schema_id: 4,
        },
        0,
        4096,
        65_536,
    );
    assert!(fdp.validate());

    // #55 Zero-alloc PDP equivalence vs allocating PDP across full state grid
    struct AllowAll;
    impl KernelPolicyPort for AllowAll {
        fn policy_fingerprint(&self) -> String {
            "p".to_owned()
        }
        fn require_mutation_safelist(&self) -> Result<(), KernelPolicyDenial> {
            Ok(())
        }
        fn check_target_allowed(&self, _: &str, _: bool) -> Result<(), KernelPolicyDenial> {
            Ok(())
        }
    }
    let clock = StaticClock(1_796_800_000);
    let uri = "kern.vfs://work/item".to_owned();
    let budget = BlastRadiusBudget::zero_pty_bounded(2, 4096, 1);
    for req_tier in [
        ExposureTier::T0ReadOnly,
        ExposureTier::T1Reversible,
        ExposureTier::T2Elevated,
    ] {
        for max_tier in [ExposureTier::T0ReadOnly, ExposureTier::T2Elevated] {
            for approve in [false, true] {
                for subs in [0u32, 1u32] {
                    let al = MemoryGovernanceLedger::new();
                    let nl = FixedRingNumericLedger::<8>::new();
                    let rf = ApprovalFlags {
                        dry_run: false,
                        approve,
                    };
                    let ra = KernelGovernancePdp::authorize(
                        &AllowAll,
                        &al,
                        &clock,
                        &KernelRequest {
                            decision_id: "d",
                            op_id: "o",
                            trace_id: "t",
                            action_name: "a",
                            required_tier: req_tier,
                            session_max_tier: max_tier,
                            req_flags: rf,
                            session_flags: rf,
                            target_uris: std::slice::from_ref(&uri),
                            destructive: false,
                            requires_safelist: true,
                        },
                        &OcapRequestMeta {
                            principal: PrincipalContext {
                                principal_id: "agent".to_owned(),
                                kind: PrincipalKind::AiAgentMcp,
                                session_id: None,
                                delegation_depth: 0,
                                delegated_from: None,
                            },
                            budget,
                            args_sha256: None,
                            precondition_etag: None,
                            actual_etag: None,
                            estimated_bytes: 64,
                            estimated_deletes: 0,
                            requested_subprocesses: subs,
                            enforce_zero_pty: true,
                            allow_empty_targets: false,
                            cap_binding: None,
                            permit_ttl_secs: Some(30),
                        },
                    );
                    let rn = KernelGovernancePdp::authorize_numeric(
                        &AllowAll,
                        &nl,
                        &clock,
                        &NumericKernelRequest {
                            seq: 1,
                            domain_id: 1,
                            op_code: 0x0301,
                            required_tier: req_tier,
                            session_max_tier: max_tier,
                            req_flags: rf,
                            session_flags: rf,
                            target_uri: Some(&uri),
                            target_uri_hash: 1,
                            target_count: 1,
                            destructive: false,
                            requires_safelist: true,
                        },
                        &NumericOcapMeta {
                            principal_id_hash: 1,
                            principal_kind: PrincipalKind::AiAgentMcp,
                            budget,
                            args_sha256: [0u8; 32],
                            precondition_etag_hash: 0,
                            actual_etag_hash: 0,
                            estimated_bytes: 64,
                            estimated_deletes: 0,
                            requested_subprocesses: subs,
                            enforce_zero_pty: true,
                            allow_empty_targets: false,
                            cap_binding: None,
                            permit_ttl_secs: Some(30),
                            policy_epoch: 1,
                        },
                    );
                    assert_eq!(ra.is_ok(), rn.is_ok());
                    if let (Err(ea), Err(en)) = (ra, rn) {
                        assert_eq!(ea.error_code(), en);
                    }
                }
            }
        }
    }

    // #56 FlatMerkleTree root & inclusion proof equivalence for N=1..33
    for n in [1usize, 2, 3, 4, 5, 7, 8, 9, 17, 33] {
        let payloads: Vec<Vec<u8>> = (0..n).map(|i| format!("leaf-{i}").into_bytes()).collect();
        let leaves: Vec<[u8; 32]> = payloads.iter().map(|p| hash_leaf(p)).collect();
        let mut acc = IncrementalMerkleAcc::new();
        for &l in &leaves {
            acc.push_leaf_hash(l);
        }
        let flat = FlatMerkleTree::from_leaves(&leaves);
        assert_eq!(flat.root(), acc.root(), "n={n}");
        for (idx, p) in payloads.iter().enumerate() {
            let proof = flat.generate_inclusion_proof(idx);
            assert!(proof.is_some());
            if let Some(pr) = proof {
                assert!(verify_inclusion_proof(p, &pr), "n={n} idx={idx}");
            }
        }
    }

    // #57 CRC32C Slicing-by-8 & Win32 SSE4.2 equivalence across lengths 0..=4096
    let mut big = vec![0u8; 4096];
    for (i, b) in big.iter_mut().enumerate() {
        *b = ((i.wrapping_mul(131)) ^ (i >> 3)) as u8;
    }
    for len in [0usize, 1, 3, 7, 8, 15, 16, 31, 63, 64, 127, 513, 4096] {
        let sl = &big[..len];
        let sref = crc32c_scalar_ref(0x1234_5678, sl);
        let s8 = crc32c_slicing8(0x1234_5678, sl);
        assert_eq!(s8, sref, "len={len}");
        assert_eq!(crc32c_abi(sl), crc32c_abi_bitwise_ref(sl), "abi len={len}");
        #[cfg(windows)]
        {
            assert_eq!(
                maint_win32::simd_crc32c::crc32c_update_hw(0x1234_5678, sl),
                sref,
                "hw len={len}"
            );
        }
    }

    // PortableFixtureMode tri-mode & FakeTypedSubmissionRingPort
    for mode in PortableFixtureMode::ALL {
        let root = mode.synthetic_root("tenant-a", "logs/today");
        assert!(root.contains("tenant-a"));
        assert!(root.contains(mode.separator()));
    }
    let fake_ring = FakeTypedSubmissionRingPort::new(8);
    let sqes = [
        TypedIoSqe {
            op_code: 0x0101,
            flags: 0,
            byte_len: 512,
            target_cap_id: 1,
            object_uri_hash: 0xAA,
            byte_offset: 0,
            user_data: 10,
            domain_id: 1,
            reserved: 0,
        },
        TypedIoSqe {
            op_code: 0x0301,
            flags: 0,
            byte_len: 512,
            target_cap_id: 0,
            object_uri_hash: 0xBB,
            byte_offset: 0,
            user_data: 20,
            domain_id: 1,
            reserved: 0,
        },
    ];
    let mut cqes: Vec<TypedIoCqe> = Vec::new();
    let res = fake_ring.submit_batch(&sqes, &mut cqes);
    assert!(matches!(res, PortOutcome::Ok(2)));
    assert_eq!(cqes.len(), 2);
    assert_eq!(cqes[0].status_code, 0);
    assert_eq!(cqes[1].status_code, 403);
    assert_eq!(fake_ring.recorded_sqes().len(), 2);
}

#[test]
fn dst_mcb1_parse_cache_tlv_bitflip_and_truncation_200_seeds() {
    use maint_sessions::catalog::{CodexTokenCacheEntry, DbCacheEntry, DistillCacheEntry};

    #[cfg(miri)]
    const MAX_SEEDS: u64 = 8;
    #[cfg(not(miri))]
    const MAX_SEEDS: u64 = 200;

    let samples = [
        DbCacheEntry::Distill(Box::new(DistillCacheEntry {
            ver: 3,
            eff_ts: 1_796_800_000.5,
            signal_score: 91,
            kind_hint: "architecture".to_owned(),
            workspace: "workspace/alpha".to_owned(),
            is_sub: Some(false),
            parent_id: None,
            subagent_meta: None,
            steps: Some(14),
            title: Some("Extreme perf audit".to_owned()),
        })),
        DbCacheEntry::CodexTokens(CodexTokenCacheEntry {
            size: 8192,
            mtime_sec: 1_796_800_123.0,
            in_tok: 4096,
            out: 1024,
            cache: 2048,
            reqs: 5,
        }),
    ];

    let mut enc = Vec::new();
    for sample in &samples {
        sample.encode_bin_v1(&mut enc);
        assert_eq!(DbCacheEntry::decode_bin_v1(&enc).as_ref(), Some(sample));
        for seed in 0..MAX_SEEDS {
            let mut rng = SplitMix64::new(0xD570_0058 ^ seed.wrapping_mul(0x9E37_79B9));
            let mut mutated = enc.clone();
            if rng.gen_range(2) == 0 {
                let cut = rng.gen_range(mutated.len());
                mutated.truncate(cut);
                assert!(
                    DbCacheEntry::decode_bin_v1(&mutated).is_none(),
                    "seed={seed}: truncated MCB1 MUST fail closed"
                );
            } else {
                // Corrupt header magic or tag deterministically.
                let idx = rng.gen_range(5.min(mutated.len()));
                mutated[idx] ^= 0xFF;
                assert!(
                    DbCacheEntry::decode_bin_v1(&mutated).is_none(),
                    "seed={seed}: corrupted MCB1 header/tag MUST fail closed"
                );
            }
        }
    }
}
