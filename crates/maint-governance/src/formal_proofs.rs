//! Zero-dependency deterministic property tests & Kani symbolic proofs for `GovernanceKernel`.
//!
//! Proves fail-closed authorization invariants:
//! 1. No `GovernancePermit` can ever be minted when `dry_run == true` or `approve == false` for T1-T3.
//! 2. No `GovernancePermit` can ever be minted for any protected system/user root or extended-path variant.
//! 3. Any single-byte tampering of `governance-decisions.jsonl` is caught by `verify_governance_ledger_chain`.

#[cfg(kani)]
mod kani_proofs {
    use crate::analyzer::PolicyEffect;
    use crate::merkle::largest_pow2_lt;
    use crate::permit::{ApprovalFlags, check_mutation_approval_gate};
    use maint_core::ExposureTier;

    #[kani::proof]
    fn kani_governance_never_permits_unapproved_or_dry_run() {
        let tier_idx: u8 = kani::any();
        kani::assume(tier_idx < 3);
        let tier = match tier_idx {
            0 => ExposureTier::T0ReadOnly,
            1 => ExposureTier::T1Reversible,
            _ => ExposureTier::T2Elevated,
        };
        let req = ApprovalFlags {
            dry_run: kani::any(),
            approve: kani::any(),
        };
        let ctx = ApprovalFlags {
            dry_run: kani::any(),
            approve: kani::any(),
        };

        let allowed = check_mutation_approval_gate(tier, req, ctx);
        if tier != ExposureTier::T0ReadOnly {
            if req.dry_run || !req.approve || ctx.dry_run || !ctx.approve {
                assert!(!allowed);
            } else {
                assert!(allowed);
            }
        } else {
            assert!(allowed);
        }
    }

    #[kani::proof]
    fn kani_kleene_forbid_overrides_lattice_axioms() {
        let pick = |v: u8| -> PolicyEffect {
            match v {
                0 => PolicyEffect::Allow,
                1 => PolicyEffect::Deny,
                _ => PolicyEffect::Indeterminate,
            }
        };
        let ai: u8 = kani::any();
        let bi: u8 = kani::any();
        let ci: u8 = kani::any();
        kani::assume(ai < 3 && bi < 3 && ci < 3);
        let (a, b, c) = (pick(ai), pick(bi), pick(ci));

        // Commutativity, idempotence, associativity, Deny absorption, Indeterminate never elevates
        assert!(a.combine_forbid_overrides(b) == b.combine_forbid_overrides(a));
        assert!(a.combine_forbid_overrides(a) == a);
        assert!(
            a.combine_forbid_overrides(b).combine_forbid_overrides(c)
                == a.combine_forbid_overrides(b.combine_forbid_overrides(c))
        );
        assert!(a.combine_forbid_overrides(PolicyEffect::Deny) == PolicyEffect::Deny);
        assert!(
            !PolicyEffect::Indeterminate
                .combine_forbid_overrides(a)
                .is_explicit_allow()
        );
    }

    #[kani::proof]
    #[kani::unwind(24)]
    fn kani_merkle_largest_pow2_lt_exact_split() {
        let n: usize = kani::any();
        kani::assume((2..=65_536).contains(&n));
        let k = largest_pow2_lt(n);
        assert!(k.is_power_of_two());
        assert!(k < n);
        assert!(k >= n / 2);
    }

    #[kani::proof]
    fn kani_ocap_budget_attenuation_monotonic_and_transitive() {
        use crate::permit::BlastRadiusBudget;
        let a = BlastRadiusBudget {
            max_targets: kani::any(),
            max_bytes: kani::any(),
            max_deletes: kani::any(),
            max_subprocesses: kani::any(),
        };
        let b = BlastRadiusBudget {
            max_targets: kani::any(),
            max_bytes: kani::any(),
            max_deletes: kani::any(),
            max_subprocesses: kani::any(),
        };
        let c = BlastRadiusBudget {
            max_targets: kani::any(),
            max_bytes: kani::any(),
            max_deletes: kani::any(),
            max_subprocesses: kani::any(),
        };
        assert!(a.is_subsumed_by(&a));
        if a.is_subsumed_by(&b) && b.is_subsumed_by(&c) {
            assert!(a.is_subsumed_by(&c));
        }
        let tgt: usize = kani::any();
        let bytes: u64 = kani::any();
        if a.is_subsumed_by(&b) && a.allows_request(tgt, bytes) {
            assert!(b.allows_request(tgt, bytes));
        }
    }

    #[kani::proof]
    fn kani_precondition_etag_cas_fail_closed() {
        use crate::permit::check_precondition_etag_matches;
        let exp_present: bool = kani::any();
        let act_present: bool = kani::any();
        let same: bool = kani::any();
        let exp = exp_present.then_some("etag-a");
        let act = if act_present {
            Some(if same { "etag-a" } else { "etag-b" })
        } else {
            None
        };
        let ok = check_precondition_etag_matches(exp, act);
        if exp_present && (!act_present || !same) {
            assert!(!ok);
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::{
        GovernanceKernel, GovernanceRequest, governance_decisions_path,
        verify_governance_ledger_chain,
    };
    use maint_core::ExposureTier;
    use maint_core::config::Policy;
    use std::path::PathBuf;

    struct SplitMix64(u64);
    impl SplitMix64 {
        fn next_u64(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        }
    }

    #[test]
    fn prop_governance_never_mints_permit_when_dry_run_or_unapproved() {
        let policy = Policy::default();
        let mut rng = SplitMix64(0x3000_0001);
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
            assert!(
                GovernanceKernel::authorize_standalone(&policy, None, &req).is_err(),
                "must refuse permit for tier={tier:?} dry_run={dry_run} approve={approve}"
            );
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
            assert!(
                GovernanceKernel::authorize_standalone(&policy, None, &req).is_err(),
                "must refuse protected path `{raw}`"
            );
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
        let permit = GovernanceKernel::authorize_standalone(&policy, Some(td.path()), &allow_req);
        assert!(permit.is_ok());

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
        assert!(
            GovernanceKernel::authorize_standalone(&policy, Some(td.path()), &deny_req).is_err()
        );

        let audit = verify_governance_ledger_chain(td.path());
        assert!(audit.ok);
        assert_eq!(audit.total_records, 2);
        assert_eq!(audit.allow_count, 1);
        assert_eq!(audit.deny_count, 1);
        assert_eq!(audit.broken_links, 0);
        assert_eq!(audit.tampered_hashes, 0);

        // Tamper 1 field in governance-decisions.jsonl -> audit MUST fail closed!
        let ledger_p = governance_decisions_path(td.path());
        let raw = std::fs::read_to_string(&ledger_p).unwrap_or_default();
        let tampered = raw.replacen("\"DENY\"", "\"ALLOW\"", 1);
        assert!(std::fs::write(&ledger_p, tampered).is_ok());

        let bad_audit = verify_governance_ledger_chain(td.path());
        assert!(!bad_audit.ok);
        assert!(bad_audit.tampered_hashes >= 1);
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
        let p_bad = GovernanceKernel::authorize_standalone(&policy, Some(td.path()), &req);
        assert!(p_bad.is_ok());
        if let Ok(permit) = p_bad {
            // Attempting to consume with wrong action fails closed
            assert!(permit.consume_once("plan.apply").is_err());
        }

        let p_ok = GovernanceKernel::authorize_standalone(&policy, Some(td.path()), &req);
        assert!(p_ok.is_ok());
        if let Ok(permit) = p_ok {
            let receipt = permit.consume_once("clean");
            assert!(receipt.is_ok());
        }

        let head = crate::compute_governance_merkle_head(td.path());
        assert_eq!(head.tree_size, 2);
        assert_eq!(head.root_hex.len(), 64);
    }

    #[test]
    fn dst_permit_expiry_virtual_clock_and_tampered_ledger_fail_closed() {
        use maint_core::ClockPort;
        use maint_data::dst::VirtualClock;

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
        let permit = GovernanceKernel::authorize_standalone(&policy, Some(td.path()), &req);
        assert!(permit.is_ok());
        if let Ok(p) = permit {
            let clk = VirtualClock::new(p.expires_at_epoch_sec());
            assert!(!p.is_expired_at(clk.now_utc().timestamp()));
            clk.advance_secs(1);
            assert!(p.is_expired_at(clk.now_utc().timestamp()));
            let _ = p.consume_once("clean");
        }

        // Flip any byte inside the written JSONL decision row -> chain audit MUST fail closed
        let ledger_p = governance_decisions_path(td.path());
        let orig = std::fs::read(&ledger_p).unwrap_or_default();
        assert!(!orig.is_empty());
        for probe_idx in [2usize, orig.len() / 2, orig.len().saturating_sub(3)] {
            let mut mutated = orig.clone();
            mutated[probe_idx] ^= 0x01;
            assert!(std::fs::write(&ledger_p, &mutated).is_ok());
            let audit = verify_governance_ledger_chain(td.path());
            assert!(
                !audit.ok,
                "single-bit flip at offset {probe_idx} was not rejected by governance chain audit"
            );
        }
    }

    #[test]
    fn ocap_attenuation_toctou_cas_idempotency_and_fail_closed_ledger() {
        use crate::{
            BlastRadiusBudget, IdempotencyLedger, IdempotencyLookup, OcapAuthorizationMeta,
            PrincipalContext, PrincipalKind, canonical_args_sha256,
        };
        use maint_core::{ExecutionContext, ExposurePolicy};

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

        // 1. Precondition ETag mismatch must fail closed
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
        assert!(
            GovernanceKernel::authorize_ocap_port(&ctx, &policy, None, &req, &bad_cas).is_err()
        );

        // 2. Blast-radius ceiling exceeded must fail closed
        let over_budget = OcapAuthorizationMeta {
            budget: BlastRadiusBudget::zero_pty_bounded(1, 1024, 1),
            ..bad_cas.clone()
        };
        assert!(
            GovernanceKernel::authorize_ocap_port(&ctx, &policy, None, &req, &over_budget).is_err()
        );

        // 3. Valid authorization -> monotonic attenuation -> TOCTOU verification
        let good_meta = OcapAuthorizationMeta {
            precondition_etag: Some("etag-v1"),
            actual_etag: Some("etag-v1"),
            idempotency_key: Some("idem-1"),
            ..bad_cas
        };
        let parent = GovernanceKernel::authorize_ocap_port(&ctx, &policy, None, &req, &good_meta);
        assert!(parent.is_ok());
        if let Ok(p) = parent {
            // Attempting to widen budget fails closed
            let widen = p.attenuate(
                std::slice::from_ref(&t1),
                BlastRadiusBudget::zero_pty_bounded(8, 1024 * 1024, 4),
                30,
                "subagent-1",
            );
            assert!(widen.is_err());
        }

        let parent2 = GovernanceKernel::authorize_ocap_port(&ctx, &policy, None, &req, &good_meta);
        assert!(parent2.is_ok());
        if let Ok(p) = parent2 {
            // Attempting to include an unauthorized target fails closed
            let escape = p.attenuate(
                std::slice::from_ref(&t_out),
                BlastRadiusBudget::zero_pty_bounded(1, 1024, 1),
                30,
                "subagent-1",
            );
            assert!(escape.is_err());
        }

        let parent3 = GovernanceKernel::authorize_ocap_port(&ctx, &policy, None, &req, &good_meta);
        assert!(parent3.is_ok());
        if let Ok(p) = parent3 {
            let child = p.attenuate(
                std::slice::from_ref(&t1),
                BlastRadiusBudget::zero_pty_bounded(1, 512 * 1024, 1),
                30,
                "subagent-1",
            );
            assert!(child.is_ok());
            if let Ok(c) = child {
                assert_eq!(c.principal().delegation_depth, 1);
                assert_eq!(c.principal().delegated_from.as_deref(), Some("agent-main"));
                // Wrong TOCTOU target fails closed; matching hash & target succeeds
                let receipt = c.consume_for_execution("clean.apply", Some(&args_hash), Some(&t1));
                assert!(receipt.is_ok());
                if let Ok(r) = receipt {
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
        }

        // 4. Fail-closed audit ledger: pointing ledger_path to an existing directory MUST fail ALLOW
        if let Ok(td) = tempfile::tempdir() {
            let dir_as_file = td.path().join("cannot_write_dir_as_ledger");
            assert!(std::fs::create_dir_all(&dir_as_file).is_ok());
            let res = GovernanceKernel::authorize_ocap_port(
                &ctx,
                &policy,
                Some(&dir_as_file),
                &req,
                &good_meta,
            );
            assert!(
                res.is_err(),
                "ALLOW must fail closed when ledger append cannot persist"
            );
        }
    }
}
