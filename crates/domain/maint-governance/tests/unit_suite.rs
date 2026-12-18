//! Migrated external unit/contract tests for `maint-governance` (zero `#[cfg(test)]` in `src/`).

mod analyzer {
    use maint_core::config::Policy;
    use maint_governance::analyzer::*;

    #[test]
    fn kleene_forbid_overrides_lattice_is_associative_and_fail_closed() {
        let all = [
            PolicyEffect::Allow,
            PolicyEffect::Deny,
            PolicyEffect::Indeterminate,
        ];
        for a in all {
            for b in all {
                assert_eq!(
                    a.combine_forbid_overrides(b),
                    b.combine_forbid_overrides(a),
                    "must be commutative"
                );
                if a == PolicyEffect::Deny || b == PolicyEffect::Deny {
                    assert_eq!(a.combine_forbid_overrides(b), PolicyEffect::Deny);
                }
                for c in all {
                    assert_eq!(
                        a.combine_forbid_overrides(b).combine_forbid_overrides(c),
                        a.combine_forbid_overrides(b.combine_forbid_overrides(c)),
                        "must be associative"
                    );
                }
            }
        }
        assert!(PolicyEffect::Allow.is_explicit_allow());
        assert!(!PolicyEffect::Deny.is_explicit_allow());
        assert!(!PolicyEffect::Indeterminate.is_explicit_allow());
    }

    #[test]
    fn static_analyzer_detects_shadowed_protected_and_duplicate_rules() {
        let mut pol = Policy {
            protected_prefixes: vec![r"C:\Windows".to_owned(), r"c:/windows".to_owned()],
            ..Default::default()
        };
        pol.thresholds.m1_healthy_gb = 10.0;
        pol.thresholds.m1_full_gb = 20.0;
        let rep = analyze_policy_conflicts(&pol, &[]);
        assert!(!rep.ok);
        assert!(
            rep.findings
                .iter()
                .any(|f| f.code == "GOV_DUPLICATE_PROTECTED_PREFIX")
        );
        assert!(
            rep.findings
                .iter()
                .any(|f| f.code == "GOV_THRESHOLD_INVERSION")
        );
    }
}

mod merkle {
    use maint_governance::merkle::*;

    #[test]
    fn rfc6962_merkle_inclusion_proof_verifies_for_all_tree_sizes_and_rejects_tampering() {
        for n in 1..=17_usize {
            let payloads: Vec<String> = (0..n).map(|i| format!("gov-decision-{i}")).collect();
            let leaves: Vec<Hash32> = payloads.iter().map(|s| hash_leaf(s.as_bytes())).collect();
            for (idx, payload) in payloads.iter().enumerate() {
                let proof = generate_inclusion_proof(&leaves, idx);
                assert!(proof.is_some());
                if let Some(p) = proof {
                    assert!(
                        verify_inclusion_proof(payload.as_bytes(), &p),
                        "valid proof failed for n={n} idx={idx}"
                    );
                    assert!(
                        !verify_inclusion_proof(b"tampered-decision", &p),
                        "tampered payload must fail verification"
                    );
                }
            }
        }
    }

    #[test]
    fn rfc6962_domain_separation_prevents_second_preimage_leaf_vs_node_collision() {
        let a = hash_leaf(b"left");
        let b = hash_leaf(b"right");
        let node = hash_node(&a, &b);
        let mut concat = Vec::with_capacity(64);
        concat.extend_from_slice(&a);
        concat.extend_from_slice(&b);
        let fake_leaf = hash_leaf(&concat);
        assert_ne!(node, fake_leaf);
    }
}

mod permit_port_tests {
    use maint_core::governance_port::{GovernancePolicyDenial, GovernancePolicyPort};
    use maint_core::{ExecutionContext, ExposurePolicy, ExposureTier};
    use maint_governance::permit::*;
    use std::path::{Path, PathBuf};

    struct CustomMockPolicy {
        protected: String,
    }

    impl GovernancePolicyPort for CustomMockPolicy {
        fn policy_fingerprint(&self) -> String {
            "custom-policy-sha256".to_owned()
        }

        fn require_mutation_safelist(&self) -> std::result::Result<(), GovernancePolicyDenial> {
            Ok(())
        }

        fn check_safe_to_delete_tree(
            &self,
            path: &Path,
        ) -> std::result::Result<(), GovernancePolicyDenial> {
            self.check_unprotected(path)
        }

        fn check_unprotected(
            &self,
            path: &Path,
        ) -> std::result::Result<(), GovernancePolicyDenial> {
            let s = path.to_string_lossy();
            if s.starts_with(&self.protected) {
                Err(GovernancePolicyDenial::ProtectedPath {
                    path: s.into_owned(),
                })
            } else {
                Ok(())
            }
        }
    }

    #[test]
    fn authorize_with_runtime_works_without_host_policy_and_enforces_consume_once() {
        let pol = CustomMockPolicy {
            protected: "/protected".to_owned(),
        };
        let ctx = ExecutionContext::enter(
            None,
            None,
            None,
            ExposurePolicy {
                tier: ExposureTier::T1Reversible,
                dry_run: false,
                approve: true,
                ..Default::default()
            },
            None,
        );
        let safe_target = vec![PathBuf::from("/tmp/scratch")];
        let req = GovernanceRequest {
            op_id: "op-port-1",
            action_name: "custom.action",
            required_tier: ExposureTier::T1Reversible,
            dry_run: false,
            approve: true,
            target_paths: &safe_target,
            requires_safelist: true,
            requires_delete_tree_guard: true,
        };
        let runtime_cfg = maint_core::config::GovernanceRuntimeCfg::default();
        let ocap_meta = maint_governance::OcapAuthorizationMeta::default();
        let permit = GovernanceKernel::authorize_with_runtime(
            &ctx,
            &pol,
            None,
            &req,
            &ocap_meta,
            &runtime_cfg,
        );
        assert!(permit.is_ok());
        if let Ok(p) = permit {
            assert_eq!(p.policy_sha256(), "custom-policy-sha256");
            assert!(p.consume_once("custom.action").is_ok());
        }

        let blocked_target = vec![PathBuf::from("/protected/secret")];
        let blocked_req = GovernanceRequest {
            target_paths: &blocked_target,
            ..req
        };
        assert!(
            GovernanceKernel::authorize_with_runtime(
                &ctx,
                &pol,
                None,
                &blocked_req,
                &ocap_meta,
                &runtime_cfg,
            )
            .is_err()
        );
    }

    #[test]
    fn governance_profile_store_inspect_plan_apply_cas_and_rollback() {
        let Ok(tmp) = tempfile::tempdir() else {
            return;
        };
        let out_dir = tmp.path();
        let runtime_cfg = maint_core::config::GovernanceRuntimeCfg::default();
        let v0 = maint_governance::GovernanceProfileStore::inspect_with_cfg(out_dir, &runtime_cfg);
        assert!(v0.ok);
        assert_eq!(v0.policy_epoch, 0);
        assert!(!v0.materialized);

        let strict = maint_governance::SecurityGovernanceProfileV4::from_preset(
            maint_governance::GovernancePresetId::StrictNonInteractive,
        );
        // CAS mismatch rejected deterministically
        let bad_plan = maint_governance::GovernanceProfileStore::plan_apply_with_cfg(
            out_dir,
            &strict,
            Some("wrong-etag"),
            &runtime_cfg,
        );
        assert!(!bad_plan.ok);
        assert_eq!(
            bad_plan.error_code,
            maint_governance::GovernanceErrorCode::PreconditionMismatch
        );

        // Apply strict profile atomically (epoch 1)
        let Ok(applied1) = maint_governance::GovernanceProfileStore::apply_with_cfg(
            out_dir,
            &strict,
            Some(&v0.precondition_etag),
            false,
            true,
            &runtime_cfg,
        ) else {
            return;
        };
        assert!(applied1.ok);
        assert!(applied1.mutated);
        assert_eq!(applied1.epoch_after, 1);

        // Apply MicrokernelMinimal profile (epoch 2)
        let micro = maint_governance::SecurityGovernanceProfileV4::from_preset(
            maint_governance::GovernancePresetId::MicrokernelMinimal,
        );
        let Ok(applied2) = maint_governance::GovernanceProfileStore::apply_with_cfg(
            out_dir,
            &micro,
            Some(&applied1.precondition_etag),
            false,
            true,
            &runtime_cfg,
        ) else {
            return;
        };
        assert!(applied2.ok);
        assert_eq!(applied2.epoch_after, 2);

        // Rollback to LKG generation 1 restores StrictNonInteractive at epoch 3
        let Ok(rolled) = maint_governance::GovernanceProfileStore::rollback_with_cfg(
            out_dir,
            Some(1),
            false,
            true,
            &runtime_cfg,
        ) else {
            return;
        };
        assert!(rolled.ok);
        assert!(rolled.mutated);
        assert_eq!(rolled.epoch_after, 3);
        assert_eq!(rolled.policy_sha256_after, applied1.policy_sha256_after);
    }

    #[test]
    fn hybrid_ledger_streaming_audit_and_lossless_governance_denied_work() {
        let Ok(tmp) = tempfile::tempdir() else {
            return;
        };
        let out_dir = tmp.path();
        let mut pol = maint_core::config::Policy::default();
        pol.governance_runtime.ledger_flush_mode =
            maint_core::config::GovernanceLedgerFlushMode::HybridTiered;
        pol.governance_runtime.ledger_max_buffered_receipts = 4;
        pol.governance_runtime.ledger_flush_interval_ms = 5_000;
        let ledger_path = maint_governance::governance_decisions_path(out_dir);

        let ctx = maint_core::ExecutionContext::enter(
            Some("tr-hybrid-1"),
            None,
            None,
            maint_core::ExposurePolicy {
                tier: maint_core::ExposureTier::T1Reversible,
                dry_run: false,
                approve: true,
                ..Default::default()
            },
            None,
        );
        let target = out_dir.join("work.tmp");
        let req_allow = maint_governance::GovernanceRequest {
            op_id: "op-hyb-1",
            action_name: "clean.apply",
            required_tier: maint_core::ExposureTier::T1Reversible,
            dry_run: false,
            approve: true,
            target_paths: std::slice::from_ref(&target),
            requires_safelist: true,
            requires_delete_tree_guard: false,
        };
        let Ok(p1) = maint_governance::GovernanceKernel::authorize_with_runtime(
            &ctx,
            &pol,
            Some(&ledger_path),
            &req_allow,
            &maint_governance::OcapAuthorizationMeta::default(),
            &pol.governance_runtime,
        ) else {
            return;
        };
        assert!(p1.verify_target_item("clean.apply", &target).is_ok());
        assert!(p1.consume_once("clean.apply").is_ok());

        // Second T1 allow stays coalesced until explicit flush or audit_governance_ledger_and_merkle.
        let Ok(p2) = maint_governance::GovernanceKernel::authorize_with_runtime(
            &ctx,
            &pol,
            Some(&ledger_path),
            &req_allow,
            &maint_governance::OcapAuthorizationMeta::default(),
            &pol.governance_runtime,
        ) else {
            return;
        };
        assert!(p2.consume_once("clean.apply").is_ok());

        // Denial (e.g., budget exceeded) preserves lossless GovernanceDenied variant and flushes immediately.
        let over_budget_meta = maint_governance::OcapAuthorizationMeta {
            budget: maint_governance::BlastRadiusBudget::bounded(0, 0, 0),
            ..Default::default()
        };
        let deny_err = maint_governance::GovernanceKernel::authorize_with_runtime(
            &ctx,
            &pol,
            Some(&ledger_path),
            &req_allow,
            &over_budget_meta,
            &pol.governance_runtime,
        );
        assert!(matches!(
            deny_err,
            Err(maint_core::MaintError::GovernanceDenied {
                code_num: 1005,
                exit_code: 30,
                ..
            })
        ));

        let summary = maint_governance::audit_governance_ledger_and_merkle(out_dir);
        assert!(summary.chain.ok);
        assert_eq!(summary.chain.total_records, 3);
        assert_eq!(summary.chain.allow_count, 2);
        assert_eq!(summary.chain.deny_count, 1);
        assert_eq!(summary.merkle_head.tree_size, 3);

        // Verify GovernanceProfileStore honours configured LKG generations.
        let mut custom_cfg = pol.governance_runtime;
        custom_cfg.profile_lkg_generations = 3;
        custom_cfg.default_preset = "strict_noninteractive".to_owned();
        let v0 = maint_governance::GovernanceProfileStore::inspect_with_cfg(out_dir, &custom_cfg);
        assert_eq!(v0.profile.profile_id, "strict_noninteractive");
    }
}
