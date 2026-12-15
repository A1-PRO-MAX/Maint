//! External unit & security regression tests for `maint-governance-core` (zero `#[cfg(test)]` in `src/`).

extern crate alloc;

mod merkle {
    use alloc::format;
    use maint_governance_core::merkle::*;

    #[test]
    fn no_std_rfc6962_merkle_inclusion_proof_verifies_and_rejects_tampering() {
        for n in 1..=17usize {
            let payloads: Vec<String> = (0..n).map(|i| format!("kern-receipt-{i}")).collect();
            let leaves: Vec<Hash32> = payloads.iter().map(|s| hash_leaf(s.as_bytes())).collect();
            let mut inc = IncrementalMerkleAcc::new();
            for &l in &leaves {
                inc.push_leaf_hash(l);
            }
            assert_eq!(inc.root(), merkle_root_from_leaves(&leaves));
            for (idx, payload) in payloads.iter().enumerate() {
                let proof = generate_inclusion_proof(&leaves, idx);
                assert!(proof.is_some());
                if let Some(mut p) = proof {
                    assert!(verify_inclusion_proof(payload.as_bytes(), &p));
                    assert!(!verify_inclusion_proof(b"tampered", &p));
                    // BUG-6 regression: forging leaf_index MUST fail RFC 6962 bit-path verification.
                    if n > 1 {
                        p.leaf_index = (idx + 1) % n;
                        assert!(
                            !verify_inclusion_proof(payload.as_bytes(), &p),
                            "forged leaf_index {} -> {} in tree_size={n} must be rejected",
                            idx,
                            p.leaf_index
                        );
                    }
                }
            }
        }
    }
}

mod pdp_and_profile {
    use maint_governance_core::*;

    struct MockCapChecker {
        live: bool,
    }

    impl CapRevocationCheckPort for MockCapChecker {
        fn verify_cap_live(&self, _cap_id: u64, _generation: u32, _min_rights: u32) -> bool {
            self.live
        }
    }

    #[test]
    fn pdp_enforces_4d_budget_zero_pty_empty_scope_clock_skew_and_cap_revocation() {
        let profile = GovernanceKernelProfileV1::from_preset(GovernancePresetId::ZeroPtyStrict);
        let compiled_res = GovernancePolicyCompiler::compile(&profile, 1);
        assert!(compiled_res.is_ok(), "preset must compile");
        let Ok(compiled) = compiled_res else {
            return;
        };
        let ledger = MemoryGovernanceLedger::with_capacity(4);
        let clock = StaticClock(1_000);
        let target_uris = vec!["vfs://workspace/tmp.log".to_owned()];

        // 1. BUG-5: Zero-PTY denies AiAgentMcp subprocess request deterministically.
        let req = KernelRequest {
            decision_id: "d-1",
            op_id: "op-1",
            trace_id: "tr-1",
            action_name: "vfs.clean",
            required_tier: ExposureTier::T1Reversible,
            session_max_tier: ExposureTier::T1Reversible,
            req_flags: ApprovalFlags {
                dry_run: false,
                approve: true,
            },
            session_flags: ApprovalFlags {
                dry_run: false,
                approve: true,
            },
            target_uris: &target_uris,
            destructive: true,
            requires_safelist: true,
        };
        let mut meta = OcapRequestMeta {
            principal: PrincipalContext {
                principal_id: "agent-a".to_owned(),
                kind: PrincipalKind::AiAgentMcp,
                ..Default::default()
            },
            budget: BlastRadiusBudget::zero_pty_bounded(8, 1024, 2),
            requested_subprocesses: 1,
            enforce_zero_pty: true,
            ..Default::default()
        };
        let err_res = KernelGovernancePdp::authorize(&compiled, &ledger, &clock, &req, &meta);
        assert_eq!(
            err_res.err().map(|e| e.error_code()),
            Some(GovernanceErrorCode::ZeroPtySubprocessDenied)
        );

        // 2. BUG-5: max_deletes enforced in PDP.
        meta.requested_subprocesses = 0;
        meta.estimated_deletes = 3;
        let err_res = KernelGovernancePdp::authorize(&compiled, &ledger, &clock, &req, &meta);
        assert_eq!(
            err_res.err().map(|e| e.error_code()),
            Some(GovernanceErrorCode::BudgetExceeded)
        );

        // 3. BUG-5: destructive op with empty target_uris denied fail-closed.
        meta.estimated_deletes = 1;
        let empty_req = KernelRequest {
            target_uris: &[],
            ..req.clone()
        };
        let err_res = KernelGovernancePdp::authorize(&compiled, &ledger, &clock, &empty_req, &meta);
        assert_eq!(
            err_res.err().map(|e| e.error_code()),
            Some(GovernanceErrorCode::EmptyTargetScope)
        );

        // 4. CapBinding revocation blocks consumption & backwards clock skew blocks consumption.
        meta.cap_binding = Some(CapBinding {
            cap_id: 7,
            generation: 1,
            revocation_epoch: 1,
            rights_mask: 1,
        });
        let permit_res = KernelGovernancePdp::authorize(&compiled, &ledger, &clock, &req, &meta);
        assert!(permit_res.is_ok(), "valid request must succeed");
        let Ok(permit) = permit_res else {
            return;
        };
        let revoked_checker = MockCapChecker { live: false };
        let revoke_res = permit.consume_for_execution_checked(
            "vfs.clean",
            None,
            Some("vfs://workspace/tmp.log"),
            &clock,
            Some(&revoked_checker),
        );
        assert_eq!(
            revoke_res.err().map(|e| e.error_code()),
            Some(GovernanceErrorCode::PermitCapRevoked)
        );

        // Backwards clock skew rejection.
        let permit2_res = KernelGovernancePdp::authorize(&compiled, &ledger, &clock, &req, &meta);
        assert!(permit2_res.is_ok(), "valid request 2 must succeed");
        let Ok(permit2) = permit2_res else {
            return;
        };
        let skewed_clock = StaticClock(999);
        assert!(permit2.is_expired_at(999));
        let live_checker = MockCapChecker { live: true };
        assert!(
            permit2
                .consume_for_execution_checked(
                    "vfs.clean",
                    None,
                    Some("vfs://workspace/tmp.log"),
                    &skewed_clock,
                    Some(&live_checker),
                )
                .is_err()
        );
        assert!(ledger.verify_chain());
        assert_eq!(ledger.total_appended(), 5);
        assert_eq!(ledger.snapshot().len(), 4);
    }

    #[test]
    fn receipt_hash_is_injective_against_pipe_delimiter_injection() {
        let r1 = KernelDecisionReceipt {
            schema: 1,
            decision_id: "d".to_owned(),
            epoch_secs: 10,
            op_id: "op".to_owned(),
            trace_id: "tr".to_owned(),
            principal_id: "p".to_owned(),
            action: "a|T1".to_owned(),
            tier: "ALLOW".to_owned(),
            outcome: "ok".to_owned(),
            reason: "r".to_owned(),
            policy_sha256: "f".to_owned(),
            target_count: 1,
            prev_hash: GENESIS_HASH.to_owned(),
            receipt_hash: String::new(),
        };
        let mut r2 = r1.clone();
        r2.action = "a".to_owned();
        r2.tier = "T1|ALLOW".to_owned();
        assert_ne!(
            compute_kernel_receipt_hash(&r1),
            compute_kernel_receipt_hash(&r2)
        );
    }

    #[test]
    fn compiler_rejects_empty_protected_and_t2_without_elicitation() {
        let mut bad = GovernanceKernelProfileV1::from_preset(GovernancePresetId::ZeroPtyStrict);
        bad.protected_uri_prefixes.clear();
        let errs_res = GovernancePolicyCompiler::compile(&bad, 2);
        assert!(errs_res.is_err(), "must reject empty safelist");
        let Err(errs) = errs_res else {
            return;
        };
        assert!(
            errs.iter()
                .any(|e| e.error_code == GovernanceErrorCode::SafelistMissing)
        );

        let mut bad2 = GovernanceKernelProfileV1::from_preset(GovernancePresetId::AgentSandbox);
        bad2.principal_ceilings[0].max_tier = ExposureTier::T2Elevated;
        bad2.principal_ceilings[0].require_elicitation_for_t2 = false;
        let errs2_res = GovernancePolicyCompiler::compile(&bad2, 2);
        assert!(errs2_res.is_err(), "must reject T2 without elicitation");
        let Err(errs2) = errs2_res else {
            return;
        };
        assert!(
            errs2
                .iter()
                .any(|e| e.error_code == GovernanceErrorCode::ElicitationRequired)
        );
    }
}
