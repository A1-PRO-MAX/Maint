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
    fn authorize_port_works_without_host_policy_and_enforces_consume_once() {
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
        let permit = GovernanceKernel::authorize_port(&ctx, &pol, None, &req);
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
        assert!(GovernanceKernel::authorize_port(&ctx, &pol, None, &blocked_req).is_err());
    }
}
