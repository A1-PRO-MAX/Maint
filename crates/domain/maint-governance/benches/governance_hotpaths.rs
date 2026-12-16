#[allow(dead_code)]
#[path = "../../../../benches/support/bench_harness.rs"]
mod common;

use common::BenchRunner;
use maint_governance::merkle::{FlatMerkleTree, hash_leaf, verify_inclusion_proof};
use maint_governance_core::{
    ApprovalFlags, BlastRadiusBudget, ExposureTier, FixedRingNumericLedger, KernelGovernancePdp,
    KernelPolicyDenial, KernelPolicyPort, NumericKernelRequest, NumericOcapMeta, PrincipalKind,
    StaticClock,
};

struct BenchAllowPolicy;

impl KernelPolicyPort for BenchAllowPolicy {
    fn policy_fingerprint(&self) -> String {
        String::new()
    }
    fn require_mutation_safelist(&self) -> Result<(), KernelPolicyDenial> {
        Ok(())
    }
    fn check_target_allowed(
        &self,
        _uri: &str,
        _destructive: bool,
    ) -> Result<(), KernelPolicyDenial> {
        Ok(())
    }
}

fn main() {
    let mut runner = BenchRunner::new("maint-governance");

    let payloads: Vec<String> = (0..1024usize)
        .map(|i| format!("gov-decision-receipt-v1|seq={i:04}|op=clean.apply|tier=T1"))
        .collect();
    runner.run("merkle_log_1024_append_and_proof", 3, 20, || {
        let mut leaves = Vec::with_capacity(payloads.len());
        for p in &payloads {
            leaves.push(hash_leaf(p.as_bytes()));
        }
        let tree = FlatMerkleTree::from_leaves(&leaves);
        let root = tree.root();
        let mut verified = usize::from(root[0] != 0 || root[1] != 0);
        for &idx in &[0usize, 17, 255, 511, 768, 1023] {
            if let Some(proof) = tree.generate_inclusion_proof(idx)
                && verify_inclusion_proof(payloads[idx].as_bytes(), &proof)
            {
                verified += 1;
            }
        }
        verified
    });

    let prehashed_leaves: Vec<[u8; 32]> =
        payloads.iter().map(|p| hash_leaf(p.as_bytes())).collect();
    runner.run("flat_merkle_1024_batch_6_proofs", 3, 25, || {
        let tree = FlatMerkleTree::from_leaves(&prehashed_leaves);
        let mut ok = 0usize;
        for &idx in &[0usize, 17, 255, 511, 768, 1023] {
            if let Some(proof) = tree.generate_inclusion_proof(idx)
                && verify_inclusion_proof(payloads[idx].as_bytes(), &proof)
            {
                ok += 1;
            }
        }
        ok
    });

    let policy = BenchAllowPolicy;
    let clock = StaticClock(1_796_800_000);
    let mut ledger = FixedRingNumericLedger::<64>::new();
    let budget = BlastRadiusBudget::zero_pty_bounded(4, 65_536, 2);
    let args_sha = [0x42u8; 32];
    let target_uri = "kern.vfs://workspace/target";
    runner.run_batched("numeric_pdp_zero_alloc_1k", 5, 30, 2, || {
        let mut granted = 0usize;
        for seq in 0..1000u64 {
            let req = NumericKernelRequest {
                seq,
                domain_id: 1,
                op_code: 0x0301,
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
                target_uri: Some(target_uri),
                target_uri_hash: 0xDEAD_BEEF,
                target_count: 1,
                destructive: false,
                requires_safelist: true,
            };
            let meta = NumericOcapMeta {
                principal_id_hash: 0x1234,
                principal_kind: PrincipalKind::AiAgentMcp,
                budget,
                args_sha256: args_sha,
                precondition_etag_hash: 0,
                actual_etag_hash: 0,
                estimated_bytes: 512,
                estimated_deletes: 0,
                requested_subprocesses: 0,
                enforce_zero_pty: true,
                allow_empty_targets: false,
                cap_binding: None,
                permit_ttl_secs: Some(30),
                policy_epoch: 1,
                manifest_id: 1,
            };
            if let Ok(permit) =
                KernelGovernancePdp::authorize_numeric(&policy, &mut ledger, &clock, &req, &meta)
                && permit
                    .consume_checked(0x0301, &args_sha, 0xDEAD_BEEF, 1, 1, 1, &clock, None)
                    .is_ok()
            {
                granted += 1;
            }
        }
        granted
    });
}
