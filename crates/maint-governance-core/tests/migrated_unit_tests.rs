//! Migrated external unit/contract tests for `maint-governance-core` (zero `#[cfg(test)]` in `src/`).

extern crate alloc;

mod merkle {
    use alloc::format;
    use maint_governance_core::merkle::*;

    #[test]
    fn no_std_rfc6962_merkle_inclusion_proof_verifies_and_rejects_tampering() {
        for n in 1..=17usize {
            let payloads: Vec<String> = (0..n).map(|i| format!("kern-receipt-{i}")).collect();
            let leaves: Vec<Hash32> = payloads.iter().map(|s| hash_leaf(s.as_bytes())).collect();
            for (idx, payload) in payloads.iter().enumerate() {
                let proof = generate_inclusion_proof(&leaves, idx);
                assert!(proof.is_some());
                if let Some(p) = proof {
                    assert!(verify_inclusion_proof(payload.as_bytes(), &p));
                    assert!(!verify_inclusion_proof(b"tampered", &p));
                }
            }
        }
    }
}
