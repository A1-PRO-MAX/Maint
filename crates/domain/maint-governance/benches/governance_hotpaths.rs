#[allow(dead_code)]
#[path = "../../../../benches/support/bench_harness.rs"]
mod common;

use common::BenchRunner;
use maint_governance::merkle::{
    generate_inclusion_proof, hash_leaf, merkle_root_from_leaves, verify_inclusion_proof,
};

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
        let root = merkle_root_from_leaves(&leaves);
        let mut verified = usize::from(root[0] != 0 || root[1] != 0);
        for &idx in &[0usize, 17, 255, 511, 768, 1023] {
            if let Some(proof) = generate_inclusion_proof(&leaves, idx)
                && verify_inclusion_proof(payloads[idx].as_bytes(), &proof)
            {
                verified += 1;
            }
        }
        verified
    });
}
