//! RFC 6962 domain-separated SHA-256 Merkle Transparency Log for tamper-evident audit checkpoints.
//!
//! Uses RFC 6962 domain separation:
//! - Leaf hash: `SHA256(0x00 || leaf_bytes)`
//! - Internal node hash: `SHA256(0x01 || left_hash || right_hash)`
//!
//! Enables O(log N) cryptographic inclusion proofs and persistent `MerkleTreeHead` checkpoints
//! even when rolling JSONL logs compact older rows.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// 32-byte SHA-256 Merkle digest.
pub type Hash32 = [u8; 32];

/// Compute RFC 6962 leaf digest `SHA256(0x00 || leaf)`.
#[must_use]
pub fn hash_leaf(leaf: &[u8]) -> Hash32 {
    let mut h = Sha256::new();
    h.update([0x00]);
    h.update(leaf);
    let mut out = [0u8; 32];
    out.copy_from_slice(&h.finalize());
    out
}

/// Compute RFC 6962 internal node digest `SHA256(0x01 || left || right)`.
#[must_use]
pub fn hash_node(left: &Hash32, right: &Hash32) -> Hash32 {
    let mut h = Sha256::new();
    h.update([0x01]);
    h.update(left);
    h.update(right);
    let mut out = [0u8; 32];
    out.copy_from_slice(&h.finalize());
    out
}

/// Encode a 32-byte digest into lowercase 64-char hex.
#[must_use]
pub fn hash32_to_hex(h: &Hash32) -> String {
    use std::fmt::Write as _;
    let mut s = String::with_capacity(64);
    for b in h {
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// Largest power of two strictly less than `n` (for `n >= 2`).
#[inline]
pub(crate) const fn largest_pow2_lt(n: usize) -> usize {
    let mut p = 1usize;
    while p < n {
        if let Some(next) = p.checked_shl(1) {
            if next >= n {
                return p;
            }
            p = next;
        } else {
            return p;
        }
    }
    p
}

/// Compute the RFC 6962 Merkle Tree Hash (MTH) over a slice of pre-hashed leaves.
#[must_use]
pub fn merkle_root_from_leaves(leaves: &[Hash32]) -> Hash32 {
    match leaves.len() {
        0 => {
            let mut h = Sha256::new();
            h.update([]);
            let mut out = [0u8; 32];
            out.copy_from_slice(&h.finalize());
            out
        }
        1 => leaves[0],
        n => {
            let k = largest_pow2_lt(n);
            let left = merkle_root_from_leaves(&leaves[..k]);
            let right = merkle_root_from_leaves(&leaves[k..]);
            hash_node(&left, &right)
        }
    }
}

/// Single step in an RFC 6962 O(log N) Merkle inclusion proof.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MerkleProofStep {
    pub sibling_hex: String,
    pub sibling_is_left: bool,
}

/// Cryptographic inclusion proof demonstrating that leaf at `leaf_index` belongs to `root_hex`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MerkleInclusionProof {
    pub tree_size: usize,
    pub leaf_index: usize,
    pub leaf_hash_hex: String,
    pub root_hex: String,
    pub steps: Vec<MerkleProofStep>,
}

/// Immutable checkpoint anchoring a governance decision ledger batch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MerkleTreeHead {
    pub schema: u32,
    pub tree_size: usize,
    pub root_hex: String,
    pub ts_utc: String,
}

fn collect_inclusion_steps(leaves: &[Hash32], target_idx: usize, out: &mut Vec<(Hash32, bool)>) {
    let n = leaves.len();
    if n <= 1 {
        return;
    }
    let k = largest_pow2_lt(n);
    if target_idx < k {
        collect_inclusion_steps(&leaves[..k], target_idx, out);
        out.push((merkle_root_from_leaves(&leaves[k..]), false));
    } else {
        collect_inclusion_steps(&leaves[k..], target_idx - k, out);
        out.push((merkle_root_from_leaves(&leaves[..k]), true));
    }
}

/// Generate an RFC 6962 inclusion proof for `leaf_index` in `leaves`.
#[must_use]
pub fn generate_inclusion_proof(
    leaves: &[Hash32],
    leaf_index: usize,
) -> Option<MerkleInclusionProof> {
    if leaf_index >= leaves.len() {
        return None;
    }
    let root = merkle_root_from_leaves(leaves);
    let mut raw_steps = Vec::new();
    collect_inclusion_steps(leaves, leaf_index, &mut raw_steps);
    let steps = raw_steps
        .into_iter()
        .map(|(h, sibling_is_left)| MerkleProofStep {
            sibling_hex: hash32_to_hex(&h),
            sibling_is_left,
        })
        .collect();
    Some(MerkleInclusionProof {
        tree_size: leaves.len(),
        leaf_index,
        leaf_hash_hex: hash32_to_hex(&leaves[leaf_index]),
        root_hex: hash32_to_hex(&root),
        steps,
    })
}

fn hex_to_hash32(hex_str: &str) -> Option<Hash32> {
    if hex_str.len() != 64 {
        return None;
    }
    let bytes = hex_str.as_bytes();
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = (bytes[i * 2] as char).to_digit(16)?;
        let lo = (bytes[i * 2 + 1] as char).to_digit(16)?;
        *slot = ((hi << 4) | lo) as u8;
    }
    Some(out)
}

/// Verify an RFC 6962 [`MerkleInclusionProof`] against raw leaf bytes and expected root hex.
#[must_use]
pub fn verify_inclusion_proof(leaf_bytes: &[u8], proof: &MerkleInclusionProof) -> bool {
    if proof.tree_size == 0 || proof.leaf_index >= proof.tree_size {
        return false;
    }
    let mut cur = hash_leaf(leaf_bytes);
    if hash32_to_hex(&cur) != proof.leaf_hash_hex {
        return false;
    }
    for step in &proof.steps {
        let Some(sib) = hex_to_hash32(&step.sibling_hex) else {
            return false;
        };
        cur = if step.sibling_is_left {
            hash_node(&sib, &cur)
        } else {
            hash_node(&cur, &sib)
        };
    }
    hash32_to_hex(&cur) == proof.root_hex
}

#[cfg(test)]
mod tests {
    use super::*;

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
