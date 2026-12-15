//! `#![no_std]` + `alloc` RFC 6962 Certificate-Transparency style SHA-256 Merkle log primitives.
//!
//! Uses domain separation (`0x00` leaf prefix, `0x01` internal node prefix) to prevent second-preimage
//! attacks and provides logarithmic inclusion proofs over governance decision receipts.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// 32-byte SHA-256 digest.
pub type Hash32 = [u8; 32];

/// RFC 6962 leaf hash: `SHA256(0x00 || leaf_bytes)`.
#[must_use]
pub fn hash_leaf(leaf: &[u8]) -> Hash32 {
    let mut h = Sha256::new();
    h.update([0x00u8]);
    h.update(leaf);
    let out = h.finalize();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    arr
}

/// RFC 6962 internal node hash: `SHA256(0x01 || left || right)`.
#[must_use]
pub fn hash_node(left: &Hash32, right: &Hash32) -> Hash32 {
    let mut h = Sha256::new();
    h.update([0x01u8]);
    h.update(left);
    h.update(right);
    let out = h.finalize();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    arr
}

/// Encode a 32-byte digest as lowercase 64-char hex.
#[must_use]
pub fn hash32_to_hex(h: &Hash32) -> String {
    let mut out = String::with_capacity(64);
    for b in h {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Largest power of two strictly less than `n` (`n >= 2`).
#[inline]
#[must_use]
pub const fn largest_pow2_lt(n: usize) -> usize {
    if n <= 2 {
        return 1;
    }
    let mut p = 1usize;
    while p < n {
        let Some(next) = p.checked_shl(1) else {
            break;
        };
        if next >= n {
            break;
        }
        p = next;
    }
    p
}

/// Compute the RFC 6962 Merkle Tree Hash (MTH) over a slice of leaf hashes.
#[must_use]
pub fn merkle_root_from_leaves(leaves: &[Hash32]) -> Hash32 {
    match leaves.len() {
        0 => {
            let out = Sha256::digest([]);
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&out);
            arr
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

/// Signed/auditable Merkle Tree Head checkpoint for `governance-decisions`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MerkleTreeHead {
    pub schema: u32,
    pub tree_size: usize,
    pub root_hex: String,
    pub ts_utc: String,
}

/// One sibling step in an RFC 6962 Merkle inclusion proof.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MerkleProofStep {
    /// True if `sibling` is on the left (`hash_node(sibling, cur)`), false if on the right.
    pub sibling_is_left: bool,
    pub sibling_hex: String,
}

/// Logarithmic inclusion proof binding `leaf_index` into `root_hex`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MerkleInclusionProof {
    pub leaf_index: usize,
    pub tree_size: usize,
    pub root_hex: String,
    pub steps: Vec<MerkleProofStep>,
}

fn collect_proof(leaves: &[Hash32], idx: usize, out: &mut Vec<(bool, Hash32)>) {
    let n = leaves.len();
    if n <= 1 {
        return;
    }
    let k = largest_pow2_lt(n);
    if idx < k {
        collect_proof(&leaves[..k], idx, out);
        out.push((false, merkle_root_from_leaves(&leaves[k..])));
    } else {
        collect_proof(&leaves[k..], idx - k, out);
        out.push((true, merkle_root_from_leaves(&leaves[..k])));
    }
}

/// Generate an RFC 6962 inclusion proof for `leaf_index` within `leaves`.
#[must_use]
pub fn generate_inclusion_proof(
    leaves: &[Hash32],
    leaf_index: usize,
) -> Option<MerkleInclusionProof> {
    if leaf_index >= leaves.len() {
        return None;
    }
    let mut raw_steps = Vec::new();
    collect_proof(leaves, leaf_index, &mut raw_steps);
    let root = merkle_root_from_leaves(leaves);
    Some(MerkleInclusionProof {
        leaf_index,
        tree_size: leaves.len(),
        root_hex: hash32_to_hex(&root),
        steps: raw_steps
            .into_iter()
            .map(|(sibling_is_left, h)| MerkleProofStep {
                sibling_is_left,
                sibling_hex: hash32_to_hex(&h),
            })
            .collect(),
    })
}

fn parse_hex32(hex: &str) -> Option<Hash32> {
    let bytes = hex.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

#[inline]
const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Verify an RFC 6962 inclusion proof against raw `leaf_bytes`.
#[must_use]
pub fn verify_inclusion_proof(leaf_bytes: &[u8], proof: &MerkleInclusionProof) -> bool {
    if proof.tree_size == 0 || proof.leaf_index >= proof.tree_size {
        return false;
    }
    let Some(expected_root) = parse_hex32(&proof.root_hex) else {
        return false;
    };
    let mut cur = hash_leaf(leaf_bytes);
    for step in &proof.steps {
        let Some(sib) = parse_hex32(&step.sibling_hex) else {
            return false;
        };
        cur = if step.sibling_is_left {
            hash_node(&sib, &cur)
        } else {
            hash_node(&cur, &sib)
        };
    }
    cur == expected_root
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::format;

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
