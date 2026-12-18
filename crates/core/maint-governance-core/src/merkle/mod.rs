//! `#![no_std]` + `alloc` RFC 6962 Certificate-Transparency style SHA-256 Merkle log primitives.
//!
//! Includes constant-stack iterative RFC 6962 §2.1.3 reduction (`IncrementalMerkleAcc`),
//! single-pass flat slab batch prover ([`FlatMerkleTree`]), and strict §2.1.1 bit-path verification.

pub mod flat_tree;

use alloc::string::String;
use alloc::vec::Vec;
use maint_primitives::format_hex_lower_32;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub use flat_tree::FlatMerkleTree;

/// 32-byte SHA-256 digest.
pub type Hash32 = [u8; 32];

#[inline]
pub(crate) fn empty_merkle_root() -> Hash32 {
    let out = Sha256::digest([]);
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    arr
}

/// RFC 6962 leaf hash: `SHA256(0x00 || leaf_bytes)`.
#[must_use]
pub fn hash_leaf(leaf: &[u8]) -> Hash32 {
    let mut hasher = Sha256::new();
    hasher.update([0x00u8]);
    hasher.update(leaf);
    let out = hasher.finalize();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    arr
}

/// RFC 6962 internal node hash: `SHA256(0x01 || left || right)`.
#[must_use]
pub fn hash_node(left: &Hash32, right: &Hash32) -> Hash32 {
    let mut hasher = Sha256::new();
    hasher.update([0x01u8]);
    hasher.update(left);
    hasher.update(right);
    let out = hasher.finalize();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    arr
}

/// Encode a 32-byte digest as lowercase 64-char hex with a single allocation.
#[must_use]
pub fn hash32_to_hex(digest: &Hash32) -> String {
    format_hex_lower_32(digest)
}

/// Largest power of two strictly less than `limit` (`limit >= 2`).
#[inline]
#[must_use]
pub const fn largest_pow2_lt(limit: usize) -> usize {
    if limit <= 2 {
        return 1;
    }
    let mut power_of_two = 1usize;
    while power_of_two < limit {
        let Some(next) = power_of_two.checked_shl(1) else {
            break;
        };
        if next >= limit {
            break;
        }
        power_of_two = next;
    }
    power_of_two
}

/// Constant-memory (`2 KB`) incremental RFC 6962 Merkle peak accumulator (`O(1)` amortized push).
#[derive(Debug, Clone)]
pub struct IncrementalMerkleAcc {
    peaks: [Hash32; 64],
    peak_count: usize,
    leaf_count: u64,
}

impl Default for IncrementalMerkleAcc {
    fn default() -> Self {
        Self::new()
    }
}

impl IncrementalMerkleAcc {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            peaks: [[0u8; 32]; 64],
            peak_count: 0,
            leaf_count: 0,
        }
    }

    #[must_use]
    pub const fn leaf_count(&self) -> u64 {
        self.leaf_count
    }

    /// Append one leaf hash (`hash_leaf(...)`) in amortized O(1) time and zero heap allocation.
    pub fn push_leaf_hash(&mut self, mut node: Hash32) {
        let mut idx = self.leaf_count;
        while (idx & 1) == 1 && self.peak_count > 0 {
            self.peak_count -= 1;
            let left = self.peaks[self.peak_count];
            node = hash_node(&left, &node);
            idx >>= 1;
        }
        if self.peak_count < self.peaks.len() {
            self.peaks[self.peak_count] = node;
            self.peak_count += 1;
        }
        self.leaf_count = self.leaf_count.saturating_add(1);
    }

    /// Collapse current RFC 6962 peaks from right to left to compute the exact Merkle Tree Hash.
    #[must_use]
    pub fn root(&self) -> Hash32 {
        if self.peak_count == 0 {
            return empty_merkle_root();
        }
        let mut acc = self.peaks[self.peak_count - 1];
        let mut i = self.peak_count - 1;
        while i > 0 {
            i -= 1;
            acc = hash_node(&self.peaks[i], &acc);
        }
        acc
    }
}

/// Compute the RFC 6962 Merkle Tree Hash (MTH) over `leaves` using constant-stack (`2 KB`) reduction.
#[must_use]
pub fn merkle_root_from_leaves(leaves: &[Hash32]) -> Hash32 {
    if leaves.is_empty() {
        return empty_merkle_root();
    }
    if leaves.len() == 1 {
        return leaves[0];
    }
    let mut acc = IncrementalMerkleAcc::new();
    for &leaf in leaves {
        acc.push_leaf_hash(leaf);
    }
    acc.root()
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

/// Generate an RFC 6962 inclusion proof for `leaf_index` within `leaves` in one pass (`O(N)`).
#[must_use]
pub fn generate_inclusion_proof(
    leaves: &[Hash32],
    leaf_index: usize,
) -> Option<MerkleInclusionProof> {
    if leaf_index >= leaves.len() {
        return None;
    }
    FlatMerkleTree::from_leaves(leaves).generate_inclusion_proof(leaf_index)
}

/// Generate a batch of RFC 6962 inclusion proofs sharing a single [`FlatMerkleTree`] build.
#[must_use]
pub fn generate_inclusion_proofs_batch(
    leaves: &[Hash32],
    indices: &[usize],
) -> Vec<Option<MerkleInclusionProof>> {
    let tree = FlatMerkleTree::from_leaves(leaves);
    indices
        .iter()
        .map(|&idx| tree.generate_inclusion_proof(idx))
        .collect()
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
const fn hex_nibble(hex_byte: u8) -> Option<u8> {
    match hex_byte {
        b'0'..=b'9' => Some(hex_byte - b'0'),
        b'a'..=b'f' => Some(hex_byte - b'a' + 10),
        b'A'..=b'F' => Some(hex_byte - b'A' + 10),
        _ => None,
    }
}

/// Verify an RFC 6962 §2.1.1 inclusion proof against raw `leaf_bytes`, strictly enforcing
/// exact `(leaf_index, tree_size)` bit-path parity so forged leaf indices are rejected.
#[must_use]
pub fn verify_inclusion_proof(leaf_bytes: &[u8], proof: &MerkleInclusionProof) -> bool {
    if proof.tree_size == 0 || proof.leaf_index >= proof.tree_size {
        return false;
    }
    let Some(expected_root) = parse_hex32(&proof.root_hex) else {
        return false;
    };
    let mut fn_idx = proof.leaf_index;
    let mut sn_last = proof.tree_size - 1;
    let mut current_hash = hash_leaf(leaf_bytes);
    for step in &proof.steps {
        if sn_last == 0 {
            return false;
        }
        let Some(sibling_hash) = parse_hex32(&step.sibling_hex) else {
            return false;
        };
        let expected_left = (fn_idx & 1) == 1 || fn_idx == sn_last;
        if step.sibling_is_left != expected_left {
            return false;
        }
        current_hash = if expected_left {
            hash_node(&sibling_hash, &current_hash)
        } else {
            hash_node(&current_hash, &sibling_hash)
        };
        if (fn_idx & 1) == 0 && fn_idx == sn_last {
            while fn_idx != 0 && (fn_idx & 1) == 0 {
                fn_idx >>= 1;
                sn_last >>= 1;
            }
        }
        fn_idx >>= 1;
        sn_last >>= 1;
    }
    sn_last == 0 && fn_idx == 0 && current_hash == expected_root
}
