//! RFC 6962 domain-separated SHA-256 Merkle Transparency Log (SSOT re-export from `maint-governance-core`).
//!
//! Inherits constant-stack iterative RFC 6962 tree reduction, [`IncrementalMerkleAcc`],
//! and strict positional bit-path parity verification directly from the Layer 0 kernel crate.

pub use maint_governance_core::merkle::{
    FlatMerkleTree, Hash32, IncrementalMerkleAcc, MerkleInclusionProof, MerkleProofStep,
    MerkleTreeHead, generate_inclusion_proof, generate_inclusion_proofs_batch, hash_leaf,
    hash_node, hash32_to_hex, largest_pow2_lt, merkle_root_from_leaves, verify_inclusion_proof,
};
