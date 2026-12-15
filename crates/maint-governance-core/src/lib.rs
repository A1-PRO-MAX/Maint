//! Bare-metal `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]` OCap Governance Kernel.
//!
//! Designed for both userspace hosts (`maint-governance`) and future Zero-PTY, Global-MCP
//! native Rust OS kernels (`x86_64-unknown-none`) with zero filesystem, OS, or PTY dependencies.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod merkle;
pub mod pdp;

pub use merkle::{
    Hash32, MerkleInclusionProof, MerkleProofStep, MerkleTreeHead, generate_inclusion_proof,
    hash_leaf, hash_node, hash32_to_hex, largest_pow2_lt, merkle_root_from_leaves,
    verify_inclusion_proof,
};
pub use pdp::{
    ApprovalFlags, BlastRadiusBudget, ExposureTier, GENESIS_HASH, GovernanceLedgerPort,
    IdempotencyLedger, IdempotencyLookup, KernelConsumedReceipt, KernelDecisionReceipt,
    KernelGovernanceError, KernelGovernancePdp, KernelPermit, KernelPolicyDenial, KernelPolicyPort,
    KernelRequest, MAX_DELEGATION_DEPTH, MemoryGovernanceLedger, MonotonicClockPort,
    OcapRequestMeta, PolicyEffect, PrincipalContext, PrincipalKind, StaticClock,
    canonical_args_sha256, check_mutation_approval_gate, check_precondition_etag_matches,
};
