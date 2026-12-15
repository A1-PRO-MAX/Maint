//! OS-agnostic Strict Governance Kernel for Maint (Layer 1B).
//!
//! Enforces compile-time non-bypassable Policy Decision Point (PDP) authorization via sealed
//! [`GovernancePermit`] capability tokens and records every allow/deny decision into a
//! tamper-evident SHA-256 hash-chained ledger (`<out_dir>/logs/governance-decisions.jsonl`).
//! Zero OS-specific FFI dependencies — verified natively on Linux CI, Miri, and Kani.

#![forbid(unsafe_code)]

pub mod analyzer;
pub mod merkle;
pub mod permit;
pub mod profile_store;

/// Re-export bare-metal `#![no_std]` + `alloc` OCap Governance Kernel primitives for OS-level consumers.
pub use maint_governance_core as kernel_core;

pub use analyzer::{
    PolicyConflictFinding, PolicyConflictReport, PolicyEffect, analyze_policy_conflicts,
};
pub use maint_governance_core::{
    CompiledGovernancePolicy, GovernanceCompileViolation, GovernanceErrorCode,
    GovernanceKernelProfileV1, GovernancePolicyCompiler, GovernancePresetId,
    compute_profile_fingerprint, scoped_idempotency_key,
};
pub use merkle::{
    FlatMerkleTree, Hash32, IncrementalMerkleAcc, MerkleInclusionProof, MerkleProofStep,
    MerkleTreeHead, generate_inclusion_proof, generate_inclusion_proofs_batch, hash_leaf,
    hash_node, hash32_to_hex, merkle_root_from_leaves, verify_inclusion_proof,
};
pub use permit::{
    BlastRadiusBudget, ConsumedPermitReceipt, FILE_GOVERNANCE_DECISIONS_JSONL, GENESIS_HASH,
    GovernanceChainAudit, GovernanceDecisionReceipt, GovernanceKernel, GovernancePermit,
    GovernanceRequest, IdempotencyLedger, IdempotencyLookup, MAX_DELEGATION_DEPTH,
    OcapAuthorizationMeta, PrincipalContext, PrincipalKind, canonical_args_sha256,
    check_precondition_etag_matches, compute_governance_merkle_head, governance_decisions_path,
    verify_governance_ledger_chain,
};
pub use profile_store::{
    GovernanceProfileApplyOutcome, GovernanceProfileInspectView, GovernanceProfileStore,
    StoredGovernanceProfileSnapshot,
};
