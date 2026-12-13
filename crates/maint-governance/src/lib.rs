//! OS-agnostic Strict Governance Kernel for Maint (Layer 1B).
//!
//! Enforces compile-time non-bypassable Policy Decision Point (PDP) authorization via sealed
//! [`GovernancePermit`] capability tokens and records every allow/deny decision into a
//! tamper-evident SHA-256 hash-chained ledger (`<out_dir>/logs/governance-decisions.jsonl`).
//! Zero OS-specific FFI dependencies — verified natively on Linux CI, Miri, and Kani.

pub mod formal_proofs;
pub mod permit;

pub use permit::{
    FILE_GOVERNANCE_DECISIONS_JSONL, GENESIS_HASH, GovernanceChainAudit, GovernanceDecisionReceipt,
    GovernanceKernel, GovernancePermit, GovernanceRequest, governance_decisions_path,
    verify_governance_ledger_chain,
};
