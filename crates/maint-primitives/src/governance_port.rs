//! Domain-agnostic governance policy port trait decoupling `maint-governance` from concrete host configs.

use std::path::Path;

/// Structured denial emitted by a [`GovernancePolicyPort`] implementation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GovernancePolicyDenial {
    SafelistMissing(String),
    ProtectedPath { path: String },
    InvalidPolicy(String),
}

impl std::fmt::Display for GovernancePolicyDenial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SafelistMissing(msg) | Self::InvalidPolicy(msg) => f.write_str(msg),
            Self::ProtectedPath { path } => write!(f, "Protected path refused `{path}`"),
        }
    }
}

/// Abstract policy port evaluated by `maint-governance` before minting a `GovernancePermit`.
///
/// Any host policy engine (including `maint_core::Policy` or custom third-party applications) can
/// implement this trait to reuse `GovernanceKernel`, `GovernancePermit`, and the RFC 6962 ledger
/// without coupling to Maint-specific configuration schemas.
pub trait GovernancePolicyPort {
    /// Deterministic SHA-256 hex fingerprint of active policy rules bound into audit receipts.
    fn policy_fingerprint(&self) -> String;

    /// Fail-closed check ensuring a non-empty protected safelist is active before mutating.
    fn require_mutation_safelist(&self) -> Result<(), GovernancePolicyDenial>;

    /// Verify a candidate directory/file target is safe for recursive tree deletion.
    fn check_safe_to_delete_tree(&self, path: &Path) -> Result<(), GovernancePolicyDenial>;

    /// Verify a candidate path does not fall inside any protected prefix.
    fn check_unprotected(&self, path: &Path) -> Result<(), GovernancePolicyDenial>;
}
