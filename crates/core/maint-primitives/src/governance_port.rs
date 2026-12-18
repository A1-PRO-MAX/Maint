//! Domain-agnostic governance policy port trait decoupling `maint-governance` from concrete host configs.

#[cfg(feature = "std")]
use alloc::borrow::Cow;
use alloc::string::String;
use core::fmt;
#[cfg(feature = "std")]
use std::path::Path;

/// Structured denial emitted by a governance policy port implementation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GovernancePolicyDenial {
    SafelistMissing(String),
    ProtectedPath { path: String },
    InvalidPolicy(String),
}

impl fmt::Display for GovernancePolicyDenial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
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
#[cfg(feature = "std")]
pub trait GovernancePolicyPort {
    /// Deterministic SHA-256 hex fingerprint of active policy rules bound into audit receipts.
    fn policy_fingerprint(&self) -> String;

    /// Zero-allocation borrowable fingerprint hook (defaults to owned `policy_fingerprint()`).
    fn policy_fingerprint_cow(&self) -> Cow<'_, str> {
        Cow::Owned(self.policy_fingerprint())
    }

    /// Fail-closed check ensuring a non-empty protected safelist is active before mutating.
    fn require_mutation_safelist(&self) -> Result<(), GovernancePolicyDenial>;

    /// Verify a candidate directory/file target is safe for recursive tree deletion.
    fn check_safe_to_delete_tree(&self, path: &Path) -> Result<(), GovernancePolicyDenial>;

    /// Verify a candidate path does not fall inside any protected prefix.
    fn check_unprotected(&self, path: &Path) -> Result<(), GovernancePolicyDenial>;
}
