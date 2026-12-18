//! Core OCap governance lattice types, quantitative [`BlastRadiusBudget`], approval/CAS predicates,
//! and typed policy/clock ports (`#![no_std]`, `#![forbid(unsafe_code)]`).

use alloc::borrow::{Cow, ToOwned};
use alloc::string::String;
use maint_primitives::{format_hex_lower_32, limits, strings};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub use super::errors::{GovernanceErrorCode, KernelGovernanceError, KernelPolicyDenial};

/// Canonical 64-zero genesis hash anchoring the first decision receipt in a fresh ledger.
pub const GENESIS_HASH: &str = strings::GENESIS_HASH_64;

/// Default linear capability token validity window (seconds).
pub const DEFAULT_KERNEL_PERMIT_TTL_SEC: i64 = limits::DEFAULT_KERNEL_PERMIT_TTL_SEC;

/// Maximum monotonic OCap delegation depth for attenuated permits.
pub const MAX_DELEGATION_DEPTH: u8 = limits::MAX_DELEGATION_DEPTH;

/// Risk/exposure tier enforced by the Governance Kernel PDP.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ExposureTier {
    T0ReadOnly = 0,
    T1Reversible = 1,
    T2Elevated = 2,
}

impl ExposureTier {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::T0ReadOnly => strings::TIER_SHORT_T0,
            Self::T1Reversible => strings::TIER_SHORT_T1,
            Self::T2Elevated => strings::TIER_SHORT_T2,
        }
    }
}

/// 3-valued Kleene authorization algebra (`Deny` strictly dominates `Allow` and `Indeterminate`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PolicyEffect {
    Allow,
    Deny,
    Indeterminate,
}

impl PolicyEffect {
    #[must_use]
    pub const fn combine_forbid_overrides(self, other: Self) -> Self {
        match (self, other) {
            (Self::Deny, _) | (_, Self::Deny) => Self::Deny,
            (Self::Indeterminate, _) | (_, Self::Indeterminate) => Self::Indeterminate,
            (Self::Allow, Self::Allow) => Self::Allow,
        }
    }

    #[must_use]
    pub const fn is_explicit_allow(self) -> bool {
        matches!(self, Self::Allow)
    }
}

/// Actor class requesting capability authorization from [`super::KernelGovernancePdp`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrincipalKind {
    #[default]
    HumanCli,
    AiAgentMcp,
    DaemonUser,
    DaemonSys,
    KernelService,
}

/// Identity & OCap delegation provenance bound into every [`super::KernelPermit`] and receipt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PrincipalContext {
    pub principal_id: String,
    pub kind: PrincipalKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delegated_from: Option<String>,
    #[serde(default)]
    pub delegation_depth: u8,
}

impl Default for PrincipalContext {
    fn default() -> Self {
        Self {
            principal_id: strings::PRINCIPAL_KERNEL_DEFAULT.to_owned(),
            kind: PrincipalKind::AiAgentMcp,
            session_id: None,
            delegated_from: None,
            delegation_depth: 0,
        }
    }
}

/// Cryptographic capability slot binding tying a host governance permit to a kernel capability table slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CapBinding {
    pub cap_id: u64,
    pub generation: u32,
    pub revocation_epoch: u32,
    pub rights_mask: u32,
}

/// `#![no_std]` port verifying O(1) capability liveness before executing side effects.
pub trait CapRevocationCheckPort {
    fn verify_cap_live(&self, cap_id: u64, generation: u32, min_rights: u32) -> bool;
}

/// Quantitative blast-radius ceiling enforced monotonically across attenuation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BlastRadiusBudget {
    pub max_targets: usize,
    pub max_bytes: u64,
    pub max_deletes: usize,
    pub max_subprocesses: u32,
}

impl BlastRadiusBudget {
    #[must_use]
    pub const fn unbounded() -> Self {
        Self {
            max_targets: usize::MAX,
            max_bytes: u64::MAX,
            max_deletes: usize::MAX,
            max_subprocesses: u32::MAX,
        }
    }

    #[must_use]
    pub const fn bounded(max_targets: usize, max_bytes: u64, max_deletes: usize) -> Self {
        Self {
            max_targets,
            max_bytes,
            max_deletes,
            max_subprocesses: 0,
        }
    }

    #[inline]
    #[must_use]
    pub const fn is_subsumed_by(&self, parent: &Self) -> bool {
        self.max_targets <= parent.max_targets
            && self.max_bytes <= parent.max_bytes
            && self.max_deletes <= parent.max_deletes
            && self.max_subprocesses <= parent.max_subprocesses
    }

    #[inline]
    #[must_use]
    pub const fn allows_detailed(
        &self,
        target_count: usize,
        est_bytes: u64,
        est_deletes: usize,
        est_subprocesses: u32,
    ) -> bool {
        target_count <= self.max_targets
            && est_bytes <= self.max_bytes
            && est_deletes <= self.max_deletes
            && est_subprocesses <= self.max_subprocesses
    }

    #[inline]
    #[must_use]
    pub const fn allows_request(&self, target_count: usize, est_bytes: u64) -> bool {
        self.allows_detailed(target_count, est_bytes, 0, 0)
    }
}

impl Default for BlastRadiusBudget {
    fn default() -> Self {
        Self::unbounded()
    }
}

/// Compact approval flags pair (`dry_run`, `approve`) for fail-closed PDP gating.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApprovalFlags {
    pub dry_run: bool,
    pub approve: bool,
}

/// Pure fail-closed approval predicate enforced by the Governance PDP.
#[inline]
#[must_use]
pub const fn check_mutation_approval_gate(
    required_tier: ExposureTier,
    request_flags: ApprovalFlags,
    session_flags: ApprovalFlags,
) -> bool {
    matches!(required_tier, ExposureTier::T0ReadOnly)
        || (!request_flags.dry_run
            && request_flags.approve
            && !session_flags.dry_run
            && session_flags.approve)
}

/// Dry-run plan predicate: a mutating-tier request with `dry_run` on either the request
/// or the session is authorized only as a read-only plan permit (never executable).
#[inline]
#[must_use]
pub const fn check_dry_run_plan_gate(
    required_tier: ExposureTier,
    request_flags: ApprovalFlags,
    session_flags: ApprovalFlags,
) -> bool {
    !matches!(required_tier, ExposureTier::T0ReadOnly)
        && (request_flags.dry_run || session_flags.dry_run)
}

/// Canonical hierarchical URI scope containment: `child` must equal `parent` or be a
/// strict path descendant (`parent` ending in `/` or `:` covers its whole subtree).
#[must_use]
pub fn uri_within_prefix(parent: &str, child: &str) -> bool {
    if parent.is_empty() || child.is_empty() {
        return false;
    }
    if child == parent {
        return true;
    }
    let Some(rest) = child.strip_prefix(parent) else {
        return false;
    };
    if parent.ends_with('/') || parent.ends_with(':') {
        !rest.is_empty()
    } else {
        rest.starts_with('/')
    }
}

/// Pure fail-closed optimistic-concurrency precondition ETag validator (CAS).
#[inline]
#[must_use]
pub fn check_precondition_etag_matches(expected: Option<&str>, actual: Option<&str>) -> bool {
    match expected {
        None => true,
        Some(expected_etag) => actual == Some(expected_etag),
    }
}

/// Pure fail-closed numeric CAS precondition check (`0` means no precondition required).
#[inline]
#[must_use]
pub const fn check_precondition_etag_hash_matches(expected_hash: u64, actual_hash: u64) -> bool {
    expected_hash == 0 || actual_hash == expected_hash
}

/// Deterministic SHA-256 hex digest binding `(action_name, canonical_args)` against TOCTOU.
#[must_use]
pub fn canonical_args_sha256(action_name: &str, canonical_args: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(action_name.as_bytes());
    hasher.update(strings::DOM_TAG_FIELD_SEP);
    hasher.update(canonical_args.as_bytes());
    let digest: [u8; 32] = hasher.finalize().into();
    format_hex_lower_32(&digest)
}

/// Deterministic tenant-isolated idempotency key preventing cross-session receipt probing/replay.
#[must_use]
pub fn scoped_idempotency_key(
    principal_id: &str,
    session_id: &str,
    action_name: &str,
    raw_key: &str,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(strings::DOM_TAG_IDEMP_KEY_V4);
    for field in [principal_id, session_id, action_name, raw_key] {
        let len = u32::try_from(field.len()).unwrap_or(u32::MAX);
        hasher.update(len.to_le_bytes());
        hasher.update(field.as_bytes());
    }
    let digest: [u8; 32] = hasher.finalize().into();
    format_hex_lower_32(&digest)
}

/// Monotonic epoch clock port (`#![no_std]` compatible; zero OS syscalls required).
pub trait MonotonicClockPort {
    fn now_epoch_secs(&self) -> i64;
}

/// Deterministic static/manual clock useful for kernel tests, DST, and bare-metal bring-up.
#[derive(Debug, Clone, Copy)]
pub struct StaticClock(pub i64);

impl MonotonicClockPort for StaticClock {
    fn now_epoch_secs(&self) -> i64 {
        self.0
    }
}

/// OS-agnostic policy evaluation port operating purely on logical target URIs.
pub trait KernelPolicyPort {
    fn policy_fingerprint(&self) -> String;
    /// Zero-allocation borrowable fingerprint hook (defaults to owned `policy_fingerprint()`).
    fn policy_fingerprint_cow(&self) -> Cow<'_, str> {
        Cow::Owned(self.policy_fingerprint())
    }
    fn require_mutation_safelist(&self) -> Result<(), KernelPolicyDenial>;
    fn check_target_allowed(&self, uri: &str, destructive: bool) -> Result<(), KernelPolicyDenial>;
    /// Monotonic policy epoch bound into every minted permit for stale-policy rejection.
    fn policy_epoch(&self) -> u64 {
        0
    }
}
