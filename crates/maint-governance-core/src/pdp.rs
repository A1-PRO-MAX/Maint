//! `#![no_std]` + `alloc` OCap Governance Kernel Policy Decision Point (PDP),
//! linear non-`Clone` `KernelPermit` with monotonic attenuation, Kleene 3-valued lattice,
//! CAS precondition validation, bounded `IdempotencyLedger`, and fail-closed `GovernanceLedgerPort`.

use alloc::borrow::ToOwned;
use alloc::collections::{BTreeMap, VecDeque};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::cell::RefCell;
use core::fmt::{self, Write as _};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::merkle::{Hash32, MerkleTreeHead, hash_leaf, hash32_to_hex, merkle_root_from_leaves};

/// Canonical 64-zero genesis hash anchoring the first decision receipt in a fresh ledger.
pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Default linear capability token validity window (seconds).
pub const DEFAULT_KERNEL_PERMIT_TTL_SEC: i64 = 120;

/// Maximum monotonic OCap delegation depth for attenuated permits.
pub const MAX_DELEGATION_DEPTH: u8 = 8;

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
            Self::T0ReadOnly => "T0",
            Self::T1Reversible => "T1",
            Self::T2Elevated => "T2",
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
    /// Compose two policy verdicts under Forbid-Overrides-Permit (monotonic fail-closed lattice).
    #[must_use]
    pub const fn combine_forbid_overrides(self, other: Self) -> Self {
        match (self, other) {
            (Self::Deny, _) | (_, Self::Deny) => Self::Deny,
            (Self::Indeterminate, _) | (_, Self::Indeterminate) => Self::Indeterminate,
            (Self::Allow, Self::Allow) => Self::Allow,
        }
    }

    /// True ONLY when explicitly allowed (`Indeterminate` evaluates to deny).
    #[must_use]
    pub const fn is_explicit_allow(self) -> bool {
        matches!(self, Self::Allow)
    }
}

/// Actor class requesting capability authorization from [`KernelGovernancePdp`].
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

/// Identity & OCap delegation provenance bound into every [`KernelPermit`] and ledger receipt.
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
            principal_id: "kernel-default".to_owned(),
            kind: PrincipalKind::AiAgentMcp,
            session_id: None,
            delegated_from: None,
            delegation_depth: 0,
        }
    }
}

/// Quantitative blast-radius ceiling enforced monotonically across [`KernelPermit::attenuate`].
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

    /// Zero-PTY bounded mutation ceiling (`max_subprocesses == 0`).
    #[must_use]
    pub const fn zero_pty_bounded(max_targets: usize, max_bytes: u64, max_deletes: usize) -> Self {
        Self {
            max_targets,
            max_bytes,
            max_deletes,
            max_subprocesses: 0,
        }
    }

    /// True iff `self` is monotonically no wider than `parent` in every dimension.
    #[inline]
    #[must_use]
    pub const fn is_subsumed_by(&self, parent: &Self) -> bool {
        self.max_targets <= parent.max_targets
            && self.max_bytes <= parent.max_bytes
            && self.max_deletes <= parent.max_deletes
            && self.max_subprocesses <= parent.max_subprocesses
    }

    /// True iff a requested target count & byte volume stay within this budget.
    #[inline]
    #[must_use]
    pub const fn allows_request(&self, target_count: usize, est_bytes: u64) -> bool {
        target_count <= self.max_targets && est_bytes <= self.max_bytes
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

/// Pure fail-closed approval predicate enforced by [`KernelGovernancePdp::authorize`].
#[inline]
#[must_use]
pub const fn check_mutation_approval_gate(
    required_tier: ExposureTier,
    req: ApprovalFlags,
    session: ApprovalFlags,
) -> bool {
    matches!(required_tier, ExposureTier::T0ReadOnly)
        || (!req.dry_run && req.approve && !session.dry_run && session.approve)
}

/// Pure fail-closed optimistic-concurrency precondition ETag validator (CAS).
#[inline]
#[must_use]
pub fn check_precondition_etag_matches(expected: Option<&str>, actual: Option<&str>) -> bool {
    match expected {
        None => true,
        Some(exp) => actual == Some(exp),
    }
}

/// Deterministic SHA-256 hex digest binding `(action_name, canonical_args)` against TOCTOU.
#[must_use]
pub fn canonical_args_sha256(action_name: &str, canonical_args: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(action_name.as_bytes());
    hasher.update(b"\x1f");
    hasher.update(canonical_args.as_bytes());
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for b in digest {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Structured denial emitted by a [`KernelPolicyPort`] implementation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KernelPolicyDenial {
    SafelistMissing(String),
    ProtectedTarget { uri: String },
    InvalidPolicy(String),
}

impl fmt::Display for KernelPolicyDenial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SafelistMissing(msg) | Self::InvalidPolicy(msg) => f.write_str(msg),
            Self::ProtectedTarget { uri } => write!(f, "protected target refused `{uri}`"),
        }
    }
}

/// Typed error returned by `#![no_std]` [`KernelGovernancePdp`] & [`KernelPermit`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KernelGovernanceError {
    ApprovalRequired {
        action: String,
    },
    TierDenied {
        action: String,
        required: ExposureTier,
        allowed: ExposureTier,
    },
    PolicyDenied(KernelPolicyDenial),
    PreconditionFailed(String),
    BudgetExceeded(String),
    PermitInvalid(String),
    LedgerWriteFailed(String),
}

impl fmt::Display for KernelGovernanceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ApprovalRequired { action } => {
                write!(
                    f,
                    "explicit approval required for mutating action `{action}`"
                )
            }
            Self::TierDenied {
                action,
                required,
                allowed,
            } => write!(
                f,
                "action `{action}` requires tier {} but session allows {}",
                required.as_str(),
                allowed.as_str()
            ),
            Self::PolicyDenied(d) => write!(f, "{d}"),
            Self::PreconditionFailed(msg)
            | Self::BudgetExceeded(msg)
            | Self::PermitInvalid(msg)
            | Self::LedgerWriteFailed(msg) => f.write_str(msg),
        }
    }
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

/// OS-agnostic policy evaluation port operating purely on logical target URIs (`kern://...`, `vfs:///...`, `maint://...`).
pub trait KernelPolicyPort {
    fn policy_fingerprint(&self) -> String;
    fn require_mutation_safelist(&self) -> Result<(), KernelPolicyDenial>;
    fn check_target_allowed(&self, uri: &str, destructive: bool) -> Result<(), KernelPolicyDenial>;
}

/// Immutable SHA-256 hash-chained decision receipt emitted by [`KernelGovernancePdp`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KernelDecisionReceipt {
    pub schema: u32,
    pub decision_id: String,
    pub epoch_secs: i64,
    pub op_id: String,
    pub trace_id: String,
    pub principal_id: String,
    pub action: String,
    pub tier: String,
    pub outcome: String,
    pub reason: String,
    pub policy_sha256: String,
    pub target_count: usize,
    pub prev_hash: String,
    pub receipt_hash: String,
}

/// Compute the deterministic SHA-256 chain hash for a [`KernelDecisionReceipt`].
#[must_use]
pub fn compute_kernel_receipt_hash(r: &KernelDecisionReceipt) -> String {
    let mut hasher = Sha256::new();
    hasher.update(format!(
        "{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}",
        r.schema,
        r.decision_id,
        r.epoch_secs,
        r.op_id,
        r.trace_id,
        r.principal_id,
        r.action,
        r.tier,
        r.outcome,
        r.reason,
        r.policy_sha256,
        r.target_count,
        r.prev_hash
    ));
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for b in digest {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Pluggable fail-closed audit ledger sink (`MemoryGovernanceLedger` in kernels, file-backed in hosts).
pub trait GovernanceLedgerPort {
    /// Atomically link `receipt.prev_hash` to the previous head, compute `receipt_hash`, and persist.
    /// Returning `Err` on an `ALLOW` decision MUST fail closed and prevent permit minting.
    fn append_receipt(
        &self,
        receipt: KernelDecisionReceipt,
    ) -> Result<KernelDecisionReceipt, KernelGovernanceError>;
}

/// Pure-memory `#![no_std]` + `alloc` hash-chained governance ledger with RFC 6962 Merkle heads.
#[derive(Debug, Default)]
pub struct MemoryGovernanceLedger {
    rows: RefCell<Vec<KernelDecisionReceipt>>,
    fail_writes: RefCell<bool>,
}

impl MemoryGovernanceLedger {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            rows: RefCell::new(Vec::new()),
            fail_writes: RefCell::new(false),
        }
    }

    /// Inject fail-closed storage faults in tests/DST to verify ALLOW refusal.
    pub fn set_fail_writes(&self, fail: bool) {
        *self.fail_writes.borrow_mut() = fail;
    }

    #[must_use]
    pub fn snapshot(&self) -> Vec<KernelDecisionReceipt> {
        self.rows.borrow().clone()
    }

    #[must_use]
    pub fn verify_chain(&self) -> bool {
        let rows = self.rows.borrow();
        let mut expected_prev = GENESIS_HASH;
        for r in rows.iter() {
            if r.prev_hash != expected_prev {
                return false;
            }
            if compute_kernel_receipt_hash(r) != r.receipt_hash {
                return false;
            }
            expected_prev = &r.receipt_hash;
        }
        true
    }

    #[must_use]
    pub fn leaf_hashes(&self) -> Vec<Hash32> {
        self.rows
            .borrow()
            .iter()
            .map(|r| hash_leaf(r.receipt_hash.as_bytes()))
            .collect()
    }

    #[must_use]
    pub fn merkle_head(&self, ts_utc: &str) -> MerkleTreeHead {
        let leaves = self.leaf_hashes();
        let root = merkle_root_from_leaves(&leaves);
        MerkleTreeHead {
            schema: 1,
            tree_size: leaves.len(),
            root_hex: hash32_to_hex(&root),
            ts_utc: ts_utc.to_owned(),
        }
    }
}

impl GovernanceLedgerPort for MemoryGovernanceLedger {
    fn append_receipt(
        &self,
        mut receipt: KernelDecisionReceipt,
    ) -> Result<KernelDecisionReceipt, KernelGovernanceError> {
        if *self.fail_writes.borrow() {
            return Err(KernelGovernanceError::LedgerWriteFailed(
                "memory governance ledger fault injected".to_owned(),
            ));
        }
        let mut rows = self.rows.borrow_mut();
        receipt.prev_hash = rows
            .last()
            .map_or_else(|| GENESIS_HASH.to_owned(), |r| r.receipt_hash.clone());
        receipt.receipt_hash = compute_kernel_receipt_hash(&receipt);
        rows.push(receipt.clone());
        Ok(receipt)
    }
}

/// Receipt proving a linear [`KernelPermit`] was consumed once for its authorized action.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KernelConsumedReceipt {
    pub decision_id: String,
    pub op_id: String,
    pub action_name: String,
    pub principal_id: String,
    pub consumed_epoch_secs: i64,
}

/// Outcome of consulting a bounded [`IdempotencyLedger`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdempotencyLookup {
    Fresh,
    Replay(KernelConsumedReceipt),
    Conflict {
        key: String,
        prior_args_sha256: String,
    },
}

/// Pure `#![no_std]` + `alloc` bounded FIFO idempotency ledger preventing duplicate AI-Agent retries.
#[derive(Debug, Clone)]
pub struct IdempotencyLedger {
    max_entries: usize,
    order: VecDeque<String>,
    entries: BTreeMap<String, (String, KernelConsumedReceipt)>,
}

impl Default for IdempotencyLedger {
    fn default() -> Self {
        Self::with_capacity(1024)
    }
}

impl IdempotencyLedger {
    #[must_use]
    pub fn with_capacity(max_entries: usize) -> Self {
        let cap = max_entries.clamp(16, 65_536);
        Self {
            max_entries: cap,
            order: VecDeque::with_capacity(cap.min(1024)),
            entries: BTreeMap::new(),
        }
    }

    #[must_use]
    pub fn lookup(&self, key: &str, args_sha256: &str) -> IdempotencyLookup {
        match self.entries.get(key) {
            None => IdempotencyLookup::Fresh,
            Some((prev, receipt)) if prev == args_sha256 => {
                IdempotencyLookup::Replay(receipt.clone())
            }
            Some((prev, _)) => IdempotencyLookup::Conflict {
                key: key.to_owned(),
                prior_args_sha256: prev.clone(),
            },
        }
    }

    pub fn record(&mut self, key: String, args_sha256: String, receipt: KernelConsumedReceipt) {
        if !self.entries.contains_key(&key) {
            while self.order.len() >= self.max_entries {
                if let Some(evicted) = self.order.pop_front() {
                    self.entries.remove(&evicted);
                }
            }
            self.order.push_back(key.clone());
        }
        self.entries.insert(key, (args_sha256, receipt));
    }
}

/// Sealed linear (non-`Clone`) capability token minted exclusively by [`KernelGovernancePdp`].
#[derive(Debug)]
#[must_use = "KernelPermit MUST be consumed via consume_for_execution() before executing side effects"]
pub struct KernelPermit {
    decision_id: String,
    op_id: String,
    trace_id: String,
    action_name: String,
    tier: ExposureTier,
    policy_sha256: String,
    issued_epoch_secs: i64,
    expires_at_epoch_secs: i64,
    authorized_uris: Vec<String>,
    principal: PrincipalContext,
    budget: BlastRadiusBudget,
    args_sha256: Option<String>,
    _sealed: (),
}

impl KernelPermit {
    #[must_use]
    pub fn decision_id(&self) -> &str {
        &self.decision_id
    }

    #[must_use]
    pub fn op_id(&self) -> &str {
        &self.op_id
    }

    #[must_use]
    pub fn action_name(&self) -> &str {
        &self.action_name
    }

    #[must_use]
    pub const fn tier(&self) -> ExposureTier {
        self.tier
    }

    #[must_use]
    pub fn principal(&self) -> &PrincipalContext {
        &self.principal
    }

    #[must_use]
    pub const fn budget(&self) -> BlastRadiusBudget {
        self.budget
    }

    #[must_use]
    pub fn authorized_uris(&self) -> &[String] {
        &self.authorized_uris
    }

    #[must_use]
    pub fn args_sha256(&self) -> Option<&str> {
        self.args_sha256.as_deref()
    }

    #[must_use]
    pub const fn issued_epoch_secs(&self) -> i64 {
        self.issued_epoch_secs
    }

    #[must_use]
    pub const fn expires_at_epoch_secs(&self) -> i64 {
        self.expires_at_epoch_secs
    }

    #[must_use]
    pub const fn is_expired_at(&self, now_epoch_secs: i64) -> bool {
        now_epoch_secs > self.expires_at_epoch_secs
    }

    /// Monotonically attenuate this linear permit for a delegated child actor or narrower scope.
    pub fn attenuate(
        self,
        narrow_uris: &[String],
        narrow_budget: BlastRadiusBudget,
        max_ttl_secs: i64,
        delegate_to: &str,
        clock: &dyn MonotonicClockPort,
    ) -> Result<Self, KernelGovernanceError> {
        let now = clock.now_epoch_secs();
        if self.is_expired_at(now) {
            return Err(KernelGovernanceError::PermitInvalid(format!(
                "kernel permit `{}` expired before attenuation",
                self.decision_id
            )));
        }
        if self.principal.delegation_depth >= MAX_DELEGATION_DEPTH {
            return Err(KernelGovernanceError::PermitInvalid(format!(
                "kernel permit `{}` exceeded max OCap delegation depth ({MAX_DELEGATION_DEPTH})",
                self.decision_id
            )));
        }
        if !narrow_budget.is_subsumed_by(&self.budget) {
            return Err(KernelGovernanceError::BudgetExceeded(format!(
                "kernel permit `{}` attenuation rejected: child budget exceeds parent ceiling",
                self.decision_id
            )));
        }
        let next_uris = if self.authorized_uris.is_empty() {
            narrow_uris.to_vec()
        } else {
            if narrow_uris.is_empty() {
                return Err(KernelGovernanceError::PermitInvalid(format!(
                    "kernel permit `{}` cannot widen scoped URIs to empty",
                    self.decision_id
                )));
            }
            for u in narrow_uris {
                if !self.authorized_uris.iter().any(|p| p == u) {
                    return Err(KernelGovernanceError::PermitInvalid(format!(
                        "kernel permit `{}` attenuation rejected: target `{u}` not in parent scope",
                        self.decision_id
                    )));
                }
            }
            narrow_uris.to_vec()
        };
        let clamped_ttl = max_ttl_secs.max(1);
        let next_expires = now
            .saturating_add(clamped_ttl)
            .min(self.expires_at_epoch_secs);
        let parent_id = self.principal.principal_id.clone();
        Ok(Self {
            decision_id: self.decision_id,
            op_id: self.op_id,
            trace_id: self.trace_id,
            action_name: self.action_name,
            tier: self.tier,
            policy_sha256: self.policy_sha256,
            issued_epoch_secs: self.issued_epoch_secs,
            expires_at_epoch_secs: next_expires,
            authorized_uris: next_uris,
            principal: PrincipalContext {
                principal_id: delegate_to.to_owned(),
                kind: self.principal.kind,
                session_id: self.principal.session_id,
                delegated_from: Some(parent_id),
                delegation_depth: self.principal.delegation_depth.saturating_add(1),
            },
            budget: narrow_budget,
            args_sha256: self.args_sha256,
            _sealed: (),
        })
    }

    /// Consume this linear permit by value, verifying action name, optional TOCTOU `args_sha256`,
    /// optional target URI containment, and non-expiry.
    pub fn consume_for_execution(
        self,
        expected_action: &str,
        expected_args_sha256: Option<&str>,
        expected_uri: Option<&str>,
        clock: &dyn MonotonicClockPort,
    ) -> Result<KernelConsumedReceipt, KernelGovernanceError> {
        if self.action_name != expected_action {
            return Err(KernelGovernanceError::PermitInvalid(format!(
                "kernel permit action mismatch: issued for `{}`, attempted `{expected_action}`",
                self.action_name
            )));
        }
        if let Some(ref bound) = self.args_sha256
            && expected_args_sha256 != Some(bound.as_str())
        {
            return Err(KernelGovernanceError::PermitInvalid(format!(
                "kernel permit `{}` TOCTOU args_sha256 mismatch",
                self.decision_id
            )));
        }
        if let Some(uri) = expected_uri
            && !self.authorized_uris.is_empty()
            && !self.authorized_uris.iter().any(|u| u == uri)
        {
            return Err(KernelGovernanceError::PermitInvalid(format!(
                "kernel permit `{}` TOCTOU target `{uri}` not in authorized_uris",
                self.decision_id
            )));
        }
        let now = clock.now_epoch_secs();
        if self.is_expired_at(now) {
            return Err(KernelGovernanceError::PermitInvalid(format!(
                "kernel permit `{}` expired before execution",
                self.decision_id
            )));
        }
        Ok(KernelConsumedReceipt {
            decision_id: self.decision_id,
            op_id: self.op_id,
            action_name: self.action_name,
            principal_id: self.principal.principal_id,
            consumed_epoch_secs: now,
        })
    }
}

/// Authorization request submitted to [`KernelGovernancePdp`].
#[derive(Debug, Clone)]
pub struct KernelRequest<'a> {
    pub decision_id: &'a str,
    pub op_id: &'a str,
    pub trace_id: &'a str,
    pub action_name: &'a str,
    pub required_tier: ExposureTier,
    pub session_max_tier: ExposureTier,
    pub req_flags: ApprovalFlags,
    pub session_flags: ApprovalFlags,
    pub target_uris: &'a [String],
    pub destructive: bool,
    pub requires_safelist: bool,
}

/// Optional OCap metadata bound into [`KernelPermit`] by [`KernelGovernancePdp`].
#[derive(Debug, Clone, Default)]
pub struct OcapRequestMeta<'a> {
    pub principal: PrincipalContext,
    pub budget: BlastRadiusBudget,
    pub args_sha256: Option<&'a str>,
    pub precondition_etag: Option<&'a str>,
    pub actual_etag: Option<&'a str>,
    pub estimated_bytes: u64,
    pub permit_ttl_secs: Option<i64>,
}

/// Pure `#![no_std]` + `alloc` Central Policy Decision Point (PDP) exclusively minting [`KernelPermit`].
pub struct KernelGovernancePdp;

impl KernelGovernancePdp {
    pub fn authorize(
        policy: &dyn KernelPolicyPort,
        ledger: &dyn GovernanceLedgerPort,
        clock: &dyn MonotonicClockPort,
        req: &KernelRequest<'_>,
        meta: &OcapRequestMeta<'_>,
    ) -> Result<KernelPermit, KernelGovernanceError> {
        let now = clock.now_epoch_secs();
        let policy_sha256 = policy.policy_fingerprint();
        let make_receipt = |outcome: &str, reason: String| KernelDecisionReceipt {
            schema: 1,
            decision_id: req.decision_id.to_owned(),
            epoch_secs: now,
            op_id: req.op_id.to_owned(),
            trace_id: req.trace_id.to_owned(),
            principal_id: meta.principal.principal_id.clone(),
            action: req.action_name.to_owned(),
            tier: req.required_tier.as_str().to_owned(),
            outcome: outcome.to_owned(),
            reason,
            policy_sha256: policy_sha256.clone(),
            target_count: req.target_uris.len(),
            prev_hash: String::new(),
            receipt_hash: String::new(),
        };

        let mut effect = PolicyEffect::Allow;
        let mut first_err: Option<KernelGovernanceError> = None;
        let mut deny = |err: KernelGovernanceError| {
            effect = effect.combine_forbid_overrides(PolicyEffect::Deny);
            if first_err.is_none() {
                first_err = Some(err);
            }
        };

        if req.required_tier > req.session_max_tier {
            deny(KernelGovernanceError::TierDenied {
                action: req.action_name.to_owned(),
                required: req.required_tier,
                allowed: req.session_max_tier,
            });
        }

        if !check_mutation_approval_gate(req.required_tier, req.req_flags, req.session_flags) {
            deny(KernelGovernanceError::ApprovalRequired {
                action: req.action_name.to_owned(),
            });
        }

        if !check_precondition_etag_matches(meta.precondition_etag, meta.actual_etag) {
            deny(KernelGovernanceError::PreconditionFailed(format!(
                "precondition_etag mismatch for `{}`",
                req.action_name
            )));
        }

        if !meta
            .budget
            .allows_request(req.target_uris.len(), meta.estimated_bytes)
        {
            deny(KernelGovernanceError::BudgetExceeded(format!(
                "blast-radius ceiling exceeded for `{}`",
                req.action_name
            )));
        }

        if req.requires_safelist
            && let Err(d) = policy.require_mutation_safelist()
        {
            deny(KernelGovernanceError::PolicyDenied(d));
        }

        for uri in req.target_uris {
            if let Err(d) = policy.check_target_allowed(uri, req.destructive) {
                deny(KernelGovernanceError::PolicyDenied(d));
                break;
            }
        }

        if !effect.is_explicit_allow() {
            let err = first_err.unwrap_or_else(|| {
                KernelGovernanceError::PermitInvalid("fail-closed Kleene deny".to_owned())
            });
            let _ = ledger.append_receipt(make_receipt("DENY", format!("{err}")));
            return Err(err);
        }

        // Strict fail-closed auditability: ALLOW receipt MUST persist before minting KernelPermit!
        let _ = ledger.append_receipt(make_receipt("ALLOW", "pdp_authorized".to_owned()))?;

        let ttl = meta
            .permit_ttl_secs
            .unwrap_or(DEFAULT_KERNEL_PERMIT_TTL_SEC)
            .max(1);
        Ok(KernelPermit {
            decision_id: req.decision_id.to_owned(),
            op_id: req.op_id.to_owned(),
            trace_id: req.trace_id.to_owned(),
            action_name: req.action_name.to_owned(),
            tier: req.required_tier,
            policy_sha256,
            issued_epoch_secs: now,
            expires_at_epoch_secs: now.saturating_add(ttl),
            authorized_uris: req.target_uris.to_vec(),
            principal: meta.principal.clone(),
            budget: meta.budget,
            args_sha256: meta.args_sha256.map(str::to_owned),
            _sealed: (),
        })
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;
    use crate::merkle::largest_pow2_lt;

    #[kani::proof]
    fn kani_kernel_pdp_never_permits_unapproved_or_dry_run() {
        let tier_idx: u8 = kani::any();
        kani::assume(tier_idx < 3);
        let tier = match tier_idx {
            0 => ExposureTier::T0ReadOnly,
            1 => ExposureTier::T1Reversible,
            _ => ExposureTier::T2Elevated,
        };
        let req = ApprovalFlags {
            dry_run: kani::any(),
            approve: kani::any(),
        };
        let sess = ApprovalFlags {
            dry_run: kani::any(),
            approve: kani::any(),
        };
        let ok = check_mutation_approval_gate(tier, req, sess);
        if tier != ExposureTier::T0ReadOnly
            && (req.dry_run || !req.approve || sess.dry_run || !sess.approve)
        {
            assert!(!ok);
        }
    }

    #[kani::proof]
    fn kani_kernel_kleene_lattice_axioms() {
        let pick = |v: u8| match v {
            0 => PolicyEffect::Allow,
            1 => PolicyEffect::Deny,
            _ => PolicyEffect::Indeterminate,
        };
        let (ai, bi, ci): (u8, u8, u8) = (kani::any(), kani::any(), kani::any());
        kani::assume(ai < 3 && bi < 3 && ci < 3);
        let (a, b, c) = (pick(ai), pick(bi), pick(ci));
        assert!(a.combine_forbid_overrides(b) == b.combine_forbid_overrides(a));
        assert!(
            a.combine_forbid_overrides(b).combine_forbid_overrides(c)
                == a.combine_forbid_overrides(b.combine_forbid_overrides(c))
        );
        assert!(a.combine_forbid_overrides(PolicyEffect::Deny) == PolicyEffect::Deny);
        assert!(
            !PolicyEffect::Indeterminate
                .combine_forbid_overrides(a)
                .is_explicit_allow()
        );
    }

    #[kani::proof]
    fn kani_kernel_budget_attenuation_monotonic() {
        let a = BlastRadiusBudget {
            max_targets: kani::any(),
            max_bytes: kani::any(),
            max_deletes: kani::any(),
            max_subprocesses: kani::any(),
        };
        let b = BlastRadiusBudget {
            max_targets: kani::any(),
            max_bytes: kani::any(),
            max_deletes: kani::any(),
            max_subprocesses: kani::any(),
        };
        let targets: usize = kani::any();
        let bytes: u64 = kani::any();
        if a.is_subsumed_by(&b) && a.allows_request(targets, bytes) {
            assert!(b.allows_request(targets, bytes));
        }
    }

    #[kani::proof]
    #[kani::unwind(24)]
    fn kani_kernel_merkle_split_invariant() {
        let n: usize = kani::any();
        kani::assume((2..=65_536).contains(&n));
        let k = largest_pow2_lt(n);
        assert!(k.is_power_of_two() && k < n && k >= n / 2);
    }
}
