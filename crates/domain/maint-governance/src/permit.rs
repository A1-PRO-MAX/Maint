//! Compile-time sealed capability token (`GovernancePermit`) & SHA-256 hash-chained decision ledger.

use maint_core::config::Policy;
use maint_core::error::{MaintError, Result};
use maint_core::{
    ExecutionContext, ExposurePolicy, ExposureTier, OutPaths, new_op_id, now_iso_utc,
};
use maint_data::RollingStore;
pub use maint_governance_core::{
    ApprovalFlags, BlastRadiusBudget, GENESIS_HASH, GovernanceErrorCode, MAX_DELEGATION_DEPTH,
    PrincipalContext, PrincipalKind, canonical_args_sha256, check_precondition_etag_matches,
};
use maint_primitives::{GovernancePolicyDenial, GovernancePolicyPort};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::VecDeque;
use std::path::{Path, PathBuf};

/// Canonical governance decision ledger file name under `<out_dir>/logs/`.
pub const FILE_GOVERNANCE_DECISIONS_JSONL: &str =
    maint_core::config::catalog::FILE_GOVERNANCE_DECISIONS_JSONL;

const MAX_GOVERNANCE_LEDGER_ROWS: usize = maint_core::config::catalog::MAX_GOVERNANCE_LEDGER_ROWS;
const GOVERNANCE_LEDGER_SLACK: usize = maint_core::config::catalog::GOVERNANCE_LEDGER_SLACK;

#[inline]
const fn to_core_tier(tier: ExposureTier) -> maint_governance_core::ExposureTier {
    match tier {
        ExposureTier::T0ReadOnly => maint_governance_core::ExposureTier::T0ReadOnly,
        ExposureTier::T1Reversible => maint_governance_core::ExposureTier::T1Reversible,
        ExposureTier::T2Elevated => maint_governance_core::ExposureTier::T2Elevated,
    }
}

/// Optional OCap authorization metadata bound cryptographically into [`GovernancePermit`].
#[derive(Debug, Clone, Default)]
pub struct OcapAuthorizationMeta<'a> {
    pub principal: PrincipalContext,
    pub budget: BlastRadiusBudget,
    pub args_sha256: Option<&'a str>,
    pub target_uris: &'a [String],
    pub precondition_etag: Option<&'a str>,
    pub actual_etag: Option<&'a str>,
    pub idempotency_key: Option<&'a str>,
    pub estimated_bytes: u64,
}

/// Outcome of consulting a bounded [`IdempotencyLedger`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdempotencyLookup {
    /// Key has never been executed; caller may proceed.
    Fresh,
    /// Key was previously executed with identical `args_sha256`; return prior receipt without re-running side effects.
    Replay(ConsumedPermitReceipt),
    /// Key was previously executed with DIFFERENT `args_sha256`; caller MUST fail closed.
    Conflict {
        key: String,
        prior_args_sha256: String,
    },
}

/// Bounded in-memory FIFO-evicting idempotency ledger preventing duplicate AI-Agent mutation retries.
#[derive(Debug, Clone)]
pub struct IdempotencyLedger {
    max_entries: usize,
    order: VecDeque<String>,
    entries: maint_core::FastHashMap<String, (String, ConsumedPermitReceipt)>,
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
            entries: maint_core::FastHashMap::default(),
        }
    }

    #[must_use]
    pub fn lookup(&self, key: &str, args_sha256: &str) -> IdempotencyLookup {
        match self.entries.get(key) {
            None => IdempotencyLookup::Fresh,
            Some((prev_hash, receipt)) if prev_hash == args_sha256 => {
                IdempotencyLookup::Replay(receipt.clone())
            }
            Some((prev_hash, _)) => IdempotencyLookup::Conflict {
                key: key.to_owned(),
                prior_args_sha256: prev_hash.clone(),
            },
        }
    }

    pub fn record(&mut self, key: String, args_sha256: String, receipt: ConsumedPermitReceipt) {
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

    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

fn paths_match_normalized(a: &Path, b: &Path) -> bool {
    let ab = a.as_os_str().as_encoded_bytes();
    let bb = b.as_os_str().as_encoded_bytes();
    if !maint_core::platform_ports()
        .identity
        .path_style
        .case_sensitive
    {
        ab.eq_ignore_ascii_case(bb)
    } else {
        ab == bb
    }
}

/// Resolve `<out_dir>/logs/governance-decisions.jsonl`.
#[must_use]
pub fn governance_decisions_path(out_dir: &Path) -> PathBuf {
    OutPaths::new(out_dir).governance_decisions_jsonl()
}

/// Sealed linear (non-`Clone`) capability token proving a mutation passed [`GovernanceKernel::authorize`].
///
/// The private `_sealed` field prevents forging outside `maint-governance`, while omitting `Clone`
/// prevents replaying a single permit across unrelated mutations.
#[derive(Debug)]
#[must_use = "GovernancePermit MUST be consumed via consume_once() before executing side effects"]
pub struct GovernancePermit {
    decision_id: String,
    op_id: String,
    trace_id: String,
    action_name: String,
    tier: ExposureTier,
    policy_sha256: String,
    issued_utc: String,
    issued_epoch_sec: i64,
    expires_at_epoch_sec: i64,
    authorized_targets: Vec<PathBuf>,
    target_uris: Vec<String>,
    principal: PrincipalContext,
    budget: BlastRadiusBudget,
    args_sha256: Option<String>,
    precondition_etag: Option<String>,
    idempotency_key: Option<String>,
    _sealed: (),
}

/// Receipt proving a [`GovernancePermit`] was consumed once for its authorized action.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConsumedPermitReceipt {
    pub decision_id: String,
    pub op_id: String,
    pub action_name: String,
    pub consumed_utc: String,
}

impl GovernancePermit {
    #[must_use]
    pub fn decision_id(&self) -> &str {
        &self.decision_id
    }

    #[must_use]
    pub fn op_id(&self) -> &str {
        &self.op_id
    }

    #[must_use]
    pub fn trace_id(&self) -> &str {
        &self.trace_id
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
    pub fn policy_sha256(&self) -> &str {
        &self.policy_sha256
    }

    #[must_use]
    pub fn issued_utc(&self) -> &str {
        &self.issued_utc
    }

    #[must_use]
    pub const fn expires_at_epoch_sec(&self) -> i64 {
        self.expires_at_epoch_sec
    }

    #[must_use]
    pub fn is_expired_at(&self, now_epoch_sec: i64) -> bool {
        now_epoch_sec < self.issued_epoch_sec || now_epoch_sec > self.expires_at_epoch_sec
    }

    #[must_use]
    pub fn authorized_targets(&self) -> &[PathBuf] {
        &self.authorized_targets
    }

    #[must_use]
    pub fn target_uris(&self) -> &[String] {
        &self.target_uris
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
    pub fn args_sha256(&self) -> Option<&str> {
        self.args_sha256.as_deref()
    }

    #[must_use]
    pub fn precondition_etag(&self) -> Option<&str> {
        self.precondition_etag.as_deref()
    }

    #[must_use]
    pub fn idempotency_key(&self) -> Option<&str> {
        self.idempotency_key.as_deref()
    }

    /// Monotonically attenuate this linear permit for a delegated sub-agent or narrower scope.
    ///
    /// Consumes `self` by value (preventing parent replay) and enforces:
    /// 1. Parent permit is not expired;
    /// 2. `delegation_depth < MAX_DELEGATION_DEPTH`;
    /// 3. `narrow_budget` is strictly subsumed by `self.budget`;
    /// 4. Every target in `narrow_targets` is contained in `self.authorized_targets` (when parent is target-scoped);
    /// 5. Resulting TTL never exceeds parent's `expires_at_epoch_sec`.
    pub fn attenuate(
        self,
        narrow_targets: &[PathBuf],
        narrow_budget: BlastRadiusBudget,
        max_ttl_sec: i64,
        delegate_to: &str,
    ) -> Result<Self> {
        let now = maint_core::platform_ports().clock.now_utc().timestamp();
        if self.is_expired_at(now) {
            return Err(MaintError::InvalidConfig(format!(
                "governance permit `{}` expired before attenuation",
                self.decision_id
            )));
        }
        if self.principal.delegation_depth >= MAX_DELEGATION_DEPTH {
            return Err(MaintError::InvalidConfig(format!(
                "governance permit `{}` exceeded max OCap delegation depth ({MAX_DELEGATION_DEPTH})",
                self.decision_id
            )));
        }
        if !narrow_budget.is_subsumed_by(&self.budget) {
            return Err(MaintError::InvalidConfig(format!(
                "governance permit `{}` attenuation rejected: child budget exceeds parent ceiling",
                self.decision_id
            )));
        }
        let next_targets = if self.authorized_targets.is_empty() {
            narrow_targets.to_vec()
        } else {
            if narrow_targets.is_empty() {
                return Err(MaintError::InvalidConfig(format!(
                    "governance permit `{}` attenuation rejected: cannot widen scoped targets to empty",
                    self.decision_id
                )));
            }
            for t in narrow_targets {
                if !self
                    .authorized_targets
                    .iter()
                    .any(|parent_t| paths_match_normalized(parent_t, t))
                {
                    return Err(MaintError::InvalidConfig(format!(
                        "governance permit `{}` attenuation rejected: target `{}` not authorized by parent",
                        self.decision_id,
                        t.display()
                    )));
                }
            }
            narrow_targets.to_vec()
        };
        let clamped_ttl = max_ttl_sec.max(1);
        let next_expires = now
            .saturating_add(clamped_ttl)
            .min(self.expires_at_epoch_sec);
        let parent_id = self.principal.principal_id.clone();
        Ok(Self {
            decision_id: self.decision_id,
            op_id: self.op_id,
            trace_id: self.trace_id,
            action_name: self.action_name,
            tier: self.tier,
            policy_sha256: self.policy_sha256,
            issued_utc: self.issued_utc,
            issued_epoch_sec: self.issued_epoch_sec,
            expires_at_epoch_sec: next_expires,
            authorized_targets: next_targets,
            target_uris: self.target_uris,
            principal: PrincipalContext {
                principal_id: delegate_to.to_owned(),
                kind: self.principal.kind,
                session_id: self.principal.session_id,
                delegated_from: Some(parent_id),
                delegation_depth: self.principal.delegation_depth.saturating_add(1),
            },
            budget: narrow_budget,
            args_sha256: self.args_sha256,
            precondition_etag: self.precondition_etag,
            idempotency_key: self.idempotency_key,
            _sealed: (),
        })
    }

    /// Consume this linear capability token by value with full TOCTOU binding checks:
    /// action name, optional bound `args_sha256`, optional bound `target` path, and expiry.
    pub fn consume_for_execution(
        self,
        expected_action: &str,
        expected_args_sha256: Option<&str>,
        expected_target: Option<&Path>,
    ) -> Result<ConsumedPermitReceipt> {
        if self.action_name != expected_action {
            return Err(MaintError::InvalidConfig(format!(
                "governance permit action mismatch: issued for `{}`, attempted `{expected_action}`",
                self.action_name
            )));
        }
        if let Some(ref bound_hash) = self.args_sha256
            && !expected_args_sha256
                .is_some_and(|exp| maint_core::ct_eq_bytes(exp.as_bytes(), bound_hash.as_bytes()))
        {
            return Err(MaintError::InvalidConfig(format!(
                "governance permit `{}` TOCTOU args_sha256 mismatch",
                self.decision_id
            )));
        }
        if let Some(tgt) = expected_target
            && !self.authorized_targets.is_empty()
            && !self
                .authorized_targets
                .iter()
                .any(|allowed| paths_match_normalized(allowed, tgt))
        {
            return Err(MaintError::InvalidConfig(format!(
                "governance permit `{}` TOCTOU target `{}` not in authorized_targets",
                self.decision_id,
                tgt.display()
            )));
        }
        let now = maint_core::platform_ports().clock.now_utc().timestamp();
        if self.is_expired_at(now) {
            return Err(MaintError::InvalidConfig(format!(
                "governance permit `{}` expired before execution",
                self.decision_id
            )));
        }
        Ok(ConsumedPermitReceipt {
            decision_id: self.decision_id,
            op_id: self.op_id,
            action_name: self.action_name,
            consumed_utc: now_iso_utc(),
        })
    }

    /// Consume this linear capability token by value for `expected_action`, rejecting action mismatch or expiry.
    pub fn consume_once(self, expected_action: &str) -> Result<ConsumedPermitReceipt> {
        self.consume_for_execution(expected_action, None, None)
    }
}

/// Input authorization request submitted to [`GovernanceKernel`].
#[derive(Debug, Clone)]
pub struct GovernanceRequest<'a> {
    pub op_id: &'a str,
    pub action_name: &'a str,
    pub required_tier: ExposureTier,
    pub dry_run: bool,
    pub approve: bool,
    pub target_paths: &'a [PathBuf],
    pub requires_safelist: bool,
    pub requires_delete_tree_guard: bool,
}

/// Immutable SHA-256 hash-chained decision receipt persisted to `governance-decisions.jsonl`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GovernanceDecisionReceipt {
    pub schema: u32,
    pub decision_id: String,
    pub ts_utc: String,
    pub op_id: String,
    pub trace_id: String,
    pub action: String,
    pub tier: String,
    pub outcome: String,
    pub reason: String,
    pub policy_sha256: String,
    pub target_count: usize,
    pub prev_hash: String,
    pub receipt_hash: String,
}

fn compute_receipt_hash(r: &GovernanceDecisionReceipt) -> String {
    let mut hasher = Sha256::new();
    let update_field = |h: &mut Sha256, bytes: &[u8]| {
        let len_u32 = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
        h.update(len_u32.to_le_bytes());
        h.update(bytes);
    };
    hasher.update(b"MGVR1\0");
    hasher.update(r.schema.to_le_bytes());
    update_field(&mut hasher, r.decision_id.as_bytes());
    update_field(&mut hasher, r.ts_utc.as_bytes());
    update_field(&mut hasher, r.op_id.as_bytes());
    update_field(&mut hasher, r.trace_id.as_bytes());
    update_field(&mut hasher, r.action.as_bytes());
    update_field(&mut hasher, r.tier.as_bytes());
    update_field(&mut hasher, r.outcome.as_bytes());
    update_field(&mut hasher, r.reason.as_bytes());
    update_field(&mut hasher, r.policy_sha256.as_bytes());
    hasher.update((r.target_count as u64).to_le_bytes());
    update_field(&mut hasher, r.prev_hash.as_bytes());
    let digest = hasher.finalize();
    let mut hex_out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(hex_out, "{b:02x}");
    }
    hex_out
}

fn kernel_error_to_maint_error(err: maint_governance_core::KernelGovernanceError) -> MaintError {
    match err {
        maint_governance_core::KernelGovernanceError::ApprovalRequired { action } => {
            MaintError::ApprovalRequired { op: action }
        }
        maint_governance_core::KernelGovernanceError::PolicyDenied(
            maint_governance_core::KernelPolicyDenial::ProtectedTarget { uri },
        ) => MaintError::ProtectedPath { path: uri },
        other => MaintError::InvalidConfig(other.to_string()),
    }
}

struct HostPolicyKernelAdapter<'a> {
    inner: &'a dyn GovernancePolicyPort,
}

impl maint_governance_core::KernelPolicyPort for HostPolicyKernelAdapter<'_> {
    fn policy_fingerprint(&self) -> String {
        self.inner.policy_fingerprint()
    }

    fn require_mutation_safelist(
        &self,
    ) -> std::result::Result<(), maint_governance_core::KernelPolicyDenial> {
        self.inner.require_mutation_safelist().map_err(|d| match d {
            GovernancePolicyDenial::SafelistMissing(m) => {
                maint_governance_core::KernelPolicyDenial::SafelistMissing(m)
            }
            GovernancePolicyDenial::ProtectedPath { path } => {
                maint_governance_core::KernelPolicyDenial::ProtectedTarget { uri: path }
            }
            GovernancePolicyDenial::InvalidPolicy(m) => {
                maint_governance_core::KernelPolicyDenial::InvalidPolicy(m)
            }
        })
    }

    fn check_target_allowed(
        &self,
        target_uri: &str,
        destructive: bool,
    ) -> std::result::Result<(), maint_governance_core::KernelPolicyDenial> {
        let p = Path::new(target_uri);
        let res = if destructive {
            self.inner.check_safe_to_delete_tree(p)
        } else {
            self.inner.check_unprotected(p)
        };
        res.map_err(|d| match d {
            GovernancePolicyDenial::SafelistMissing(m) => {
                maint_governance_core::KernelPolicyDenial::SafelistMissing(m)
            }
            GovernancePolicyDenial::ProtectedPath { path } => {
                maint_governance_core::KernelPolicyDenial::ProtectedTarget { uri: path }
            }
            GovernancePolicyDenial::InvalidPolicy(m) => {
                maint_governance_core::KernelPolicyDenial::InvalidPolicy(m)
            }
        })
    }
}

struct PalClockAdapter;

impl maint_governance_core::MonotonicClockPort for PalClockAdapter {
    fn now_epoch_secs(&self) -> i64 {
        maint_core::platform_ports().clock.now_utc().timestamp()
    }
}

struct HostRollingLedgerAdapter<'a> {
    ledger_path: Option<&'a Path>,
    ts_utc: &'a str,
}

impl maint_governance_core::GovernanceLedgerPort for HostRollingLedgerAdapter<'_> {
    fn append_receipt(
        &mut self,
        mut receipt: maint_governance_core::KernelDecisionReceipt,
    ) -> std::result::Result<
        maint_governance_core::KernelDecisionReceipt,
        maint_governance_core::KernelGovernanceError,
    > {
        let host_receipt = GovernanceDecisionReceipt {
            schema: receipt.schema,
            decision_id: receipt.decision_id.clone(),
            ts_utc: self.ts_utc.to_owned(),
            op_id: receipt.op_id.clone(),
            trace_id: receipt.trace_id.clone(),
            action: receipt.action.clone(),
            tier: receipt.tier.clone(),
            outcome: receipt.outcome.clone(),
            reason: receipt.reason.clone(),
            policy_sha256: receipt.policy_sha256.clone(),
            target_count: receipt.target_count,
            prev_hash: String::new(),
            receipt_hash: String::new(),
        };
        let persisted =
            append_decision_receipt_at(self.ledger_path, host_receipt).map_err(|e| {
                maint_governance_core::KernelGovernanceError::LedgerWriteFailed(e.to_string())
            })?;
        receipt.prev_hash = persisted.prev_hash;
        receipt.receipt_hash = persisted.receipt_hash;
        Ok(receipt)
    }
}

fn append_decision_receipt_at(
    ledger_path: Option<&Path>,
    mut receipt: GovernanceDecisionReceipt,
) -> Result<GovernanceDecisionReceipt> {
    let Some(path) = ledger_path else {
        receipt.prev_hash = GENESIS_HASH.to_owned();
        receipt.receipt_hash = compute_receipt_hash(&receipt);
        return Ok(receipt);
    };
    let store = RollingStore::<GovernanceDecisionReceipt>::new(path, MAX_GOVERNANCE_LEDGER_ROWS)
        .with_compaction_slack(GOVERNANCE_LEDGER_SLACK);
    let lock_key = store.lock_key();
    maint_core::platform_ports()
        .lock
        .with_lock(&lock_key, 1500, &mut || {
            let prev = store
                .read_tail(1)
                .into_iter()
                .next()
                .map_or_else(|| GENESIS_HASH.to_owned(), |last| last.receipt_hash);
            receipt.prev_hash = prev;
            receipt.receipt_hash = compute_receipt_hash(&receipt);
            let _ = store.append_capped(&receipt)?;
            Ok(())
        })?;
    Ok(receipt)
}

/// Pure fail-closed approval predicate delegated directly to [`maint_governance_core::check_mutation_approval_gate`]
/// (zero-syscall, zero-allocation so Kani symbolically proves all Boolean/tier combinations).
#[doc(hidden)]
#[inline]
#[must_use]
pub const fn check_mutation_approval_gate(
    required_tier: ExposureTier,
    req: ApprovalFlags,
    ctx: ApprovalFlags,
) -> bool {
    maint_governance_core::check_mutation_approval_gate(to_core_tier(required_tier), req, ctx)
}

/// Central Policy Decision Point (PDP) exclusively authorized to mint [`GovernancePermit`].
pub struct GovernanceKernel;

impl GovernanceKernel {
    /// Authorize a mutating operation under an active [`ExecutionContext`] against any
    /// domain-agnostic [`GovernancePolicyPort`], appending a SHA-256 hash-chained receipt.
    pub fn authorize_port(
        ctx: &ExecutionContext<'_>,
        policy: &dyn GovernancePolicyPort,
        ledger_path: Option<&Path>,
        req: &GovernanceRequest<'_>,
    ) -> Result<GovernancePermit> {
        Self::authorize_ocap_port(
            ctx,
            policy,
            ledger_path,
            req,
            &OcapAuthorizationMeta::default(),
        )
    }

    /// Full AI-Agent-Native OCap PDP authorization delegated 100% to Layer 0
    /// [`maint_governance_core::KernelGovernancePdp::authorize`] (single source of truth).
    pub fn authorize_ocap_port(
        ctx: &ExecutionContext<'_>,
        policy: &dyn GovernancePolicyPort,
        ledger_path: Option<&Path>,
        req: &GovernanceRequest<'_>,
        meta: &OcapAuthorizationMeta<'_>,
    ) -> Result<GovernancePermit> {
        let decision_id = new_op_id("gov");
        let ts_utc = now_iso_utc();
        let trace_id = if ctx.trace_id.is_empty() {
            maint_core::current_trace_context()
                .trace_id
                .unwrap_or_else(|| decision_id.clone())
        } else {
            ctx.trace_id.clone()
        };
        let op_id = if req.op_id.trim().is_empty() {
            decision_id.clone()
        } else {
            req.op_id.to_owned()
        };

        // Host ExecutionContext cancellation check before entering Layer 0 PDP.
        if let Err(err) = ctx.check_cancelled("governance-pdp") {
            let _ = append_decision_receipt_at(
                ledger_path,
                GovernanceDecisionReceipt {
                    schema: 1,
                    decision_id,
                    ts_utc,
                    op_id,
                    trace_id,
                    action: req.action_name.to_owned(),
                    tier: to_core_tier(req.required_tier).as_str().to_owned(),
                    outcome: "DENY".to_owned(),
                    reason: err.to_string(),
                    policy_sha256: policy.policy_fingerprint(),
                    target_count: req.target_paths.len(),
                    prev_hash: String::new(),
                    receipt_hash: String::new(),
                },
            );
            return Err(err);
        }

        let target_strs: Vec<String> = req
            .target_paths
            .iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect();
        let core_policy = HostPolicyKernelAdapter { inner: policy };
        let mut core_ledger = HostRollingLedgerAdapter {
            ledger_path,
            ts_utc: &ts_utc,
        };
        let core_clock = PalClockAdapter;
        let core_req = maint_governance_core::KernelRequest {
            decision_id: &decision_id,
            op_id: &op_id,
            trace_id: &trace_id,
            action_name: req.action_name,
            required_tier: to_core_tier(req.required_tier),
            session_max_tier: to_core_tier(ctx.exposure.tier),
            req_flags: ApprovalFlags {
                dry_run: req.dry_run,
                approve: req.approve,
            },
            session_flags: ApprovalFlags {
                dry_run: ctx.exposure.dry_run,
                approve: ctx.exposure.approve,
            },
            target_uris: &target_strs,
            destructive: req.requires_delete_tree_guard,
            requires_safelist: req.requires_safelist,
        };
        let core_meta = maint_governance_core::OcapRequestMeta {
            principal: meta.principal.clone(),
            budget: meta.budget,
            args_sha256: meta.args_sha256,
            precondition_etag: meta.precondition_etag,
            actual_etag: meta.actual_etag,
            estimated_bytes: meta.estimated_bytes,
            estimated_deletes: if req.requires_delete_tree_guard {
                req.target_paths.len()
            } else {
                0
            },
            requested_subprocesses: 0,
            enforce_zero_pty: true,
            allow_empty_targets: !req.requires_delete_tree_guard || req.target_paths.is_empty(),
            cap_binding: None,
            permit_ttl_secs: Some(maint_core::config::catalog::DEFAULT_GOVERNANCE_PERMIT_TTL_SEC),
            domain_id: 0,
            manifest_id: 0,
        };
        let kernel_permit = maint_governance_core::KernelGovernancePdp::authorize(
            &core_policy,
            &mut core_ledger,
            &core_clock,
            &core_req,
            &core_meta,
        )
        .map_err(kernel_error_to_maint_error)?;

        let host_permit = GovernancePermit {
            decision_id: kernel_permit.decision_id().to_owned(),
            op_id: kernel_permit.op_id().to_owned(),
            trace_id,
            action_name: kernel_permit.action_name().to_owned(),
            tier: req.required_tier,
            policy_sha256: policy.policy_fingerprint(),
            issued_utc: ts_utc,
            issued_epoch_sec: kernel_permit.issued_epoch_secs(),
            expires_at_epoch_sec: kernel_permit.expires_at_epoch_secs(),
            authorized_targets: req.target_paths.to_vec(),
            target_uris: meta.target_uris.to_vec(),
            principal: kernel_permit.principal().clone(),
            budget: kernel_permit.budget(),
            args_sha256: kernel_permit.args_sha256().map(str::to_owned),
            precondition_etag: meta.precondition_etag.map(str::to_owned),
            idempotency_key: meta.idempotency_key.map(str::to_owned),
            _sealed: (),
        };
        kernel_permit.hand_off_to_host_adapter();
        Ok(host_permit)
    }

    /// Authorize a mutating operation under an active [`ExecutionContext`], appending a
    /// tamper-evident SHA-256 hash-chained receipt to `<out_dir>/logs/governance-decisions.jsonl`.
    pub fn authorize(
        ctx: &ExecutionContext<'_>,
        policy: &Policy,
        out_dir: Option<&Path>,
        req: &GovernanceRequest<'_>,
    ) -> Result<GovernancePermit> {
        let ledger_path = out_dir.map(governance_decisions_path);
        Self::authorize_port(ctx, policy, ledger_path.as_deref(), req)
    }

    /// Authorize and immediately consume a linear [`GovernancePermit`] under an active [`ExecutionContext`],
    /// returning a [`ConsumedPermitReceipt`] proving PDP authorization and anti-replay consumption.
    pub fn authorize_and_consume(
        ctx: &ExecutionContext<'_>,
        policy: &Policy,
        out_dir: Option<&Path>,
        req: &GovernanceRequest<'_>,
    ) -> Result<ConsumedPermitReceipt> {
        let permit = Self::authorize(ctx, policy, out_dir, req)?;
        permit.consume_once(req.action_name)
    }

    /// Convenience entrypoint for direct CLI/service callers without a pre-existing [`ExecutionContext`].
    pub fn authorize_standalone(
        policy: &Policy,
        out_dir: Option<&Path>,
        req: &GovernanceRequest<'_>,
    ) -> Result<GovernancePermit> {
        let ctx = ExecutionContext::enter(
            None,
            None,
            None,
            ExposurePolicy {
                tier: req.required_tier,
                dry_run: req.dry_run,
                approve: req.approve,
                ..Default::default()
            },
            None,
        );
        Self::authorize(&ctx, policy, out_dir, req)
    }

    /// Authorize and consume a linear [`GovernancePermit`] in a single atomic call for standalone executors.
    pub fn authorize_standalone_and_consume(
        policy: &Policy,
        out_dir: Option<&Path>,
        req: &GovernanceRequest<'_>,
    ) -> Result<ConsumedPermitReceipt> {
        let permit = Self::authorize_standalone(policy, out_dir, req)?;
        permit.consume_once(req.action_name)
    }
}

/// Cryptographic integrity audit result for `<out_dir>/logs/governance-decisions.jsonl`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct GovernanceChainAudit {
    pub ok: bool,
    pub total_records: usize,
    pub allow_count: usize,
    pub deny_count: usize,
    pub broken_links: usize,
    pub tampered_hashes: usize,
    pub head_hash: String,
}

/// Verify every `prevHash` link and SHA-256 `receiptHash` in `<out_dir>/logs/governance-decisions.jsonl`.
#[must_use]
pub fn verify_governance_ledger_chain(out_dir: &Path) -> GovernanceChainAudit {
    let path = governance_decisions_path(out_dir);
    if !path.is_file() {
        return GovernanceChainAudit {
            ok: true,
            total_records: 0,
            allow_count: 0,
            deny_count: 0,
            broken_links: 0,
            tampered_hashes: 0,
            head_hash: GENESIS_HASH.to_owned(),
        };
    }
    let Ok(raw_text) = std::fs::read_to_string(&path) else {
        return GovernanceChainAudit {
            ok: false,
            total_records: 0,
            allow_count: 0,
            deny_count: 0,
            broken_links: 0,
            tampered_hashes: 1,
            head_hash: GENESIS_HASH.to_owned(),
        };
    };
    let mut rows: Vec<GovernanceDecisionReceipt> = Vec::new();
    let mut allow_count = 0usize;
    let mut deny_count = 0usize;
    let mut broken_links = 0usize;
    let mut tampered_hashes = 0usize;
    for raw_line in maint_core::strip_utf8_bom(&raw_text).lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        match maint_core::from_json_bytes::<GovernanceDecisionReceipt>(trimmed.as_bytes()) {
            Ok(row) => rows.push(row),
            Err(_) => {
                // Fail-closed: any corrupted/unparseable JSONL line breaks tamper-evidence.
                tampered_hashes += 1;
            }
        }
    }
    let mut expected_prev: Option<String> = None;
    let mut head_hash = GENESIS_HASH.to_owned();

    for (idx, row) in rows.iter().enumerate() {
        if row.outcome == "ALLOW" {
            allow_count += 1;
        } else {
            deny_count += 1;
        }
        if let Some(ref prev) = expected_prev {
            if row.prev_hash != *prev {
                broken_links += 1;
            }
        } else if idx == 0
            && rows.len() < MAX_GOVERNANCE_LEDGER_ROWS
            && row.prev_hash != GENESIS_HASH
        {
            broken_links += 1;
        }
        let recomputed = compute_receipt_hash(row);
        if row.receipt_hash != recomputed {
            tampered_hashes += 1;
        }
        expected_prev = Some(row.receipt_hash.clone());
        head_hash = row.receipt_hash.clone();
    }

    GovernanceChainAudit {
        ok: broken_links == 0 && tampered_hashes == 0,
        total_records: rows.len(),
        allow_count,
        deny_count,
        broken_links,
        tampered_hashes,
        head_hash,
    }
}

/// Compute an RFC 6962 [`crate::merkle::MerkleTreeHead`] checkpoint over all receipts in `governance-decisions.jsonl`.
#[must_use]
pub fn compute_governance_merkle_head(out_dir: &Path) -> crate::merkle::MerkleTreeHead {
    let path = governance_decisions_path(out_dir);
    let rows = if path.is_file() {
        RollingStore::<GovernanceDecisionReceipt>::new(&path, MAX_GOVERNANCE_LEDGER_ROWS).read_all()
    } else {
        Vec::new()
    };
    let leaves: Vec<crate::merkle::Hash32> = rows
        .iter()
        .map(|r| crate::merkle::hash_leaf(r.receipt_hash.as_bytes()))
        .collect();
    let root = crate::merkle::merkle_root_from_leaves(&leaves);
    crate::merkle::MerkleTreeHead {
        schema: 1,
        tree_size: leaves.len(),
        root_hex: crate::merkle::hash32_to_hex(&root),
        ts_utc: now_iso_utc(),
    }
}
