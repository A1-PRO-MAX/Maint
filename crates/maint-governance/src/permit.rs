//! Compile-time sealed capability token (`GovernancePermit`) & SHA-256 hash-chained decision ledger.

use crate::analyzer::PolicyEffect;
use maint_core::config::Policy;
use maint_core::error::{MaintError, Result};
use maint_core::{
    ExecutionContext, ExposurePolicy, ExposureTier, OutPaths, new_op_id, now_iso_utc,
};
use maint_data::RollingStore;
use maint_primitives::{GovernancePolicyDenial, GovernancePolicyPort};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::VecDeque;
use std::path::{Path, PathBuf};

/// Canonical governance decision ledger file name under `<out_dir>/logs/`.
pub const FILE_GOVERNANCE_DECISIONS_JSONL: &str =
    maint_core::config::catalog::FILE_GOVERNANCE_DECISIONS_JSONL;

/// Canonical 64-zero genesis hash anchoring the first decision receipt in a fresh ledger.
pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

const MAX_GOVERNANCE_LEDGER_ROWS: usize = maint_core::config::catalog::MAX_GOVERNANCE_LEDGER_ROWS;
const GOVERNANCE_LEDGER_SLACK: usize = maint_core::config::catalog::GOVERNANCE_LEDGER_SLACK;

/// Maximum monotonic OCap delegation depth for attenuated permits (`GovernancePermit::attenuate`).
pub const MAX_DELEGATION_DEPTH: u8 = 8;

/// Actor class requesting capability authorization from [`GovernanceKernel`].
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

/// Identity & OCap delegation provenance bound into every [`GovernancePermit`] and ledger receipt.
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
            principal_id: "local-cli".to_owned(),
            kind: PrincipalKind::HumanCli,
            session_id: None,
            delegated_from: None,
            delegation_depth: 0,
        }
    }
}

/// Quantitative blast-radius ceiling enforced monotonically across [`GovernancePermit::attenuate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BlastRadiusBudget {
    pub max_targets: usize,
    pub max_bytes: u64,
    pub max_deletes: usize,
    pub max_subprocesses: u32,
}

impl BlastRadiusBudget {
    /// Unbounded ceiling used when callers do not restrict quantitative blast radius.
    #[must_use]
    pub const fn unbounded() -> Self {
        Self {
            max_targets: usize::MAX,
            max_bytes: u64::MAX,
            max_deletes: usize::MAX,
            max_subprocesses: u32::MAX,
        }
    }

    /// Strict zero-subprocess, bounded-mutation budget suitable for AI Agent MCP invocations.
    #[must_use]
    pub const fn zero_pty_bounded(max_targets: usize, max_bytes: u64, max_deletes: usize) -> Self {
        Self {
            max_targets,
            max_bytes,
            max_deletes,
            max_subprocesses: 0,
        }
    }

    /// True iff `self` is monotonically no wider than `parent` in every dimension (OCap attenuation law).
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

/// Compute a deterministic SHA-256 hex digest binding `(action_name, canonical_args)` against TOCTOU.
#[must_use]
pub fn canonical_args_sha256(action_name: &str, canonical_args: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(action_name.as_bytes());
    hasher.update(b"\x1f");
    hasher.update(canonical_args.as_bytes());
    let digest = hasher.finalize();
    let mut hex_out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(hex_out, "{b:02x}");
    }
    hex_out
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
    if cfg!(windows) {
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
        now_epoch_sec > self.expires_at_epoch_sec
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
            && expected_args_sha256 != Some(bound_hash.as_str())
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
    hasher.update(r.schema.to_string().as_bytes());
    hasher.update(b"|");
    hasher.update(r.decision_id.as_bytes());
    hasher.update(b"|");
    hasher.update(r.ts_utc.as_bytes());
    hasher.update(b"|");
    hasher.update(r.op_id.as_bytes());
    hasher.update(b"|");
    hasher.update(r.trace_id.as_bytes());
    hasher.update(b"|");
    hasher.update(r.action.as_bytes());
    hasher.update(b"|");
    hasher.update(r.tier.as_bytes());
    hasher.update(b"|");
    hasher.update(r.outcome.as_bytes());
    hasher.update(b"|");
    hasher.update(r.reason.as_bytes());
    hasher.update(b"|");
    hasher.update(r.policy_sha256.as_bytes());
    hasher.update(b"|");
    hasher.update(r.target_count.to_string().as_bytes());
    hasher.update(b"|");
    hasher.update(r.prev_hash.as_bytes());
    let digest = hasher.finalize();
    let mut hex_out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(hex_out, "{b:02x}");
    }
    hex_out
}

fn denial_to_error(denial: GovernancePolicyDenial) -> MaintError {
    match denial {
        GovernancePolicyDenial::SafelistMissing(msg)
        | GovernancePolicyDenial::InvalidPolicy(msg) => MaintError::InvalidConfig(msg),
        GovernancePolicyDenial::ProtectedPath { path } => MaintError::ProtectedPath { path },
    }
}

fn tier_str(tier: ExposureTier) -> &'static str {
    match tier {
        ExposureTier::T0ReadOnly => "T0",
        ExposureTier::T1Reversible => "T1",
        ExposureTier::T2Elevated => "T2",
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

/// Compact approval flags pair (`dry_run`, `approve`) for fail-closed PDP gating.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ApprovalFlags {
    pub dry_run: bool,
    pub approve: bool,
}

/// Pure fail-closed approval predicate enforced by [`GovernanceKernel::authorize_port`]
/// (zero-syscall, zero-allocation so Kani symbolically proves all Boolean/tier combinations).
#[inline]
#[must_use]
pub(crate) const fn check_mutation_approval_gate(
    required_tier: ExposureTier,
    req: ApprovalFlags,
    ctx: ApprovalFlags,
) -> bool {
    matches!(required_tier, ExposureTier::T0ReadOnly)
        || (!req.dry_run && req.approve && !ctx.dry_run && ctx.approve)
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

    /// Full AI-Agent-Native OCap PDP authorization with Kleene Forbid-Overrides-Permit lattice,
    /// blast-radius ceilings, CAS `precondition_etag`, cryptographic TOCTOU binding, and
    /// fail-closed audit ledger persistence.
    pub fn authorize_ocap_port(
        ctx: &ExecutionContext<'_>,
        policy: &dyn GovernancePolicyPort,
        ledger_path: Option<&Path>,
        req: &GovernanceRequest<'_>,
        meta: &OcapAuthorizationMeta<'_>,
    ) -> Result<GovernancePermit> {
        let decision_id = new_op_id("gov");
        let ts_utc = now_iso_utc();
        let policy_sha256 = policy.policy_fingerprint();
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

        let make_receipt = |outcome: &str, reason: String| GovernanceDecisionReceipt {
            schema: 1,
            decision_id: decision_id.clone(),
            ts_utc: ts_utc.clone(),
            op_id: op_id.clone(),
            trace_id: trace_id.clone(),
            action: req.action_name.to_owned(),
            tier: tier_str(req.required_tier).to_owned(),
            outcome: outcome.to_owned(),
            reason,
            policy_sha256: policy_sha256.clone(),
            target_count: req.target_paths.len(),
            prev_hash: String::new(),
            receipt_hash: String::new(),
        };

        let mut effect = PolicyEffect::Allow;
        let mut first_denial: Option<MaintError> = None;
        let mut record_deny = |err: MaintError| {
            effect = effect.combine_forbid_overrides(PolicyEffect::Deny);
            if first_denial.is_none() {
                first_denial = Some(err);
            }
        };

        if let Err(err) = ctx.check_cancelled("governance-pdp") {
            record_deny(err);
        }

        if let Err(err) = ctx
            .exposure
            .require_tier(req.required_tier, req.action_name)
        {
            record_deny(err);
        }

        // Fail-closed mutation invariant: >= T1 mutations MUST have dry_run=false AND approve=true.
        if !check_mutation_approval_gate(
            req.required_tier,
            ApprovalFlags {
                dry_run: req.dry_run,
                approve: req.approve,
            },
            ApprovalFlags {
                dry_run: ctx.exposure.dry_run,
                approve: ctx.exposure.approve,
            },
        ) {
            record_deny(MaintError::ApprovalRequired {
                op: req.action_name.to_owned(),
            });
        }

        if !check_precondition_etag_matches(meta.precondition_etag, meta.actual_etag) {
            record_deny(MaintError::InvalidConfig(format!(
                "precondition_etag mismatch for `{}`: expected {:?}, observed {:?}",
                req.action_name, meta.precondition_etag, meta.actual_etag
            )));
        }

        if !meta
            .budget
            .allows_request(req.target_paths.len(), meta.estimated_bytes)
        {
            record_deny(MaintError::InvalidConfig(format!(
                "blast-radius budget exceeded for `{}` (targets={}, est_bytes={})",
                req.action_name,
                req.target_paths.len(),
                meta.estimated_bytes
            )));
        }

        if req.requires_safelist
            && let Err(denial) = policy.require_mutation_safelist()
        {
            record_deny(denial_to_error(denial));
        }

        for target in req.target_paths {
            let check = if req.requires_delete_tree_guard {
                policy.check_safe_to_delete_tree(target)
            } else {
                policy.check_unprotected(target)
            };
            if let Err(denial) = check {
                record_deny(denial_to_error(denial));
                break;
            }
        }

        if !effect.is_explicit_allow() {
            let err = first_denial.unwrap_or_else(|| {
                MaintError::InvalidConfig(format!(
                    "governance PDP denied `{}` via fail-closed Kleene lattice",
                    req.action_name
                ))
            });
            let _ = append_decision_receipt_at(ledger_path, make_receipt("DENY", err.to_string()));
            return Err(err);
        }

        // Strict fail-closed auditability: if ALLOW receipt persistence fails, refuse to mint permit!
        let _persisted = append_decision_receipt_at(
            ledger_path,
            make_receipt("ALLOW", "pdp_authorized".to_owned()),
        )?;

        let issued_epoch = maint_core::platform_ports().clock.now_utc().timestamp();
        Ok(GovernancePermit {
            decision_id,
            op_id,
            trace_id,
            action_name: req.action_name.to_owned(),
            tier: req.required_tier,
            policy_sha256,
            issued_utc: ts_utc,
            expires_at_epoch_sec: issued_epoch
                .saturating_add(maint_core::config::catalog::DEFAULT_GOVERNANCE_PERMIT_TTL_SEC),
            authorized_targets: req.target_paths.to_vec(),
            target_uris: meta.target_uris.to_vec(),
            principal: meta.principal.clone(),
            budget: meta.budget,
            args_sha256: meta.args_sha256.map(str::to_owned),
            precondition_etag: meta.precondition_etag.map(str::to_owned),
            idempotency_key: meta.idempotency_key.map(str::to_owned),
            _sealed: (),
        })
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

#[cfg(test)]
mod port_tests {
    use super::*;

    struct CustomMockPolicy {
        protected: String,
    }

    impl GovernancePolicyPort for CustomMockPolicy {
        fn policy_fingerprint(&self) -> String {
            "custom-policy-sha256".to_owned()
        }

        fn require_mutation_safelist(&self) -> std::result::Result<(), GovernancePolicyDenial> {
            Ok(())
        }

        fn check_safe_to_delete_tree(
            &self,
            path: &Path,
        ) -> std::result::Result<(), GovernancePolicyDenial> {
            self.check_unprotected(path)
        }

        fn check_unprotected(
            &self,
            path: &Path,
        ) -> std::result::Result<(), GovernancePolicyDenial> {
            let s = path.to_string_lossy();
            if s.starts_with(&self.protected) {
                Err(GovernancePolicyDenial::ProtectedPath {
                    path: s.into_owned(),
                })
            } else {
                Ok(())
            }
        }
    }

    #[test]
    fn authorize_port_works_without_host_policy_and_enforces_consume_once() {
        let pol = CustomMockPolicy {
            protected: "/protected".to_owned(),
        };
        let ctx = ExecutionContext::enter(
            None,
            None,
            None,
            ExposurePolicy {
                tier: ExposureTier::T1Reversible,
                dry_run: false,
                approve: true,
                ..Default::default()
            },
            None,
        );
        let safe_target = vec![PathBuf::from("/tmp/scratch")];
        let req = GovernanceRequest {
            op_id: "op-port-1",
            action_name: "custom.action",
            required_tier: ExposureTier::T1Reversible,
            dry_run: false,
            approve: true,
            target_paths: &safe_target,
            requires_safelist: true,
            requires_delete_tree_guard: true,
        };
        let permit = GovernanceKernel::authorize_port(&ctx, &pol, None, &req);
        assert!(permit.is_ok());
        if let Ok(p) = permit {
            assert_eq!(p.policy_sha256(), "custom-policy-sha256");
            assert!(p.consume_once("custom.action").is_ok());
        }

        let blocked_target = vec![PathBuf::from("/protected/secret")];
        let blocked_req = GovernanceRequest {
            target_paths: &blocked_target,
            ..req
        };
        assert!(GovernanceKernel::authorize_port(&ctx, &pol, None, &blocked_req).is_err());
    }
}
