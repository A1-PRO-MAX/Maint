//! Compile-time sealed capability token (`GovernancePermit`) & SHA-256 hash-chained decision ledger.

use crate::ledger_io::{GovernanceDecisionReceipt, record_decision_receipt_with_policy};
use maint_core::config::GovernanceRuntimeCfg;
use maint_core::error::{MaintError, Result};
use maint_core::{ExecutionContext, ExposureTier, new_op_id, now_iso_utc};
pub use maint_governance_core::{
    ApprovalFlags, BlastRadiusBudget, GENESIS_HASH, GovernanceErrorCode, MAX_DELEGATION_DEPTH,
    PrincipalContext, PrincipalKind, canonical_args_sha256, check_precondition_etag_matches,
};
use maint_primitives::{GovernancePolicyDenial, GovernancePolicyPort, strings};
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::path::{Path, PathBuf};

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

fn paths_match_normalized(left_path: &Path, right_path: &Path) -> bool {
    let left_bytes = left_path.as_os_str().as_encoded_bytes();
    let right_bytes = right_path.as_os_str().as_encoded_bytes();
    if !maint_core::platform_ports()
        .identity
        .path_style
        .case_sensitive
    {
        left_bytes.eq_ignore_ascii_case(right_bytes)
    } else {
        left_bytes == right_bytes
    }
}

/// Sealed linear (non-`Clone`) capability token proving a mutation passed [`GovernanceKernel::authorize_with_runtime`].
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

impl ConsumedPermitReceipt {
    /// Convert a host consumed receipt into a bare-metal [`maint_governance_core::KernelConsumedReceipt`]
    /// for shared [`maint_governance_core::IdempotencyLedger`] tracking.
    #[must_use]
    pub fn to_kernel_receipt(
        &self,
        principal_id: &str,
        consumed_epoch_secs: i64,
    ) -> maint_governance_core::KernelConsumedReceipt {
        maint_governance_core::KernelConsumedReceipt {
            decision_id: self.decision_id.clone(),
            op_id: self.op_id.clone(),
            action_name: self.action_name.clone(),
            principal_id: principal_id.to_owned(),
            consumed_epoch_secs,
        }
    }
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

    /// Validate an individual target inside a batch-scoped linear permit without consuming `self`.
    pub fn verify_target_item(&self, expected_action: &str, target: &Path) -> Result<()> {
        if self.action_name != expected_action {
            return Err(MaintError::GovernanceDenied {
                code_num: GovernanceErrorCode::PermitActionMismatch.as_u16(),
                error_code: strings::ERROR_CODE_GOVERNANCE_DENIED,
                exit_code: GovernanceErrorCode::PermitActionMismatch.canonical_exit_code(),
                retryable: false,
                detail: format!(
                    "governance permit action mismatch: issued for `{}`, attempted `{expected_action}`",
                    self.action_name
                ),
            });
        }
        if !self.authorized_targets.is_empty()
            && !self
                .authorized_targets
                .iter()
                .any(|allowed| paths_match_normalized(allowed, target))
        {
            return Err(MaintError::GovernanceDenied {
                code_num: GovernanceErrorCode::PermitTargetOutOfScope.as_u16(),
                error_code: strings::ERROR_CODE_GOVERNANCE_DENIED,
                exit_code: GovernanceErrorCode::PermitTargetOutOfScope.canonical_exit_code(),
                retryable: false,
                detail: format!(
                    "governance permit `{}` target `{}` not in authorized_targets",
                    self.decision_id,
                    target.display()
                ),
            });
        }
        let now = maint_core::platform_ports().clock.now_utc().timestamp();
        if self.is_expired_at(now) {
            return Err(MaintError::GovernanceDenied {
                code_num: GovernanceErrorCode::PermitExpired.as_u16(),
                error_code: strings::ERROR_CODE_GOVERNANCE_DENIED,
                exit_code: GovernanceErrorCode::PermitExpired.canonical_exit_code(),
                retryable: false,
                detail: format!("governance permit `{}` expired", self.decision_id),
            });
        }
        Ok(())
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
            return Err(MaintError::GovernanceDenied {
                code_num: GovernanceErrorCode::PermitActionMismatch.as_u16(),
                error_code: strings::ERROR_CODE_GOVERNANCE_DENIED,
                exit_code: GovernanceErrorCode::PermitActionMismatch.canonical_exit_code(),
                retryable: false,
                detail: format!(
                    "governance permit action mismatch: issued for `{}`, attempted `{expected_action}`",
                    self.action_name
                ),
            });
        }
        if let Some(ref bound_hash) = self.args_sha256
            && !expected_args_sha256
                .is_some_and(|exp| maint_core::ct_eq_bytes(exp.as_bytes(), bound_hash.as_bytes()))
        {
            return Err(MaintError::GovernanceDenied {
                code_num: GovernanceErrorCode::PermitArgsToctouMismatch.as_u16(),
                error_code: strings::ERROR_CODE_GOVERNANCE_DENIED,
                exit_code: GovernanceErrorCode::PermitArgsToctouMismatch.canonical_exit_code(),
                retryable: false,
                detail: format!(
                    "governance permit `{}` TOCTOU args_sha256 mismatch",
                    self.decision_id
                ),
            });
        }
        if let Some(tgt) = expected_target {
            self.verify_target_item(expected_action, tgt)?;
        } else {
            let now = maint_core::platform_ports().clock.now_utc().timestamp();
            if self.is_expired_at(now) {
                return Err(MaintError::GovernanceDenied {
                    code_num: GovernanceErrorCode::PermitExpired.as_u16(),
                    error_code: strings::ERROR_CODE_GOVERNANCE_DENIED,
                    exit_code: GovernanceErrorCode::PermitExpired.canonical_exit_code(),
                    retryable: false,
                    detail: format!(
                        "governance permit `{}` expired before execution",
                        self.decision_id
                    ),
                });
            }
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

fn kernel_error_to_maint_error(err: maint_governance_core::KernelGovernanceError) -> MaintError {
    let code = err.error_code();
    match err {
        maint_governance_core::KernelGovernanceError::ApprovalRequired { action } => {
            MaintError::ApprovalRequired { op: action }
        }
        maint_governance_core::KernelGovernanceError::PolicyDenied(
            maint_governance_core::KernelPolicyDenial::ProtectedTarget { uri },
        ) => MaintError::ProtectedPath { path: uri },
        other => MaintError::GovernanceDenied {
            code_num: code.as_u16(),
            error_code: match code {
                GovernanceErrorCode::SafelistMissing => strings::ERROR_CODE_PROTECTED_PATH,
                GovernanceErrorCode::InvalidPolicy => strings::ERROR_CODE_INVALID_CONFIG,
                GovernanceErrorCode::LedgerFailClosed => strings::ERROR_CODE_IO,
                _ => strings::ERROR_CODE_GOVERNANCE_DENIED,
            },
            exit_code: code.canonical_exit_code(),
            retryable: code.is_retryable(),
            detail: other.to_string(),
        },
    }
}

struct HostPolicyKernelAdapter<'a> {
    inner: &'a dyn GovernancePolicyPort,
}

impl maint_governance_core::KernelPolicyPort for HostPolicyKernelAdapter<'_> {
    fn policy_fingerprint(&self) -> String {
        self.inner.policy_fingerprint()
    }

    fn policy_fingerprint_cow(&self) -> Cow<'_, str> {
        self.inner.policy_fingerprint_cow()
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
        let target_path = Path::new(target_uri);
        let check_result = if destructive {
            self.inner.check_safe_to_delete_tree(target_path)
        } else {
            self.inner.check_unprotected(target_path)
        };
        check_result.map_err(|denial| match denial {
            GovernancePolicyDenial::SafelistMissing(message) => {
                maint_governance_core::KernelPolicyDenial::SafelistMissing(message)
            }
            GovernancePolicyDenial::ProtectedPath { path } => {
                maint_governance_core::KernelPolicyDenial::ProtectedTarget { uri: path }
            }
            GovernancePolicyDenial::InvalidPolicy(message) => {
                maint_governance_core::KernelPolicyDenial::InvalidPolicy(message)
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
    runtime_cfg: &'a GovernanceRuntimeCfg,
    force_sync: bool,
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
        let persisted = record_decision_receipt_with_policy(
            self.ledger_path,
            host_receipt,
            self.runtime_cfg,
            self.force_sync,
        )
        .map_err(|e| {
            maint_governance_core::KernelGovernanceError::LedgerWriteFailed(e.to_string())
        })?;
        receipt.prev_hash = persisted.prev_hash;
        receipt.receipt_hash = persisted.receipt_hash;
        Ok(receipt)
    }
}

/// Pure fail-closed approval predicate delegated directly to [`maint_governance_core::check_mutation_approval_gate`]
/// (zero-syscall, zero-allocation so Kani symbolically proves all Boolean/tier combinations).
#[doc(hidden)]
#[inline]
#[must_use]
pub const fn check_mutation_approval_gate(
    required_tier: ExposureTier,
    request_flags: ApprovalFlags,
    session_flags: ApprovalFlags,
) -> bool {
    maint_governance_core::check_mutation_approval_gate(
        to_core_tier(required_tier),
        request_flags,
        session_flags,
    )
}

/// Central Policy Decision Point (PDP) exclusively authorized to mint [`GovernancePermit`].
pub struct GovernanceKernel;

impl GovernanceKernel {
    /// Full AI-Agent-Native OCap PDP authorization honoring configured [`maint_core::config::GovernanceRuntimeCfg`]
    /// (permit TTL, ledger row cap, and lock timeout).
    pub fn authorize_with_runtime(
        exec_ctx: &ExecutionContext<'_>,
        policy: &dyn GovernancePolicyPort,
        ledger_path: Option<&Path>,
        request: &GovernanceRequest<'_>,
        authorization_meta: &OcapAuthorizationMeta<'_>,
        runtime_cfg: &maint_core::config::GovernanceRuntimeCfg,
    ) -> Result<GovernancePermit> {
        let decision_id = new_op_id(strings::OP_PREFIX_GOV);
        let ts_utc = now_iso_utc();
        let trace_id = if exec_ctx.trace_id.is_empty() {
            maint_core::current_trace_context()
                .trace_id
                .unwrap_or_else(|| decision_id.clone())
        } else {
            exec_ctx.trace_id.clone()
        };
        let op_id = if request.op_id.trim().is_empty() {
            decision_id.clone()
        } else {
            request.op_id.to_owned()
        };

        let permit_ttl_sec = runtime_cfg.resolved_permit_ttl_sec();

        // Host ExecutionContext cancellation check before entering Layer 0 PDP.
        if let Err(err) = exec_ctx.check_cancelled(strings::GOV_CANCEL_STAGE_PDP) {
            let _ = record_decision_receipt_with_policy(
                ledger_path,
                GovernanceDecisionReceipt {
                    schema: maint_primitives::limits::GOV_RECORD_SCHEMA_VERSION,
                    decision_id,
                    ts_utc,
                    op_id,
                    trace_id,
                    action: request.action_name.to_owned(),
                    tier: to_core_tier(request.required_tier).as_str().to_owned(),
                    outcome: strings::OUTCOME_DENY.to_owned(),
                    reason: err.to_string(),
                    policy_sha256: policy.policy_fingerprint(),
                    target_count: request.target_paths.len(),
                    prev_hash: String::new(),
                    receipt_hash: String::new(),
                },
                runtime_cfg,
                true,
            );
            return Err(err);
        }

        let target_strs: Vec<String> = request
            .target_paths
            .iter()
            .map(|target_path| target_path.to_string_lossy().into_owned())
            .collect();
        let core_policy = HostPolicyKernelAdapter { inner: policy };
        let mut core_ledger = HostRollingLedgerAdapter {
            ledger_path,
            ts_utc: &ts_utc,
            runtime_cfg,
            force_sync: request.required_tier == ExposureTier::T2Elevated,
        };
        let core_clock = PalClockAdapter;
        let core_request = maint_governance_core::KernelRequest {
            decision_id: &decision_id,
            op_id: &op_id,
            trace_id: &trace_id,
            action_name: request.action_name,
            required_tier: to_core_tier(request.required_tier),
            session_max_tier: to_core_tier(exec_ctx.exposure.tier),
            req_flags: ApprovalFlags {
                dry_run: request.dry_run,
                approve: request.approve,
            },
            session_flags: ApprovalFlags {
                dry_run: exec_ctx.exposure.dry_run,
                approve: exec_ctx.exposure.approve,
            },
            target_uris: &target_strs,
            destructive: request.requires_delete_tree_guard,
            requires_safelist: request.requires_safelist,
        };
        let core_meta = maint_governance_core::OcapRequestMeta {
            principal: authorization_meta.principal.clone(),
            budget: authorization_meta.budget,
            args_sha256: authorization_meta.args_sha256,
            precondition_etag: authorization_meta.precondition_etag,
            actual_etag: authorization_meta.actual_etag,
            estimated_bytes: authorization_meta.estimated_bytes,
            estimated_deletes: if request.requires_delete_tree_guard {
                request.target_paths.len()
            } else {
                0
            },
            requested_subprocesses: 0,
            deny_agent_subprocesses: true,
            allow_empty_targets: !request.requires_delete_tree_guard
                || request.target_paths.is_empty(),
            cap_binding: None,
            permit_ttl_secs: Some(permit_ttl_sec),
            domain_id: 0,
            manifest_id: 0,
        };
        let kernel_permit = maint_governance_core::KernelGovernancePdp::authorize(
            &core_policy,
            &mut core_ledger,
            &core_clock,
            &core_request,
            &core_meta,
        )
        .map_err(kernel_error_to_maint_error)?;

        let parts = kernel_permit.into_parts();
        Ok(GovernancePermit {
            decision_id: parts.decision_id,
            op_id: parts.op_id,
            trace_id: parts.trace_id,
            action_name: parts.action_name,
            tier: request.required_tier,
            policy_sha256: parts.policy_sha256,
            issued_utc: ts_utc,
            issued_epoch_sec: parts.issued_epoch_secs,
            expires_at_epoch_sec: parts.expires_at_epoch_secs,
            authorized_targets: request.target_paths.to_vec(),
            target_uris: authorization_meta.target_uris.to_vec(),
            principal: parts.principal,
            budget: parts.budget,
            args_sha256: parts.args_sha256,
            precondition_etag: authorization_meta.precondition_etag.map(str::to_owned),
            idempotency_key: authorization_meta.idempotency_key.map(str::to_owned),
            _sealed: (),
        })
    }

    /// Authorize and immediately consume a linear [`GovernancePermit`] under an active
    /// [`ExecutionContext`] honoring configured [`maint_core::config::GovernanceRuntimeCfg`],
    /// returning a [`ConsumedPermitReceipt`] proving PDP authorization and anti-replay consumption.
    pub fn authorize_and_consume_with_runtime(
        exec_ctx: &ExecutionContext<'_>,
        policy: &dyn GovernancePolicyPort,
        ledger_path: Option<&Path>,
        request: &GovernanceRequest<'_>,
        authorization_meta: &OcapAuthorizationMeta<'_>,
        runtime_cfg: &maint_core::config::GovernanceRuntimeCfg,
    ) -> Result<ConsumedPermitReceipt> {
        let permit = Self::authorize_with_runtime(
            exec_ctx,
            policy,
            ledger_path,
            request,
            authorization_meta,
            runtime_cfg,
        )?;
        permit.consume_once(request.action_name)
    }
}
