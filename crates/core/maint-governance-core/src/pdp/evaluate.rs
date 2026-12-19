//! String/URI-oriented [`KernelGovernancePdp::authorize`] policy decision point.

use alloc::borrow::ToOwned;
use alloc::format;
use alloc::string::String;

use maint_primitives::AccessTier;

use super::ledger::{GovernanceLedgerPort, KernelDecisionReceipt};
use super::permit::KernelPermit;
use super::types::{
    ApprovalFlags, BlastRadiusBudget, CapBinding, DEFAULT_KERNEL_PERMIT_TTL_SEC,
    KernelGovernanceError, KernelPolicyPort, MonotonicClockPort, PolicyEffect, PrincipalContext,
    PrincipalKind, check_dry_run_plan_gate, check_mutation_approval_gate,
    check_precondition_etag_matches,
};

/// Authorization request submitted to [`KernelGovernancePdp::authorize`].
#[derive(Debug, Clone)]
pub struct KernelRequest<'a> {
    pub decision_id: &'a str,
    pub op_id: &'a str,
    pub trace_id: &'a str,
    pub action_name: &'a str,
    pub required_tier: AccessTier,
    pub session_max_tier: AccessTier,
    pub req_flags: ApprovalFlags,
    pub session_flags: ApprovalFlags,
    pub target_uris: &'a [String],
    pub destructive: bool,
    pub requires_safelist: bool,
}

/// Optional OCap metadata bound into [`KernelPermit`] by [`KernelGovernancePdp::authorize`].
#[derive(Debug, Clone)]
pub struct OcapRequestMeta<'a> {
    pub principal: PrincipalContext,
    pub budget: BlastRadiusBudget,
    pub args_sha256: Option<&'a str>,
    pub precondition_etag: Option<&'a str>,
    pub actual_etag: Option<&'a str>,
    pub estimated_bytes: u64,
    pub estimated_deletes: usize,
    pub requested_subprocesses: u32,
    pub deny_agent_subprocesses: bool,
    pub allow_empty_targets: bool,
    pub cap_binding: Option<CapBinding>,
    pub permit_ttl_secs: Option<i64>,
    pub domain_id: u32,
    pub manifest_id: u64,
}

impl Default for OcapRequestMeta<'_> {
    fn default() -> Self {
        Self {
            principal: PrincipalContext::default(),
            budget: BlastRadiusBudget::default(),
            args_sha256: None,
            precondition_etag: None,
            actual_etag: None,
            estimated_bytes: 0,
            estimated_deletes: 0,
            requested_subprocesses: 0,
            deny_agent_subprocesses: true,
            allow_empty_targets: false,
            cap_binding: None,
            permit_ttl_secs: None,
            domain_id: 0,
            manifest_id: 0,
        }
    }
}

/// Pure `#![no_std]` + `alloc` Central Policy Decision Point (PDP) exclusively minting permits.
pub struct KernelGovernancePdp;

impl KernelGovernancePdp {
    pub fn authorize(
        policy: &dyn KernelPolicyPort,
        ledger: &mut dyn GovernanceLedgerPort,
        clock: &dyn MonotonicClockPort,
        kernel_request: &KernelRequest<'_>,
        ocap_meta: &OcapRequestMeta<'_>,
    ) -> Result<KernelPermit, KernelGovernanceError> {
        let now = clock.now_epoch_secs();
        let policy_epoch = policy.policy_epoch();
        let policy_sha256 = policy.policy_fingerprint_cow().into_owned();
        let dry_run = check_dry_run_plan_gate(
            kernel_request.required_tier,
            kernel_request.req_flags,
            kernel_request.session_flags,
        );
        let make_receipt = |outcome: &str, reason: String| KernelDecisionReceipt {
            schema: maint_primitives::limits::GOV_RECORD_SCHEMA_VERSION,
            decision_id: kernel_request.decision_id.to_owned(),
            epoch_secs: now,
            op_id: kernel_request.op_id.to_owned(),
            trace_id: kernel_request.trace_id.to_owned(),
            principal_id: ocap_meta.principal.principal_id.clone(),
            policy_epoch,
            domain_id: ocap_meta.domain_id,
            manifest_id: ocap_meta.manifest_id,
            dry_run,
            action: kernel_request.action_name.to_owned(),
            tier: kernel_request.required_tier.as_str().to_owned(),
            outcome: outcome.to_owned(),
            reason,
            policy_sha256: policy_sha256.clone(),
            target_count: kernel_request.target_uris.len(),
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

        if kernel_request.required_tier > kernel_request.session_max_tier {
            deny(KernelGovernanceError::TierDenied {
                action: kernel_request.action_name.to_owned(),
                required: kernel_request.required_tier,
                allowed: kernel_request.session_max_tier,
            });
        }

        if !dry_run
            && !check_mutation_approval_gate(
                kernel_request.required_tier,
                kernel_request.req_flags,
                kernel_request.session_flags,
            )
        {
            deny(KernelGovernanceError::ApprovalRequired {
                action: kernel_request.action_name.to_owned(),
            });
        }

        if !check_precondition_etag_matches(ocap_meta.precondition_etag, ocap_meta.actual_etag) {
            deny(KernelGovernanceError::PreconditionFailed(format!(
                "precondition_etag mismatch for `{}`",
                kernel_request.action_name
            )));
        }

        if ocap_meta.requested_subprocesses > 0
            && ((ocap_meta.deny_agent_subprocesses
                && ocap_meta.principal.kind == PrincipalKind::AiAgentMcp)
                || ocap_meta.requested_subprocesses > ocap_meta.budget.max_subprocesses)
        {
            deny(KernelGovernanceError::AgentSubprocessDenied {
                action: kernel_request.action_name.to_owned(),
                requested_subprocesses: ocap_meta.requested_subprocesses,
                allowed_subprocesses: if ocap_meta.deny_agent_subprocesses
                    && ocap_meta.principal.kind == PrincipalKind::AiAgentMcp
                {
                    0
                } else {
                    ocap_meta.budget.max_subprocesses
                },
            });
        }

        if !ocap_meta.budget.allows_detailed(
            kernel_request.target_uris.len(),
            ocap_meta.estimated_bytes,
            ocap_meta.estimated_deletes,
            ocap_meta.requested_subprocesses,
        ) {
            deny(KernelGovernanceError::BudgetExceeded(format!(
                "blast-radius ceiling exceeded for `{}`",
                kernel_request.action_name
            )));
        }

        if kernel_request.destructive
            && kernel_request.target_uris.is_empty()
            && !ocap_meta.allow_empty_targets
        {
            deny(KernelGovernanceError::EmptyTargetScope {
                action: kernel_request.action_name.to_owned(),
            });
        }

        if kernel_request.requires_safelist
            && let Err(denial) = policy.require_mutation_safelist()
        {
            deny(KernelGovernanceError::PolicyDenied(denial));
        }

        for uri in kernel_request.target_uris {
            if let Err(denial) = policy.check_target_allowed(uri, kernel_request.destructive) {
                deny(KernelGovernanceError::PolicyDenied(denial));
                break;
            }
        }

        if !effect.is_explicit_allow() {
            let err = first_err.unwrap_or_else(|| {
                KernelGovernanceError::PermitInvalid(
                    maint_primitives::strings::REASON_FAIL_CLOSED_KLEENE_DENY.to_owned(),
                )
            });
            let _ = ledger.append_receipt(make_receipt(
                maint_primitives::strings::OUTCOME_DENY,
                format!("{err}"),
            ));
            return Err(err);
        }

        let _ = ledger.append_receipt(make_receipt(
            maint_primitives::strings::OUTCOME_ALLOW,
            if dry_run {
                maint_primitives::strings::REASON_PDP_AUTHORIZED_PLAN_ONLY.to_owned()
            } else {
                maint_primitives::strings::REASON_PDP_AUTHORIZED.to_owned()
            },
        ))?;

        let ttl = ocap_meta
            .permit_ttl_secs
            .unwrap_or(DEFAULT_KERNEL_PERMIT_TTL_SEC)
            .max(1);
        Ok(KernelPermit {
            decision_id: kernel_request.decision_id.to_owned(),
            op_id: kernel_request.op_id.to_owned(),
            trace_id: kernel_request.trace_id.to_owned(),
            action_name: kernel_request.action_name.to_owned(),
            tier: kernel_request.required_tier,
            policy_sha256,
            policy_epoch,
            domain_id: ocap_meta.domain_id,
            manifest_id: ocap_meta.manifest_id,
            issued_epoch_secs: now,
            expires_at_epoch_secs: now.saturating_add(ttl),
            authorized_uris: kernel_request.target_uris.to_vec(),
            principal: ocap_meta.principal.clone(),
            budget: ocap_meta.budget,
            args_sha256: ocap_meta.args_sha256.map(str::to_owned),
            cap_binding: ocap_meta.cap_binding,
            allow_empty_targets: ocap_meta.allow_empty_targets,
            dry_run,
            consumed: false,
            _sealed: (),
        })
    }
}
