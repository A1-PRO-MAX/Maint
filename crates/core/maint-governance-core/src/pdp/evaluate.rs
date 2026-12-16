//! String/URI-oriented [`KernelGovernancePdp::authorize`] policy decision point.

use alloc::borrow::ToOwned;
use alloc::format;
use alloc::string::String;

use super::ledger::{GovernanceLedgerPort, KernelDecisionReceipt};
use super::permit::KernelPermit;
use super::types::{
    ApprovalFlags, BlastRadiusBudget, CapBinding, DEFAULT_KERNEL_PERMIT_TTL_SEC, ExposureTier,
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
    pub required_tier: ExposureTier,
    pub session_max_tier: ExposureTier,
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
    pub enforce_zero_pty: bool,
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
            enforce_zero_pty: true,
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

        let dry_run = check_dry_run_plan_gate(req.required_tier, req.req_flags, req.session_flags);
        if !dry_run
            && !check_mutation_approval_gate(req.required_tier, req.req_flags, req.session_flags)
        {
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

        if meta.requested_subprocesses > 0
            && ((meta.enforce_zero_pty && meta.principal.kind == PrincipalKind::AiAgentMcp)
                || meta.requested_subprocesses > meta.budget.max_subprocesses)
        {
            deny(KernelGovernanceError::ZeroPtyDenied {
                action: req.action_name.to_owned(),
                requested_subprocesses: meta.requested_subprocesses,
                allowed_subprocesses: if meta.enforce_zero_pty
                    && meta.principal.kind == PrincipalKind::AiAgentMcp
                {
                    0
                } else {
                    meta.budget.max_subprocesses
                },
            });
        }

        if !meta.budget.allows_detailed(
            req.target_uris.len(),
            meta.estimated_bytes,
            meta.estimated_deletes,
            meta.requested_subprocesses,
        ) {
            deny(KernelGovernanceError::BudgetExceeded(format!(
                "blast-radius ceiling exceeded for `{}`",
                req.action_name
            )));
        }

        if req.destructive && req.target_uris.is_empty() && !meta.allow_empty_targets {
            deny(KernelGovernanceError::EmptyTargetScope {
                action: req.action_name.to_owned(),
            });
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

        let _ = ledger.append_receipt(make_receipt(
            "ALLOW",
            if dry_run {
                "pdp_authorized_plan_only".to_owned()
            } else {
                "pdp_authorized".to_owned()
            },
        ))?;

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
            policy_epoch: policy.policy_epoch(),
            domain_id: meta.domain_id,
            manifest_id: meta.manifest_id,
            issued_epoch_secs: now,
            expires_at_epoch_secs: now.saturating_add(ttl),
            authorized_uris: req.target_uris.to_vec(),
            principal: meta.principal.clone(),
            budget: meta.budget,
            args_sha256: meta.args_sha256.map(str::to_owned),
            cap_binding: meta.cap_binding,
            allow_empty_targets: meta.allow_empty_targets,
            dry_run,
            consumed: false,
            _sealed: (),
        })
    }
}
