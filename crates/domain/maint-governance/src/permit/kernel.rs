//! Central Policy Decision Point (`GovernanceKernel`) issuing linear [`GovernancePermit`] tokens.

use super::adapters::{
    HostPolicyKernelAdapter, HostRollingLedgerAdapter, PalClockAdapter, kernel_error_to_maint_error,
};
use super::{
    ApprovalFlags, ConsumedPermitReceipt, GovernancePermit, GovernanceRequest,
    OcapAuthorizationMeta, path_to_kernel_uri,
};
use crate::ledger_io::{GovernanceDecisionReceipt, record_decision_receipt_with_policy};
use maint_core::config::GovernanceRuntimeCfg;
use maint_core::error::Result;
use maint_core::{ExecutionContext, new_op_id, now_iso_utc};
use maint_primitives::{GovernancePolicyPort, strings};
use std::path::Path;

/// Central Policy Decision Point (PDP) exclusively authorized to mint [`GovernancePermit`].
pub struct GovernanceKernel;

impl GovernanceKernel {
    /// Full AI-Agent-Native OCap PDP authorization honoring configured [`GovernanceRuntimeCfg`].
    pub fn authorize_with_runtime(
        exec_ctx: &ExecutionContext<'_>,
        policy: &dyn GovernancePolicyPort,
        ledger_path: Option<&Path>,
        request: &GovernanceRequest<'_>,
        authorization_meta: &OcapAuthorizationMeta<'_>,
        runtime_cfg: &GovernanceRuntimeCfg,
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
        let eff_dry_run = request.dry_run || exec_ctx.exposure.dry_run;

        if let Err(err) = exec_ctx.check_cancelled(strings::GOV_CANCEL_STAGE_PDP) {
            let _ = record_decision_receipt_with_policy(
                ledger_path,
                GovernanceDecisionReceipt {
                    schema: maint_primitives::limits::GOV_RECORD_SCHEMA_VERSION,
                    decision_id,
                    epoch_secs: maint_core::platform_ports().clock.now_utc().timestamp(),
                    ts_utc,
                    op_id,
                    trace_id,
                    principal_id: authorization_meta.principal.principal_id.clone(),
                    policy_epoch: authorization_meta.policy_epoch,
                    domain_id: authorization_meta.domain_id,
                    manifest_id: authorization_meta.manifest_id,
                    dry_run: eff_dry_run,
                    action: request.action_name.to_owned(),
                    tier: request.required_tier.as_str().to_owned(),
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
            .map(|p| path_to_kernel_uri(p))
            .collect();
        let core_policy = HostPolicyKernelAdapter {
            inner: policy,
            policy_epoch: authorization_meta.policy_epoch,
        };
        let mut core_ledger = HostRollingLedgerAdapter {
            ledger_path,
            ts_utc: &ts_utc,
            runtime_cfg,
            force_sync: request.required_tier.is_elevated(),
        };
        let core_clock = PalClockAdapter;
        let core_request = maint_governance_core::KernelRequest {
            decision_id: &decision_id,
            op_id: &op_id,
            trace_id: &trace_id,
            action_name: request.action_name,
            required_tier: request.required_tier,
            session_max_tier: exec_ctx.exposure.tier,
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
            allow_empty_targets: !request.requires_delete_tree_guard,
            cap_binding: None,
            permit_ttl_secs: Some(permit_ttl_sec),
            domain_id: authorization_meta.domain_id,
            manifest_id: authorization_meta.manifest_id,
        };
        let kernel_permit = maint_governance_core::KernelGovernancePdp::authorize(
            &core_policy,
            &mut core_ledger,
            &core_clock,
            &core_request,
            &core_meta,
        )
        .map_err(kernel_error_to_maint_error)?;

        Ok(GovernancePermit {
            inner: kernel_permit,
            issued_utc: ts_utc,
            authorized_targets: request.target_paths.to_vec(),
            target_uris: authorization_meta.target_uris.to_vec(),
            precondition_etag: authorization_meta.precondition_etag.map(str::to_owned),
            idempotency_key: authorization_meta.idempotency_key.map(str::to_owned),
        })
    }

    /// Authorize and immediately consume a linear [`GovernancePermit`] under an active
    /// [`ExecutionContext`] honoring configured [`GovernanceRuntimeCfg`].
    pub fn authorize_and_consume_with_runtime(
        exec_ctx: &ExecutionContext<'_>,
        policy: &dyn GovernancePolicyPort,
        ledger_path: Option<&Path>,
        request: &GovernanceRequest<'_>,
        authorization_meta: &OcapAuthorizationMeta<'_>,
        runtime_cfg: &GovernanceRuntimeCfg,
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
