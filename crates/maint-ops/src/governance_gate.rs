//! Centralized GovernanceKernel PEP/PDP enforcement gate for all mutating `maint-ops` control-plane actions.
//!
//! Ensures every config write, deployment, UAC batch, task schedule mutation, companion action,
//! network stack write, and MCP overlay update mints AND consumes a linear `GovernancePermit`
//! (recording a tamper-evident SHA-256 + RFC 6962 receipt in `governance-decisions.jsonl`).

use maint_core::config::Policy;
use maint_core::error::Result;
use maint_core::{ExecutionContext, ExposureTier, resolve_out_dir_from_home};
use maint_governance::{ConsumedPermitReceipt, GovernanceKernel, GovernanceRequest};
use std::path::{Path, PathBuf};

/// Authorize and consume a linear governance permit for a `maint-ops` mutation using the host's live [`Policy`].
// ALLOW_REASON: internal control-plane governance gate forwarding explicit PDP request fields.
#[allow(clippy::too_many_arguments)]
pub fn authorize_ops_mutation(
    ctx_opt: Option<&ExecutionContext<'_>>,
    main_dir: &Path,
    out_dir_opt: Option<&Path>,
    action_name: &str,
    required_tier: ExposureTier,
    approve: bool,
    target_paths: &[PathBuf],
    requires_safelist: bool,
) -> Result<ConsumedPermitReceipt> {
    let policy = maint_core::pool::global_policy_pool()
        .snapshot_for(main_dir)
        .map(|s| (*s.policy).clone())
        .unwrap_or_default();
    let resolved_out = out_dir_opt
        .map(Path::to_path_buf)
        .unwrap_or_else(|| resolve_out_dir_from_home(main_dir, None));
    authorize_ops_mutation_with_policy(
        ctx_opt,
        &policy,
        Some(&resolved_out),
        action_name,
        required_tier,
        approve,
        target_paths,
        requires_safelist,
    )
}

/// Authorize and consume a linear governance permit against an explicit [`Policy`] instance.
// ALLOW_REASON: internal control-plane governance gate forwarding explicit PDP request fields.
#[allow(clippy::too_many_arguments)]
pub fn authorize_ops_mutation_with_policy(
    ctx_opt: Option<&ExecutionContext<'_>>,
    policy: &Policy,
    out_dir: Option<&Path>,
    action_name: &str,
    required_tier: ExposureTier,
    approve: bool,
    target_paths: &[PathBuf],
    requires_safelist: bool,
) -> Result<ConsumedPermitReceipt> {
    let op_id = maint_core::new_op_id("ops");
    let req = GovernanceRequest {
        op_id: &op_id,
        action_name,
        required_tier,
        dry_run: false,
        approve,
        target_paths,
        requires_safelist,
        requires_delete_tree_guard: false,
    };
    if let Some(ctx) = ctx_opt {
        GovernanceKernel::authorize_and_consume(ctx, policy, out_dir, &req)
    } else {
        GovernanceKernel::authorize_standalone_and_consume(policy, out_dir, &req)
    }
}
