//! AI-Agent rapid declarative governance profile control-plane handlers (`gov.*`).

use super::*;
use crate::services::{ControlPlaneService, HostOpsRuntime};
use maint_governance::{GovernancePresetId, SecurityGovernanceProfileV4};

fn allowed_preset_names() -> String {
    GovernancePresetId::ALL
        .iter()
        .map(|preset_id| preset_id.as_str())
        .collect::<Vec<_>>()
        .join("|")
}

fn resolve_candidate_profile(
    args: &Value,
) -> std::result::Result<SecurityGovernanceProfileV4, DispatchErr> {
    if let Some(raw_profile) = args.get("govProfile") {
        return serde_json::from_value::<SecurityGovernanceProfileV4>(raw_profile.clone()).map_err(
            |parse_err| DispatchErr::Protocol(-32602, format!("invalid `govProfile`: {parse_err}")),
        );
    }
    if let Some(preset_raw) = args.get("govPreset").and_then(Value::as_str) {
        let preset = GovernancePresetId::parse(preset_raw).ok_or_else(|| {
            DispatchErr::Protocol(
                -32602,
                format!(
                    "unknown `govPreset` `{preset_raw}` (expected {})",
                    allowed_preset_names()
                ),
            )
        })?;
        return Ok(SecurityGovernanceProfileV4::from_preset(preset));
    }
    Err(DispatchErr::Protocol(
        -32602,
        "gov.plan_apply / gov.apply requires `govPreset` or `govProfile`".to_owned(),
    ))
}

pub(crate) fn handle_gov_control_action(
    sub_action: &str,
    json_args: &Value,
    main_dir: &Path,
    out_dir: &Path,
    default_dry_run: bool,
) -> std::result::Result<Value, DispatchErr> {
    let expected_etag = json_args
        .get("preconditionEtag")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|etag| !etag.is_empty());
    let approve = json_args
        .get("approve")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let dry_run = json_args
        .get("dryRun")
        .and_then(Value::as_bool)
        .unwrap_or(!approve || default_dry_run);
    let is_readonly = matches!(sub_action, "presets" | "inspect" | "plan_apply");
    let mut exec_ctx = maint_core::ExecutionContext::enter(
        None,
        None,
        None,
        maint_core::ExposurePolicy {
            tier: if is_readonly || dry_run {
                maint_core::ExposureTier::T0ReadOnly
            } else {
                maint_core::ExposureTier::T1Reversible
            },
            dry_run: is_readonly || dry_run,
            approve: !is_readonly && approve,
            ..Default::default()
        },
        None,
    );

    match sub_action {
        "presets" => HostOpsRuntime
            .gov_presets(&mut exec_ctx)
            .map_err(DispatchErr::from),
        "inspect" => HostOpsRuntime
            .gov_inspect(&mut exec_ctx, main_dir, out_dir)
            .map_err(DispatchErr::from),
        "plan_apply" => {
            let candidate = resolve_candidate_profile(json_args)?;
            HostOpsRuntime
                .gov_plan_apply(&mut exec_ctx, main_dir, out_dir, &candidate, expected_etag)
                .map_err(DispatchErr::from)
        }
        "apply" => {
            let candidate = resolve_candidate_profile(json_args)?;
            HostOpsRuntime
                .gov_apply(&mut exec_ctx, main_dir, out_dir, &candidate, expected_etag)
                .map_err(DispatchErr::from)
        }
        "rollback" => {
            let lkg_generation = json_args
                .get("lkgGeneration")
                .and_then(Value::as_u64)
                .and_then(|raw_gen| usize::try_from(raw_gen).ok());
            HostOpsRuntime
                .gov_rollback(&mut exec_ctx, main_dir, out_dir, lkg_generation)
                .map_err(DispatchErr::from)
        }
        other => Err(DispatchErr::Protocol(
            -32602,
            format!("unknown gov control-plane action `{other}`"),
        )),
    }
}
