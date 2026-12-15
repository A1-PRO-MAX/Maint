//! AI-Agent rapid declarative governance profile control-plane handlers (`gov.*`).

use super::*;
use maint_governance::{GovernanceKernelProfileV1, GovernancePresetId, GovernanceProfileStore};

fn resolve_candidate_profile(
    args: &Value,
) -> std::result::Result<GovernanceKernelProfileV1, DispatchErr> {
    if let Some(raw_profile) = args.get("govProfile") {
        return serde_json::from_value::<GovernanceKernelProfileV1>(raw_profile.clone())
            .map_err(|e| DispatchErr::Protocol(-32602, format!("invalid `govProfile`: {e}")));
    }
    if let Some(preset_raw) = args.get("govPreset").and_then(Value::as_str) {
        let preset = GovernancePresetId::parse(preset_raw).ok_or_else(|| {
            DispatchErr::Protocol(
                -32602,
                format!(
                    "unknown `govPreset` `{preset_raw}` (expected zero_pty_strict|agent_sandbox|headless_server|ring0_microkernel)"
                ),
            )
        })?;
        return Ok(GovernanceKernelProfileV1::from_preset(preset));
    }
    Err(DispatchErr::Protocol(
        -32602,
        "gov.plan_apply / gov.apply requires `govPreset` or `govProfile`".to_owned(),
    ))
}

pub(crate) fn handle_gov_control_action(
    sub: &str,
    args: &Value,
    main_dir: &Path,
    out_dir: &Path,
    default_dry_run: bool,
) -> std::result::Result<Value, DispatchErr> {
    let expected_etag = args
        .get("preconditionEtag")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let approve = args
        .get("approve")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let dry_run = args
        .get("dryRun")
        .and_then(Value::as_bool)
        .unwrap_or(!approve || default_dry_run);

    match sub {
        "presets" => {
            let mut payload = maint_protocol::build_governance_presets_payload();
            if let Some(obj) = payload.as_object_mut() {
                obj.insert(
                    "profileSchema".to_owned(),
                    maint_protocol::governance_profile_json_schema(),
                );
            }
            Ok(payload)
        }
        "inspect" => {
            let view = GovernanceProfileStore::inspect(out_dir);
            serialize_tool_result(view)
        }
        "plan_apply" => {
            let candidate = resolve_candidate_profile(args)?;
            let outcome = GovernanceProfileStore::plan_apply(out_dir, &candidate, expected_etag);
            serialize_tool_result(outcome)
        }
        "apply" => {
            let candidate = resolve_candidate_profile(args)?;
            if !dry_run && approve {
                let _receipt = crate::governance_gate::authorize_ops_mutation(
                    None,
                    main_dir,
                    Some(out_dir),
                    "mcp.gov.apply",
                    maint_core::ExposureTier::T1Reversible,
                    true,
                    &[],
                    false,
                )?;
            }
            let outcome = GovernanceProfileStore::apply(
                out_dir,
                &candidate,
                expected_etag,
                dry_run,
                approve,
            )?;
            serialize_tool_result(outcome)
        }
        "rollback" => {
            let gen_opt = args
                .get("lkgGeneration")
                .and_then(Value::as_u64)
                .and_then(|v| usize::try_from(v).ok());
            if !dry_run && approve {
                let _receipt = crate::governance_gate::authorize_ops_mutation(
                    None,
                    main_dir,
                    Some(out_dir),
                    "mcp.gov.rollback",
                    maint_core::ExposureTier::T1Reversible,
                    true,
                    &[],
                    false,
                )?;
            }
            let outcome = GovernanceProfileStore::rollback(out_dir, gen_opt, dry_run, approve)?;
            serialize_tool_result(outcome)
        }
        other => Err(DispatchErr::Protocol(
            -32602,
            format!("unknown gov control-plane action `{other}`"),
        )),
    }
}
