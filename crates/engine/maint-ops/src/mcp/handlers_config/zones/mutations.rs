use super::super::super::*;
use super::super::commit_overlay_with_reload;
use super::{
    AutoGcCfg, DaemonScheduleCfg, HardwareGuardCfg, McpProfileCfg, ScanZoneCfg, ThresholdsCfg,
    WslCleanCfg, ZonesArgs,
};
use maint_core::error::MaintError;
use maint_core::json_val::from_json_value;
use maint_core::rules::{
    AutoGcPathRuleSpec, RecognitionZoneSpec, RegisteredRuleSpec, validate_zones_rules_and_autogc,
};
#[cfg(windows)]
use maint_observe::clean_catalog::build_host_path_env;
use serde_json::json;

pub(super) fn handle_set_reclaim_policy(
    parsed: &ZonesArgs,
    current_pol: &Policy,
    main_dir: &Path,
    local_path: &Path,
    default_dry_run: bool,
) -> std::result::Result<Value, DispatchErr> {
    let dry_run = parsed.dry_run.unwrap_or(default_dry_run);
    let approve = parsed.approve.unwrap_or(false);
    let patch_obj = parsed
        .reclaim_policy
        .as_ref()
        .and_then(Value::as_object)
        .ok_or_else(|| MaintError::InvalidConfig("missing `reclaimPolicy` object".to_owned()))?;

    let mut merged_val =
        maint_core::to_json_value(&current_pol.autogc).map_err(MaintError::from)?;
    if let Some(m) = merged_val.as_object_mut() {
        for (raw_k, v) in patch_obj {
            if !m.contains_key(raw_k) {
                return Err(MaintError::InvalidConfig(format!(
                    "unknown reclaimPolicy field `{raw_k}` (expected canonical snake_case key)"
                ))
                .into());
            }
            m.insert(raw_k.clone(), v.clone());
        }
    }
    let next_autogc: AutoGcCfg = from_json_value(merged_val)?;
    let mut simulated = current_pol.clone();
    simulated.autogc = next_autogc.clone();
    simulated.validate()?;

    let patches = [(
        "autogc",
        maint_core::to_json_value(&next_autogc).map_err(MaintError::from)?,
    )];
    let (mutated, hot_reload) = commit_overlay_with_reload(main_dir, &patches, dry_run, approve)?;
    Ok(json!({
        "ok": true,
        "action": "set_reclaim_policy",
        "dryRun": !mutated,
        "persisted": mutated,
        "policyLocalPath": local_path.display().to_string(),
        "preset": next_autogc.detected_preset(),
        "watermarkMode": next_autogc.normalized_watermark_mode(),
        "reclaimPolicy": next_autogc,
        "hotReloadSignaled": hot_reload,
    }))
}

pub(super) fn handle_apply_disk_preset(
    parsed: &ZonesArgs,
    current_pol: &Policy,
    main_dir: &Path,
    local_path: &Path,
    default_dry_run: bool,
) -> std::result::Result<Value, DispatchErr> {
    let preset = parsed
        .preset
        .as_deref()
        .ok_or_else(|| MaintError::InvalidConfig("missing `preset`".to_owned()))?;
    let dry_run = parsed.dry_run.unwrap_or(default_dry_run);
    let approve = parsed.approve.unwrap_or(false);
    let next_autogc = match preset.trim().to_ascii_lowercase().as_str() {
        "read_only" => AutoGcCfg::preset_read_only(&current_pol.autogc),
        "silent_hygiene" => AutoGcCfg::preset_silent_hygiene(&current_pol.autogc),
        "dev_aggressive" => AutoGcCfg::preset_dev_aggressive(&current_pol.autogc),
        other => {
            return Err(MaintError::InvalidConfig(format!(
                "unknown disk preset `{other}` (expected read_only, silent_hygiene, or dev_aggressive)"
            ))
            .into());
        }
    };
    let mut simulated = current_pol.clone();
    simulated.autogc = next_autogc.clone();
    simulated.validate()?;

    let patches = [(
        "autogc",
        maint_core::to_json_value(&next_autogc).map_err(MaintError::from)?,
    )];
    let (mutated, hot_reload) = commit_overlay_with_reload(main_dir, &patches, dry_run, approve)?;
    Ok(json!({
        "ok": true,
        "action": "apply_disk_preset",
        "preset": next_autogc.detected_preset(),
        "dryRun": !mutated,
        "persisted": mutated,
        "policyLocalPath": local_path.display().to_string(),
        "reclaimPolicy": next_autogc,
        "hotReloadSignaled": hot_reload,
    }))
}

pub(super) fn handle_set_governance_policy(
    parsed: &ZonesArgs,
    current_pol: &Policy,
    main_dir: &Path,
    local_path: &Path,
    default_dry_run: bool,
) -> std::result::Result<Value, DispatchErr> {
    let dry_run = parsed.dry_run.unwrap_or(default_dry_run);
    let approve = parsed.approve.unwrap_or(false);
    let gov_obj = parsed
        .governance_policy
        .as_ref()
        .and_then(Value::as_object)
        .ok_or_else(|| MaintError::InvalidConfig("missing `governancePolicy` object".to_owned()))?;

    let mut simulated = current_pol.clone();
    let mut patches: Vec<(&'static str, Value)> = Vec::new();
    for (k, v) in gov_obj {
        match k.as_str() {
            "codeRoots" => {
                simulated.code_roots = from_json_value(v.clone())?;
                patches.push(("code_roots", v.clone()));
            }
            "protectedPrefixes" => {
                simulated.protected_prefixes = from_json_value(v.clone())?;
                patches.push(("protected_prefixes", v.clone()));
            }
            "watchedDataDrives" => {
                simulated.autogc.watched_data_drives = from_json_value(v.clone())?;
                patches.push((
                    "autogc",
                    maint_core::to_json_value(&simulated.autogc).map_err(MaintError::from)?,
                ));
            }
            "hardwareGuard" => {
                let hw: HardwareGuardCfg = from_json_value(v.clone())?;
                simulated.hardware_guard = hw;
                patches.push((
                    "hardware_guard",
                    maint_core::to_json_value(&simulated.hardware_guard)
                        .map_err(MaintError::from)?,
                ));
            }
            "scanZones" => {
                let sz: ScanZoneCfg = from_json_value(v.clone())?;
                simulated.scan_zones = sz;
                patches.push((
                    "scan_zones",
                    maint_core::to_json_value(&simulated.scan_zones).map_err(MaintError::from)?,
                ));
            }
            "thresholds" => {
                let th: ThresholdsCfg = from_json_value(v.clone())?;
                simulated.thresholds = th;
                patches.push((
                    "thresholds",
                    maint_core::to_json_value(&simulated.thresholds).map_err(MaintError::from)?,
                ));
            }
            "daemonSchedule" => {
                let ds: DaemonScheduleCfg = from_json_value(v.clone())?;
                simulated.daemon_schedule = ds;
                patches.push((
                    "daemon_schedule",
                    maint_core::to_json_value(&simulated.daemon_schedule)
                        .map_err(MaintError::from)?,
                ));
            }
            "mcp" => {
                let mp: McpProfileCfg = from_json_value(v.clone())?;
                simulated.mcp = mp;
                patches.push((
                    "mcp",
                    maint_core::to_json_value(&simulated.mcp).map_err(MaintError::from)?,
                ));
            }
            other => {
                return Err(MaintError::InvalidConfig(format!(
                    "unknown governancePolicy field `{other}`"
                ))
                .into());
            }
        }
    }
    simulated.validate()?;
    simulated.require_mutation_safelist()?;

    let (mutated, hot_reload) = commit_overlay_with_reload(main_dir, &patches, dry_run, approve)?;
    Ok(json!({
        "ok": true,
        "action": "set_governance_policy",
        "dryRun": !mutated,
        "persisted": mutated,
        "policyLocalPath": local_path.display().to_string(),
        "codeRoots": simulated.code_roots,
        "watchedDataDrives": simulated.autogc.watched_data_drives,
        "protectedPrefixes": simulated.protected_prefixes,
        "hardwareGuard": simulated.hardware_guard,
        "scanZones": simulated.scan_zones,
        "thresholds": simulated.thresholds,
        "daemonSchedule": simulated.daemon_schedule,
        "mcp": simulated.mcp,
        "hotReloadSignaled": hot_reload,
    }))
}

pub(super) fn handle_set_wsl_policy(
    parsed: &ZonesArgs,
    current_pol: &Policy,
    main_dir: &Path,
    local_path: &Path,
    default_dry_run: bool,
) -> std::result::Result<Value, DispatchErr> {
    let dry_run = parsed.dry_run.unwrap_or(default_dry_run);
    let approve = parsed.approve.unwrap_or(false);
    let w_val = parsed
        .wsl_policy
        .as_ref()
        .ok_or_else(|| MaintError::InvalidConfig("missing `wslPolicy` object".to_owned()))?;
    let wsl_cfg: WslCleanCfg = from_json_value(w_val.clone())?;
    let mut simulated = current_pol.clone();
    simulated.wsl_clean = wsl_cfg.clone();
    simulated.validate()?;

    let patches = [(
        "wsl_clean",
        maint_core::to_json_value(&wsl_cfg).map_err(MaintError::from)?,
    )];
    let (mutated, hot_reload) = commit_overlay_with_reload(main_dir, &patches, dry_run, approve)?;
    Ok(json!({
        "ok": true,
        "action": "set_wsl_policy",
        "dryRun": !mutated,
        "persisted": mutated,
        "policyLocalPath": local_path.display().to_string(),
        "wslClean": wsl_cfg,
        "hotReloadSignaled": hot_reload,
    }))
}

pub(super) fn handle_mutate_registered(
    action: &str,
    parsed: &ZonesArgs,
    current_pol: &Policy,
    main_dir: &Path,
    local_path: &Path,
    default_dry_run: bool,
) -> std::result::Result<Value, DispatchErr> {
    let dry_run = parsed.dry_run.unwrap_or(default_dry_run);
    let approve = parsed.approve.unwrap_or(false);
    let mut next_zones = current_pol.registered_zones.clone();
    let mut next_rules = current_pol.registered_rules.clone();
    let mut next_reclaim = current_pol.registered_autogc_paths.clone();

    match action {
        "register_zone" => {
            let z_val = parsed
                .zone
                .as_ref()
                .ok_or_else(|| MaintError::InvalidConfig("missing `zone` object".to_owned()))?;
            let zone: RecognitionZoneSpec = from_json_value(z_val.clone())?;
            next_zones.retain(|z| !z.id.eq_ignore_ascii_case(&zone.id));
            next_zones.push(zone);
        }
        "unregister_zone" => {
            let zid = parsed
                .id
                .as_deref()
                .ok_or_else(|| MaintError::InvalidConfig("missing zone `id`".to_owned()))?;
            next_zones.retain(|z| !z.id.eq_ignore_ascii_case(zid));
        }
        "register_rule" => {
            let r_val = parsed
                .rule
                .as_ref()
                .ok_or_else(|| MaintError::InvalidConfig("missing `rule` object".to_owned()))?;
            let rule: RegisteredRuleSpec = from_json_value(r_val.clone())?;
            next_rules.retain(|r| {
                !(r.id.eq_ignore_ascii_case(&rule.id) && r.name.eq_ignore_ascii_case(&rule.name))
            });
            next_rules.push(rule);
        }
        "unregister_rule" => {
            let rid = parsed
                .id
                .as_deref()
                .ok_or_else(|| MaintError::InvalidConfig("missing rule `id`".to_owned()))?;
            let name_opt = parsed.name.as_deref();
            next_rules.retain(|r| {
                let id_hit = r.id.eq_ignore_ascii_case(rid);
                let name_hit = name_opt.is_none_or(|n| r.name.eq_ignore_ascii_case(n));
                !(id_hit && name_hit)
            });
        }
        "register_reclaim_path" => {
            let a_val = parsed.reclaim_rule.as_ref().ok_or_else(|| {
                MaintError::InvalidConfig("missing `reclaimRule` object".to_owned())
            })?;
            let rule: AutoGcPathRuleSpec = from_json_value(a_val.clone())?;
            next_reclaim.retain(|r| !r.id.eq_ignore_ascii_case(&rule.id));
            next_reclaim.push(rule);
        }
        "unregister_reclaim_path" => {
            let rid = parsed
                .id
                .as_deref()
                .ok_or_else(|| MaintError::InvalidConfig("missing reclaim rule `id`".to_owned()))?;
            next_reclaim.retain(|r| !r.id.eq_ignore_ascii_case(rid));
        }
        _ => {}
    }

    #[cfg(windows)]
    let env_opt = Some(build_host_path_env(current_pol));
    #[cfg(not(windows))]
    let env_opt: Option<maint_core::rules::HostPathEnv> = None;
    let mut simulated = current_pol.clone();
    simulated.registered_zones = next_zones.clone();
    simulated.registered_rules = next_rules.clone();
    simulated.registered_autogc_paths = next_reclaim.clone();
    simulated.validate()?;
    validate_zones_rules_and_autogc(
        &simulated.registered_zones,
        &simulated.registered_rules,
        &simulated.registered_autogc_paths,
        env_opt.as_ref(),
        |p| simulated.is_protected_path(p),
    )?;

    let patches = [
        (
            "registered_zones",
            maint_core::to_json_value(&next_zones).map_err(MaintError::from)?,
        ),
        (
            "registered_rules",
            maint_core::to_json_value(&next_rules).map_err(MaintError::from)?,
        ),
        (
            "registered_autogc_paths",
            maint_core::to_json_value(&next_reclaim).map_err(MaintError::from)?,
        ),
    ];
    let (mutated, hot_reload) = commit_overlay_with_reload(main_dir, &patches, dry_run, approve)?;
    Ok(json!({
        "ok": true,
        "action": action,
        "dryRun": !mutated,
        "persisted": mutated,
        "policyLocalPath": local_path.display().to_string(),
        "customZones": next_zones,
        "customRules": next_rules,
        "customReclaimRules": next_reclaim,
        "hotReloadSignaled": hot_reload,
    }))
}
