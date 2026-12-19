use super::super::super::*;
use super::super::merge_typed_component;
use super::ExtensionsArgs;
use maint_core::error::MaintError;
use maint_core::json_val::from_json_value;
use maint_observe::adapters::resolve_effective_adapters_for_home;

pub(super) fn apply_component_policy_mutation(
    parsed: &ExtensionsArgs,
    merge_objects: bool,
    simulated: &mut Policy,
    overlay_patches: &mut Vec<(&str, Value)>,
) -> std::result::Result<(), DispatchErr> {
    let comp = parsed
        .component
        .as_deref()
        .ok_or_else(|| MaintError::InvalidConfig("missing `component`".to_owned()))?;
    let cfg_val = parsed
        .config
        .as_ref()
        .ok_or_else(|| MaintError::InvalidConfig("missing `config` object".to_owned()))?;
    match comp {
        "memory_bridge" => {
            simulated.memory_bridge =
                merge_typed_component(&simulated.memory_bridge, cfg_val, merge_objects)?;
            overlay_patches.push((
                "memory_bridge",
                maint_core::to_json_value(&simulated.memory_bridge).map_err(MaintError::from)?,
            ));
        }
        "context_governance" => {
            simulated.context_governance =
                merge_typed_component(&simulated.context_governance, cfg_val, merge_objects)?;
            overlay_patches.push((
                "context_governance",
                maint_core::to_json_value(&simulated.context_governance)
                    .map_err(MaintError::from)?,
            ));
        }
        "inference_governance" => {
            simulated.inference_governance =
                merge_typed_component(&simulated.inference_governance, cfg_val, merge_objects)?;
            overlay_patches.push((
                "inference_governance",
                maint_core::to_json_value(&simulated.inference_governance)
                    .map_err(MaintError::from)?,
            ));
        }
        "session_governance" => {
            simulated.session_governance =
                merge_typed_component(&simulated.session_governance, cfg_val, merge_objects)?;
            overlay_patches.push((
                "session_governance",
                maint_core::to_json_value(&simulated.session_governance)
                    .map_err(MaintError::from)?,
            ));
        }
        "session_auto_lifecycle" => {
            simulated.session_governance.auto_lifecycle = merge_typed_component(
                &simulated.session_governance.auto_lifecycle,
                cfg_val,
                merge_objects,
            )?;
            overlay_patches.push((
                "session_governance",
                maint_core::to_json_value(&simulated.session_governance)
                    .map_err(MaintError::from)?,
            ));
        }
        "subagent_gc" => {
            simulated.session_governance.subagent_gc = merge_typed_component(
                &simulated.session_governance.subagent_gc,
                cfg_val,
                merge_objects,
            )?;
            overlay_patches.push((
                "session_governance",
                maint_core::to_json_value(&simulated.session_governance)
                    .map_err(MaintError::from)?,
            ));
        }
        "agent_storage_governance" => {
            simulated.agent_storage_governance =
                merge_typed_component(&simulated.agent_storage_governance, cfg_val, merge_objects)?;
            overlay_patches.push((
                "agent_storage_governance",
                maint_core::to_json_value(&simulated.agent_storage_governance)
                    .map_err(MaintError::from)?,
            ));
        }
        "extras" => {
            let Some(obj) = cfg_val.as_object() else {
                return Err(MaintError::InvalidConfig(
                    "`config` for `extras` must be a JSON object".to_owned(),
                )
                .into());
            };
            for k in obj.keys() {
                if !matches!(
                    k.as_str(),
                    "customProjectMarkers"
                        | "blindspotVendorSafelistExtra"
                        | "devDriveSkipDirsExtra"
                        | "extensionsExposure"
                ) {
                    return Err(
                        MaintError::InvalidConfig(format!("unknown extras key `{k}`")).into(),
                    );
                }
            }
            if let Some(m) = cfg_val.get("customProjectMarkers") {
                simulated.custom_project_markers = from_json_value(m.clone())?;
                overlay_patches.push((
                    "custom_project_markers",
                    maint_core::to_json_value(&simulated.custom_project_markers)
                        .map_err(MaintError::from)?,
                ));
            }
            if let Some(v) = cfg_val.get("blindspotVendorSafelistExtra") {
                simulated.blindspot_vendor_safelist_extra = from_json_value(v.clone())?;
                overlay_patches.push((
                    "blindspot_vendor_safelist_extra",
                    maint_core::to_json_value(&simulated.blindspot_vendor_safelist_extra)
                        .map_err(MaintError::from)?,
                ));
            }
            if let Some(d) = cfg_val.get("devDriveSkipDirsExtra") {
                simulated.dev_drive_skip_dirs_extra = from_json_value(d.clone())?;
                overlay_patches.push((
                    "dev_drive_skip_dirs_extra",
                    maint_core::to_json_value(&simulated.dev_drive_skip_dirs_extra)
                        .map_err(MaintError::from)?,
                ));
            }
            if let Some(e) = cfg_val.get("extensionsExposure").and_then(Value::as_str) {
                simulated.mcp.extensions_exposure = e.to_owned();
                overlay_patches.push((
                    "mcp",
                    maint_core::to_json_value(&simulated.mcp).map_err(MaintError::from)?,
                ));
            }
        }
        other => {
            return Err(MaintError::InvalidConfig(format!("unknown component `{other}`")).into());
        }
    }
    Ok(())
}

pub(super) fn apply_upsert_adapter_rule(
    parsed: &ExtensionsArgs,
    main_dir: &Path,
    home: &Path,
    merge_objects: bool,
    simulated: &mut Policy,
    overlay_patches: &mut Vec<(&str, Value)>,
) -> std::result::Result<(), DispatchErr> {
    let adapter_raw = parsed
        .adapter_id
        .as_deref()
        .or(parsed.id.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            MaintError::InvalidConfig(
                "missing `adapterId` (or `id`) for upsert_adapter_rule".to_owned(),
            )
        })?;
    let roam_app = maint_core::host_user_dirs().config_dir;
    let known =
        resolve_effective_adapters_for_home(Some(simulated), home, &roam_app, Some(main_dir));
    let cat_doc = maint_core::config::load_agent_catalog_doc(Some(main_dir))
        .unwrap_or_else(|_| maint_core::config::default_agent_catalog_doc().clone());
    let canonical_id = known
        .iter()
        .chain(cat_doc.adapters.iter())
        .find(|a| a.id.eq_ignore_ascii_case(adapter_raw))
        .map(|a| a.id.clone())
        .ok_or_else(|| {
            MaintError::InvalidConfig(format!("unknown session adapter `{adapter_raw}`"))
        })?;
    let mut entry = simulated
        .session_governance
        .adapter_overrides
        .get(&canonical_id)
        .cloned()
        .unwrap_or_default();
    if let Some(ref ov) = parsed.adapter_override {
        entry = merge_typed_component(&entry, ov, merge_objects)?;
    }
    if let Some(ref rv) = parsed.rule_override {
        let rule_id = parsed
            .rule_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                MaintError::InvalidConfig(
                    "missing `ruleId` when `ruleOverride` is provided".to_owned(),
                )
            })?
            .to_owned();
        let current_rule = entry
            .reclaim_rule_overrides
            .get(&rule_id)
            .cloned()
            .unwrap_or_default();
        let next_rule = merge_typed_component(&current_rule, rv, merge_objects)?;
        entry.reclaim_rule_overrides.insert(rule_id, next_rule);
    } else if let Some(en) = parsed.enabled {
        if let Some(rule_id) = parsed
            .rule_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            entry
                .reclaim_rule_overrides
                .entry(rule_id.to_owned())
                .or_default()
                .enabled = Some(en);
        } else {
            entry.enabled = Some(en);
        }
    }
    if let Some(ref extra_val) = parsed.extra_rule {
        let spec: maint_core::config::SessionReclaimRuleSpec = from_json_value(extra_val.clone())?;
        if !matches!(
            spec.action_kind.as_str(),
            "QuarantineClean" | "LzxCompress" | "Xpress4kCompress" | "SealColdArchive"
        ) {
            return Err(MaintError::InvalidConfig(format!(
                "invalid extraRule action_kind `{}`",
                spec.action_kind
            ))
            .into());
        }
        entry
            .extra_reclaim_rules
            .retain(|r| !r.id.eq_ignore_ascii_case(&spec.id));
        entry.extra_reclaim_rules.push(spec);
    }
    simulated
        .session_governance
        .adapter_overrides
        .insert(canonical_id, entry);
    overlay_patches.push((
        "session_governance",
        maint_core::to_json_value(&simulated.session_governance).map_err(MaintError::from)?,
    ));
    Ok(())
}

pub(super) fn apply_remove_adapter_rule(
    parsed: &ExtensionsArgs,
    simulated: &mut Policy,
    overlay_patches: &mut Vec<(&str, Value)>,
) -> std::result::Result<(), DispatchErr> {
    let adapter_raw = parsed
        .adapter_id
        .as_deref()
        .or(parsed.id.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            MaintError::InvalidConfig(
                "missing `adapterId` (or `id`) for remove_adapter_rule".to_owned(),
            )
        })?;
    let matching_key = simulated
        .session_governance
        .adapter_overrides
        .keys()
        .find(|k| k.eq_ignore_ascii_case(adapter_raw))
        .cloned();
    if let Some(key) = matching_key {
        if let Some(rule_id) = parsed
            .rule_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if let Some(ov) = simulated.session_governance.adapter_overrides.get_mut(&key) {
                let r_keys: Vec<String> = ov
                    .reclaim_rule_overrides
                    .keys()
                    .filter(|k| k.eq_ignore_ascii_case(rule_id))
                    .cloned()
                    .collect();
                for rk in r_keys {
                    ov.reclaim_rule_overrides.remove(&rk);
                }
                ov.extra_reclaim_rules
                    .retain(|r| !r.id.eq_ignore_ascii_case(rule_id));
                let empty = ov.enabled.is_none()
                    && ov.lzx_compress_enabled.is_none()
                    && ov.archive_compact_days.is_none()
                    && ov.archive_prune_days.is_none()
                    && ov.log_prune_days.is_none()
                    && ov.compression.is_none()
                    && ov.reclaim_rule_overrides.is_empty()
                    && ov.extra_reclaim_rules.is_empty();
                if empty {
                    simulated.session_governance.adapter_overrides.remove(&key);
                }
            }
        } else {
            simulated.session_governance.adapter_overrides.remove(&key);
        }
    }
    overlay_patches.push((
        "session_governance",
        maint_core::to_json_value(&simulated.session_governance).map_err(MaintError::from)?,
    ));
    Ok(())
}
