use maint_core::config::{
    CatalogOverridesDoc, LoggingPolicy, NetworkConfig, local_overlay_path, merge_json_overlay,
};
use maint_core::config_plane::{
    ConfigDomainId, build_domain_inventory, domain_spec, global_config_plane_pool,
};
use maint_core::discovery::resolve_out_dir_from_home;
use maint_core::logging::{LogLevel, MaintEvent, TraceScope, new_op_id};
use maint_core::pool::{
    apply_json_pointer_value, global_logging_policy_cache, read_json_pointer_value,
    remove_json_pointer_value, reset_config_local_overlay, update_config_local_overlay,
};
use maint_core::sync::{read_json_no_bom, write_atomic_utf8};
use maint_core::third_party::{ThirdPartyExtensionsDoc, validate_third_party_doc};
use maint_core::{
    HomePaths, MaintError, OutPaths, Policy, Result, is_shallow_system_root, sha256_hex_bytes,
};
use maint_observe::facade::config_read::load_effective_target_json;
pub use maint_observe::facade::config_read::{
    ConfigTargetKind, load_base_json, load_default_json, load_overlay_json,
    resolve_target_and_domain, resolve_target_paths_with_out, target_from_domain,
};
use serde_json::{Map, Value, json};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

fn resolve_target_paths(main_dir: &Path, target: ConfigTargetKind) -> (PathBuf, PathBuf) {
    let out_dir = resolve_out_dir_from_home(main_dir, None);
    resolve_target_paths_with_out(main_dir, &out_dir, target)
}

pub fn validate_merged_target(
    main_dir: &Path,
    target: ConfigTargetKind,
    merged: &Value,
    prev_effective: &Value,
) -> Result<()> {
    match target {
        ConfigTargetKind::Policy => {
            let next: Policy = maint_core::config::parse_json_value(merged)?;
            next.validate()?;
            next.require_mutation_safelist()?;
            if let Ok(prev) = maint_core::config::parse_json_value::<Policy>(prev_effective) {
                let next_lower: BTreeSet<String> = next
                    .protected_prefixes
                    .iter()
                    .map(|p| p.trim().to_ascii_lowercase())
                    .collect();
                for critical in &prev.protected_prefixes {
                    let norm = critical.trim().to_ascii_lowercase();
                    if (norm.contains("windows")
                        || norm.contains("program files")
                        || norm.contains("maintenance"))
                        && !next_lower.contains(&norm)
                    {
                        return Err(MaintError::ProtectedPath {
                            path: format!(
                                "protected_prefixes:{critical} (cannot remove via MCP/CLI config override)"
                            ),
                        });
                    }
                }
            }
            for root in &next.code_roots {
                if is_shallow_system_root(Path::new(root)) {
                    return Err(MaintError::ProtectedPath {
                        path: format!("code_roots:{root} (unsafe shallow/system root)"),
                    });
                }
            }
            let c_rep = maint_core::config_plane::validate_policy_contract(&next);
            if !c_rep.ok {
                let first = c_rep
                    .violations
                    .iter()
                    .find(|v| v.severity == "ERROR")
                    .map(|v| format!("{}: {}", v.pointer, v.message))
                    .unwrap_or_else(|| "policy contract validation failed".to_owned());
                return Err(MaintError::InvalidConfig(first));
            }
        }
        ConfigTargetKind::Network => {
            let next: NetworkConfig = maint_core::config::parse_json_value(merged)?;
            next.validate()?;
            let c_rep = maint_core::config_plane::validate_network_contract(&next);
            if !c_rep.ok {
                let first = c_rep
                    .violations
                    .iter()
                    .find(|v| v.severity == "ERROR")
                    .map(|v| format!("{}: {}", v.pointer, v.message))
                    .unwrap_or_else(|| "network contract validation failed".to_owned());
                return Err(MaintError::InvalidConfig(first));
            }
            let mut seen_ports = BTreeSet::new();
            for (name, role) in &next.ports.roles {
                if role.port > 0 && !seen_ports.insert(role.port) {
                    return Err(MaintError::InvalidConfig(format!(
                        "duplicate static port {} on ports.roles.{name}",
                        role.port
                    )));
                }
            }
            for tmpl in [&next.doh.template, &next.doh.ipv6_template] {
                if !tmpl.trim().is_empty() && !tmpl.trim_start().starts_with("https://") {
                    return Err(MaintError::InvalidConfig(format!(
                        "network.doh DoH template must start with `https://` (got `{tmpl}`)"
                    )));
                }
            }
            for ep in &next.doh.rotation.sets {
                if !ep.template.trim().is_empty()
                    && !ep.template.trim_start().starts_with("https://")
                {
                    return Err(MaintError::InvalidConfig(format!(
                        "network.doh.rotation.sets `{}` template must start with `https://` (got `{}`)",
                        ep.server, ep.template
                    )));
                }
            }
            let mut stack_ids = BTreeSet::new();
            for spec in &next.stacks.stacks {
                let id_l = spec.id.trim().to_ascii_lowercase();
                if !stack_ids.insert(id_l) {
                    return Err(MaintError::InvalidConfig(format!(
                        "duplicate network.stacks.stacks[].id `{}`",
                        spec.id
                    )));
                }
            }
        }
        ConfigTargetKind::LoggingPolicy => {
            let next: LoggingPolicy = maint_core::config::parse_json_value(merged)?;
            next.validate()?;
            let c_rep = maint_core::config_plane::validate_observability_contract(&next);
            if !c_rep.ok {
                let first = c_rep
                    .violations
                    .iter()
                    .find(|v| v.severity == "ERROR")
                    .map(|v| format!("{}: {}", v.pointer, v.message))
                    .unwrap_or_else(|| "observability contract validation failed".to_owned());
                return Err(MaintError::InvalidConfig(first));
            }
        }
        ConfigTargetKind::CatalogOverrides => {
            let next: CatalogOverridesDoc = maint_core::config::parse_json_value(merged)?;
            let c_rep = maint_core::config_plane::validate_catalog_overrides_contract(&next);
            if !c_rep.ok {
                let first = c_rep
                    .violations
                    .iter()
                    .find(|v| v.severity == "ERROR")
                    .map(|v| format!("{}: {}", v.pointer, v.message))
                    .unwrap_or_else(|| "catalog-overrides contract validation failed".to_owned());
                return Err(MaintError::InvalidConfig(first));
            }
            if let Some(ref gm) = next.governance_matrix {
                let bind_errs =
                    maint_protocol::validate_declarative_rule_bindings(&gm.declarative_rules);
                if let Some(first) = bind_errs.first() {
                    return Err(MaintError::InvalidConfig(first.clone()));
                }
            }
            let eff_cat = next.apply_to_agent_catalog();
            for ad in &eff_cat.adapters {
                if ad.id.trim().is_empty() {
                    return Err(MaintError::InvalidConfig(
                        "agentCatalog.adapters[].id must not be empty".to_owned(),
                    ));
                }
                for rr in &ad.reclaim_rules {
                    if rr.id.trim().is_empty() {
                        return Err(MaintError::InvalidConfig(format!(
                            "agentCatalog.adapters[{}].reclaim_rules[].id must not be empty",
                            ad.id
                        )));
                    }
                }
            }
            let eff_gov = next.apply_to_governance_matrix();
            let min_constraints =
                maint_core::config::governance_cfg::GovernanceMatrix::default_baseline()
                    .constraints
                    .len();
            if eff_gov.constraints.len() < min_constraints {
                return Err(MaintError::InvalidConfig(format!(
                    "governanceMatrix must retain at least {min_constraints} baseline constraints (got {})",
                    eff_gov.constraints.len()
                )));
            }
            let net_enabled = global_config_plane_pool()
                .snapshot_for(main_dir)
                .is_ok_and(|s| s.network.profile.enabled);
            let _ = next.apply_to_elevation_registry(net_enabled, main_dir);
        }
        ConfigTargetKind::ThirdPartyExtensions => {
            let next: ThirdPartyExtensionsDoc = maint_core::config::parse_json_value(merged)?;
            validate_third_party_doc(&next)?;
        }
    }
    Ok(())
}

pub fn invalidate_target_cache(main_dir: &Path, target: ConfigTargetKind, _base_path: &Path) {
    match target {
        ConfigTargetKind::LoggingPolicy => {
            global_logging_policy_cache().invalidate(main_dir);
        }
        ConfigTargetKind::CatalogOverrides => {
            maint_core::pool::global_agent_catalog_cache().invalidate(main_dir);
        }
        ConfigTargetKind::Policy
        | ConfigTargetKind::Network
        | ConfigTargetKind::ThirdPartyExtensions => {}
    }
    let _ = global_config_plane_pool().force_reload(main_dir);
}

pub fn write_config_backup_in_out_dir(out_dir: &Path, src_file: &Path) -> Option<PathBuf> {
    if !src_file.is_file() {
        return None;
    }
    let raw = std::fs::read_to_string(src_file).ok()?;
    let bdir = OutPaths::new(out_dir).config_backups_dir();
    std::fs::create_dir_all(&bdir).ok()?;
    let stem = src_file
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("config.json");
    let stamp = maint_core::logging::new_op_id("cfgbak");
    let dest = bdir.join(format!("{stem}.{stamp}.bak"));
    write_atomic_utf8(&dest, &raw).ok()?;
    if let Ok(rd) = std::fs::read_dir(&bdir) {
        let mut items: Vec<(std::time::SystemTime, PathBuf)> = rd
            .flatten()
            .filter_map(|e| {
                let p = e.path();
                p.is_file().then(|| {
                    let mt = e
                        .metadata()
                        .and_then(|m| m.modified())
                        .unwrap_or(std::time::SystemTime::UNIX_EPOCH);
                    (mt, p)
                })
            })
            .collect();
        if items.len() > 24 {
            items.sort_by_key(|(mt, _)| *mt);
            for (_, old_p) in items.iter().take(items.len() - 24) {
                let _ = std::fs::remove_file(old_p);
            }
        }
    }
    Some(dest)
}

pub const HOST_LOCAL_POLICY_POINTERS: &[&str] = &[
    "/system_drive",
    "/dev_drive_root",
    "/output_dir",
    "/code_roots",
    "/extra_workspace_roots",
    "/workspace_aliases",
    "/archive_path",
    "/manual_path",
    "/agent_adapters",
    "/companion_supervisors",
    "/tasks_catalog",
    "/registered_zones",
    "/registered_rules",
    "/registered_autogc_paths",
    "/custom_measures",
    "/custom_project_markers",
    "/custom_ledger_category_rules",
    "/process_families",
    "/session_governance/gateway_interop",
    "/autogc/watched_data_drives",
    "/memory_bridge/projects_dir",
    "/memory_bridge/core_repos",
    "/memory_bridge/noise_keywords",
    "/inference_governance/pid_file",
    "/inference_governance/cache_db_path",
    "/context_governance/primary_workspace",
    "/context_governance/config_dir",
    "/context_governance/mcp_registry_dir",
    "/context_governance/monitored_plugins",
    "/context_governance/plugin_probes",
    "/context_governance/forbidden_plugins",
    "/wsl_governor/custom_shim_markers",
    "/wsl_governor/workspace_roots",
    "/system_tuning/defender_dev_exclusions",
    "/runtime_monitoring/eco_qos_target_names",
];

pub fn extract_host_local_from_value(
    base_val: &Value,
    default_val: &Value,
    local_val: &mut Value,
) -> Result<(Vec<String>, Vec<String>)> {
    let mut moved_keys = Vec::new();
    let mut skipped_already_overridden = Vec::new();
    for &ptr in HOST_LOCAL_POLICY_POINTERS {
        let Some(base_entry) = read_json_pointer_value(base_val, ptr).cloned() else {
            continue;
        };
        let default_entry = read_json_pointer_value(default_val, ptr)
            .cloned()
            .unwrap_or(Value::Null);
        if base_entry == default_entry {
            continue;
        }
        let local_has_override = read_json_pointer_value(local_val, ptr)
            .is_some_and(|v| v != &default_entry && !v.is_null());
        if local_has_override {
            skipped_already_overridden.push(ptr.to_owned());
        } else {
            apply_json_pointer_value(local_val, ptr, base_entry, false)?;
        }
        moved_keys.push(ptr.to_owned());
    }
    Ok((moved_keys, skipped_already_overridden))
}

pub fn strip_host_local_from_value(base_val: &mut Value, default_val: &Value) -> Result<()> {
    for &ptr in HOST_LOCAL_POLICY_POINTERS {
        let Some(base_entry) = read_json_pointer_value(base_val, ptr).cloned() else {
            continue;
        };
        let default_opt = read_json_pointer_value(default_val, ptr).cloned();
        let default_entry = default_opt.clone().unwrap_or(Value::Null);
        if base_entry == default_entry {
            continue;
        }
        if let Some(def_v) = default_opt {
            apply_json_pointer_value(base_val, ptr, def_v, false)?;
        } else {
            let _ = remove_json_pointer_value(base_val, ptr);
        }
    }
    Ok(())
}

pub fn find_host_local_leaks_in_base(main_dir: &Path) -> Result<Vec<String>> {
    let base_p = HomePaths::new(main_dir).policy();
    if !base_p.is_file() {
        return Ok(Vec::new());
    }
    let default_val = maint_core::to_json_value(Policy::default())?;
    let base_val = read_json_no_bom::<Value>(&base_p)?;
    let mut leaks = Vec::new();
    for &ptr in HOST_LOCAL_POLICY_POINTERS {
        let Some(base_entry) = read_json_pointer_value(&base_val, ptr) else {
            continue;
        };
        let default_entry = read_json_pointer_value(&default_val, ptr).unwrap_or(&Value::Null);
        if base_entry != default_entry {
            leaks.push(ptr.to_owned());
        }
    }
    Ok(leaks)
}

fn is_sandbox_temp_dir(path: &Path) -> bool {
    let tmp = std::env::temp_dir();
    let norm = |p: &Path| {
        let s = p.to_string_lossy().replace('/', "\\");
        s.strip_prefix(r"\\?\")
            .unwrap_or(&s)
            .trim_end_matches('\\')
            .to_ascii_lowercase()
    };
    let p_norm = norm(path);
    let t_norm = norm(&tmp);
    !t_norm.is_empty() && (p_norm == t_norm || p_norm.starts_with(&format!("{t_norm}\\")))
}

/// Force-reload in-memory config plane and signal both resident daemons (`{ "user": bool, "sys": bool }`).
/// Skips host-global IPC signaling when invoked from unit/integration sandboxes under the OS temp directory.
#[must_use]
pub fn signal_daemons_reload_json(main_dir: &Path, policy: &Policy) -> Value {
    let _ = global_config_plane_pool().force_reload(main_dir);
    if cfg!(test) || is_sandbox_temp_dir(main_dir) {
        return serde_json::json!({ "user": false, "sys": false, "sandboxSkipped": true });
    }
    #[cfg(windows)]
    let (user, sys) = maint_win32::daemon_rt::signal_daemons_reload(policy);
    #[cfg(not(windows))]
    let (user, sys) = {
        let _ = policy;
        (false, false)
    };
    serde_json::json!({ "user": user, "sys": sys })
}

pub fn commit_high_il_file_ops(
    main_dir: &Path,
    op_tag: &str,
    writes: &[(PathBuf, String)],
    removals: &[PathBuf],
    notify_hot_reload: bool,
) -> Result<bool> {
    commit_high_il_file_ops_with_out(main_dir, None, op_tag, writes, removals, notify_hot_reload)
}

pub fn commit_high_il_file_ops_with_out(
    main_dir: &Path,
    out_dir_override: Option<&Path>,
    op_tag: &str,
    writes: &[(PathBuf, String)],
    removals: &[PathBuf],
    notify_hot_reload: bool,
) -> Result<bool> {
    if writes.is_empty() && removals.is_empty() {
        return Ok(false);
    }
    let mut pending_writes: Vec<&(PathBuf, String)> = Vec::new();
    let mut pending_removals: Vec<&PathBuf> = Vec::new();
    let mut need_uac = false;
    let can_uac = !maint_core::privilege_port().is_elevated();

    for item in writes {
        match write_atomic_utf8(&item.0, &item.1) {
            Ok(()) => {}
            Err(MaintError::IoPath { ref source, .. })
                if source.kind() == std::io::ErrorKind::PermissionDenied && can_uac =>
            {
                need_uac = true;
                pending_writes.push(item);
            }
            Err(e) => return Err(e),
        }
    }
    for rm_p in removals {
        if !rm_p.exists() {
            continue;
        }
        match std::fs::remove_file(rm_p) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied && can_uac => {
                need_uac = true;
                pending_removals.push(rm_p);
            }
            Err(e) => {
                return Err(MaintError::IoPath {
                    path: rm_p.clone(),
                    source: e,
                });
            }
        }
    }
    if !need_uac {
        return Ok(false);
    }

    let op_id = maint_core::logging::new_op_id(op_tag);
    let stage_dir = std::env::temp_dir().join(format!("maint_{op_id}"));
    std::fs::create_dir_all(&stage_dir).map_err(|source| MaintError::IoPath {
        path: stage_dir.clone(),
        source,
    })?;
    let mut sync_pairs: Vec<crate::uac_worker::SyncPair> = Vec::with_capacity(pending_writes.len());
    for (idx, (dst, content)) in pending_writes.iter().enumerate() {
        let leaf = dst
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("config.json");
        let staged = stage_dir.join(format!("{idx}_{leaf}"));
        write_atomic_utf8(&staged, content)?;
        sync_pairs.push(crate::uac_worker::SyncPair {
            src: staged.display().to_string(),
            dst: dst.display().to_string(),
        });
    }
    let remove_files: Vec<String> = pending_removals
        .into_iter()
        .map(|p| p.display().to_string())
        .collect();
    let plan_path = stage_dir.join(maint_core::config::catalog::FILE_UAC_PLAN_JSON);
    let plan = crate::uac_worker::UacPlan {
        schema: 2,
        op_id,
        main_dir: main_dir.display().to_string(),
        out_dir_override: out_dir_override.map(|p| p.display().to_string()),
        sync_pairs,
        remove_files,
        notify_hot_reload,
        ..Default::default()
    };
    write_atomic_utf8(&plan_path, &maint_core::to_pretty_json(&plan)?)?;
    let uac_timeout_sec = global_config_plane_pool()
        .snapshot_for(main_dir)
        .map_or_else(
            |_| {
                u32::try_from(maint_core::config::catalog::DEFAULT_UAC_BATCH_TIMEOUT_SEC)
                    .unwrap_or(60)
            },
            |s| s.policy.deploy_pipeline.resolved_uac_timeout_sec(),
        );
    let uac_res = crate::uac_worker::launch_uac_batch(&plan_path, uac_timeout_sec);
    let _ = std::fs::remove_dir_all(&stage_dir);
    let done = uac_res?;
    if !done.ok {
        return Err(MaintError::ExternalCommand {
            cmd: format!("uac-batch({op_tag})"),
            exit_code: 1,
            stderr: done.errors.join("; "),
        });
    }
    Ok(true)
}

/// Split host-bound keys and nested host pointers out of `config\policy.json` into `config\policy.local.json`.
pub fn config_split_local(main_dir: &Path, dry_run: bool, approve: bool) -> Result<Value> {
    let hp = HomePaths::new(main_dir);
    let base_p = hp.policy();
    let local_p = local_overlay_path(&base_p).unwrap_or_else(|| hp.policy_local());

    let default_val = maint_core::to_json_value(Policy::default())?;
    let base_val = if base_p.is_file() {
        read_json_no_bom(&base_p)?
    } else {
        json!({})
    };
    let local_val = load_overlay_json(&local_p)?;
    let mut next_base_val = base_val;
    let mut next_local_val = local_val.clone();

    let (moved_keys, skipped_already_overridden) =
        extract_host_local_from_value(&next_base_val, &default_val, &mut next_local_val)?;
    strip_host_local_from_value(&mut next_base_val, &default_val)?;

    let mut merged = next_base_val.clone();
    merge_json_overlay(&mut merged, next_local_val.clone());
    let validated_pol: Policy = maint_core::config::parse_json_value(&merged)?;
    validated_pol.validate()?;

    let will_persist = !dry_run && approve;
    let base_changed = !moved_keys.is_empty();
    let local_changed = !moved_keys.is_empty() && next_local_val != local_val;
    let mut used_uac = false;

    if will_persist && base_changed {
        let _receipt = crate::governance_gate::authorize_ops_mutation_with_policy(
            None,
            &validated_pol,
            Some(&resolve_out_dir_from_home(main_dir, None)),
            "config.split_local",
            maint_core::ExposureTier::T1Reversible,
            true,
            &[],
            false,
        )?;
        let local_pretty = format!("{}\n", maint_core::to_pretty_json(&next_local_val)?);
        let base_pretty = format!("{}\n", maint_core::to_pretty_json(&next_base_val)?);
        let mut ops: Vec<(PathBuf, String)> = Vec::new();
        if local_changed || !local_p.is_file() {
            ops.push((local_p.clone(), local_pretty));
        }
        ops.push((base_p.clone(), base_pretty));
        used_uac = commit_high_il_file_ops(main_dir, "cfgsplit", &ops, &[], true)?;
        let _ = global_config_plane_pool().force_reload(main_dir);
    }

    Ok(json!({
        "ok": true,
        "dryRun": !will_persist,
        "persisted": will_persist && base_changed,
        "usedUac": used_uac,
        "requiresApprove": !will_persist && base_changed,
        "basePath": base_p.display().to_string(),
        "localPath": local_p.display().to_string(),
        "movedKeys": moved_keys,
        "preservedLocalKeys": skipped_already_overridden,
        "baseChanged": base_changed,
        "localChanged": local_changed,
    }))
}

fn compute_top_level_diff(before: &Value, after: &Value) -> Vec<Value> {
    let mut diffs = Vec::new();
    let empty = Map::new();
    let b_map = before.as_object().unwrap_or(&empty);
    let a_map = after.as_object().unwrap_or(&empty);
    let mut keys: BTreeSet<&String> = b_map.keys().collect();
    keys.extend(a_map.keys());
    for k in keys {
        let bv = b_map.get(k);
        let av = a_map.get(k);
        if bv != av {
            diffs.push(json!({
                "key": k,
                "changed": true,
                "hadBefore": bv.is_some(),
                "hasAfter": av.is_some(),
            }));
        }
    }
    diffs
}

pub fn config_domains(main_dir: &Path, out_dir: &Path) -> Result<Value> {
    let snap = global_config_plane_pool().snapshot_for(main_dir)?;
    let rows = build_domain_inventory(main_dir, Some(out_dir));
    Ok(json!({
        "ok": true,
        "mainDir": main_dir.display().to_string(),
        "outDir": out_dir.display().to_string(),
        "domainCount": rows.len(),
        "generations": snap.generations,
        "fingerprints": snap.fingerprints,
        "hotReloadLkg": snap.loaded_from_lkg,
        "lastError": snap.last_error,
        "domains": rows,
    }))
}

pub fn config_inventory(main_dir: &Path) -> Result<Value> {
    let out_dir = resolve_out_dir_from_home(main_dir, None);
    let snap_opt = global_config_plane_pool().snapshot_for(main_dir).ok();
    let mut targets = Vec::with_capacity(ConfigTargetKind::ALL.len());
    for t in ConfigTargetKind::ALL {
        let (base_p, local_p) = resolve_target_paths_with_out(main_dir, &out_dir, t);
        let eff = load_effective_target_json(main_dir, t, &base_p, &local_p)?;
        let eff_bytes = serde_json::to_string(&eff).unwrap_or_default();
        let sections: Vec<String> = eff
            .as_object()
            .map(|m| m.keys().cloned().collect())
            .unwrap_or_default();
        targets.push(json!({
            "target": t.id(),
            "defaultDomain": t.default_domain_id(),
            "basePath": base_p.display().to_string(),
            "baseExists": t != ConfigTargetKind::CatalogOverrides && base_p.is_file(),
            "compiledSsot": t == ConfigTargetKind::CatalogOverrides,
            "hasLocalOverlay": t.has_local_overlay() || t.is_overlay_only_target(),
            "userScoped": t == ConfigTargetKind::ThirdPartyExtensions,
            "localOverlayPath": local_p.display().to_string(),
            "localOverlayExists": local_p.is_file(),
            "sha256": sha256_hex_bytes(eff_bytes.as_bytes()),
            "sectionsCount": sections.len(),
            "topSections": sections,
            "hotReloadable": true,
        }));
    }
    Ok(json!({
        "ok": true,
        "mainDir": main_dir.display().to_string(),
        "generations": snap_opt.as_ref().map(|s| s.generations),
        "fingerprints": snap_opt.as_ref().map(|s| &s.fingerprints),
        "targets": targets,
    }))
}

fn project_domain_slice(root: Value, domain: ConfigDomainId) -> Value {
    let Some(obj) = root.as_object() else {
        return root;
    };
    let spec = domain_spec(domain);
    let mut out = Map::new();
    for &key in spec.key_sections {
        if let Some(v) = obj.get(key) {
            out.insert(key.to_owned(), v.clone());
        }
    }
    if out.is_empty() {
        root
    } else {
        Value::Object(out)
    }
}

pub fn config_get(
    main_dir: &Path,
    target_opt: Option<&str>,
    domain_opt: Option<&str>,
    pointer_opt: Option<&str>,
    view: &str,
) -> Result<Value> {
    let (target, domain_id, ptr) = resolve_target_and_domain(target_opt, domain_opt, pointer_opt)?;
    let (base_p, local_p) = resolve_target_paths(main_dir, target);
    let root = match view.trim().to_ascii_lowercase().as_str() {
        "base" => load_base_json(main_dir, target, &base_p)?,
        "local_overlay" | "local" | "overlay" => load_overlay_json(&local_p)?,
        _ => load_effective_target_json(main_dir, target, &base_p, &local_p)?,
    };

    let val = if ptr.is_empty() {
        match domain_id {
            Some(dom)
                if matches!(
                    dom,
                    ConfigDomainId::CoreHost
                        | ConfigDomainId::StorageGc
                        | ConfigDomainId::DaemonRuntime
                        | ConfigDomainId::SessionsMemory
                ) && view.trim().eq_ignore_ascii_case("effective") =>
            {
                project_domain_slice(root, dom)
            }
            _ => root,
        }
    } else {
        read_json_pointer_value(&root, &ptr)
            .cloned()
            .ok_or_else(|| {
                MaintError::InvalidConfig(format!(
                    "JSON pointer `{ptr}` not found in target `{}`",
                    target.id()
                ))
            })?
    };

    Ok(json!({
        "ok": true,
        "target": target.id(),
        "domain": domain_id.map_or_else(|| target.default_domain_id(), ConfigDomainId::id),
        "view": view,
        "pointer": if ptr.is_empty() { "/" } else { &ptr },
        "basePath": base_p.display().to_string(),
        "localOverlayPath": local_p.display().to_string(),
        "localOverlayExists": local_p.is_file(),
        "value": val,
    }))
}

pub fn record_config_mutation_event(
    main_dir: &Path,
    out_dir: &Path,
    target: ConfigTargetKind,
    domain: Option<ConfigDomainId>,
    pointer: &str,
    action: &str,
) {
    let op_id = new_op_id("cfg");
    let trace_id = new_op_id("trcfg");
    let _scope = TraceScope::enter(trace_id.clone(), Some(&op_id));
    let state_p = OutPaths::new(out_dir).reload_trace_json();
    let _ = write_atomic_utf8(
        &state_p,
        &format!(
            "{{\"traceId\":\"{trace_id}\",\"opId\":\"{op_id}\",\"target\":\"{}\",\"domain\":\"{}\",\"ts\":\"{}\"}}\n",
            target.id(),
            domain.map_or_else(|| target.default_domain_id(), ConfigDomainId::id),
            maint_core::now_iso_utc()
        ),
    );
    let snap_gens = global_config_plane_pool()
        .snapshot_for(main_dir)
        .map(|s| s.generations)
        .unwrap_or_default();
    let data = json!({
        "target": target.id(),
        "domain": domain.map_or_else(|| target.default_domain_id(), ConfigDomainId::id),
        "pointer": if pointer.is_empty() { "/" } else { pointer },
        "generations": snap_gens,
    });
    #[cfg(windows)]
    let _ = maint_win32::os_env::write_maint_event(MaintEvent {
        out_dir: Some(out_dir),
        main_dir,
        component: "maint-config",
        event: action,
        message: &format!(
            "{action} target={} domain={} ptr={}",
            target.id(),
            domain.map_or_else(|| target.default_domain_id(), ConfigDomainId::id),
            if pointer.is_empty() { "/" } else { pointer }
        ),
        level: LogLevel::Info,
        op_id: &op_id,
        data: Some(&data),
    });
    #[cfg(not(windows))]
    let _ = maint_core::logging::write_maint_event_with(
        MaintEvent {
            out_dir: Some(out_dir),
            main_dir,
            component: "maint-config",
            event: action,
            message: &format!(
                "{action} target={} domain={} ptr={}",
                target.id(),
                domain.map_or_else(|| target.default_domain_id(), ConfigDomainId::id),
                if pointer.is_empty() { "/" } else { pointer }
            ),
            level: LogLevel::Info,
            op_id: &op_id,
            data: Some(&data),
        },
        maint_core::platform_ports().lock,
        maint_core::platform_ports().privilege.is_elevated(),
    );
}

pub struct ConfigPatchReq<'a> {
    pub main_dir: &'a Path,
    pub target_opt: Option<&'a str>,
    pub domain_opt: Option<&'a str>,
    pub pointer_opt: Option<&'a str>,
    pub value: Value,
    pub merge_objects: bool,
    pub dry_run: bool,
    pub approve: bool,
}

pub fn config_patch_or_set(req: ConfigPatchReq<'_>) -> Result<Value> {
    let ConfigPatchReq {
        main_dir,
        target_opt,
        domain_opt,
        pointer_opt,
        value,
        merge_objects,
        dry_run,
        approve,
    } = req;
    let (target, domain_id, ptr) = resolve_target_and_domain(target_opt, domain_opt, pointer_opt)?;
    let out_dir = resolve_out_dir_from_home(main_dir, None);
    let (base_p, local_p) = resolve_target_paths_with_out(main_dir, &out_dir, target);

    let (prev_eff, mut next_ov, next_eff) = if target == ConfigTargetKind::CatalogOverrides {
        let prev_ov = load_overlay_json(&local_p)?;
        let mut next_ov = prev_ov.clone();
        apply_json_pointer_value(&mut next_ov, &ptr, value.clone(), merge_objects)?;
        (prev_ov, next_ov.clone(), next_ov)
    } else {
        let base_val = load_base_json(main_dir, target, &base_p)?;
        let mut prev_eff = base_val.clone();
        let prev_ov = load_overlay_json(&local_p)?;
        merge_json_overlay(&mut prev_eff, prev_ov.clone());
        let mut next_ov = prev_ov;
        apply_json_pointer_value(&mut next_ov, &ptr, value.clone(), merge_objects)?;
        let mut next_eff = base_val;
        merge_json_overlay(&mut next_eff, next_ov.clone());
        (prev_eff, next_ov, next_eff)
    };

    validate_merged_target(main_dir, target, &next_eff, &prev_eff)?;
    let diffs = compute_top_level_diff(&prev_eff, &next_eff);

    let mutated = !dry_run && approve;
    if mutated {
        let _receipt = crate::governance_gate::authorize_ops_mutation(
            None,
            main_dir,
            Some(&out_dir),
            "config.patch",
            maint_core::ExposureTier::T1Reversible,
            true,
            &[],
            false,
        )?;
        let _ = write_config_backup_in_out_dir(&out_dir, &local_p);
        if target.has_local_overlay() || target.is_overlay_only_target() {
            let norm_ptr: std::borrow::Cow<'_, str> = if ptr.is_empty() || ptr.starts_with('/') {
                std::borrow::Cow::Borrowed(ptr.as_str())
            } else {
                std::borrow::Cow::Owned(format!("/{ptr}"))
            };
            match update_config_local_overlay(&base_p, &[(&norm_ptr, value)], merge_objects) {
                Ok(_) => {}
                Err(MaintError::IoPath { ref source, .. })
                    if source.kind() == std::io::ErrorKind::PermissionDenied
                        && !maint_core::privilege_port().is_elevated() =>
                {
                    if let Some(m) = next_ov.as_object_mut() {
                        m.entry("updated")
                            .or_insert_with(|| json!(maint_core::now_iso_utc()));
                    }
                    let pretty = format!("{}\n", maint_core::to_pretty_json(&next_ov)?);
                    let _ = commit_high_il_file_ops(
                        main_dir,
                        "cfgpatch",
                        &[(local_p.clone(), pretty)],
                        &[],
                        true,
                    )?;
                }
                Err(e) => return Err(e),
            }
        } else {
            if let Some(parent) = base_p.parent() {
                std::fs::create_dir_all(parent).map_err(|source| MaintError::IoPath {
                    path: parent.to_path_buf(),
                    source,
                })?;
            }
            let pretty = maint_core::to_pretty_json(&next_eff)?;
            write_atomic_utf8(&base_p, &format!("{pretty}\n"))?;
        }
        invalidate_target_cache(main_dir, target, &base_p);
        let lkg_ring = maint_data::LkgRingStore::for_out_dir(&out_dir, target.id(), 5);
        let _ = lkg_ring.commit(&next_eff);
        record_config_mutation_event(
            main_dir,
            &out_dir,
            target,
            domain_id,
            &ptr,
            "config_patched",
        );
    }

    Ok(json!({
        "ok": true,
        "target": target.id(),
        "domain": domain_id.map_or_else(|| target.default_domain_id(), ConfigDomainId::id),
        "pointer": if ptr.is_empty() { "/" } else { &ptr },
        "mergeObjects": merge_objects,
        "dryRun": !mutated,
        "persisted": mutated,
        "localOverlayPath": local_p.display().to_string(),
        "diffCount": diffs.len(),
        "diffs": diffs,
        "patchDiffs": maint_core::config_plane::compute_json_patch_diff(&prev_eff, &next_eff),
    }))
}

pub fn config_reset_overlay(
    main_dir: &Path,
    target_opt: Option<&str>,
    domain_opt: Option<&str>,
    pointer_opt: Option<&str>,
    dry_run: bool,
    approve: bool,
) -> Result<Value> {
    let (target, domain_id, ptr) = resolve_target_and_domain(target_opt, domain_opt, pointer_opt)?;
    if !target.has_local_overlay() && !target.is_overlay_only_target() {
        return Err(MaintError::InvalidConfig(format!(
            "`{}` is user-scoped at `<out_dir>\\config\\third-party-extensions.json` with no `.local.json` overlay; patch or edit it directly",
            target.id()
        )));
    }
    let pointers: Vec<&str> = if ptr.is_empty() {
        Vec::new()
    } else {
        vec![ptr.as_str()]
    };
    let out_dir = resolve_out_dir_from_home(main_dir, None);
    let (base_p, local_p) = resolve_target_paths_with_out(main_dir, &out_dir, target);
    let had_overlay = local_p.is_file();
    let mutated = !dry_run && approve;
    let changed = if mutated {
        let _receipt = crate::governance_gate::authorize_ops_mutation(
            None,
            main_dir,
            Some(&out_dir),
            "config.reset_overlay",
            maint_core::ExposureTier::T1Reversible,
            true,
            &[],
            false,
        )?;
        let _ = write_config_backup_in_out_dir(&out_dir, &local_p);
        let ch = match reset_config_local_overlay(&base_p, &pointers) {
            Ok((_, c)) => c,
            Err(MaintError::IoPath { ref source, .. })
                if source.kind() == std::io::ErrorKind::PermissionDenied
                    && !maint_core::privilege_port().is_elevated() =>
            {
                if pointers.is_empty() {
                    commit_high_il_file_ops(
                        main_dir,
                        "cfgreset",
                        &[],
                        std::slice::from_ref(&local_p),
                        true,
                    )?;
                    had_overlay
                } else {
                    let mut ov = load_overlay_json(&local_p)?;
                    let mut any_rm = false;
                    for &p in &pointers {
                        if remove_json_pointer_value(&mut ov, p)? {
                            any_rm = true;
                        }
                    }
                    if any_rm {
                        if ov.as_object().is_some_and(Map::is_empty) {
                            commit_high_il_file_ops(
                                main_dir,
                                "cfgreset",
                                &[],
                                std::slice::from_ref(&local_p),
                                true,
                            )?;
                        } else {
                            let pretty = format!("{}\n", maint_core::to_pretty_json(&ov)?);
                            commit_high_il_file_ops(
                                main_dir,
                                "cfgreset",
                                &[(local_p.clone(), pretty)],
                                &[],
                                true,
                            )?;
                        }
                    }
                    any_rm
                }
            }
            Err(e) => return Err(e),
        };
        if ch {
            invalidate_target_cache(main_dir, target, &base_p);
            record_config_mutation_event(
                main_dir,
                &out_dir,
                target,
                domain_id,
                &ptr,
                "config_overlay_reset",
            );
        }
        ch
    } else {
        had_overlay
    };
    Ok(json!({
        "ok": true,
        "action": "reset_overlay",
        "target": target.id(),
        "domain": domain_id.map_or_else(|| target.default_domain_id(), ConfigDomainId::id),
        "pointers": pointers,
        "dryRun": !mutated,
        "persisted": mutated && changed,
        "changed": changed,
        "localOverlayPath": local_p.display().to_string(),
    }))
}

pub fn config_schema_summary(
    main_dir: &Path,
    target_opt: Option<&str>,
    domain_opt: Option<&str>,
) -> Result<Value> {
    let list: Vec<ConfigTargetKind> = if domain_opt.is_some_and(|s| !s.trim().is_empty())
        || target_opt.is_some_and(|s| !s.trim().is_empty())
    {
        let (target, _, _) = resolve_target_and_domain(target_opt, domain_opt, None)?;
        vec![target]
    } else {
        ConfigTargetKind::ALL.to_vec()
    };

    let mut entries = Vec::with_capacity(list.len());
    for t in list {
        let (base_p, local_p) = resolve_target_paths(main_dir, t);
        let eff_val = load_effective_target_json(main_dir, t, &base_p, &local_p)?;
        let top_keys: Vec<Value> = eff_val
            .as_object()
            .map(|m| {
                m.iter()
                    .map(|(k, v)| {
                        let kind = if v.is_object() {
                            "object"
                        } else if v.is_array() {
                            "array"
                        } else if v.is_boolean() {
                            "boolean"
                        } else if v.is_number() {
                            "number"
                        } else if v.is_string() {
                            "string"
                        } else {
                            "null"
                        };
                        json!({ "key": k, "type": kind })
                    })
                    .collect()
            })
            .unwrap_or_default();
        let guards: Vec<&'static str> = match t {
            ConfigTargetKind::Policy => vec![
                "Policy::validate()",
                "require_mutation_safelist()",
                "immutable critical protected_prefixes (windows/program files/maintenance)",
                "reject shallow system code_roots",
            ],
            ConfigTargetKind::Network => vec![
                "NetworkConfig::validate()",
                "unique non-zero static ports across ports.roles",
                "https:// prefix enforced on all doh templates",
                "validate_network_stack_spec() + unique case-insensitive stacks[].id",
            ],
            ConfigTargetKind::LoggingPolicy => {
                vec![
                    "LoggingPolicy::validate()",
                    "TelemetryDigestCfg::validate()",
                ]
            }
            ConfigTargetKind::CatalogOverrides => vec![
                "non-empty agentCatalog.adapters[].id & reclaim_rules[].id",
                ">=20 baseline governanceMatrix constraints preserved",
                "compiled SSOT elevationRegistry preserved",
            ],
            ConfigTargetKind::ThirdPartyExtensions => vec![
                "Medium-IL user-scoped boundary (maintd-sys never reads)",
                "validate_third_party_doc() fail-closed shell/task/companion guards",
            ],
        };
        entries.push(json!({
            "target": t.id(),
            "defaultDomain": t.default_domain_id(),
            "basePath": base_p.display().to_string(),
            "localOverlayPath": local_p.display().to_string(),
            "topKeys": top_keys,
            "safetyGuards": guards,
        }));
    }
    Ok(json!({
        "ok": true,
        "targets": entries,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_views_agree_without_creating_optional_files() {
        use maint_observe::facade::config_read::{ConfigReadView, read_config_slice_payload};
        let sandbox = tempfile::tempdir();
        assert!(sandbox.is_ok());
        let Ok(sandbox) = sandbox else { return };
        let home = sandbox.path();
        let target = ConfigTargetKind::CatalogOverrides;
        let (base, local) = resolve_target_paths(home, target);
        for (name, view) in [
            ("base", ConfigReadView::Base),
            ("effective", ConfigReadView::Effective),
        ] {
            let cli = config_get(home, Some(target.id()), None, None, name);
            assert!(cli.is_ok());
            let Ok(cli) = cli else { return };
            let facade = read_config_slice_payload(home, home, Some(target.id()), None, None, view);
            assert!(facade.is_ok());
            let Ok(facade) = facade else { return };
            for key in [
                "agentCatalog",
                "governanceMatrix",
                "elevationRegistry",
                "proxyStacks",
                "portAppRules",
                "toolchainProbes",
            ] {
                assert!(cli["value"].get(key).is_some(), "missing CLI {name}/{key}");
                assert!(
                    facade["value"].get(key).is_some(),
                    "missing facade {name}/{key}"
                );
                assert_eq!(cli["value"][key], facade["value"][key], "{name}/{key}");
            }
        }
        assert!(!base.exists() && !local.exists());
    }

    #[test]
    fn config_catalog_effective_includes_optional_rules() {
        let sandbox = tempfile::tempdir();
        assert!(sandbox.is_ok());
        let Ok(sandbox) = sandbox else { return };
        let home = sandbox.path();
        let local = home.join("catalog-overrides.local.json");
        let target = ConfigTargetKind::CatalogOverrides;
        let effective = maint_observe::facade::config_read::load_effective_target_json(
            home, target, home, &local,
        );
        assert!(effective.is_ok());
        let Ok(effective) = effective else { return };
        for key in ["proxyStacks", "portAppRules", "toolchainProbes"] {
            assert!(effective.get(key).is_some(), "missing catalog key {key}");
        }
        assert!(!local.exists());
    }

    #[test]
    fn config_patch_validates_https_probe_before_persisting() -> Result<()> {
        let sandbox = tempfile::tempdir()?;
        let home = sandbox.path();
        let dir = home.join("config");
        std::fs::create_dir(&dir)?;
        let pol = Policy {
            output_dir: home.join("out").display().to_string(),
            ..Default::default()
        };
        std::fs::write(dir.join("policy.json"), serde_json::to_string(&pol)?)?;
        let net = NetworkConfig::default();
        std::fs::write(dir.join("network.json"), serde_json::to_string(&net)?)?;
        let pointer = Some("/profile/https_probe");
        let overlay = dir.join("network.local.json");
        let result = config_patch_or_set(ConfigPatchReq {
            main_dir: home,
            target_opt: Some("network"),
            domain_opt: None,
            pointer_opt: pointer,
            value: json!({"enabled": true, "proxy": "192.0.2.1:8329"}),
            merge_objects: true,
            dry_run: false,
            approve: true,
        });
        match result {
            Err(MaintError::InvalidConfig(message))
                if message.contains("network_profile.https_probe.proxy") => {}
            Err(err) => return Err(err),
            Ok(_) => {
                return Err(MaintError::InvalidConfig(
                    "non-loopback probe proxy was accepted".to_owned(),
                ));
            }
        }
        if overlay.exists() {
            return Err(MaintError::InvalidConfig(
                "invalid probe patch wrote the overlay".to_owned(),
            ));
        }

        let valid = json!({
            "enabled": true,
            "proxy": "127.0.0.1:8329",
            "targets": [{"id": "media", "url": "https://media.example.org/check"}]
        });
        config_patch_or_set(ConfigPatchReq {
            main_dir: home,
            target_opt: Some("network"),
            domain_opt: None,
            pointer_opt: pointer,
            value: valid.clone(),
            merge_objects: false,
            dry_run: true,
            approve: true,
        })?;
        if overlay.exists() {
            return Err(MaintError::InvalidConfig(
                "probe patch dry run wrote the overlay".to_owned(),
            ));
        }
        config_patch_or_set(ConfigPatchReq {
            main_dir: home,
            target_opt: Some("network"),
            domain_opt: None,
            pointer_opt: pointer,
            value: valid,
            merge_objects: true,
            dry_run: false,
            approve: true,
        })?;
        if !NetworkConfig::load_from_main_dir(home)?
            .profile
            .https_probe
            .enabled
        {
            return Err(MaintError::InvalidConfig(
                "approved probe patch did not enable the probe".to_owned(),
            ));
        }
        Ok(())
    }

    #[test]
    fn universal_config_inventory_patch_guard_and_reset_work() {
        let sb = tempfile::tempdir().ok();
        let Some(sb) = sb else {
            return;
        };
        let home = sb.path();
        let sandbox_out = home.join("out");
        let cfg_dir = home.join("config");
        assert!(std::fs::create_dir_all(&cfg_dir).is_ok());
        let pol = Policy {
            output_dir: sandbox_out.display().to_string(),
            protected_prefixes: vec![
                r"C:\Windows".to_owned(),
                r"C:\Program Files".to_owned(),
                r"C:\Maintenance".to_owned(),
            ],
            ..Default::default()
        };
        assert!(
            std::fs::write(
                cfg_dir.join("policy.json"),
                maint_core::to_pretty_json(&pol).unwrap_or_default()
            )
            .is_ok()
        );
        let out_dir = resolve_out_dir_from_home(home, None);
        assert_eq!(out_dir, sandbox_out);
        assert!(
            std::fs::write(
                cfg_dir.join("network.json"),
                maint_core::to_pretty_json(&NetworkConfig::default()).unwrap_or_default()
            )
            .is_ok()
        );
        assert!(
            std::fs::write(
                cfg_dir.join("logging-policy.json"),
                maint_core::to_pretty_json(&LoggingPolicy::default()).unwrap_or_default()
            )
            .is_ok()
        );

        let inv = config_inventory(home);
        assert!(inv.is_ok());
        let inv_val = inv.unwrap_or(Value::Null);
        let count = inv_val
            .get("targets")
            .and_then(Value::as_array)
            .map_or(0, Vec::len);
        assert_eq!(count, 5);

        let doms = config_domains(home, &out_dir);
        assert!(doms.is_ok());
        assert_eq!(
            doms.ok()
                .and_then(|v| v.get("domainCount").and_then(Value::as_u64)),
            Some(8)
        );

        let patched = config_patch_or_set(ConfigPatchReq {
            main_dir: home,
            target_opt: None,
            domain_opt: Some("observability_logs"),
            pointer_opt: Some("/telemetryDigest/default_window"),
            value: json!("rolling_14d"),
            merge_objects: true,
            dry_run: false,
            approve: true,
        });
        assert!(patched.is_ok(), "patch failed: {:?}", patched.err());
        assert!(!cfg_dir.join("logging-policy.local.json.bak").exists());

        let ext_patched = config_patch_or_set(ConfigPatchReq {
            main_dir: home,
            target_opt: Some("third_party_extensions"),
            domain_opt: None,
            pointer_opt: Some("/network_stacks"),
            value: json!([]),
            merge_objects: false,
            dry_run: false,
            approve: true,
        });
        assert!(ext_patched.is_ok());
        assert!(
            !out_dir
                .join("config")
                .join("third-party-extensions.local.json")
                .exists()
        );

        let got = config_get(
            home,
            Some("logging_policy"),
            None,
            Some("/telemetryDigest/default_window"),
            "effective",
        );
        assert!(got.is_ok());
        assert_eq!(
            got.ok().and_then(|v| v.get("value").cloned()),
            Some(json!("rolling_14d"))
        );

        let guard_err = config_patch_or_set(ConfigPatchReq {
            main_dir: home,
            target_opt: Some("policy"),
            domain_opt: None,
            pointer_opt: Some("/protected_prefixes"),
            value: json!([]),
            merge_objects: false,
            dry_run: false,
            approve: true,
        });
        assert!(guard_err.is_err());

        let reset = config_reset_overlay(
            home,
            None,
            Some("observability_logs"),
            Some("/telemetryDigest/default_window"),
            false,
            true,
        );
        assert!(reset.is_ok());
        let got_after = config_get(
            home,
            Some("logging_policy"),
            None,
            Some("/telemetryDigest/default_window"),
            "effective",
        );
        assert_eq!(
            got_after.ok().and_then(|v| v.get("value").cloned()),
            Some(json!("rolling_7d"))
        );

        let schema = config_schema_summary(home, None, Some("network"));
        assert!(schema.is_ok());

        let mut polluted = pol;
        polluted.dev_drive_root = r"Z:\Dev".to_owned();
        polluted.code_roots = vec![r"Z:\Code".to_owned()];
        polluted.archive_path = r"Z:\Archive".to_owned();
        polluted.autogc.watched_data_drives = vec!["Y:".to_owned()];
        assert!(
            std::fs::write(
                cfg_dir.join("policy.json"),
                maint_core::to_pretty_json(&polluted).unwrap_or_default()
            )
            .is_ok()
        );
        let dry_split = config_split_local(home, true, false);
        assert!(dry_split.is_ok());
        assert_eq!(
            dry_split
                .as_ref()
                .ok()
                .and_then(|v| v.get("persisted"))
                .and_then(Value::as_bool),
            Some(false)
        );

        let app_split = config_split_local(home, false, true);
        assert!(app_split.is_ok());
        assert_eq!(
            app_split
                .as_ref()
                .ok()
                .and_then(|v| v.get("persisted"))
                .and_then(Value::as_bool),
            Some(true)
        );

        let base_after = read_json_no_bom(&cfg_dir.join("policy.json")).unwrap_or(Value::Null);
        assert_eq!(
            base_after.get("dev_drive_root").and_then(Value::as_str),
            Some("")
        );
        let local_after =
            read_json_no_bom(&cfg_dir.join("policy.local.json")).unwrap_or(Value::Null);
        assert_eq!(
            local_after.get("dev_drive_root").and_then(Value::as_str),
            Some(r"Z:\Dev")
        );
        assert_eq!(
            local_after.pointer("/autogc/watched_data_drives"),
            Some(&json!(["Y:"]))
        );
        assert_eq!(
            base_after.pointer("/autogc/watched_data_drives"),
            Some(&json!([]))
        );
    }

    #[test]
    fn host_local_policy_pointers_all_resolve_on_default_policy() {
        let def_val = maint_core::to_json_value(Policy::default()).unwrap_or(Value::Null);
        assert!(def_val.is_object());
        for &ptr in HOST_LOCAL_POLICY_POINTERS {
            assert!(
                def_val.pointer(ptr).is_some(),
                "HOST_LOCAL_POLICY_POINTERS entry `{ptr}` does not resolve on Policy::default()"
            );
        }
    }
}
