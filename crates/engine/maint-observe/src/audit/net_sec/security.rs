use super::tasks::evaluate_catalog_tasks_health;
use maint_core::config::{NetworkConfig, Policy, expand_env_vars};
use maint_core::math::round_n;
use maint_win32::sys_info::query_defender_telemetry;
use maint_win32::tasks::{query_user_and_custom_tasks, resolve_catalog_templates};
use serde_json::{Value, json};
use std::fs;
use std::path::{Path, PathBuf};

pub(in crate::audit) fn build_security_section(
    policy: &Policy,
    net_cfg: &NetworkConfig,
    main_dir: &Path,
    out_dir: &Path,
) -> Value {
    let tpl_list = resolve_catalog_templates(policy, &net_cfg.profile);
    let extra_ms_tasks: Vec<String> = tpl_list
        .iter()
        .filter(|t| {
            t.task_path
                .trim()
                .get(..11)
                .is_some_and(|p| p.eq_ignore_ascii_case(r"\microsoft\"))
        })
        .map(|t| t.task_path.trim().to_owned())
        .collect();
    let (def, tasks_res, mut orphan_audit, reliability_events, path_collisions, temp_uac_leftovers) =
        std::thread::scope(|s| {
            let h_def = s.spawn(query_defender_telemetry);
            let h_tasks = s.spawn(|| query_user_and_custom_tasks(&extra_ms_tasks));
            let h_orph = s.spawn(|| maint_win32::reg_helpers::scan_orphan_registry_and_path(12));
            let h_ev = s.spawn(|| maint_win32::sys_info::query_recent_system_events(168, 12));
            let h_col = s.spawn(|| maint_win32::sys_info::scan_path_executable_collisions(12));
            let h_tmp = s.spawn(|| {
                maint_win32::filesystem_ntfs::list_top_level_entries_win32(&std::env::temp_dir())
                    .into_iter()
                    .filter(|e| {
                        let n = e.name.to_ascii_lowercase();
                        n.starts_with("maint_uac_")
                            || n.starts_with("maint-uac-")
                            || n.starts_with("elev-worker-")
                    })
                    .count()
            });
            (
                h_def.join().unwrap_or_default(),
                h_tasks.join().unwrap_or_else(|_| Ok(Vec::new())),
                h_orph.join().unwrap_or_default(),
                h_ev.join().unwrap_or_default(),
                h_col.join().unwrap_or_default(),
                h_tmp.join().unwrap_or(0),
            )
        });

    let managed_tasks_health = if let Ok(ref tasks) = tasks_res {
        maint_win32::reg_helpers::scan_task_script_orphans(tasks, 12, &mut orphan_audit);
        Some(evaluate_catalog_tasks_health(
            &tpl_list,
            tasks,
            maint_core::UtcTimestamp::now(),
        ))
    } else {
        None
    };

    let reg = maint_core::global_config_plane_pool()
        .snapshot_for(main_dir)
        .map(|s| s.effective_elevation_registry(net_cfg.profile.enabled, main_dir))
        .unwrap_or_else(|_| {
            maint_core::config::ElevationRegistry::default_for_capabilities(
                net_cfg.profile.enabled,
                main_dir,
            )
        });
    let mut unreg_tasks: Vec<String> = Vec::new();
    let admin_scripts_total = reg.admin_scripts.len();
    let mut admin_scripts_bad: Vec<String> = Vec::new();

    {
        let reg_highest = reg.registered_highest_names_lower();
        let reg_all = reg.registered_task_names_lower();
        if let Ok(tasks) = tasks_res {
            for t in tasks {
                if !t.highest_run_level {
                    continue;
                }
                let uri = t.uri;
                let norm = uri.to_ascii_lowercase();
                if norm.starts_with(r"\microsoft\") {
                    continue;
                }
                let leaf = norm.rsplit('\\').next().unwrap_or(&norm).to_owned();
                let registered = reg_highest.contains(&norm)
                    || reg_highest.contains(&leaf)
                    || reg_all.contains(&norm)
                    || reg_all.contains(&leaf);
                if !registered && !unreg_tasks.iter().any(|x| x.eq_ignore_ascii_case(&uri)) {
                    unreg_tasks.push(uri);
                }
            }
        }
        for raw_sp in &reg.admin_scripts {
            let expanded = expand_env_vars(raw_sp);
            let sp = Path::new(&expanded);
            if !sp.is_file() {
                admin_scripts_bad.push(format!("{raw_sp}(missing)"));
                continue;
            }
            match fs::read_to_string(sp) {
                Ok(txt) => {
                    let has_guard = txt.contains("IsInRole")
                        || txt.contains("WindowsBuiltInRole")
                        || txt.contains("#Requires -RunAsAdministrator");
                    if !has_guard {
                        admin_scripts_bad.push(format!("{raw_sp}(missing IsInRole guard)"));
                    }
                }
                Err(_) => admin_scripts_bad.push(format!("{raw_sp}(unreadable)")),
            }
        }
    }

    let (cred_files, secret_env_keys) = collect_credential_inventory(policy);
    let probe_ctx = maint_win32::CompanionProbeContext::capture_for(&policy.companion_supervisors);
    let mut comp_running = 0usize;
    let mut comp_paused = 0usize;
    let mut comp_optional = 0usize;
    let mut comp_third_party = 0usize;
    for spec in &policy.companion_supervisors {
        if spec.optional {
            comp_optional += 1;
        }
        if !spec.owner.trim().is_empty() || !spec.log_component.trim().is_empty() {
            comp_third_party += 1;
        }
        if !spec.enabled {
            continue;
        }
        let lp = maint_win32::probe_companion_health_in(Some(&probe_ctx), spec, Some(out_dir));
        if lp.paused {
            comp_paused += 1;
        } else if lp.all_companions_up {
            comp_running += 1;
        }
    }

    json!({
        "defenderRtpEnabled": def.rtp_enabled,
        "devDriveProtection": def.dev_drive_protection,
        "scanAvgCpuFactor": def.scan_avg_cpu_factor,
        "exclusionPathsCount": def.exclusion_paths_count,
        "tempUacLeftovers": temp_uac_leftovers,
        "unregisteredHighestTasks": unreg_tasks,
        "managedTasksHealth": managed_tasks_health,
        "companionSummary": {
            "total": policy.companion_supervisors.len(),
            "running": comp_running,
            "paused": comp_paused,
            "optional": comp_optional,
            "thirdPartyCount": comp_third_party,
        },
        "adminScriptsCount": admin_scripts_total,
        "adminScriptsBad": admin_scripts_bad,
        "orphanAudit": orphan_audit,
        "reliabilityEvents": reliability_events,
        "pathCollisions": path_collisions,
        "credentialInventory": {
            "files": cred_files,
            "envKeyNames": secret_env_keys,
        },
    })
}

fn collect_credential_inventory(policy: &Policy) -> (Vec<Value>, Vec<String>) {
    let udirs = maint_core::host_user_dirs();
    let home_dir = udirs.home;
    let mut cred_candidates: Vec<PathBuf> = Vec::new();
    for raw_cf in &policy.context_governance.auth_credential_files {
        let trimmed = raw_cf.trim();
        if trimmed.is_empty() {
            continue;
        }
        let p_raw = maint_core::expand_home_and_env(trimmed, &home_dir);
        let p = if p_raw.is_absolute() {
            p_raw
        } else {
            home_dir.join(p_raw)
        };
        if !cred_candidates.contains(&p) {
            cred_candidates.push(p);
        }
    }
    let roam_app = udirs.config_dir;
    let effective_adapters = crate::discovery::resolve_effective_adapters_for_home(
        Some(policy),
        &home_dir,
        &roam_app,
        None,
    );
    for spec in &effective_adapters {
        if !spec.enabled {
            continue;
        }
        for raw_sp in &spec.store_paths {
            let base = maint_core::expand_home_and_env(raw_sp, &home_dir);
            const DEFAULT_AUTH_REL_PATHS: &[&str] =
                &["auth.json", "settings.json", "credentials.json"];
            let leaves: Vec<&str> = if spec.auth_rel_paths.is_empty() {
                DEFAULT_AUTH_REL_PATHS.to_vec()
            } else {
                spec.auth_rel_paths.iter().map(String::as_str).collect()
            };
            for leaf in &leaves {
                let p = base.join(leaf.trim());
                if !cred_candidates.contains(&p) {
                    cred_candidates.push(p);
                }
            }
        }
    }
    let mut cred_files: Vec<Value> = Vec::new();
    for cp in cred_candidates {
        if cp.is_file() {
            let age_days = cp
                .metadata()
                .ok()
                .and_then(|m| m.modified().ok())
                .and_then(|mt| std::time::SystemTime::now().duration_since(mt).ok())
                .map_or(0.0, |d| round_n(d.as_secs_f64() / 86_400.0, 1));
            let rel_disp = cp
                .strip_prefix(&home_dir)
                .map(|r| r.display().to_string())
                .unwrap_or_else(|_| cp.display().to_string());
            cred_files.push(json!({ "path": rel_disp, "ageDays": age_days }));
        }
    }
    let mut secret_env_keys: Vec<String> = std::env::vars_os()
        .filter_map(|(k, _)| {
            let ks = k.to_string_lossy().into_owned();
            let up = ks.to_ascii_uppercase();
            (up.contains("API_KEY")
                || up.contains("SECRET")
                || up.contains("TOKEN")
                || up.contains("PASSWORD"))
            .then_some(ks)
        })
        .collect();
    secret_env_keys.sort();
    (cred_files, secret_env_keys)
}
