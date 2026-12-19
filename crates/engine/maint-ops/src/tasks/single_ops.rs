use super::{
    MaintTasksReport, TaskRowCtx, describe_trigger, effective_policy_with_user_extensions,
    normalize_task_path, row_from_live_and_template, signal_task_hot_reload,
    target_matches_template,
};
use crate::governance_gate::{OpsMutationGateReq, authorize_ops_mutation_with_policy_req};
use maint_core::AccessTier;
use maint_core::config::{
    CatalogOverridesDoc, ElevationTaskEntry, OutPaths, Policy, ScheduledTaskTemplateSpec,
    TasksCatalogCfg,
};
use maint_core::discovery::resolve_out_dir_from_home;
use maint_core::error::MaintError;
use maint_core::third_party::{load_third_party_extensions, save_third_party_extensions};
use maint_win32::os_env::is_current_process_admin;
use maint_win32::tasks::{
    build_task_xml, delete_scheduled_task, query_task, register_task_xml,
    resolve_catalog_templates, set_scheduled_task_enabled, template_to_task_spec,
};
use serde_json::json;
use std::path::Path;

/// Register a single validated scheduled task template in Task Scheduler COM and either
/// Medium-IL `third-party-extensions.json` (`user_scope = true`) or `policy.local.json`.
pub fn run_task_register_scoped(
    main_dir: &Path,
    out_dir_override: Option<&Path>,
    policy: &Policy,
    mut spec: ScheduledTaskTemplateSpec,
    register_elevation: bool,
    user_scope: bool,
    dry_run: bool,
) -> anyhow::Result<MaintTasksReport> {
    spec.task_path = normalize_task_path(&spec.task_path);
    spec.validate(false)?;
    if user_scope {
        if register_elevation {
            return Err(MaintError::InvalidConfig(
                "`--register-elevation` is forbidden with `--user-scope`".to_owned(),
            )
            .into());
        }
        maint_core::validate_third_party_safe_task_with_policy(&spec, Some(policy), None)?;
    }

    let out_dir = resolve_out_dir_from_home(main_dir, out_dir_override);
    let mut ext_doc = load_third_party_extensions(&out_dir);
    let mut next_custom = policy.tasks_catalog.custom_specs.clone();
    if user_scope {
        ext_doc.third_party_tasks.retain(|c| {
            !c.id.trim().eq_ignore_ascii_case(spec.id.trim())
                && !c
                    .task_path
                    .trim()
                    .eq_ignore_ascii_case(spec.task_path.trim())
        });
        ext_doc.third_party_tasks.push(spec.clone());
    } else {
        next_custom.retain(|c| {
            !c.id.trim().eq_ignore_ascii_case(spec.id.trim())
                && !c
                    .task_path
                    .trim()
                    .eq_ignore_ascii_case(spec.task_path.trim())
        });
        next_custom.push(spec.clone());
        TasksCatalogCfg {
            specs: policy.tasks_catalog.specs.clone(),
            custom_specs: next_custom.clone(),
        }
        .validate()?;
    }

    let is_admin = is_current_process_admin();
    if spec.highest_run_level && !is_admin && !dry_run {
        return Err(MaintError::InvalidConfig(format!(
            "refusing to register highest-privilege task `{}` from non-admin session; re-run elevated or pass --dry-run",
            spec.task_path
        ))
        .into());
    }

    let win_spec = template_to_task_spec(main_dir, &spec).ok_or_else(|| {
        MaintError::InvalidConfig(format!(
            "failed to resolve binary/paths for scheduled task `{}`",
            spec.task_path
        ))
    })?;
    let cmd_str = if win_spec.arguments.is_empty() {
        win_spec.command.clone()
    } else {
        format!("{} {}", win_spec.command, win_spec.arguments)
    };

    if dry_run {
        let mut skipped = Vec::new();
        if spec.highest_run_level && !is_admin {
            skipped.push(format!("{}(requires-admin)", win_spec.task_path));
        }
        let target_store = if user_scope {
            Some(
                OutPaths::new(&out_dir)
                    .third_party_extensions()
                    .display()
                    .to_string(),
            )
        } else {
            None
        };
        return Ok(MaintTasksReport {
            ok: true,
            action: "register".to_owned(),
            dry_run: true,
            persisted: Some(false),
            policy_local_path: target_store,
            hot_reload_signaled: Some(json!({ "user": false, "sys": false })),
            tasks: vec![row_from_live_and_template(TaskRowCtx {
                tpl: Some(&spec),
                task_path: &win_spec.task_path,
                trigger: describe_trigger(&win_spec.trigger),
                command: cmd_str,
                highest_run_level_cfg: win_spec.highest_run_level,
                hit: None,
                health_issue: None,
                is_admin,
            })],
            registered: vec![format!("DRYRUN:{}", win_spec.task_path)],
            skipped,
            errors: Vec::new(),
        });
    }

    let target_cfg_path = if user_scope {
        OutPaths::new(&out_dir).third_party_extensions()
    } else {
        maint_core::HomePaths::new(main_dir).policy_local()
    };
    let _receipt = authorize_ops_mutation_with_policy_req(
        policy,
        Some(&out_dir),
        OpsMutationGateReq {
            ctx: None,
            action_name: "tasks.register",
            required_tier: if user_scope {
                AccessTier::ReversibleLocal
            } else {
                AccessTier::ElevatedBatch
            },
            approve: true,
            target_paths: std::slice::from_ref(&target_cfg_path),
            requires_safelist: false,
        },
    )?;
    let xml = build_task_xml(&win_spec);
    register_task_xml(&win_spec.task_path, &xml)?;
    if !spec.enabled {
        let _ = set_scheduled_task_enabled(&win_spec.task_path, false);
    }

    let local_p = if user_scope {
        save_third_party_extensions(&out_dir, &ext_doc)?;
        OutPaths::new(&out_dir).third_party_extensions()
    } else {
        let custom_val = maint_core::to_json_value(&next_custom)?;
        maint_core::pool::update_policy_local_overlay(
            main_dir,
            &[("/tasks_catalog/custom_specs", custom_val)],
        )?
    };

    if !user_scope && register_elevation && spec.highest_run_level {
        let mut cat_ov = CatalogOverridesDoc::load_from_main_dir(main_dir).unwrap_or_default();
        let mut elev_ov = cat_ov.elevation_registry.take().unwrap_or_default();
        let norm_name = win_spec.task_path.trim_start_matches('\\').to_owned();
        elev_ov.tiers.tier1_scheduled_highest.retain(|e| {
            !e.task_name
                .trim_start_matches('\\')
                .eq_ignore_ascii_case(&norm_name)
        });
        elev_ov
            .tiers
            .tier1_scheduled_highest
            .push(ElevationTaskEntry {
                order: Some(50),
                task_name: norm_name,
                trigger: describe_trigger(&win_spec.trigger),
                binary: cmd_str.clone(),
                script: String::new(),
                purpose: spec.description.clone(),
            });
        let val = maint_core::to_json_value(&elev_ov.tiers.tier1_scheduled_highest)?;
        let virt_base = maint_core::HomePaths::new(main_dir).catalog_overrides();
        let _ = maint_core::pool::update_config_local_overlay(
            &virt_base,
            &[("/elevationRegistry/tiers/tier1_scheduled_highest", val)],
            false,
        );
    }

    let hot_reload = signal_task_hot_reload(main_dir, policy);
    let live = query_task(&win_spec.task_path).ok().flatten();

    Ok(MaintTasksReport {
        ok: true,
        action: "register".to_owned(),
        dry_run: false,
        persisted: Some(true),
        policy_local_path: Some(local_p.display().to_string()),
        hot_reload_signaled: Some(hot_reload),
        tasks: vec![row_from_live_and_template(TaskRowCtx {
            tpl: Some(&spec),
            task_path: &win_spec.task_path,
            trigger: describe_trigger(&win_spec.trigger),
            command: cmd_str,
            highest_run_level_cfg: win_spec.highest_run_level,
            hit: live.as_ref(),
            health_issue: None,
            is_admin,
        })],
        registered: vec![win_spec.task_path],
        skipped: Vec::new(),
        errors: Vec::new(),
    })
}

/// Unregister a single scheduled task via COM and prune it from `third-party-extensions.json`
/// and/or `policy.local.json` (`user_scope = true` only touches `third-party-extensions.json`).
pub fn run_task_unregister_scoped(
    main_dir: &Path,
    out_dir_override: Option<&Path>,
    policy: &Policy,
    target: &str,
    remove_config: bool,
    user_scope: bool,
    dry_run: bool,
) -> anyhow::Result<MaintTasksReport> {
    let t = target.trim();
    if t.is_empty() {
        return Err(MaintError::InvalidConfig("missing task `target`".to_owned()).into());
    }
    let (out_dir, eff_policy, mut ext_doc) =
        effective_policy_with_user_extensions(main_dir, out_dir_override, policy);
    let net_profile = maint_core::config_plane::global_config_plane_pool()
        .snapshot_for(main_dir)
        .map(|s| s.network.profile.clone())
        .unwrap_or_default();
    let templates = resolve_catalog_templates(&eff_policy, &net_profile);
    let matched_tpl = templates.iter().find(|tpl| target_matches_template(tpl, t));
    let task_path = matched_tpl
        .map(|tpl| tpl.task_path.clone())
        .unwrap_or_else(|| normalize_task_path(t));
    if task_path.to_ascii_lowercase().starts_with(r"\microsoft\") {
        return Err(MaintError::InvalidConfig(format!(
            "refusing to delete protected system task `{task_path}`"
        ))
        .into());
    }

    let is_admin = is_current_process_admin();
    let live = query_task(&task_path).ok().flatten();
    let requires_admin = live
        .as_ref()
        .map(|l| l.highest_run_level)
        .unwrap_or_else(|| matched_tpl.is_some_and(|tpl| tpl.highest_run_level));
    if requires_admin && !is_admin && !dry_run {
        return Err(MaintError::InvalidConfig(format!(
            "refusing to unregister highest-privilege task `{task_path}` from non-admin session"
        ))
        .into());
    }

    if dry_run {
        return Ok(MaintTasksReport {
            ok: true,
            action: "unregister".to_owned(),
            dry_run: true,
            persisted: Some(false),
            policy_local_path: None,
            hot_reload_signaled: Some(json!({ "user": false, "sys": false })),
            tasks: Vec::new(),
            registered: vec![format!("DRYRUN_DELETE:{task_path}")],
            skipped: Vec::new(),
            errors: Vec::new(),
        });
    }

    let target_cfg_path = if user_scope {
        OutPaths::new(&out_dir).third_party_extensions()
    } else {
        maint_core::HomePaths::new(main_dir).policy_local()
    };
    let _receipt = authorize_ops_mutation_with_policy_req(
        policy,
        Some(&out_dir),
        OpsMutationGateReq {
            ctx: None,
            action_name: "tasks.unregister",
            required_tier: if user_scope {
                AccessTier::ReversibleLocal
            } else {
                AccessTier::ElevatedBatch
            },
            approve: true,
            target_paths: std::slice::from_ref(&target_cfg_path),
            requires_safelist: false,
        },
    )?;
    let mut registered = Vec::new();
    let mut skipped = Vec::new();
    match delete_scheduled_task(&task_path) {
        Ok(()) => registered.push(format!("deleted:{task_path}")),
        Err(e) => {
            let s = e.to_string();
            if s.contains("0x80070002") || s.contains("cannot find") {
                skipped.push(format!("absent:{task_path}"));
            } else {
                return Err(e.into());
            }
        }
    }

    let mut persisted = false;
    let mut policy_local_path = None;
    let mut hot_reload = None;
    if remove_config {
        let ext_before = ext_doc.third_party_tasks.len();
        ext_doc.third_party_tasks.retain(|c| {
            !target_matches_template(c, t) && !c.task_path.trim().eq_ignore_ascii_case(&task_path)
        });
        if ext_doc.third_party_tasks.len() != ext_before {
            save_third_party_extensions(&out_dir, &ext_doc)?;
            persisted = true;
            policy_local_path = Some(
                OutPaths::new(&out_dir)
                    .third_party_extensions()
                    .display()
                    .to_string(),
            );
            hot_reload = Some(signal_task_hot_reload(main_dir, policy));
        }

        if !user_scope {
            let mut next_custom = policy.tasks_catalog.custom_specs.clone();
            let before = next_custom.len();
            next_custom.retain(|c| {
                !target_matches_template(c, t)
                    && !c.task_path.trim().eq_ignore_ascii_case(&task_path)
            });
            if next_custom.len() != before {
                let local_p = maint_core::pool::update_policy_local_overlay(
                    main_dir,
                    &[(
                        "/tasks_catalog/custom_specs",
                        maint_core::to_json_value(&next_custom)?,
                    )],
                )?;
                persisted = true;
                policy_local_path = Some(local_p.display().to_string());
                hot_reload = Some(signal_task_hot_reload(main_dir, policy));
            }
        }
    }

    Ok(MaintTasksReport {
        ok: true,
        action: "unregister".to_owned(),
        dry_run: false,
        persisted: Some(persisted),
        policy_local_path,
        hot_reload_signaled: hot_reload,
        tasks: Vec::new(),
        registered,
        skipped,
        errors: Vec::new(),
    })
}
