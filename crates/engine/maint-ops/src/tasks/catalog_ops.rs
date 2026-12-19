use super::{
    MaintTaskStatusRow, MaintTasksReport, TaskRowCtx, build_task_specs_with_digest,
    describe_trigger, effective_policy_with_user_extensions, normalize_task_path,
    row_from_live_and_template, target_matches_template,
};
use crate::governance_gate::{OpsMutationGateReq, authorize_ops_mutation_with_policy_req};
use maint_core::AccessTier;
use maint_core::config::{Policy, ScheduledTaskTemplateSpec};
use maint_core::discovery::resolve_out_dir_from_home;
use maint_observe::audit::{SCHED_NON_FAILURE_CODES, evaluate_catalog_tasks_health};
use maint_win32::os_env::is_current_process_admin;
use maint_win32::tasks::{
    ScheduledTaskInfo, TaskRunState, build_task_xml, delete_scheduled_task, query_task,
    query_user_and_custom_tasks, register_task_xml, resolve_catalog_templates,
};
use std::collections::HashMap;
use std::path::Path;

pub fn run_tasks_status_filtered(
    main_dir: &Path,
    policy: &Policy,
    _include_elevated: bool,
    include_digest_task: bool,
    target_filter: Option<&str>,
) -> anyhow::Result<MaintTasksReport> {
    let (_out_dir, eff_policy, _ext_doc) =
        effective_policy_with_user_extensions(main_dir, None, policy);
    let cfg_snap = maint_core::config_plane::global_config_plane_pool()
        .snapshot_for(main_dir)
        .ok();
    let net_profile = cfg_snap
        .as_ref()
        .map(|s| s.network.profile.clone())
        .unwrap_or_default();
    let td_cfg = cfg_snap
        .as_ref()
        .map(|s| s.observability.telemetry_digest.clone())
        .unwrap_or_default();
    let templates = resolve_catalog_templates(&eff_policy, &net_profile);
    let specs = build_task_specs_with_digest(
        main_dir,
        &eff_policy,
        &net_profile,
        &td_cfg,
        true,
        include_digest_task,
    );
    let is_admin = is_current_process_admin();
    let filter_opt = target_filter.map(str::trim).filter(|s| !s.is_empty());

    let live: Vec<ScheduledTaskInfo> = if let Some(target) = filter_opt {
        let resolved_path = templates
            .iter()
            .find(|t| target_matches_template(t, target))
            .map(|t| t.task_path.clone())
            .unwrap_or_else(|| normalize_task_path(target));
        query_task(&resolved_path)?.into_iter().collect()
    } else {
        let extra_ms: Vec<String> = templates
            .iter()
            .filter(|t| {
                t.task_path
                    .trim()
                    .get(..11)
                    .is_some_and(|p| p.eq_ignore_ascii_case(r"\microsoft\"))
            })
            .map(|t| t.task_path.trim().to_owned())
            .collect();
        query_user_and_custom_tasks(&extra_ms)?
    };

    let health = evaluate_catalog_tasks_health(&templates, &live, maint_core::UtcTimestamp::now());
    let issue_by_uri: HashMap<String, String> = health
        .items
        .into_iter()
        .filter_map(|it| it.issue.map(|iss| (it.task_path.to_ascii_lowercase(), iss)))
        .collect();
    let by_uri: HashMap<String, ScheduledTaskInfo> = live
        .into_iter()
        .map(|t| (t.uri.to_ascii_lowercase(), t))
        .collect();

    let mut rows: Vec<MaintTaskStatusRow> = Vec::new();
    for s in specs {
        let tpl_opt = templates
            .iter()
            .find(|t| t.task_path.trim().eq_ignore_ascii_case(&s.task_path));
        if let Some(filter) = filter_opt {
            let norm_f = normalize_task_path(filter);
            let matched = tpl_opt.is_some_and(|t| target_matches_template(t, filter))
                || s.task_path.eq_ignore_ascii_case(filter)
                || s.task_path.eq_ignore_ascii_case(&norm_f);
            if !matched {
                continue;
            }
        }
        let key = s.task_path.to_ascii_lowercase();
        let hit = by_uri.get(&key);
        let cmd = if s.arguments.is_empty() {
            s.command
        } else {
            format!("{} {}", s.command, s.arguments)
        };
        let issue = issue_by_uri.get(&key).cloned();
        rows.push(row_from_live_and_template(TaskRowCtx {
            tpl: tpl_opt,
            task_path: &s.task_path,
            trigger: describe_trigger(&s.trigger),
            command: cmd,
            highest_run_level_cfg: s.highest_run_level,
            hit,
            health_issue: issue,
            is_admin,
        }));
    }

    if let Some(filter) = filter_opt
        && rows.is_empty()
    {
        let norm_p = normalize_task_path(filter);
        if let Some(hit) = by_uri.get(&norm_p.to_ascii_lowercase()) {
            let cmd = match (hit.exec_command.as_deref(), hit.exec_arguments.as_deref()) {
                (Some(c), Some(a)) if !a.trim().is_empty() => format!("{c} {a}"),
                (Some(c), _) => c.to_owned(),
                _ => String::new(),
            };
            let issue = hit
                .last_task_result
                .filter(|rc| !SCHED_NON_FAILURE_CODES.contains(rc))
                .map(|rc| format!("last_task_result={rc} (0x{:08X})", rc as u32));
            rows.push(row_from_live_and_template(TaskRowCtx {
                tpl: None,
                task_path: &hit.uri,
                trigger: "External".to_owned(),
                command: cmd,
                highest_run_level_cfg: hit.highest_run_level,
                hit: Some(hit),
                health_issue: issue,
                is_admin,
            }));
        }
    }

    Ok(MaintTasksReport {
        ok: true,
        action: "status".to_owned(),
        dry_run: false,
        persisted: None,
        policy_local_path: None,
        hot_reload_signaled: None,
        tasks: rows,
        registered: Vec::new(),
        skipped: Vec::new(),
        errors: Vec::new(),
    })
}

pub fn run_tasks_install_with_opts(
    main_dir: &Path,
    policy: &Policy,
    include_elevated: bool,
    include_digest_task: bool,
    dry_run: bool,
) -> anyhow::Result<MaintTasksReport> {
    let cfg_snap = maint_core::config_plane::global_config_plane_pool()
        .snapshot_for(main_dir)
        .ok();
    let net_profile = cfg_snap
        .as_ref()
        .map(|s| s.network.profile.clone())
        .unwrap_or_default();
    let td_cfg = cfg_snap
        .as_ref()
        .map(|s| s.observability.telemetry_digest.clone())
        .unwrap_or_default();
    let templates = resolve_catalog_templates(policy, &net_profile);
    let specs = build_task_specs_with_digest(
        main_dir,
        policy,
        &net_profile,
        &td_cfg,
        include_elevated,
        include_digest_task,
    );
    let is_admin = is_current_process_admin();
    if !dry_run {
        let out_dir = resolve_out_dir_from_home(main_dir, None);
        let _receipt = authorize_ops_mutation_with_policy_req(
            policy,
            Some(&out_dir),
            OpsMutationGateReq {
                ctx: None,
                action_name: "tasks.install",
                required_tier: if include_elevated {
                    AccessTier::ElevatedBatch
                } else {
                    AccessTier::ReversibleLocal
                },
                approve: true,
                target_paths: &[],
                requires_safelist: false,
            },
        )?;
    }
    let mut registered = Vec::new();
    let mut skipped = Vec::new();
    let mut errors = Vec::new();
    let mut rows = Vec::new();

    for spec in &specs {
        let cmd_str = if spec.arguments.is_empty() {
            spec.command.clone()
        } else {
            format!("{} {}", spec.command, spec.arguments)
        };
        if spec.highest_run_level && !is_admin && !dry_run {
            skipped.push(format!("{}(requires-admin)", spec.task_path));
        } else if dry_run {
            registered.push(format!("DRYRUN:{}", spec.task_path));
        } else {
            let xml = build_task_xml(spec);
            match register_task_xml(&spec.task_path, &xml) {
                Ok(()) => registered.push(spec.task_path.clone()),
                Err(e) => errors.push(format!("{}: {e}", spec.task_path)),
            }
        }
        let tpl_opt = templates
            .iter()
            .find(|t| t.task_path.trim().eq_ignore_ascii_case(&spec.task_path));
        let ok_reg = !dry_run && errors.iter().all(|e| !e.starts_with(&spec.task_path));
        rows.push(MaintTaskStatusRow {
            id: tpl_opt.map(|t| t.id.clone()).unwrap_or_default(),
            task_path: spec.task_path.clone(),
            tier: if spec.highest_run_level {
                "Highest".to_owned()
            } else {
                "Limited".to_owned()
            },
            trigger: describe_trigger(&spec.trigger),
            command: cmd_str,
            registered: ok_reg,
            enabled: ok_reg.then_some(true),
            highest_run_level: ok_reg.then_some(spec.highest_run_level),
            state: ok_reg.then_some(TaskRunState::Ready),
            last_run_time: None,
            next_run_time: None,
            last_task_result: None,
            missed_runs: None,
            health_monitored: tpl_opt.is_some_and(|t| t.health_check.enabled),
            healthy: true,
            issue: None,
            admin_required: spec.highest_run_level,
            can_modify: !spec.highest_run_level || is_admin,
            optional: tpl_opt.is_some_and(|t| t.optional),
            owner: tpl_opt
                .map(ScheduledTaskTemplateSpec::resolved_owner)
                .unwrap_or_default()
                .to_owned(),
        });
    }

    Ok(MaintTasksReport {
        ok: errors.is_empty(),
        action: "install".to_owned(),
        dry_run,
        persisted: Some(!dry_run && errors.is_empty() && !registered.is_empty()),
        policy_local_path: None,
        hot_reload_signaled: None,
        tasks: rows,
        registered,
        skipped,
        errors,
    })
}

pub fn run_tasks_uninstall_with_opts(
    main_dir: &Path,
    policy: &Policy,
    include_elevated: bool,
    include_digest_task: bool,
    dry_run: bool,
) -> anyhow::Result<MaintTasksReport> {
    let cfg_snap = maint_core::config_plane::global_config_plane_pool()
        .snapshot_for(main_dir)
        .ok();
    let net_profile = cfg_snap
        .as_ref()
        .map(|s| s.network.profile.clone())
        .unwrap_or_default();
    let td_cfg = cfg_snap
        .as_ref()
        .map(|s| s.observability.telemetry_digest.clone())
        .unwrap_or_default();
    let specs = build_task_specs_with_digest(
        main_dir,
        policy,
        &net_profile,
        &td_cfg,
        include_elevated,
        include_digest_task,
    );
    if !dry_run {
        let out_dir = resolve_out_dir_from_home(main_dir, None);
        let _receipt = authorize_ops_mutation_with_policy_req(
            policy,
            Some(&out_dir),
            OpsMutationGateReq {
                ctx: None,
                action_name: "tasks.uninstall",
                required_tier: AccessTier::ElevatedBatch,
                approve: true,
                target_paths: &[],
                requires_safelist: false,
            },
        )?;
    }
    let mut registered = Vec::new();
    let mut skipped = Vec::new();
    let mut errors = Vec::new();

    for spec in &specs {
        if dry_run {
            registered.push(format!("DRYRUN_DELETE:{}", spec.task_path));
        } else {
            match delete_scheduled_task(&spec.task_path) {
                Ok(()) => registered.push(format!("deleted:{}", spec.task_path)),
                Err(e) => {
                    let s = e.to_string();
                    if s.contains("0x80070002") || s.contains("cannot find") {
                        skipped.push(format!("absent:{}", spec.task_path));
                    } else {
                        errors.push(format!("{}: {e}", spec.task_path));
                    }
                }
            }
        }
    }

    Ok(MaintTasksReport {
        ok: errors.is_empty(),
        action: "uninstall".to_owned(),
        dry_run,
        persisted: None,
        policy_local_path: None,
        hot_reload_signaled: None,
        tasks: Vec::new(),
        registered,
        skipped,
        errors,
    })
}
