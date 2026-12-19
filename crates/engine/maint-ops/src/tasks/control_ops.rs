use super::{
    MaintTasksReport, TaskControlOp, TaskRowCtx, describe_trigger,
    effective_policy_with_user_extensions, normalize_task_path, row_from_live_and_template,
    target_matches_template,
};
use crate::governance_gate::{OpsMutationGateReq, authorize_ops_mutation_with_policy_req};
use maint_core::AccessTier;
use maint_core::config::Policy;
use maint_core::error::MaintError;
use maint_win32::os_env::is_current_process_admin;
use maint_win32::tasks::{
    query_task, resolve_catalog_templates, run_scheduled_task, set_scheduled_task_enabled,
    stop_scheduled_task, template_to_task_spec,
};
use std::path::Path;

/// Control a single scheduled task via COM (`Run`, `Stop`, `Enable`, `Disable`).
pub fn run_task_control(
    main_dir: &Path,
    policy: &Policy,
    target: &str,
    op: TaskControlOp,
    dry_run: bool,
) -> anyhow::Result<MaintTasksReport> {
    let t = target.trim();
    if t.is_empty() {
        return Err(MaintError::InvalidConfig("missing task `target`".to_owned()).into());
    }
    let (_out_dir, eff_policy, _ext_doc) =
        effective_policy_with_user_extensions(main_dir, None, policy);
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
            "refusing to control protected system task `{task_path}`"
        ))
        .into());
    }

    let is_admin = is_current_process_admin();
    let live_before = query_task(&task_path)?.ok_or_else(|| {
        MaintError::InvalidConfig(format!("scheduled task `{task_path}` is not registered"))
    })?;
    let requires_admin =
        live_before.highest_run_level || matched_tpl.is_some_and(|tpl| tpl.highest_run_level);
    if requires_admin && !is_admin && !dry_run {
        return Err(MaintError::InvalidConfig(format!(
            "refusing `{}` on highest-privilege task `{task_path}` from non-admin session",
            op.as_action()
        ))
        .into());
    }

    let win_spec_opt = matched_tpl.and_then(|tpl| template_to_task_spec(main_dir, tpl));
    let trigger_str = win_spec_opt
        .as_ref()
        .map(|s| describe_trigger(&s.trigger))
        .unwrap_or_else(|| "Registered".to_owned());
    let cmd_str = win_spec_opt
        .as_ref()
        .map(|s| {
            if s.arguments.is_empty() {
                s.command.clone()
            } else {
                format!("{} {}", s.command, s.arguments)
            }
        })
        .unwrap_or_else(|| {
            match (
                live_before.exec_command.as_deref(),
                live_before.exec_arguments.as_deref(),
            ) {
                (Some(c), Some(a)) if !a.trim().is_empty() => format!("{c} {a}"),
                (Some(c), _) => c.to_owned(),
                _ => String::new(),
            }
        });

    if dry_run {
        return Ok(MaintTasksReport {
            ok: true,
            action: op.as_action().to_owned(),
            dry_run: true,
            persisted: None,
            policy_local_path: None,
            hot_reload_signaled: None,
            tasks: vec![row_from_live_and_template(TaskRowCtx {
                tpl: matched_tpl,
                task_path: &task_path,
                trigger: trigger_str,
                command: cmd_str,
                highest_run_level_cfg: requires_admin,
                hit: Some(&live_before),
                health_issue: None,
                is_admin,
            })],
            registered: vec![format!(
                "DRYRUN_{}:{task_path}",
                op.as_action().to_ascii_uppercase()
            )],
            skipped: Vec::new(),
            errors: Vec::new(),
        });
    }

    let _receipt = authorize_ops_mutation_with_policy_req(
        policy,
        Some(&_out_dir),
        OpsMutationGateReq {
            ctx: None,
            action_name: match op {
                TaskControlOp::Run => "tasks.run",
                TaskControlOp::Stop => "tasks.stop",
                TaskControlOp::Enable => "tasks.enable",
                TaskControlOp::Disable => "tasks.disable",
            },
            required_tier: if requires_admin {
                AccessTier::ElevatedBatch
            } else {
                AccessTier::ReversibleLocal
            },
            approve: true,
            target_paths: &[],
            requires_safelist: false,
        },
    )?;
    match op {
        TaskControlOp::Run => run_scheduled_task(&task_path)?,
        TaskControlOp::Stop => stop_scheduled_task(&task_path)?,
        TaskControlOp::Enable => set_scheduled_task_enabled(&task_path, true)?,
        TaskControlOp::Disable => set_scheduled_task_enabled(&task_path, false)?,
    }
    let live_after = query_task(&task_path).ok().flatten();

    Ok(MaintTasksReport {
        ok: true,
        action: op.as_action().to_owned(),
        dry_run: false,
        persisted: None,
        policy_local_path: None,
        hot_reload_signaled: None,
        tasks: vec![row_from_live_and_template(TaskRowCtx {
            tpl: matched_tpl,
            task_path: &task_path,
            trigger: trigger_str,
            command: cmd_str,
            highest_run_level_cfg: requires_admin,
            hit: live_after.as_ref().or(Some(&live_before)),
            health_issue: None,
            is_admin,
        })],
        registered: vec![format!("{}:{task_path}", op.as_action())],
        skipped: Vec::new(),
        errors: Vec::new(),
    })
}
