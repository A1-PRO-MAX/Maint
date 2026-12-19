mod catalog_ops;
mod control_ops;
mod single_ops;

pub use catalog_ops::{
    run_tasks_install_with_opts, run_tasks_status_filtered, run_tasks_uninstall_with_opts,
};
pub use control_ops::run_task_control;
pub use single_ops::{run_task_register_scoped, run_task_unregister_scoped};

use maint_core::config::{Policy, ScheduledTaskTemplateSpec};
use maint_core::discovery::resolve_out_dir_from_home;
use maint_core::third_party::ThirdPartyExtensionsDoc;
use maint_win32::tasks::{MaintTaskTrigger, ScheduledTaskInfo, TaskRunState};
use serde::Serialize;
use serde_json::Value;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaskControlOp {
    Run,
    Stop,
    Enable,
    Disable,
}

impl TaskControlOp {
    #[must_use]
    pub fn as_action(self) -> &'static str {
        match self {
            Self::Run => "run",
            Self::Stop => "stop",
            Self::Enable => "enable",
            Self::Disable => "disable",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct MaintTaskStatusRow {
    pub id: String,
    #[serde(rename = "taskPath")]
    pub task_path: String,
    pub tier: String,
    pub trigger: String,
    pub command: String,
    pub registered: bool,
    pub enabled: Option<bool>,
    #[serde(rename = "highestRunLevel")]
    pub highest_run_level: Option<bool>,
    pub state: Option<TaskRunState>,
    #[serde(rename = "lastRunTime", skip_serializing_if = "Option::is_none")]
    pub last_run_time: Option<String>,
    #[serde(rename = "nextRunTime", skip_serializing_if = "Option::is_none")]
    pub next_run_time: Option<String>,
    #[serde(rename = "lastTaskResult", skip_serializing_if = "Option::is_none")]
    pub last_task_result: Option<i32>,
    #[serde(rename = "missedRuns", skip_serializing_if = "Option::is_none")]
    pub missed_runs: Option<u32>,
    #[serde(rename = "healthMonitored")]
    pub health_monitored: bool,
    pub healthy: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issue: Option<String>,
    #[serde(rename = "adminRequired")]
    pub admin_required: bool,
    #[serde(rename = "canModify")]
    pub can_modify: bool,
    #[serde(default)]
    pub optional: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub owner: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct MaintTasksReport {
    pub ok: bool,
    pub action: String,
    #[serde(rename = "dryRun")]
    pub dry_run: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub persisted: Option<bool>,
    #[serde(rename = "policyLocalPath", skip_serializing_if = "Option::is_none")]
    pub policy_local_path: Option<String>,
    #[serde(rename = "hotReloadSignaled", skip_serializing_if = "Option::is_none")]
    pub hot_reload_signaled: Option<Value>,
    pub tasks: Vec<MaintTaskStatusRow>,
    pub registered: Vec<String>,
    pub skipped: Vec<String>,
    pub errors: Vec<String>,
}

pub(crate) use maint_win32::build_task_specs_with_digest;

pub fn describe_trigger(t: &MaintTaskTrigger) -> String {
    match t {
        MaintTaskTrigger::Logon {
            delay_iso: None,
            include_network_profile_event: false,
            ..
        } => "Logon".to_owned(),
        MaintTaskTrigger::Logon {
            delay_iso: Some(d),
            include_network_profile_event: false,
            ..
        } => format!("Logon+{d}"),
        MaintTaskTrigger::Logon {
            delay_iso: None,
            include_network_profile_event: true,
            ..
        } => "Logon+NetEvent".to_owned(),
        MaintTaskTrigger::Logon {
            delay_iso: Some(d),
            include_network_profile_event: true,
            ..
        } => format!("Logon+{d}+NetEvent"),
        MaintTaskTrigger::Daily {
            time_hms,
            repetition_interval_iso: None,
            ..
        } => format!("Daily {time_hms}"),
        MaintTaskTrigger::Daily {
            time_hms,
            repetition_interval_iso: Some(iv),
            ..
        } => format!("Daily {time_hms} (every {iv})"),
        MaintTaskTrigger::Weekly { time_hms, day_elem } => {
            format!("Weekly {day_elem} {time_hms}")
        }
        MaintTaskTrigger::Interval {
            start_time_hms: Some(st),
            interval_iso,
            ..
        } => format!("Interval {interval_iso} @ {st}"),
        MaintTaskTrigger::Interval {
            start_time_hms: None,
            interval_iso,
            ..
        } => format!("Interval {interval_iso}"),
        MaintTaskTrigger::Boot { delay_iso: Some(d) } => format!("Boot+{d}"),
        MaintTaskTrigger::Boot { delay_iso: None } => "Boot".to_owned(),
        MaintTaskTrigger::Idle => "Idle".to_owned(),
    }
}

pub(super) fn normalize_task_path(raw: &str) -> String {
    let t = raw.trim();
    if t.is_empty() {
        String::new()
    } else if t.starts_with('\\') {
        t.to_owned()
    } else {
        format!(r"\{t}")
    }
}

pub(super) fn target_matches_template(tpl: &ScheduledTaskTemplateSpec, target: &str) -> bool {
    let t = target.trim();
    if t.is_empty() {
        return false;
    }
    let norm_t = normalize_task_path(t);
    tpl.id.trim().eq_ignore_ascii_case(t)
        || tpl.task_path.trim().eq_ignore_ascii_case(t)
        || tpl.task_path.trim().eq_ignore_ascii_case(&norm_t)
}

pub(super) struct TaskRowCtx<'a> {
    pub tpl: Option<&'a ScheduledTaskTemplateSpec>,
    pub task_path: &'a str,
    pub trigger: String,
    pub command: String,
    pub highest_run_level_cfg: bool,
    pub hit: Option<&'a ScheduledTaskInfo>,
    pub health_issue: Option<String>,
    pub is_admin: bool,
}

pub(super) fn row_from_live_and_template(ctx: TaskRowCtx<'_>) -> MaintTaskStatusRow {
    let eff_highest = ctx
        .hit
        .map(|h| h.highest_run_level)
        .unwrap_or(ctx.highest_run_level_cfg);
    MaintTaskStatusRow {
        id: ctx.tpl.map(|t| t.id.clone()).unwrap_or_default(),
        task_path: ctx.task_path.to_owned(),
        tier: if eff_highest {
            "Highest".to_owned()
        } else {
            "Limited".to_owned()
        },
        trigger: ctx.trigger,
        command: ctx.command,
        registered: ctx.hit.is_some(),
        enabled: ctx.hit.map(|h| h.enabled),
        highest_run_level: ctx.hit.map(|h| h.highest_run_level),
        state: ctx.hit.map(|h| h.state),
        last_run_time: ctx.hit.and_then(|h| h.last_run_time.clone()),
        next_run_time: ctx.hit.and_then(|h| h.next_run_time.clone()),
        last_task_result: ctx.hit.and_then(|h| h.last_task_result),
        missed_runs: ctx.hit.and_then(|h| h.missed_runs),
        health_monitored: ctx.tpl.is_some_and(|t| t.health_check.enabled),
        healthy: ctx.health_issue.is_none(),
        issue: ctx.health_issue,
        admin_required: eff_highest,
        can_modify: !eff_highest || ctx.is_admin,
        optional: ctx.tpl.is_some_and(|t| t.optional),
        owner: ctx
            .tpl
            .map(ScheduledTaskTemplateSpec::resolved_owner)
            .unwrap_or_default()
            .to_owned(),
    }
}

pub(super) fn effective_policy_with_user_extensions(
    main_dir: &Path,
    out_dir_override: Option<&Path>,
    policy: &Policy,
) -> (PathBuf, Policy, ThirdPartyExtensionsDoc) {
    let out_dir = resolve_out_dir_from_home(main_dir, out_dir_override);
    let (eff, doc) = maint_core::effective_policy_with_user_extensions(&out_dir, policy);
    (out_dir, eff, doc)
}

pub(super) fn signal_task_hot_reload(main_dir: &Path, policy: &Policy) -> Value {
    crate::config::signal_daemons_reload_json(main_dir, policy)
}
