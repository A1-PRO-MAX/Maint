use maint_core::config::Policy;
use maint_core::lifecycle::{CircuitStateKind, DependencyDag, LifecyclePhase, ManagedSlotState};
use maint_win32::tasks::{ScheduledTaskInfo, TaskRunState};
use serde::Serialize;
use std::path::Path;
use std::time::Instant;

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MonitoredTaskWatchSnap {
    pub id: String,
    pub task_path: String,
    pub registered: bool,
    pub enabled: Option<bool>,
    pub state: Option<TaskRunState>,
    pub last_task_result: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_run_time: Option<String>,
    pub consecutive_failures: u32,
    pub circuit_open: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issue: Option<String>,
    pub phase: LifecyclePhase,
    pub spec_generation: u64,
    pub observed_generation: u64,
    pub circuit_state: CircuitStateKind,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub blocked_by: Vec<String>,
}

#[derive(Debug)]
pub struct MonitoredTaskSlot {
    pub last_seen_run_time: Option<String>,
    pub last_seen_result: Option<i32>,
    pub consecutive_failures: u32,
    pub circuit_open: bool,
    pub stuck_warned_for_run: Option<String>,
    pub overdue_warned: bool,
    pub last_restart_at: Option<Instant>,
    pub managed: ManagedSlotState,
    pub snap: MonitoredTaskWatchSnap,
}

impl Default for MonitoredTaskSlot {
    fn default() -> Self {
        Self {
            last_seen_run_time: None,
            last_seen_result: None,
            consecutive_failures: 0,
            circuit_open: false,
            stuck_warned_for_run: None,
            overdue_warned: false,
            last_restart_at: None,
            managed: ManagedSlotState::new(
                "",
                maint_core::lifecycle::ManagedResourceKind::ScheduledTask,
                0,
            ),
            snap: MonitoredTaskWatchSnap::default(),
        }
    }
}

pub struct MonitoredTaskDecision {
    pub event: Option<(&'static str, maint_core::logging::LogLevel, String)>,
    pub should_restart: bool,
    pub changed: bool,
}

pub struct TaskWatchCtx<'a> {
    pub main_dir: &'a Path,
    pub out_dir: &'a Path,
    pub tz_log: &'a Path,
    pub policy: &'a Policy,
    pub network: &'a maint_core::config::NetworkConfig,
    pub observability: &'a maint_core::config::LoggingPolicy,
    pub extension_dag: Option<&'a DependencyDag>,
    pub companion_slots:
        &'a std::collections::HashMap<String, crate::companion_loop::CompanionSlot>,
    pub network_stacks: &'a maint_core::NetworkStacksDoc,
    pub op_id: &'a str,
    pub dry_run: bool,
}

pub(super) fn build_task_snap(
    slot: &MonitoredTaskSlot,
    tpl: &maint_core::config::ScheduledTaskTemplateSpec,
    live: Option<&ScheduledTaskInfo>,
    issue: Option<String>,
) -> MonitoredTaskWatchSnap {
    MonitoredTaskWatchSnap {
        id: tpl.id.clone(),
        task_path: tpl.task_path.clone(),
        registered: live.is_some(),
        enabled: live.map(|l| l.enabled),
        state: live.map(|l| l.state),
        last_task_result: live.and_then(|l| l.last_task_result),
        last_run_time: live.and_then(|l| l.last_run_time.clone()),
        consecutive_failures: slot.consecutive_failures,
        circuit_open: slot.circuit_open,
        issue,
        phase: slot.managed.phase,
        spec_generation: slot.managed.spec_generation,
        observed_generation: slot.managed.observed_generation,
        circuit_state: if slot.circuit_open {
            CircuitStateKind::Open
        } else {
            slot.managed.circuit.state
        },
        blocked_by: slot.managed.blocked_by.clone(),
    }
}
