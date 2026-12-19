use super::types::{MonitoredTaskDecision, MonitoredTaskSlot, TaskWatchCtx};
use maint_core::SCHED_NON_FAILURE_CODES;
use maint_core::config::ScheduledTaskTemplateSpec;
use maint_core::lifecycle::{CircuitStateKind, LifecyclePhase};
use maint_core::logging::{LogLevel, MaintEvent, MaintEventMeta};
use maint_win32::network_win::append_user_log_cfg;
use maint_win32::os_env::{
    write_maint_event, write_maint_event_meta, write_third_party_component_log_file_only,
};
use maint_win32::tasks::ScheduledTaskInfo;
use std::time::Instant;

// ALLOW_REASON: task evaluation helper groups immutable tick state and mutable output flags cleanly within module.
#[allow(clippy::too_many_arguments)]
pub(super) fn evaluate_task_last_result(
    slot: &mut MonitoredTaskSlot,
    tpl: &ScheduledTaskTemplateSpec,
    info: &ScheduledTaskInfo,
    rc: i32,
    now_sec: u64,
    spec_fp: u64,
    now_inst: Instant,
    upstream_blockers: &[String],
    issue: &mut Option<String>,
    decision: &mut MonitoredTaskDecision,
) {
    let normal = tpl.health_check.is_exit_code_allowed(rc) || SCHED_NON_FAILURE_CODES.contains(&rc);
    let new_run =
        slot.last_seen_run_time != info.last_run_time || slot.last_seen_result != Some(rc);
    if !normal {
        let iss = format!("last_task_result={rc} (0x{:08X})", rc as u32);
        *issue = Some(iss.clone());
        if new_run {
            slot.consecutive_failures = slot.consecutive_failures.saturating_add(1);
            let _ = slot.managed.circuit.record_failure(
                &tpl.circuit_breaker,
                now_sec,
                now_sec ^ (spec_fp & 0xFFFF_FFFF),
            );
            let cap = tpl.health_check.max_consecutive_failures;
            if tpl.health_check.restart_on_failure
                && cap > 0
                && slot.consecutive_failures <= cap
                && slot
                    .managed
                    .circuit
                    .allow_attempt(&tpl.circuit_breaker, now_sec)
                && upstream_blockers.is_empty()
            {
                let cd_sec = tpl.health_check.restart_cooldown_sec.max(30);
                let cd_ok = slot
                    .last_restart_at
                    .is_none_or(|t| now_inst.duration_since(t).as_secs() >= cd_sec);
                if cd_ok {
                    slot.last_restart_at = Some(now_inst);
                    decision.should_restart = true;
                }
                slot.managed.phase = LifecyclePhase::Recovering;
                decision.event = Some((
                    "task_run_failed",
                    LogLevel::Warn,
                    format!(
                        "task={} id={} {iss} failures={}/{}",
                        tpl.task_path, tpl.id, slot.consecutive_failures, cap
                    ),
                ));
            } else if tpl.health_check.restart_on_failure
                && cap > 0
                && (!slot.circuit_open || slot.managed.circuit.state == CircuitStateKind::Open)
            {
                slot.circuit_open = true;
                slot.managed.circuit.state = CircuitStateKind::Open;
                slot.managed.phase = LifecyclePhase::CircuitOpen;
                decision.event = Some((
                    "task_circuit_open",
                    LogLevel::Warn,
                    format!(
                        "task={} id={} {iss} exceeded max_consecutive_failures={cap}",
                        tpl.task_path, tpl.id
                    ),
                ));
            } else {
                slot.managed.phase = if !upstream_blockers.is_empty() {
                    LifecyclePhase::WaitingDeps
                } else {
                    LifecyclePhase::Degraded
                };
                decision.event = Some((
                    "task_run_failed",
                    LogLevel::Warn,
                    format!("task={} id={} {iss}", tpl.task_path, tpl.id),
                ));
            }
            decision.changed = true;
        }
    } else if new_run && (slot.consecutive_failures > 0 || slot.circuit_open) {
        slot.consecutive_failures = 0;
        slot.circuit_open = false;
        slot.managed.circuit.reset();
        slot.managed.mark_observed();
        slot.managed.phase = LifecyclePhase::Healthy;
        slot.overdue_warned = false;
        decision.event = Some((
            "task_recovered",
            LogLevel::Info,
            format!("task={} id={} recovered rc={rc}", tpl.task_path, tpl.id),
        ));
        decision.changed = true;
    } else if normal && issue.is_none() {
        slot.managed.mark_observed();
        slot.managed.phase = LifecyclePhase::Healthy;
    }
    slot.last_seen_run_time = info.last_run_time.clone();
    slot.last_seen_result = Some(rc);
}

pub(super) fn emit_task_watch_log(
    ctx: &TaskWatchCtx<'_>,
    tpl: &ScheduledTaskTemplateSpec,
    lvl: LogLevel,
    ev_name: &str,
    msg: &str,
    rotate_bytes: u64,
    keep_files: usize,
) {
    if tpl.is_third_party_task() {
        let comp = tpl.resolved_log_component();
        let stem = tpl.resolved_log_file_stem();
        write_third_party_component_log_file_only(
            ctx.main_dir,
            ctx.out_dir,
            &stem,
            &comp,
            lvl.as_str(),
            msg,
        );
        let _ = write_maint_event_meta(
            MaintEvent {
                out_dir: Some(ctx.out_dir),
                main_dir: ctx.main_dir,
                component: &comp,
                event: ev_name,
                message: msg,
                level: lvl,
                op_id: ctx.op_id,
                data: None,
            },
            MaintEventMeta {
                domain: Some("EXT"),
                ..Default::default()
            },
        );
    } else {
        append_user_log_cfg(ctx.tz_log, lvl.as_str(), msg, rotate_bytes, keep_files);
        let _ = write_maint_event(MaintEvent {
            out_dir: Some(ctx.out_dir),
            main_dir: ctx.main_dir,
            component: "maintd-user",
            event: ev_name,
            message: msg,
            level: lvl,
            op_id: ctx.op_id,
            data: None,
        });
    }
}
