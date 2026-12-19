use super::types::{
    CompanionSlot, CompanionTickCtx, LivenessStepOutcome, PendingCompanionOp, emit_companion_log,
    evaluate_liveness_step, resolve_companion_env_and_aliases,
};
use maint_core::ManagedResourceSpec;
use maint_core::config::{CompanionLivenessProbeSpec, CompanionSupervisorSpec};
use maint_core::lifecycle::LifecyclePhase;
use maint_core::logging::LogLevel;
use maint_win32::constants::DEFAULT_COMPANION_SYNC_MUTEX_PREFIX;
use maint_win32::sync::NamedMutex;
use maint_win32::{
    CompanionExecOpts, ensure_process_aliases, exec_companion_command_isolated,
    probe_companion_liveness_check,
};
use std::sync::Arc;
use std::time::{Duration, Instant};

pub(super) fn spawn_liveness_recover_worker(
    slot: &mut CompanionSlot,
    spec: &CompanionSupervisorSpec,
    chk: &CompanionLivenessProbeSpec,
    ctx: &CompanionTickCtx<'_>,
) {
    let has_targeted = !chk.recover_command.trim().is_empty();
    let has_fallback_start = !spec.start_command.trim().is_empty();
    if !has_targeted && !has_fallback_start {
        return;
    }
    if slot
        .in_flight
        .compare_exchange(
            false,
            true,
            std::sync::atomic::Ordering::AcqRel,
            std::sync::atomic::Ordering::Acquire,
        )
        .is_err()
    {
        return;
    }

    slot.managed.in_flight = true;
    slot.pending_op = Some(PendingCompanionOp::LivenessRecover {
        check_id: chk.id.clone(),
    });
    let flag = Arc::clone(&slot.in_flight);
    let res_out = Arc::clone(&slot.result_code);
    let id_owned = spec.id.clone();
    let wd_owned = spec.working_dir.clone();
    let rec_cmd = chk.recover_command.clone();
    let rec_args = chk.recover_arguments.clone();
    let stop_cmd = spec.stop_command.clone();
    let stop_args = spec.stop_arguments.clone();
    let start_cmd = spec.start_command.clone();
    let start_args = spec.start_arguments.clone();
    let (spawn_env, aliases) = resolve_companion_env_and_aliases(spec, ctx);

    emit_companion_log(
        ctx,
        spec,
        LogLevel::Warn,
        "liveness_recover_triggered",
        &format!(
            "companion={} check={} mode={} (spawning windowless recovery)",
            spec.id,
            chk.id,
            if has_targeted {
                "recover_command"
            } else {
                "fallback_restart"
            }
        ),
    );

    let isolation_cfg = spec.isolation.clone();
    let stop_on_exit = spec.stop_on_daemon_exit;
    let restart_grace_sec = spec.startup_grace_sec;
    let spawn_ok = ctx.worker_pool.try_spawn(
        &format!("companion-recover-{}-{}", spec.id, chk.id),
        move || {
            let lock_name = format!("{DEFAULT_COMPANION_SYNC_MUTEX_PREFIX}{id_owned}");
            let _guard = NamedMutex::acquire(
                &lock_name,
                maint_core::config::catalog::DEFAULT_COMPANION_SYNC_MUTEX_WAIT_MS,
            )
            .ok()
            .flatten();
            if !aliases.is_empty() {
                let _ = ensure_process_aliases(&aliases, false);
            }
            let code = if !rec_cmd.trim().is_empty() {
                exec_companion_command_isolated(&CompanionExecOpts {
                    raw_cmd: &rec_cmd,
                    raw_args: &rec_args,
                    raw_work_dir: &wd_owned,
                    env_cfg: &spawn_env,
                    isolation: &isolation_cfg,
                    stop_on_daemon_exit: stop_on_exit,
                    job_name: None,
                    cancel_flag: None,
                })
                .map_or(-1, |(c, _)| c)
            } else {
                if !stop_cmd.trim().is_empty() {
                    let _ = exec_companion_command_isolated(&CompanionExecOpts {
                        raw_cmd: &stop_cmd,
                        raw_args: &stop_args,
                        raw_work_dir: &wd_owned,
                        env_cfg: &spawn_env,
                        isolation: &isolation_cfg,
                        stop_on_daemon_exit: stop_on_exit,
                        job_name: None,
                        cancel_flag: None,
                    });
                    if restart_grace_sec > 0 {
                        std::thread::sleep(Duration::from_secs(restart_grace_sec));
                    }
                }
                exec_companion_command_isolated(&CompanionExecOpts {
                    raw_cmd: &start_cmd,
                    raw_args: &start_args,
                    raw_work_dir: &wd_owned,
                    env_cfg: &spawn_env,
                    isolation: &isolation_cfg,
                    stop_on_daemon_exit: stop_on_exit,
                    job_name: None,
                    cancel_flag: None,
                })
                .map_or(-1, |(c, _)| c)
            };
            res_out.store(code, std::sync::atomic::Ordering::Release);
            flag.store(false, std::sync::atomic::Ordering::Release);
        },
    );

    if !spawn_ok {
        slot.in_flight
            .store(false, std::sync::atomic::Ordering::Release);
        slot.managed.in_flight = false;
        slot.pending_op = None;
    }
}

pub(super) fn run_liveness_checks(
    slot: &mut CompanionSlot,
    spec: &CompanionSupervisorSpec,
    ctx: &CompanionTickCtx<'_>,
    now: Instant,
    now_sec: u64,
    state_changed: &mut bool,
) {
    let mut trigger_chk: Option<&CompanionLivenessProbeSpec> = None;
    for chk in &spec.liveness_checks {
        let cslot = slot.liveness.entry(chk.id.clone()).or_default();
        let due = cslot.last_probe_at.is_none_or(|t| {
            now.saturating_duration_since(t) >= Duration::from_secs(chk.resolved_interval_sec())
        });
        if !due {
            continue;
        }
        let res = probe_companion_liveness_check(chk);
        let prev_bad = cslot.last_healthy == Some(false);
        let step = evaluate_liveness_step(
            cslot,
            res.ok,
            chk.resolved_unhealthy_threshold(),
            chk.resolved_recovery_cooldown_sec(),
            now,
        );
        match step {
            LivenessStepOutcome::Recovered => {
                slot.managed.last_error = None;
                emit_companion_log(
                    ctx,
                    spec,
                    LogLevel::Info,
                    "liveness_recovered",
                    &format!("companion={} check={} recovered", spec.id, chk.id),
                );
                *state_changed = true;
            }
            LivenessStepOutcome::UnhealthyDegraded => {
                slot.managed.phase = LifecyclePhase::Degraded;
                slot.managed.last_error = Some(res.detail.clone());
                if !prev_bad {
                    emit_companion_log(
                        ctx,
                        spec,
                        LogLevel::Warn,
                        "liveness_unhealthy",
                        &format!(
                            "companion={} check={} streak={} err={}",
                            spec.id, chk.id, cslot.consecutive_unhealthy, res.detail
                        ),
                    );
                    *state_changed = true;
                }
            }
            LivenessStepOutcome::TriggerRecovery => {
                slot.managed.last_error = Some(res.detail.clone());
                emit_companion_log(
                    ctx,
                    spec,
                    LogLevel::Warn,
                    "liveness_unhealthy",
                    &format!(
                        "companion={} check={} threshold_reached={} err={}",
                        spec.id, chk.id, cslot.consecutive_unhealthy, res.detail
                    ),
                );
                *state_changed = true;
                if trigger_chk.is_none() {
                    trigger_chk = Some(chk);
                }
            }
            LivenessStepOutcome::Healthy => {}
        }
    }
    if let (false, Some(chk)) = (ctx.dry_run, trigger_chk) {
        let circuit_pol = spec.circuit_policy();
        if slot.managed.circuit.allow_attempt(&circuit_pol, now_sec) {
            if let Some(cs) = slot.liveness.get_mut(&chk.id) {
                cs.last_recovery_at = Some(now);
            }
            slot.managed.phase = LifecyclePhase::Recovering;
            spawn_liveness_recover_worker(slot, spec, chk, ctx);
        } else {
            slot.managed.phase = LifecyclePhase::CircuitOpen;
        }
    }
}
