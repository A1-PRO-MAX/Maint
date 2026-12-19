use super::types::{
    CompanionSlot, CompanionTickCtx, PendingCompanionOp, emit_companion_log,
    resolve_companion_env_and_aliases,
};
use maint_core::config::CompanionSupervisorSpec;
use maint_core::logging::LogLevel;
use maint_core::third_party::{clear_companion_pause_flag, write_companion_pause_flag};
use maint_win32::constants::DEFAULT_COMPANION_SYNC_MUTEX_PREFIX;
use maint_win32::sync::NamedMutex;
use maint_win32::{
    CompanionExecOpts, NativeDirWatcher, ensure_process_aliases, exec_companion_command_isolated,
    snapshot_watch_tree, validate_json_watch_files,
};
use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

fn spawn_watch_reload_worker(
    slot: &mut CompanionSlot,
    spec: &CompanionSupervisorSpec,
    ctx: &CompanionTickCtx<'_>,
) {
    let Some(ref wr) = spec.watch_reload else {
        return;
    };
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
    slot.pending_op = Some(PendingCompanionOp::WatchReload);
    let flag = Arc::clone(&slot.in_flight);
    let res_out = Arc::clone(&slot.result_code);
    let id_owned = spec.id.clone();
    let wd_owned = spec.working_dir.clone();
    let pre_cmd = wr.preflight_command.clone();
    let pre_args = wr.preflight_arguments.clone();
    let rel_cmd = wr.reload_command.clone();
    let rel_args = wr.reload_arguments.clone();
    let stop_cmd = spec.stop_command.clone();
    let stop_args = spec.stop_arguments.clone();
    let start_cmd = spec.start_command.clone();
    let start_args = spec.start_arguments.clone();
    let out_dir_owned: PathBuf = ctx.out_dir.to_path_buf();
    let (spawn_env, aliases) = resolve_companion_env_and_aliases(spec, ctx);

    emit_companion_log(
        ctx,
        spec,
        LogLevel::Info,
        "watch_reload_triggered",
        &format!("companion={} watch_reload starting (windowless)", spec.id),
    );

    let isolation_cfg = spec.isolation.clone();
    let stop_on_exit = spec.stop_on_daemon_exit;
    let restart_grace_sec = spec.startup_grace_sec;
    let spawn_ok = ctx
        .worker_pool
        .try_spawn(&format!("companion-watch-{}", spec.id), move || {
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
            let mut final_code = 0;
            if !pre_cmd.trim().is_empty() {
                final_code = exec_companion_command_isolated(&CompanionExecOpts {
                    raw_cmd: &pre_cmd,
                    raw_args: &pre_args,
                    raw_work_dir: &wd_owned,
                    env_cfg: &spawn_env,
                    isolation: &isolation_cfg,
                    stop_on_daemon_exit: stop_on_exit,
                    job_name: None,
                    cancel_flag: None,
                })
                .map_or(-1, |(c, _)| c);
            }
            if final_code == 0 {
                if !rel_cmd.trim().is_empty() {
                    final_code = exec_companion_command_isolated(&CompanionExecOpts {
                        raw_cmd: &rel_cmd,
                        raw_args: &rel_args,
                        raw_work_dir: &wd_owned,
                        env_cfg: &spawn_env,
                        isolation: &isolation_cfg,
                        stop_on_daemon_exit: stop_on_exit,
                        job_name: None,
                        cancel_flag: None,
                    })
                    .map_or(-1, |(c, _)| c);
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
                    final_code = exec_companion_command_isolated(&CompanionExecOpts {
                        raw_cmd: &start_cmd,
                        raw_args: &start_args,
                        raw_work_dir: &wd_owned,
                        env_cfg: &spawn_env,
                        isolation: &isolation_cfg,
                        stop_on_daemon_exit: stop_on_exit,
                        job_name: None,
                        cancel_flag: None,
                    })
                    .map_or(-1, |(c, _)| c);
                }
            }
            if final_code == 0 {
                let _ = clear_companion_pause_flag(&out_dir_owned, &id_owned);
            }
            res_out.store(final_code, std::sync::atomic::Ordering::Release);
            flag.store(false, std::sync::atomic::Ordering::Release);
        });

    if !spawn_ok {
        slot.in_flight
            .store(false, std::sync::atomic::Ordering::Release);
        slot.managed.in_flight = false;
        slot.pending_op = None;
    }
}

pub(super) fn tick_watch_reload(
    slot: &mut CompanionSlot,
    spec: &CompanionSupervisorSpec,
    ctx: &CompanionTickCtx<'_>,
    paused_externally: bool,
    now: Instant,
    state_changed: &mut bool,
) {
    let Some(ref wr) = spec.watch_reload else {
        slot.watch.watcher = None;
        return;
    };
    if !wr.enabled {
        slot.watch.watcher = None;
        return;
    }

    let spec_fp = slot.managed.last_spec_fingerprint;
    if slot.watch.watcher.is_none() || slot.watch.watcher_spec_fingerprint != spec_fp {
        slot.watch.watcher = Some(NativeDirWatcher::start(wr));
        slot.watch.watcher_spec_fingerprint = spec_fp;
        slot.watch.baseline_fingerprint = None;
        slot.watch.accumulated_json_files.clear();
    }

    let native_active = slot
        .watch
        .watcher
        .as_ref()
        .is_some_and(NativeDirWatcher::is_active);
    if !native_active {
        let poll_due = slot.watch.last_poll_at.is_none_or(|t| {
            now.saturating_duration_since(t) >= Duration::from_secs(wr.resolved_poll_interval_sec())
        });
        if !poll_due {
            return;
        }
    }
    slot.watch.last_poll_at = Some(now);

    if paused_externally {
        slot.watch.pending_dirty = false;
        slot.watch.auto_paused = false;
        slot.watch.last_json_err = None;
        slot.watch.accumulated_json_files.clear();
        if let Some(ref mut w) = slot.watch.watcher
            && w.is_active()
        {
            let _ = w.poll_changes(wr);
            return;
        }
        let snap = snapshot_watch_tree(wr);
        slot.watch.baseline_fingerprint = Some(snap.fingerprint);
        return;
    }

    let mut fallback_snap = None;
    let changed_now = if native_active {
        if let Some(ref mut w) = slot.watch.watcher {
            let poll = w.poll_changes(wr);
            if !poll.touched_json_files.is_empty() {
                let mut seen: HashSet<PathBuf> =
                    slot.watch.accumulated_json_files.iter().cloned().collect();
                for p in poll.touched_json_files {
                    if seen.insert(p.clone()) && slot.watch.accumulated_json_files.len() < 256 {
                        slot.watch.accumulated_json_files.push(p);
                    }
                }
            }
            if poll.changed {
                Some(slot.watch.accumulated_json_files.len().max(1))
            } else {
                None
            }
        } else {
            None
        }
    } else {
        let snap = snapshot_watch_tree(wr);
        let prev_fp = slot.watch.baseline_fingerprint;
        let chg = match prev_fp {
            None => {
                slot.watch.baseline_fingerprint = Some(snap.fingerprint);
                return;
            }
            Some(prev) if snap.fingerprint != prev => {
                slot.watch.baseline_fingerprint = Some(snap.fingerprint);
                Some(snap.file_count)
            }
            _ => None,
        };
        fallback_snap = Some(snap);
        chg
    };

    if let Some(tracked_cnt) = changed_now {
        slot.watch.last_change_at = Some(now);
        slot.watch.last_json_err = None;
        if !slot.watch.pending_dirty {
            slot.watch.pending_dirty = true;
            if !slot.watch.auto_paused
                && !ctx.dry_run
                && write_companion_pause_flag(
                    ctx.out_dir,
                    &spec.id,
                    wr.resolved_auto_pause_ttl_sec(),
                    "auto-hot-reload",
                )
                .is_ok()
            {
                slot.watch.auto_paused = true;
                slot.last_paused = true;
            }
            emit_companion_log(
                ctx,
                spec,
                LogLevel::Info,
                "watch_reload_debouncing",
                &format!(
                    "companion={} source change detected (tracked={}, debounce={}s, nativeWatch={})",
                    spec.id,
                    tracked_cnt,
                    wr.resolved_debounce_sec(),
                    native_active
                ),
            );
            *state_changed = true;
        }
        return;
    }

    if !slot.watch.pending_dirty || slot.managed.in_flight {
        return;
    }
    let quiet_ok = slot.watch.last_change_at.is_some_and(|t| {
        now.saturating_duration_since(t) >= Duration::from_secs(wr.resolved_debounce_sec())
    });
    if !quiet_ok {
        return;
    }

    if wr.validate_json {
        let json_targets: Vec<PathBuf> = if !slot.watch.accumulated_json_files.is_empty() {
            slot.watch
                .accumulated_json_files
                .iter()
                .filter(|p| p.is_file())
                .cloned()
                .collect()
        } else if let Some(ref snap) = fallback_snap {
            snap.json_files.clone()
        } else {
            snapshot_watch_tree(wr).json_files
        };
        if let Err(err) = validate_json_watch_files(&json_targets) {
            if slot.watch.last_json_err.as_deref() != Some(err.as_str()) {
                slot.watch.last_json_err = Some(err.clone());
                emit_companion_log(
                    ctx,
                    spec,
                    LogLevel::Warn,
                    "watch_reload_validation_failed",
                    &format!("companion={} validation blocked reload: {err}", spec.id),
                );
                *state_changed = true;
            }
            slot.watch.last_change_at = Some(now);
            return;
        }
    }
    slot.watch.accumulated_json_files.clear();
    slot.watch.last_json_err = None;
    if ctx.dry_run {
        slot.watch.pending_dirty = false;
        return;
    }
    spawn_watch_reload_worker(slot, spec, ctx);
    *state_changed = true;
}
