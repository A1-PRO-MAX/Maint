use crate::policy_reload::SysPolicyState;
use crate::watchdog::{BridgeWatchdogState, epoch_sec};
use maint_win32::network_win::{
    append_svc_log, compute_bridge_profile_sha256_validated, detect_conflict_av_processes,
    ensure_packet_driver_running, optimize_tcp_stack_once, resolve_bridge_profile,
    spawn_bridge_with_spec, stop_all_bridges, tcp_connect_probe, test_socks5_upstream,
    verify_bridge_integrity,
};
use maint_win32::usn_journal::UsnDirtyTracker;
use std::time::{Duration, Instant};

pub(crate) fn handle_bridge_port_down(
    cfg: &SysPolicyState,
    wd: &mut BridgeWatchdogState,
    usn_tracker: &mut UsnDirtyTracker,
    bridge_pids: &[u32],
    probe_timeout: u64,
    default_wait_ms: u32,
) -> u32 {
    wd.stable_hits = 0;
    wd.port_down_streak = wd.port_down_streak.saturating_add(1);
    if !bridge_pids.is_empty()
        && wd.port_down_streak < cfg.policy.daemon_schedule.resolved_port_down_grace_polls()
    {
        return default_wait_ms;
    }
    if !bridge_pids.is_empty() {
        wd.record_failure();
        stop_all_bridges(&mut wd.child, bridge_pids);
        std::thread::sleep(Duration::from_millis(
            maint_core::config::catalog::DEFAULT_SYS_CHILD_POLL_MS,
        ));
    }
    let backoff_ready = wd
        .bridge_retry_not_before
        .is_none_or(|t| Instant::now() >= t);
    if !backoff_ready
        || !test_socks5_upstream(
            maint_core::config::catalog::LOOPBACK_IPV4,
            wd.upstream_port,
            probe_timeout,
        )
    {
        return default_wait_ms;
    }

    let sup_pol = &cfg.network.profile.supervisor_policy;
    let Some(exe) = verify_bridge_integrity(&cfg.root, &cfg.setup_dir, sup_pol, &cfg.svc_log)
    else {
        return record_missing_bridge_artifact(cfg, wd);
    };
    let Some(prof) = resolve_bridge_profile(&cfg.root, &cfg.setup_dir, sup_pol) else {
        return record_missing_bridge_artifact(cfg, wd);
    };

    ensure_packet_driver_running(&exe, sup_pol, &cfg.svc_log);
    optimize_tcp_stack_once(sup_pol, &cfg.svc_log);
    wd.err_offset = 0;
    let start_ts = Instant::now();
    wd.last_profile_sha256 = compute_bridge_profile_sha256_validated(&prof);
    wd.child = spawn_bridge_with_spec(
        &exe,
        &prof,
        &cfg.root,
        &wd.bridge_log,
        &wd.bridge_err,
        sup_pol,
    );
    let mut bound = false;
    if wd.child.is_some() {
        let bind_attempts = cfg
            .policy
            .daemon_schedule
            .resolved_bridge_bind_probe_attempts();
        let bind_ms = cfg.policy.daemon_schedule.resolved_bridge_bind_probe_ms();
        for _ in 0..bind_attempts {
            std::thread::sleep(Duration::from_millis(bind_ms));
            if tcp_connect_probe(
                maint_core::config::catalog::LOOPBACK_IPV4,
                wd.bridge_port,
                maint_core::config::catalog::DEFAULT_TCP_PROBE_TIMEOUT_MS,
            )
            .0
            {
                bound = true;
                break;
            }
        }
    }
    append_svc_log(
        &cfg.svc_log,
        if bound { "INFO" } else { "WARN" },
        &format!(
            "bridge start exe={} profile={} port={} upstream={} bound={bound} elapsed_ms={}",
            exe.file_name().and_then(|s| s.to_str()).unwrap_or("bridge"),
            prof.display(),
            wd.bridge_port,
            wd.upstream_port,
            start_ts.elapsed().as_millis()
        ),
    );
    if bound {
        wd.port_down_streak = 0;
        wd.bridge_retry_not_before = None;
        wd.last_port_ready = Some(true);
        let bridge_pid = wd.child.as_ref().map_or(0, std::process::Child::id);
        usn_tracker.record_event(maint_win32::KernelEventKind::BridgeRestart, bridge_pid);
        return default_wait_ms;
    }

    let now_sec = epoch_sec();
    wd.record_failure();
    let idx =
        (wd.rapid_fails.saturating_sub(1) as usize).min(wd.backoff_sched.len().saturating_sub(1));
    let sched_wait = wd.backoff_sched.get(idx).copied().unwrap_or(5);
    let wait_sec = wd.bridge_cb.remaining_cooldown_sec(now_sec).max(sched_wait);
    if (wd.rapid_fails >= wd.cb_after || wd.bridge_cb.state == maint_core::CircuitStateKind::Open)
        && !wd.fault_notified
    {
        wd.fault_notified = true;
        let av_conflict = detect_conflict_av_processes(&sup_pol.conflict_av_processes);
        let drv_label = sup_pol.packet_driver_sys_file.trim();
        append_svc_log(
            &cfg.svc_log,
            "WARN",
            &format!(
                "Circuit-break after {} failures (av_conflict={av_conflict}). Check packet driver: {}",
                wd.rapid_fails,
                if drv_label.is_empty() {
                    "configured_driver"
                } else {
                    drv_label
                }
            ),
        );
    }
    wd.bridge_retry_not_before = Some(Instant::now() + Duration::from_secs(wait_sec));
    (wait_sec * 1000) as u32
}

fn record_missing_bridge_artifact(cfg: &SysPolicyState, wd: &mut BridgeWatchdogState) -> u32 {
    let bridge_label = cfg
        .network
        .profile
        .supervisor_policy
        .resolved_bridge_label();
    append_svc_log(
        &cfg.svc_log,
        "ERROR",
        &format!("Missing configured bridge executable ({bridge_label}) or profile"),
    );
    let retry_sec = maint_core::config::catalog::DEFAULT_SYS_BRIDGE_RETRY_SEC;
    wd.bridge_retry_not_before = Some(Instant::now() + Duration::from_secs(retry_sec));
    (retry_sec * 1000) as u32
}
