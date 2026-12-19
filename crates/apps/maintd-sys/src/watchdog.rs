use crate::policy_reload::SysPolicyState;
use crate::state::generic_upstream_fallbacks_cached;
use maint_core::config::Policy;
use maint_win32::network_win::{
    append_svc_log, compute_bridge_profile_sha256_validated, forward_engine_errors_for_home,
    resolve_bridge_profile, stop_all_bridges, tcp_connect_probe,
};
use maint_win32::sync::NamedEvent;
use maint_win32::terminate_process_pid;
use maint_win32::usn_journal::UsnDirtyTracker;
use std::fs;
use std::path::PathBuf;
use std::process::Child;
use std::time::Instant;

pub(crate) fn epoch_sec() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

pub(crate) fn build_bridge_cb_policy(
    sched: &[u64],
    cb_after: u32,
) -> maint_core::CircuitBreakerPolicyCfg {
    let base = sched.first().copied().unwrap_or(5);
    let fallback_max = maint_core::config::catalog::DEFAULT_DAEMON_BACKOFF_SEC
        .last()
        .copied()
        .unwrap_or(60);
    let max_s = sched.last().copied().unwrap_or(fallback_max).max(base);
    maint_core::CircuitBreakerPolicyCfg {
        enabled: true,
        failure_threshold: cb_after.max(1),
        cooldown_base_sec: base,
        cooldown_max_sec: max_s,
        backoff_factor: 2,
        half_open_success_threshold: 1,
        success_reset_sec: 120,
        jitter_pct: 10,
    }
}

pub(crate) struct BridgeWatchdogState {
    pub bridge_enabled: bool,
    pub upstream_port: u16,
    pub bridge_port: u16,
    pub backoff_sched: Vec<u64>,
    pub stable_req: u32,
    pub cb_after: u32,
    pub bridge_cb_policy: maint_core::CircuitBreakerPolicyCfg,
    pub bridge_cb: maint_core::CircuitBreaker,
    pub hb_sec: u64,
    pub base_poll_ms: u32,
    pub stable_poll_ms: u32,
    pub snap_interval_sec: u64,
    pub bridge_log: PathBuf,
    pub bridge_err: PathBuf,
    pub err_offset: u64,
    pub child: Option<Child>,
    pub rapid_fails: u32,
    pub fault_notified: bool,
    pub port_down_streak: u32,
    pub stable_hits: u32,
    pub bridge_retry_not_before: Option<Instant>,
    pub last_port_ready: Option<bool>,
    pub last_profile_sha256: Option<String>,
}

impl BridgeWatchdogState {
    pub(crate) fn new(
        policy: &Policy,
        upstream_port: u16,
        bridge_port: u16,
        bridge_enabled: bool,
        bridge_log: PathBuf,
        bridge_err: PathBuf,
    ) -> Self {
        let backoff_sched = policy.daemon_schedule.resolved_backoff_schedule();
        let stable_req = policy.daemon_schedule.resolved_stable_polls_after_start();
        let cb_after = policy.daemon_schedule.resolved_circuit_break_after();
        let bridge_cb_policy = build_bridge_cb_policy(&backoff_sched, cb_after);
        let err_offset = fs::metadata(&bridge_err).map(|m| m.len()).unwrap_or(0);
        Self {
            bridge_enabled,
            upstream_port,
            bridge_port,
            backoff_sched,
            stable_req,
            cb_after,
            bridge_cb_policy,
            bridge_cb: maint_core::CircuitBreaker::default(),
            hb_sec: policy.daemon_schedule.resolved_sys_heartbeat_sec(),
            base_poll_ms: policy.daemon_schedule.resolved_poll_sleep_ms(),
            stable_poll_ms: policy.daemon_schedule.resolved_stable_poll_sleep_ms(),
            snap_interval_sec: policy
                .daemon_schedule
                .resolved_state_snapshot_interval_sec(),
            bridge_log,
            bridge_err,
            err_offset,
            child: None,
            rapid_fails: 0,
            fault_notified: false,
            port_down_streak: 0,
            stable_hits: 0,
            bridge_retry_not_before: None,
            last_port_ready: None,
            last_profile_sha256: None,
        }
    }

    pub(crate) fn apply_policy(&mut self, policy: &Policy) {
        self.backoff_sched = policy.daemon_schedule.resolved_backoff_schedule();
        self.stable_req = policy.daemon_schedule.resolved_stable_polls_after_start();
        self.cb_after = policy.daemon_schedule.resolved_circuit_break_after();
        self.bridge_cb_policy = build_bridge_cb_policy(&self.backoff_sched, self.cb_after);
        self.hb_sec = policy.daemon_schedule.resolved_sys_heartbeat_sec();
        self.base_poll_ms = policy.daemon_schedule.resolved_poll_sleep_ms();
        self.stable_poll_ms = policy.daemon_schedule.resolved_stable_poll_sleep_ms();
        self.snap_interval_sec = policy
            .daemon_schedule
            .resolved_state_snapshot_interval_sec();
    }

    pub(crate) fn record_failure(&mut self) {
        let now_sec = epoch_sec();
        let _ = self.bridge_cb.record_failure(
            &self.bridge_cb_policy,
            now_sec,
            now_sec ^ u64::from(self.bridge_port),
        );
        self.rapid_fails = self.bridge_cb.consecutive_failures;
    }
}

pub(crate) enum WatchdogTickOutcome {
    ContinueWith {
        next_wait_ms: u32,
        bridge_pids_len: usize,
        port_ready: bool,
    },
    UpstreamAbsent,
}

pub(crate) fn tick_bridge_watchdog(
    cfg: &SysPolicyState,
    wd: &mut BridgeWatchdogState,
    usn_tracker: &mut UsnDirtyTracker,
    stop_ev: &NamedEvent,
    state_changed: &mut bool,
) -> WatchdogTickOutcome {
    let default_bridge_fallback = maint_core::config::catalog::DEFAULT_BRIDGE_PROCESS_NAMES;
    let generic_upstream_fallbacks = generic_upstream_fallbacks_cached();
    let (upstream_gui_running, bridge_pids) = maint_win32::memory_pdh::match_process_names_dual_ci(
        &cfg.network.profile.upstream_process_names,
        generic_upstream_fallbacks,
        &cfg.network.profile.bridge_process_names,
        default_bridge_fallback,
    );

    if !upstream_gui_running {
        if !bridge_pids.is_empty() || wd.child.is_some() {
            append_svc_log(
                &cfg.svc_log,
                "INFO",
                "Upstream proxy GUI exited; waiting grace before stopping bridge",
            );
            let _ = stop_ev.wait(cfg.policy.daemon_schedule.resolved_upstream_exit_grace_ms());
            let (still_up, cur_pids) = maint_win32::memory_pdh::match_process_names_dual_ci(
                &cfg.network.profile.upstream_process_names,
                generic_upstream_fallbacks,
                &cfg.network.profile.bridge_process_names,
                default_bridge_fallback,
            );
            if !still_up {
                stop_all_bridges(&mut wd.child, &cur_pids);
                wd.last_profile_sha256 = None;
                wd.last_port_ready = Some(false);
                wd.port_down_streak = 0;
                wd.stable_hits = 0;
                *state_changed = true;
                append_svc_log(
                    &cfg.svc_log,
                    "INFO",
                    &format!(
                        "{} stopped after upstream proxy exit",
                        cfg.network
                            .profile
                            .supervisor_policy
                            .resolved_bridge_label()
                    ),
                );
            }
        }
        return WatchdogTickOutcome::UpstreamAbsent;
    }

    if let Some(ref mut ch) = wd.child {
        match ch.try_wait() {
            Ok(Some(st)) => {
                let c_disp = st
                    .code()
                    .map_or_else(|| "none".to_owned(), |c| c.to_string());
                let bridge_label = cfg
                    .network
                    .profile
                    .supervisor_policy
                    .resolved_bridge_label();
                append_svc_log(
                    &cfg.svc_log,
                    "WARN",
                    &format!("{bridge_label} exited code={c_disp}"),
                );
                wd.child = None;
                wd.record_failure();
            }
            Ok(None) => {}
            Err(_) => wd.child = None,
        }
    }

    forward_engine_errors_for_home(
        Some(&cfg.main_dir),
        Some(&cfg.out_dir),
        &wd.bridge_err,
        &mut wd.err_offset,
        &cfg.svc_log,
        cfg.policy
            .daemon_schedule
            .resolved_engine_error_chunk_bytes(),
    );
    let probe_timeout = cfg.network.profile.resolved_probe_timeout_ms();
    let (port_ready, probe_ms) = tcp_connect_probe(
        maint_core::config::catalog::LOOPBACK_IPV4,
        wd.bridge_port,
        probe_timeout,
    );
    if wd.last_port_ready != Some(port_ready) {
        append_svc_log(
            &cfg.svc_log,
            if port_ready { "INFO" } else { "WARN" },
            &format!(
                "[STATE] port={} ready={port_ready} probe_ms={probe_ms} inst={} pids={bridge_pids:?}",
                wd.bridge_port,
                bridge_pids.len()
            ),
        );
        wd.last_port_ready = Some(port_ready);
        *state_changed = true;
    }

    let mut next_wait_ms = wd.base_poll_ms;
    if port_ready {
        if wd.last_profile_sha256.is_none() {
            wd.last_profile_sha256 = resolve_bridge_profile(
                &cfg.root,
                &cfg.setup_dir,
                &cfg.network.profile.supervisor_policy,
            )
            .and_then(|p| compute_bridge_profile_sha256_validated(&p));
        }
        wd.port_down_streak = 0;
        wd.bridge_retry_not_before = None;
        wd.stable_hits = wd.stable_hits.saturating_add(1);
        if wd.stable_hits >= wd.stable_req && (wd.rapid_fails > 0 || wd.fault_notified) {
            let bridge_label = cfg
                .network
                .profile
                .supervisor_policy
                .resolved_bridge_label();
            append_svc_log(
                &cfg.svc_log,
                "INFO",
                &format!(
                    "{bridge_label} stabilized after {} polls; reset backoff",
                    wd.stable_hits
                ),
            );
            let now_sec = epoch_sec();
            let _ = wd.bridge_cb.record_success(&wd.bridge_cb_policy, now_sec);
            wd.bridge_cb.reset();
            wd.rapid_fails = 0;
            wd.fault_notified = false;
        }
        if wd.stable_hits >= wd.stable_req && wd.rapid_fails == 0 && !*state_changed {
            next_wait_ms = wd.stable_poll_ms;
        }
        if bridge_pids.len() > 1 {
            let keep_pid = wd
                .child
                .as_ref()
                .map(Child::id)
                .unwrap_or_else(|| bridge_pids.last().copied().unwrap_or(0));
            for &pid in &bridge_pids {
                if pid != keep_pid {
                    let _ = terminate_process_pid(pid);
                }
            }
            let bridge_label = cfg
                .network
                .profile
                .supervisor_policy
                .resolved_bridge_label();
            append_svc_log(
                &cfg.svc_log,
                "WARN",
                &format!("Terminated extra {bridge_label} instances; kept pid={keep_pid}"),
            );
        }
    } else {
        next_wait_ms = crate::watchdog_spawn::handle_bridge_port_down(
            cfg,
            wd,
            usn_tracker,
            &bridge_pids,
            probe_timeout,
            next_wait_ms,
        );
    }

    WatchdogTickOutcome::ContinueWith {
        next_wait_ms,
        bridge_pids_len: bridge_pids.len(),
        port_ready,
    }
}
