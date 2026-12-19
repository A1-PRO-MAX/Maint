//! Migrated external unit/contract tests for `maintd-user` (zero `#[cfg(test)]` in `src/`).

fn init_sandbox_state_for_test(root: &std::path::Path) -> maintd_user::state::DaemonRuntimeState {
    let cfg_dir = root.join("config");
    let out_dir = root.join("out");
    let _ = std::fs::create_dir_all(&cfg_dir);
    let _ = std::fs::create_dir_all(&out_dir);
    let pol = maint_core::config::Policy {
        output_dir: out_dir.display().to_string(),
        ..Default::default()
    };
    let _ = std::fs::write(
        cfg_dir.join(maint_core::config::catalog::FILE_POLICY_JSON),
        serde_json::to_string(&pol).unwrap_or_default(),
    );
    let mut net = maint_core::config::NetworkConfig::default();
    net.profile.enabled = false;
    let _ = std::fs::write(
        cfg_dir.join(maint_core::config::catalog::FILE_NETWORK_JSON),
        serde_json::to_string(&net).unwrap_or_default(),
    );
    let mut lp = maint_core::config::LoggingPolicy::default();
    lp.telemetry_digest.enabled = false;
    let _ = std::fs::write(
        cfg_dir.join(maint_core::config::catalog::FILE_LOGGING_POLICY_JSON),
        serde_json::to_string(&lp).unwrap_or_default(),
    );
    let args = maintd_user::cli::Args {
        once: true,
        dry_run: true,
        skip_resource_guard: true,
        main_dir: Some(root.to_path_buf()),
        ..Default::default()
    };
    let boot = maintd_user::state::DaemonBootstrapConfig::load(&args, root);
    maintd_user::state::DaemonRuntimeState::init(boot, &args, root.to_path_buf(), None)
}

mod cli {
    use maintd_user::cli::*;
    use std::path::Path;

    #[test]
    fn args_parse_covers_flags_help_version_and_bg_exec() {
        let parsed = Args::try_parse_from([
            "maintd-user.exe",
            "--once",
            "--dry-run",
            "--skip-resource-guard",
            "--home",
            r"C:\Maint",
            "--root-dir",
            r"C:\Root",
            "--bg-exec",
            "audit",
            "--scope",
            "Quick",
        ]);
        assert!(parsed.is_ok());
        if let Ok(a) = parsed {
            assert!(a.once);
            assert!(a.dry_run);
            assert!(a.skip_resource_guard);
            assert_eq!(a.main_dir.as_deref(), Some(Path::new(r"C:\Maint")));
            assert_eq!(a.root_dir.as_deref(), Some(Path::new(r"C:\Root")));
            assert!(a.bg_exec);
            assert_eq!(a.bg_args, vec!["audit", "--scope", "Quick"]);
        }

        assert!(
            Args::try_parse_from(["maintd-user.exe", "-V"])
                .err()
                .is_some_and(|e| e.contains("maintd-user"))
        );
        assert!(
            Args::try_parse_from(["maintd-user.exe", "--help"])
                .err()
                .is_some_and(|e| e.contains("--bg-exec"))
        );
        assert!(Args::try_parse_from(["maintd-user.exe", "--home"]).is_err());
        assert!(Args::try_parse_from(["maintd-user.exe", "--bogus"]).is_err());
    }

    #[test]
    fn run_windowless_maint_exec_rejects_empty_and_missing_exe() {
        let missing = Path::new(r"Z:\nonexistent-dir\maintd-user.exe");
        assert_eq!(
            run_windowless_maint_exec(Some(missing), Path::new("."), &[]),
            30
        );
        assert_eq!(
            run_windowless_maint_exec(Some(missing), Path::new("."), &["status".to_owned()]),
            1
        );
    }
}

mod companion_loop {
    use maintd_user::companion_loop::*;
    use std::time::{Duration, Instant};

    #[test]
    fn liveness_evaluator_respects_threshold_cooldown_and_recovery() {
        let t0 = Instant::now();
        let mut slot = CompanionLivenessSlot::default();
        assert_eq!(
            evaluate_liveness_step(&mut slot, false, 2, 120, t0),
            LivenessStepOutcome::UnhealthyDegraded
        );
        assert_eq!(slot.consecutive_unhealthy, 1);

        assert_eq!(
            evaluate_liveness_step(&mut slot, false, 2, 120, t0 + Duration::from_secs(30)),
            LivenessStepOutcome::TriggerRecovery
        );
        slot.last_recovery_at = Some(t0 + Duration::from_secs(30));

        // Within cooldown: does not re-trigger recovery even with high streak.
        assert_eq!(
            evaluate_liveness_step(&mut slot, false, 2, 120, t0 + Duration::from_secs(60)),
            LivenessStepOutcome::UnhealthyDegraded
        );
        // Past cooldown: triggers recovery again.
        assert_eq!(
            evaluate_liveness_step(&mut slot, false, 2, 120, t0 + Duration::from_secs(160)),
            LivenessStepOutcome::TriggerRecovery
        );
        // Healthy probe resets streak and reports Recovered.
        assert_eq!(
            evaluate_liveness_step(&mut slot, true, 2, 120, t0 + Duration::from_secs(180)),
            LivenessStepOutcome::Recovered
        );
        assert_eq!(slot.consecutive_unhealthy, 0);
        assert_eq!(
            evaluate_liveness_step(&mut slot, true, 2, 120, t0 + Duration::from_secs(210)),
            LivenessStepOutcome::Healthy
        );
    }
}

mod governor_tick {
    use maintd_user::governor_tick::*;
    use std::time::Instant;

    #[test]
    fn governor_tick_and_probe_wait_clamping_respect_dry_run_and_idle_floor() {
        let Ok(sb) = tempfile::tempdir() else {
            return;
        };
        let mut st = super::init_sandbox_state_for_test(sb.path());
        let mut changed = false;
        st.next_task_watch_at = Instant::now() + std::time::Duration::from_secs(600);
        tick_background_workers(&mut st, false, &mut changed);
        assert!(!changed);

        st.proxy_active = false;
        st.steady_polls = 2;
        let wait_ms = tick_probes_and_telemetry(&mut st, 1, false, false, &mut changed);
        assert!(
            wait_ms >= maint_core::config::catalog::DEFAULT_IDLE_POLL_FLOOR_MS as u32,
            "idle wait_ms={wait_ms} should honor idle floor"
        );
        assert_eq!(st.steady_polls, 0);

        let _ = tick_probes_and_telemetry(&mut st, 1, false, true, &mut changed);
        assert_eq!(st.steady_polls, 1);

        st.pending_companion_down = true;
        let fast_wait = tick_probes_and_telemetry(&mut st, 1, false, false, &mut changed);
        assert!(fast_wait <= 2500);
    }
}

mod tests {
    use maint_core::dedup_semicolon_list;
    use maint_win32::tz_lookup::{iana_to_windows_tz, query_current_windows_tz};
    use maintd_user::cli::Args;
    use maintd_user::*;

    #[test]
    fn supervisor_boot_check_enforces_30s_startup_grace_and_cooldown() {
        assert!(!should_nudge_supervisor_on_boot(
            true,
            29,
            60,
            false,
            || false,
            || false
        ));
        assert!(should_nudge_supervisor_on_boot(
            true,
            30,
            30,
            false,
            || false,
            || false
        ));
        assert!(!should_nudge_supervisor_on_boot(
            true,
            45,
            29,
            false,
            || false,
            || false
        ));
        assert!(!should_nudge_supervisor_on_boot(
            true,
            45,
            45,
            false,
            || true,
            || false
        ));
        assert!(!should_nudge_supervisor_on_boot(
            true,
            45,
            45,
            false,
            || false,
            || true
        ));
        assert!(!should_nudge_supervisor_on_boot(
            false,
            45,
            45,
            false,
            || false,
            || false
        ));
    }

    #[test]
    fn boot_adaptive_interval_steps_from_60s_to_180s_to_normal() {
        assert_eq!(compute_boot_adaptive_interval_sec(900, 120, 60, 300), 60);
        assert_eq!(compute_boot_adaptive_interval_sec(900, 300, 60, 300), 60);
        assert_eq!(compute_boot_adaptive_interval_sec(900, 301, 60, 300), 180);
        assert_eq!(compute_boot_adaptive_interval_sec(900, 900, 60, 300), 180);
        assert_eq!(compute_boot_adaptive_interval_sec(900, 901, 60, 300), 300);
        assert_eq!(compute_boot_adaptive_interval_sec(0, 60, 60, 300), 300);
    }

    #[test]
    fn iana_lookup_integrates_with_cascade_mapper() {
        assert_eq!(
            iana_to_windows_tz("Asia/Tokyo"),
            Some("Tokyo Standard Time")
        );
        assert!(!query_current_windows_tz().is_empty());
        assert_eq!(dedup_semicolon_list("a;b;a;c;b"), "a;b;c");
    }

    #[test]
    fn cli_parser_contract_gates_self_test_flag() {
        let parsed = Args::try_parse_from(["maintd-user", "--self-test"]);
        assert!(parsed.is_err());
    }

    #[test]
    fn cli_parser_accepts_windowless_bg_exec_trailing_args() {
        let parsed = Args::try_parse_from([
            "maintd-user",
            "--bg-exec",
            "audit",
            "--scope",
            "Quick",
            "--no-wsl",
            "--quiet",
        ]);
        assert!(parsed.is_ok());
        if let Ok(a) = parsed {
            assert!(a.bg_exec);
            assert_eq!(
                a.bg_args,
                vec!["audit", "--scope", "Quick", "--no-wsl", "--quiet"]
            );
        }
    }
}

mod state {
    use maintd_user::cli::Args;
    use maintd_user::state::*;

    #[test]
    fn write_user_state_snapshot_and_bootstrap_load_work_in_sandbox() {
        let Ok(sb) = tempfile::tempdir() else {
            return;
        };
        let state_p = sb.path().join("daemon-user-state.json");
        let snap = UserStateSnap {
            uptime_sec: 12,
            status: "running",
            proxy_active: false,
            proxy_online: Some(false),
            last_exit_ip: "",
            target_win_tz: None,
            boot_time_utc: "2026-12-12T00:00:00Z",
            clean_shutdown: false,
            last_clean_shutdown_utc: None,
            last_wake_utc: None,
            unclean_restart_detected: false,
            config_generation: 1,
            ports_generation: 2,
            aux_generation: 3,
            hot_reload_lkg: true,
            last_reload_error: None,
            telemetry_digest_enabled: true,
            telemetry_push_seq: 9,
            telemetry_push_endpoint: Some("http://127.0.0.1:0"),
            telemetry_pipe_name: None,
            https_probe: None,
            monitored_tasks: &[],
            companions: &[],
        };
        write_user_state_snapshot(&state_p, &snap);
        let raw = std::fs::read_to_string(&state_p).unwrap_or_default();
        assert!(raw.contains("\"daemon\": \"maintd-user\""));
        assert!(raw.contains("\"telemetryPushSeq\": 9"));

        let args = Args::default();
        let boot = DaemonBootstrapConfig::load(&args, sb.path());
        assert!(!boot.sup_mutex_name.is_empty());
        assert!(!boot.user_mutex_name.is_empty());
        assert!(!boot.wake_ev_name.is_empty());

        let mut rt = super::init_sandbox_state_for_test(sb.path());
        rt.emit_snapshot("online", Some(false), false, None);
        assert!(rt.state_path.is_file());
        rt.shutdown();
    }
}

mod task_watch {
    use maint_core::config::ScheduledTaskTemplateSpec;
    use maint_core::config::TaskHealthPolicyCfg;
    use maint_win32::tasks::{ScheduledTaskInfo, TaskRunState};
    use maintd_user::task_watch::*;
    use std::time::Instant;

    #[test]
    fn monitored_task_slot_tracks_failure_recovery_and_circuit_breaker() {
        let now = maint_core::parse_rfc3339("2026-12-08T12:00:00Z")
            .unwrap_or_else(maint_core::UtcTimestamp::now);
        let t0 = Instant::now();
        let tpl = ScheduledTaskTemplateSpec {
            id: "demo_job".to_owned(),
            task_path: r"\Maint-DemoJob".to_owned(),
            health_check: TaskHealthPolicyCfg {
                enabled: true,
                restart_on_failure: true,
                max_consecutive_failures: 1,
                restart_cooldown_sec: 30,
                ..Default::default()
            },
            ..Default::default()
        };
        let mut slot = MonitoredTaskSlot::default();
        let fail1 = ScheduledTaskInfo {
            uri: r"\Maint-DemoJob".to_owned(),
            name: "Maint-DemoJob".to_owned(),
            enabled: true,
            highest_run_level: false,
            state: TaskRunState::Ready,
            last_run_time: Some("2026-12-08T11:50:00Z".to_owned()),
            next_run_time: None,
            last_task_result: Some(1),
            missed_runs: Some(0),
            exec_command: None,
            exec_arguments: None,
        };
        let d1 = evaluate_monitored_task_slot(&mut slot, &tpl, Some(&fail1), now, t0);
        assert!(d1.should_restart);
        assert_eq!(slot.consecutive_failures, 1);
        assert!(!slot.circuit_open);

        let mut fail2 = fail1.clone();
        fail2.last_run_time = Some("2026-12-08T11:51:00Z".to_owned());
        let d2 = evaluate_monitored_task_slot(&mut slot, &tpl, Some(&fail2), now, t0);
        assert!(!d2.should_restart);
        assert_eq!(slot.consecutive_failures, 2);
        assert!(slot.circuit_open);

        let mut recovered = fail2;
        recovered.last_run_time = Some("2026-12-08T11:55:00Z".to_owned());
        recovered.last_task_result = Some(0);
        let d3 = evaluate_monitored_task_slot(&mut slot, &tpl, Some(&recovered), now, t0);
        assert_eq!(d3.event.map(|e| e.0), Some("task_recovered"));
        assert_eq!(slot.consecutive_failures, 0);
        assert!(!slot.circuit_open);
    }

    #[test]
    fn optional_third_party_task_suppresses_missing_and_disabled_warnings_but_tracks_failures() {
        let now = maint_core::UtcTimestamp::now();
        let t0 = Instant::now();
        let tpl = ScheduledTaskTemplateSpec {
            id: "qq_liveness".to_owned(),
            task_path: r"\QQBot-LivenessWatch".to_owned(),
            optional: true,
            owner: "qq-agent-stack".to_owned(),
            health_check: TaskHealthPolicyCfg {
                enabled: true,
                restart_on_failure: true,
                max_consecutive_failures: 1,
                restart_cooldown_sec: 30,
                ..Default::default()
            },
            ..Default::default()
        };
        assert!(tpl.is_third_party_task());
        assert_eq!(tpl.resolved_log_component(), "ext-task:qq_liveness");

        let mut slot = MonitoredTaskSlot::default();
        let d_missing = evaluate_monitored_task_slot(&mut slot, &tpl, None, now, t0);
        assert!(d_missing.event.is_none());
        assert_eq!(slot.snap.issue.as_deref(), Some("optional_not_registered"));

        let disabled = ScheduledTaskInfo {
            uri: r"\QQBot-LivenessWatch".to_owned(),
            name: "QQBot-LivenessWatch".to_owned(),
            enabled: false,
            highest_run_level: false,
            state: TaskRunState::Disabled,
            last_run_time: None,
            next_run_time: None,
            last_task_result: None,
            missed_runs: None,
            exec_command: None,
            exec_arguments: None,
        };
        let d_dis = evaluate_monitored_task_slot(&mut slot, &tpl, Some(&disabled), now, t0);
        assert!(d_dis.event.is_none());
        assert_eq!(slot.snap.issue.as_deref(), Some("optional_disabled"));
    }
}

mod tz_proxy_tick {
    use maint_core::UtcTimestamp;
    use maint_win32::network_win::ActiveProxyRuntime;
    use maintd_user::tz_proxy_tick::*;

    #[test]
    fn tick_proxy_and_tz_returns_early_when_inactive_and_handles_dry_transition() {
        let Ok(sb) = tempfile::tempdir() else {
            return;
        };
        let mut st = super::init_sandbox_state_for_test(sb.path());
        let mut changed = false;
        st.proxy_active = false;
        assert!(!tick_proxy_and_tz(
            &mut st,
            UtcTimestamp::now(),
            false,
            false,
            &mut changed
        ));
        assert!(!changed);

        st.env_cascade_enabled = false;
        let rt = ActiveProxyRuntime::default();
        handle_proxy_up_down_transition(&mut st, UtcTimestamp::now(), true, &rt, &mut changed);
        assert!(changed);
        assert_eq!(st.last_proxy_state, Some(true));
        handle_proxy_up_down_transition(&mut st, UtcTimestamp::now(), false, &rt, &mut changed);
        assert_eq!(st.last_proxy_state, Some(false));
    }
}
