use super::*;
use maint_core::sha256_hex_file;
use maint_core::sync::write_atomic_utf8;
use state::{SysWaitOutcome, wait_sys_events};
use std::time::UNIX_EPOCH;

#[cfg(feature = "testing")]
#[test]
fn non_admin_guard_contract_blocks_unprivileged_daemon_unless_self_test() {
    assert!(verify_admin_or_exit(true));
    assert_eq!(verify_admin_or_exit(false), is_current_process_admin());
}

#[cfg(not(feature = "testing"))]
#[test]
fn non_admin_guard_contract_requires_admin_without_testing_feature() {
    assert_eq!(verify_admin_or_exit(), is_current_process_admin());
}

#[test]
fn cli_parser_contract_gates_self_test_flag() {
    let parsed = Args::try_parse_from(["maintd-sys", "--self-test"]);
    #[cfg(feature = "testing")]
    assert!(parsed.is_ok());
    #[cfg(not(feature = "testing"))]
    assert!(parsed.is_err());
}

#[test]
fn cli_parser_accepts_bg_doh_nudge_flag() {
    let parsed = Args::try_parse_from(["maintd-sys", "--bg-doh-nudge"]);
    assert!(parsed.is_ok());
    if let Ok(a) = parsed {
        assert!(a.bg_doh_nudge);
    }
}

#[test]
fn sha256_integrity_helper_rejects_tampered_or_empty_manifest_fail_closed() {
    let td = tempfile::tempdir().ok();
    assert!(td.is_some());
    if let Some(dir) = td {
        let root = dir.path();
        let setup = root.join("setup");
        let arch = setup.join("archive");
        let _ = fs::create_dir_all(&arch);
        let exe = setup.join("ProxyBridge_CLI.exe");
        let log = root.join("service.log");
        let _ = write_atomic_utf8(&exe, "good-binary-bytes");
        let sup = maint_core::config::SupervisorPolicyCfg {
            bridge_exe_candidates: vec![exe.display().to_string()],
            bridge_hash_rel_path: r"archive\proxybridge-cli.sha256".to_owned(),
            ..Default::default()
        };

        let hash_file = arch.join("proxybridge-cli.sha256");
        // Mismatched hash rejects
        let _ = write_atomic_utf8(&hash_file, "deadbeef\n");
        assert!(verify_bridge_integrity(root, &setup, &sup, &log).is_none());

        // Empty manifest must Fail-Closed rather than bypass verification
        let _ = write_atomic_utf8(&hash_file, "   \n");
        assert!(verify_bridge_integrity(root, &setup, &sup, &log).is_none());

        // Exact matching SHA-256 passes
        let actual = sha256_hex_file(&exe).map(|(h, _)| h).unwrap_or_default();
        let _ = write_atomic_utf8(&hash_file, &format!("{actual}\n"));
        assert_eq!(verify_bridge_integrity(root, &setup, &sup, &log), Some(exe));
    }
}

#[test]
fn usn_tracker_ring_records_and_drains_lifecycle_events() {
    let mut tracker = UsnDirtyTracker::new();
    tracker.record_event(maint_win32::KernelEventKind::ConfigHotReload, 42);
    tracker.record_event(maint_win32::KernelEventKind::BridgeRestart, 9001);
    let (drained, last_kind, last_qpc) = tracker.drain_telemetry();
    assert_eq!(drained, 2);
    assert_eq!(last_kind, Some("BridgeRestart"));
    assert!(last_qpc > 0);
    let (drained2, last_kind2, last_qpc2) = tracker.drain_telemetry();
    assert_eq!(drained2, 0);
    assert_eq!(last_kind2, None);
    assert_eq!(last_qpc2, 0);
}

#[test]
fn medium_signallable_named_event_accepts_signal_and_wakes_wait_sys_events() {
    let suffix = format!(
        "{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    );
    let mk = |tag: &str| {
        NamedEvent::create_auto_reset_medium_signallable(&format!(
            r"Local\MaintSysTest_{tag}_{suffix}"
        ))
    };
    let r_stop = mk("stop");
    let r_wake = mk("wake");
    let r_reload = mk("reload");
    let r_rescue = mk("rescue");
    let r_tz = mk("tz");
    assert!(
        r_stop.is_ok() && r_wake.is_ok() && r_reload.is_ok() && r_rescue.is_ok() && r_tz.is_ok()
    );
    if let (Ok(stop_ev), Ok(wake_ev), Ok(reload_ev), Ok(mem_rescue_ev), Ok(tz_sync_ev)) =
        (r_stop, r_wake, r_reload, r_rescue, r_tz)
    {
        assert!(NamedEvent::signal_existing(&format!(
            r"Local\MaintSysTest_rescue_{suffix}"
        )));
        assert_eq!(
            wait_sys_events(
                &stop_ev,
                &wake_ev,
                &reload_ev,
                &mem_rescue_ev,
                &tz_sync_ev,
                50
            ),
            SysWaitOutcome {
                mem_rescue: true,
                ..Default::default()
            }
        );
        assert!(NamedEvent::signal_existing(&format!(
            r"Local\MaintSysTest_tz_{suffix}"
        )));
        assert_eq!(
            wait_sys_events(
                &stop_ev,
                &wake_ev,
                &reload_ev,
                &mem_rescue_ev,
                &tz_sync_ev,
                50
            ),
            SysWaitOutcome {
                tz_sync: true,
                ..Default::default()
            }
        );
        assert!(NamedEvent::signal_existing(&format!(
            r"Local\MaintSysTest_stop_{suffix}"
        )));
        assert_eq!(
            wait_sys_events(
                &stop_ev,
                &wake_ev,
                &reload_ev,
                &mem_rescue_ev,
                &tz_sync_ev,
                50
            ),
            SysWaitOutcome {
                stop: true,
                ..Default::default()
            }
        );
    }
}
