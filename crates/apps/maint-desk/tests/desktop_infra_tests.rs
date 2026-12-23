//! Tests for settings storage, MaintDesk logging, single-instance locking, and path resolution.

use maint_desk::backend::{
    DeskLogger, DeskSettings, SETTINGS_SCHEMA_VERSION, SingleInstanceError, SingleInstanceGuard,
    locate_maint_exe_in_dir,
};
use serde_json::Value;
use std::fs;
use std::path::PathBuf;

#[test]
fn settings_round_trip_tolerates_missing_corrupt_and_unsupported_files() {
    let dir = tempfile::tempdir();
    assert!(dir.is_ok(), "tempdir failed: {dir:?}");
    let Ok(dir) = dir else {
        return;
    };
    let path = dir.path().join("MaintDesk").join("settings.json");
    assert_eq!(
        DeskSettings::load_or_default(&path),
        DeskSettings::default()
    );

    let settings = DeskSettings {
        schema_version: SETTINGS_SCHEMA_VERSION,
        engine_path: Some(PathBuf::from("custom/maint.exe")),
        home: Some(PathBuf::from("custom-home")),
        out_dir: Some(PathBuf::from("custom-out")),
        theme: Some("dark".to_owned()),
        language: Some("zh-CN".to_owned()),
        last_page: Some("dashboard".to_owned()),
    };
    assert!(settings.save(&path).is_ok());
    assert_eq!(DeskSettings::load(&path), Some(settings.clone()));

    let raw = fs::read_to_string(&path);
    assert!(raw.is_ok());
    if let Ok(raw) = raw {
        let value: Result<Value, _> = serde_json::from_str(&raw);
        assert!(value.is_ok());
        if let Ok(value) = value {
            assert_eq!(
                value.pointer("/schemaVersion").and_then(Value::as_u64),
                Some(u64::from(SETTINGS_SCHEMA_VERSION))
            );
            assert_eq!(
                value.pointer("/enginePath").and_then(Value::as_str),
                Some("custom/maint.exe")
            );
            assert_eq!(
                value.pointer("/outDir").and_then(Value::as_str),
                Some("custom-out")
            );
            assert_eq!(
                value.pointer("/lastPage").and_then(Value::as_str),
                Some("dashboard")
            );
        }
    }

    let mut unsupported = settings;
    unsupported.schema_version = SETTINGS_SCHEMA_VERSION + 1;
    assert!(unsupported.save(&path).is_ok());
    assert_eq!(DeskSettings::load(&path), None);
    assert_eq!(
        DeskSettings::load_or_default(&path),
        DeskSettings::default()
    );

    assert!(fs::write(&path, b"{not-json").is_ok());
    assert_eq!(DeskSettings::load(&path), None);
}

#[test]
fn engine_path_priority_prefers_bundled_then_settings_then_adjacent() {
    let dir = tempfile::tempdir();
    assert!(dir.is_ok(), "tempdir failed: {dir:?}");
    let Ok(dir) = dir else {
        return;
    };
    let app_dir = dir.path().join("app");
    let file_name = if cfg!(windows) { "maint.exe" } else { "maint" };
    let bundled = app_dir.join("bin").join(file_name);
    let adjacent = app_dir.join(file_name);
    let configured = dir.path().join("configured").join(file_name);
    for file in [&bundled, &adjacent, &configured] {
        if let Some(parent) = file.parent() {
            assert!(fs::create_dir_all(parent).is_ok());
        }
        assert!(fs::write(file, b"stub").is_ok());
    }

    assert_eq!(
        locate_maint_exe_in_dir(&app_dir, Some(&configured)),
        Some(bundled.clone())
    );
    assert!(fs::remove_file(&bundled).is_ok());
    assert_eq!(
        locate_maint_exe_in_dir(&app_dir, Some(&configured)),
        Some(configured.clone())
    );
    assert!(fs::remove_file(&configured).is_ok());
    assert_eq!(
        locate_maint_exe_in_dir(&app_dir, Some(&configured)),
        Some(adjacent.clone())
    );
    assert!(fs::remove_file(&adjacent).is_ok());
    assert_eq!(locate_maint_exe_in_dir(&app_dir, Some(&configured)), None);
}

#[test]
fn logger_writes_json_lines_and_sanitizes_control_characters() {
    let dir = tempfile::tempdir();
    assert!(dir.is_ok(), "tempdir failed: {dir:?}");
    let Ok(dir) = dir else {
        return;
    };
    let path = dir.path().join("logs").join("maint-desk.log");
    let logger = DeskLogger::new(&path);
    logger.info("test-event", "line one\nline two");
    logger.warn("rpc", "method=tools/list outcome=ok");
    assert_eq!(logger.path(), path);

    let raw = fs::read_to_string(&path);
    assert!(raw.is_ok(), "log file unreadable: {raw:?}");
    if let Ok(raw) = raw {
        let lines: Vec<&str> = raw.lines().collect();
        assert_eq!(lines.len(), 2);
        for line in lines {
            let value: Result<Value, _> = serde_json::from_str(line);
            assert!(value.is_ok(), "log line is not JSON: {line}");
        }
        if let Some(first) = raw.lines().next() {
            let value: Result<Value, _> = serde_json::from_str(first);
            if let Ok(value) = value {
                assert_eq!(
                    value.pointer("/level").and_then(Value::as_str),
                    Some("info")
                );
                assert_eq!(
                    value.pointer("/event").and_then(Value::as_str),
                    Some("test-event")
                );
                assert_eq!(
                    value.pointer("/message").and_then(Value::as_str),
                    Some("line one line two")
                );
                assert!(
                    value
                        .pointer("/timestampUnixSecs")
                        .and_then(Value::as_u64)
                        .is_some()
                );
            }
        }
    }
}

#[test]
fn single_instance_guard_rejects_a_second_lock_and_releases_on_drop() {
    let dir = tempfile::tempdir();
    assert!(dir.is_ok(), "tempdir failed: {dir:?}");
    let Ok(dir) = dir else {
        return;
    };
    let path = dir.path().join("MaintDesk").join("maint-desk.lock");

    let first = SingleInstanceGuard::acquire(&path);
    assert!(first.is_ok(), "first lock failed: {first:?}");
    let Ok(first) = first else {
        return;
    };
    let second = SingleInstanceGuard::acquire(&path);
    assert!(matches!(second, Err(SingleInstanceError::AlreadyRunning)));

    drop(first);
    let third = SingleInstanceGuard::acquire(&path);
    assert!(third.is_ok(), "lock was not released after drop: {third:?}");
}
