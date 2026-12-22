//! Permanent fault-injection coverage for worker lifecycle, protocol recovery,
//! and notification-generation boundaries.

use iced::futures::channel::mpsc::{UnboundedReceiver, unbounded};
use maint_desk::backend::{
    EngineClient, EngineEvent, EngineHandle, WorkerConfig, WorkerExitHandler,
};
use serde_json::Map;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::thread;
use std::time::{Duration, Instant};
use tempfile::TempDir;

#[allow(clippy::disallowed_methods)]
fn test_env() {
    static INIT: OnceLock<()> = OnceLock::new();
    INIT.get_or_init(|| {
        let base = option_env!("CARGO_TARGET_TMPDIR")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        let root = base.join(format!("maint-desk-fault-cache-{}", std::process::id()));
        let created = std::fs::create_dir_all(&root);
        assert!(
            created.is_ok(),
            "create isolated LOCALAPPDATA root: {created:?}"
        );
        // SAFETY: this runs once before this test binary starts any engine actor,
        // and only changes the environment of this integration-test process.
        unsafe {
            std::env::set_var("LOCALAPPDATA", &root);
        }
    });
}

fn mock_template() -> &'static Path {
    static TEMPLATE: OnceLock<PathBuf> = OnceLock::new();
    let built = TEMPLATE.get_or_init(|| {
        let built = build_mock_template();
        assert!(built.is_some(), "mock worker template build failed");
        built.unwrap_or_default()
    });
    built.as_path()
}

fn build_mock_template() -> Option<PathBuf> {
    let target_tmp = option_env!("CARGO_TARGET_TMPDIR")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    let created = std::fs::create_dir_all(&target_tmp);
    assert!(created.is_ok(), "create target temp dir: {created:?}");
    let out = target_tmp.join(format!(
        "maint-desk-fault-worker-{}{}",
        std::process::id(),
        std::env::consts::EXE_SUFFIX
    ));
    let source = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("support")
        .join("mock_worker.rs");
    let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
    let output = Command::new(rustc)
        .arg("--edition=2021")
        .arg("-O")
        .arg("-o")
        .arg(&out)
        .arg(&source)
        .output();
    assert!(output.is_ok(), "run rustc for mock worker: {output:?}");
    let Ok(output) = output else {
        return None;
    };
    assert!(
        output.status.success(),
        "mock worker compile failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    Some(out)
}

struct MockWorker {
    _dir: TempDir,
    exe: PathBuf,
    state_dir: PathBuf,
}

impl MockWorker {
    fn new(mode: &str) -> Option<Self> {
        test_env();
        let template = mock_template();
        let dir = tempfile::tempdir();
        assert!(dir.is_ok(), "mock worker temp dir: {dir:?}");
        let Ok(dir) = dir else {
            return None;
        };
        let exe = dir
            .path()
            .join(format!("maint-worker{}", std::env::consts::EXE_SUFFIX));
        let copied = std::fs::copy(template, &exe);
        assert!(copied.is_ok(), "copy mock worker: {copied:?}");
        if copied.is_err() {
            return None;
        }
        let written = std::fs::write(dir.path().join("mode.txt"), mode);
        assert!(written.is_ok(), "write mock mode: {written:?}");
        if written.is_err() {
            return None;
        }
        let state_dir = dir.path().to_path_buf();
        Some(Self {
            _dir: dir,
            exe,
            state_dir,
        })
    }

    fn config(&self) -> WorkerConfig {
        WorkerConfig::new(self.exe.clone())
    }

    fn launch_count(&self) -> usize {
        read_counter(&self.state_dir.join("launch_count.txt"))
    }

    fn list_count(&self) -> usize {
        read_counter(&self.state_dir.join("list_count.txt"))
    }
}

fn read_counter(path: &Path) -> usize {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|text| text.trim().parse::<usize>().ok())
        .unwrap_or(0)
}

fn spawn_actor(
    worker: &MockWorker,
    check_interval: Duration,
) -> Option<(EngineHandle, UnboundedReceiver<EngineEvent>)> {
    let (events, receiver) = unbounded();
    let handle = EngineHandle::spawn_with_config(worker.config(), events, check_interval);
    assert!(handle.is_ok(), "spawn engine actor failed");
    handle.ok().map(|handle| (handle, receiver))
}

fn collect_until<F>(
    receiver: &mut UnboundedReceiver<EngineEvent>,
    timeout: Duration,
    done: F,
) -> Vec<EngineEvent>
where
    F: Fn(&[EngineEvent]) -> bool,
{
    let deadline = Instant::now() + timeout;
    let mut events = Vec::new();
    loop {
        while let Ok(event) = receiver.try_recv() {
            events.push(event);
        }
        if done(&events) || Instant::now() >= deadline {
            return events;
        }
        thread::sleep(Duration::from_millis(10));
    }
}

fn drain_for(
    receiver: &mut UnboundedReceiver<EngineEvent>,
    duration: Duration,
) -> Vec<EngineEvent> {
    collect_until(receiver, duration, |_| false)
}

fn snapshot_tools(events: &[EngineEvent]) -> Vec<usize> {
    events
        .iter()
        .filter_map(|event| match event {
            EngineEvent::Snapshot(snapshot) => Some(snapshot.tools.len()),
            _ => None,
        })
        .collect()
}

fn has_failed(events: &[EngineEvent]) -> bool {
    events
        .iter()
        .any(|event| matches!(event, EngineEvent::Failed(_)))
}

#[test]
fn discovery_timeout_retries_and_recovers() {
    let Some(mock) = MockWorker::new("timeout_first") else {
        return;
    };
    let Some((handle, mut receiver)) = spawn_actor(&mock, Duration::from_secs(10)) else {
        return;
    };
    let events = collect_until(&mut receiver, Duration::from_secs(25), |events| {
        snapshot_tools(events).len() == 1
    });
    assert_eq!(
        snapshot_tools(&events),
        vec![1],
        "events after timeout recovery: {events:?}"
    );
    assert!(mock.launch_count() >= 2);
    drop(handle);
}

#[test]
fn invalid_json_on_first_discovery_recovers() {
    let Some(mock) = MockWorker::new("invalid_first") else {
        return;
    };
    let Some((handle, mut receiver)) = spawn_actor(&mock, Duration::from_secs(10)) else {
        return;
    };
    let events = collect_until(&mut receiver, Duration::from_secs(5), |events| {
        snapshot_tools(events).len() == 1
    });
    assert_eq!(
        snapshot_tools(&events),
        vec![1],
        "events after invalid JSON recovery: {events:?}"
    );
    assert!(mock.launch_count() >= 2);
    drop(handle);
}

#[test]
fn mismatched_response_id_is_ignored_without_retry() {
    let Some(mock) = MockWorker::new("wrong_id_first") else {
        return;
    };
    let Some((handle, mut receiver)) = spawn_actor(&mock, Duration::from_secs(10)) else {
        return;
    };
    let events = collect_until(&mut receiver, Duration::from_secs(3), |events| {
        snapshot_tools(events).len() == 1
    });
    assert_eq!(
        snapshot_tools(&events),
        vec![1],
        "events after mismatched id: {events:?}"
    );
    assert_eq!(mock.launch_count(), 1);
    assert_eq!(mock.list_count(), 1);
    drop(handle);
}

#[test]
fn startup_crash_retries_then_recovers_on_next_check() {
    let Some(mock) = MockWorker::new("startup_crash") else {
        return;
    };
    let Some((handle, mut receiver)) = spawn_actor(&mock, Duration::from_millis(100)) else {
        return;
    };
    let events = collect_until(&mut receiver, Duration::from_secs(10), |events| {
        snapshot_tools(events).len() == 1
    });
    assert_eq!(snapshot_tools(&events), vec![1], "events: {events:?}");
    assert!(has_failed(&events), "expected a Failed event: {events:?}");
    assert!(mock.launch_count() >= 4);
    drop(handle);
}

#[test]
fn worker_exit_after_first_snapshot_recovers_before_check_interval() {
    let Some(mock) = MockWorker::new("close_after_first") else {
        return;
    };
    let Some((handle, mut receiver)) = spawn_actor(&mock, Duration::from_secs(30)) else {
        return;
    };
    let first = collect_until(&mut receiver, Duration::from_secs(3), |events| {
        snapshot_tools(events).len() == 1
    });
    assert_eq!(snapshot_tools(&first), vec![1], "events: {first:?}");

    let recovery_started = Instant::now();
    let recovered = collect_until(&mut receiver, Duration::from_secs(3), |events| {
        snapshot_tools(events).len() == 1
    });
    assert_eq!(snapshot_tools(&recovered), vec![1], "events: {recovered:?}");
    assert!(
        has_failed(&recovered),
        "expected a Failed event before recovery: {recovered:?}"
    );
    assert!(
        recovery_started.elapsed() < Duration::from_secs(3),
        "recovered only after {:?}; check interval should not be required",
        recovery_started.elapsed()
    );
    assert_eq!(mock.launch_count(), 2);
    drop(handle);
}

#[test]
fn worker_exit_observer_fires_once_when_stdout_closes() {
    let Some(mock) = MockWorker::new("close_after_first") else {
        return;
    };
    let exits = Arc::new(AtomicUsize::new(0));
    let callback_exits = Arc::clone(&exits);
    let handler: WorkerExitHandler = Arc::new(move || {
        callback_exits.fetch_add(1, Ordering::SeqCst);
    });
    let client = EngineClient::connect_with_observers(&mock.config(), None, None, Some(handler));
    assert!(client.is_ok(), "connect mock client failed");
    let Ok(mut client) = client else {
        return;
    };
    let discovered = client.send_request("server/discover", Map::new());
    assert!(discovered.is_ok(), "discover failed: {discovered:?}");
    let listed = client.send_request("tools/list", Map::new());
    assert!(listed.is_ok(), "tools/list failed: {listed:?}");

    let deadline = Instant::now() + Duration::from_secs(3);
    while exits.load(Ordering::SeqCst) == 0 && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(exits.load(Ordering::SeqCst), 1);
    drop(client);
}

#[test]
fn stubborn_worker_is_force_reclaimed_after_grace() {
    let Some(mock) = MockWorker::new("stubborn") else {
        return;
    };
    let Some((handle, mut receiver)) = spawn_actor(&mock, Duration::from_secs(10)) else {
        return;
    };
    let events = collect_until(&mut receiver, Duration::from_secs(3), |events| {
        snapshot_tools(events).len() == 1
    });
    assert_eq!(snapshot_tools(&events), vec![1], "events: {events:?}");
    let started = Instant::now();
    drop(handle);
    let elapsed = started.elapsed();
    assert!(
        elapsed >= Duration::from_millis(1500) && elapsed < Duration::from_secs(6),
        "forced reclaim took {elapsed:?}"
    );
}

#[test]
fn burst_notifications_are_coalesced() {
    let Some(mock) = MockWorker::new("burst") else {
        return;
    };
    let Some((handle, mut receiver)) = spawn_actor(&mock, Duration::from_secs(10)) else {
        return;
    };
    let events = collect_until(&mut receiver, Duration::from_secs(4), |events| {
        snapshot_tools(events).len() >= 2
    });
    assert_eq!(snapshot_tools(&events), vec![1, 2], "events: {events:?}");
    let extra = drain_for(&mut receiver, Duration::from_millis(400));
    assert!(snapshot_tools(&extra).is_empty(), "extra events: {extra:?}");
    assert_eq!(mock.list_count(), 2);
    drop(handle);
}

#[test]
fn notification_during_refresh_triggers_one_follow_up() {
    let Some(mock) = MockWorker::new("during_refresh") else {
        return;
    };
    let Some((handle, mut receiver)) = spawn_actor(&mock, Duration::from_secs(10)) else {
        return;
    };
    let events = collect_until(&mut receiver, Duration::from_secs(4), |events| {
        snapshot_tools(events).len() >= 3
    });
    assert_eq!(snapshot_tools(&events), vec![1, 2, 3], "events: {events:?}");
    let extra = drain_for(&mut receiver, Duration::from_millis(400));
    assert!(snapshot_tools(&extra).is_empty(), "extra events: {extra:?}");
    assert_eq!(mock.list_count(), 3);
    drop(handle);
}

#[test]
fn unknown_notification_does_not_refresh() {
    let Some(mock) = MockWorker::new("unknown_notification") else {
        return;
    };
    let Some((handle, mut receiver)) = spawn_actor(&mock, Duration::from_secs(10)) else {
        return;
    };
    let events = collect_until(&mut receiver, Duration::from_secs(3), |events| {
        snapshot_tools(events).len() == 1
    });
    assert_eq!(snapshot_tools(&events), vec![1], "events: {events:?}");
    let extra = drain_for(&mut receiver, Duration::from_millis(500));
    assert!(snapshot_tools(&extra).is_empty(), "extra events: {extra:?}");
    assert_eq!(mock.list_count(), 1);
    drop(handle);
}

#[test]
fn stale_generation_signals_are_ignored_after_reload() {
    let Some(mock) = MockWorker::new("stale_on_eof") else {
        return;
    };
    let Some((handle, mut receiver)) = spawn_actor(&mock, Duration::from_millis(100)) else {
        return;
    };
    let events = collect_until(&mut receiver, Duration::from_secs(5), |events| {
        snapshot_tools(events).len() >= 2
    });
    assert_eq!(snapshot_tools(&events), vec![1, 1], "events: {events:?}");
    assert!(
        events
            .iter()
            .any(|event| matches!(event, EngineEvent::Reloading)),
        "expected Reloading event: {events:?}"
    );
    assert!(!has_failed(&events), "reload should not fail: {events:?}");
    let extra = drain_for(&mut receiver, Duration::from_millis(500));
    assert!(snapshot_tools(&extra).is_empty(), "extra events: {extra:?}");
    assert!(
        !has_failed(&extra),
        "stale signals should not fail: {extra:?}"
    );
    assert_eq!(mock.launch_count(), 2);
    assert_eq!(mock.list_count(), 2);
    drop(handle);
}
