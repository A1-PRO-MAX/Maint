//! Permanent fault-injection coverage for worker lifecycle, protocol recovery,
//! and notification-generation boundaries.

use iced::futures::channel::mpsc::{UnboundedReceiver, unbounded};
use maint_desk::backend::{
    EngineClient, EngineError, EngineEvent, EngineHandle, ReadOperation, RequestCompletion,
    TelemetryKind, WorkerConfig, WorkerExitHandler,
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
    let events = collect_until(&mut receiver, Duration::from_secs(10), |events| {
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
    let recovered = collect_until(&mut receiver, Duration::from_secs(10), |events| {
        snapshot_tools(events).len() == 1
    });
    assert_eq!(snapshot_tools(&recovered), vec![1], "events: {recovered:?}");
    assert!(
        has_failed(&recovered),
        "expected a Failed event before recovery: {recovered:?}"
    );
    assert!(
        recovery_started.elapsed() < Duration::from_secs(10),
        "recovered only after {:?}; check interval should not be required",
        recovery_started.elapsed()
    );
    assert_eq!(mock.launch_count(), 2);
    let metrics = handle.metrics();
    assert!(metrics.startup_ms.is_some());
    assert!(metrics.reconnect_count >= 1);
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
    let client =
        EngineClient::connect_with_observers(&mock.config(), None, None, Some(handler), None);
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
    let metrics = handle.metrics();
    assert!(metrics.startup_ms.is_some());
    assert_eq!(metrics.refresh_count, 1);
    assert!(metrics.last_refresh_ms.is_some());
    assert!(metrics.average_refresh_ms.is_some());
    assert_eq!(metrics.reconnect_count, 0);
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

#[test]
fn out_of_order_responses_route_by_request_id() {
    let Some(mock) = MockWorker::new("out_of_order") else {
        return;
    };
    let client = EngineClient::connect_with_observers(&mock.config(), None, None, None, None);
    assert!(client.is_ok(), "connect mock client failed");
    let Ok(mut client) = client else {
        return;
    };
    let discover = client.start_request("server/discover", Map::new());
    assert!(discover.is_ok(), "start discover failed: {discover:?}");
    let Ok(discover_id) = discover else {
        return;
    };
    let tools = client.start_request("tools/list", Map::new());
    assert!(tools.is_ok(), "start tools/list failed: {tools:?}");
    let Ok(tools_id) = tools else {
        return;
    };
    assert_eq!(client.pending_request_count(), 2);

    let deadline = Instant::now() + Duration::from_secs(3);
    let mut completions: Vec<RequestCompletion> = Vec::new();
    while Instant::now() < deadline && completions.len() < 2 {
        let polled = client.poll_completions();
        assert!(polled.is_ok(), "poll failed: {polled:?}");
        let Ok(mut routed) = polled else {
            return;
        };
        completions.append(&mut routed);
        if completions.len() < 2 {
            thread::sleep(Duration::from_millis(10));
        }
    }
    assert_eq!(completions.len(), 2, "completions: {completions:?}");
    assert!(
        completions.iter().any(|item| item.id == discover_id),
        "missing discover completion"
    );
    assert!(
        completions.iter().any(|item| item.id == tools_id),
        "missing tools completion"
    );
    let Some(discover_completion) = completions.iter().find(|item| item.id == discover_id) else {
        return;
    };
    let Some(tools_completion) = completions.iter().find(|item| item.id == tools_id) else {
        return;
    };
    assert_eq!(discover_completion.method, "server/discover");
    assert_eq!(tools_completion.method, "tools/list");
    assert!(
        discover_completion
            .result
            .as_ref()
            .ok()
            .and_then(|value| value.get("protocolVersions"))
            .is_some()
    );
    assert!(
        tools_completion
            .result
            .as_ref()
            .ok()
            .and_then(|value| value.get("tools"))
            .is_some()
    );
    assert_eq!(client.pending_request_count(), 0);
    drop(client);
}

#[test]
fn cancelled_request_ignores_its_late_response() {
    let Some(mock) = MockWorker::new("delayed_response") else {
        return;
    };
    let client = EngineClient::connect_with_observers(&mock.config(), None, None, None, None);
    assert!(client.is_ok(), "connect mock client failed");
    let Ok(mut client) = client else {
        return;
    };
    let started = client.start_request("server/discover", Map::new());
    assert!(started.is_ok(), "start discover failed: {started:?}");
    let Ok(id) = started else {
        return;
    };
    assert_eq!(client.pending_request_count(), 1);
    assert!(client.cancel_request(id));
    assert!(!client.cancel_request(id));
    assert_eq!(client.pending_request_count(), 0);

    let deadline = Instant::now() + Duration::from_secs(2);
    let mut completions: Vec<RequestCompletion> = Vec::new();
    while Instant::now() < deadline {
        let polled = client.poll_completions();
        assert!(polled.is_ok(), "poll failed: {polled:?}");
        let Ok(mut routed) = polled else {
            return;
        };
        completions.append(&mut routed);
        thread::sleep(Duration::from_millis(10));
    }
    assert!(
        completions.is_empty(),
        "late response surfaced: {completions:?}"
    );
    assert_eq!(client.pending_request_count(), 0);
    drop(client);
}

#[test]
fn request_timeout_is_independent_per_request() {
    let Some(mock) = MockWorker::new("delayed_response") else {
        return;
    };
    let client = EngineClient::connect_with_observers(&mock.config(), None, None, None, None);
    assert!(client.is_ok(), "connect mock client failed");
    let Ok(mut client) = client else {
        return;
    };
    let started = Instant::now();
    let request = client.start_request_with_timeout(
        "server/discover",
        Map::new(),
        Duration::from_millis(150),
    );
    assert!(request.is_ok(), "start discover failed: {request:?}");
    let Ok(id) = request else {
        return;
    };
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut completions: Vec<RequestCompletion> = Vec::new();
    while Instant::now() < deadline && !completions.iter().any(|item| item.id == id) {
        let polled = client.poll_completions();
        assert!(polled.is_ok(), "poll failed: {polled:?}");
        let Ok(mut routed) = polled else {
            return;
        };
        completions.append(&mut routed);
        if !completions.iter().any(|item| item.id == id) {
            thread::sleep(Duration::from_millis(10));
        }
    }
    assert!(
        completions.iter().any(|item| item.id == id),
        "request did not time out"
    );
    let Some(completion) = completions.into_iter().find(|item| item.id == id) else {
        return;
    };
    assert!(matches!(
        completion.result,
        Err(EngineError::Timeout { ref method, waited })
            if method == "server/discover" && waited == Duration::from_millis(150)
    ));
    assert!(started.elapsed() < Duration::from_secs(1));
    assert_eq!(client.pending_request_count(), 0);
    drop(client);
}

#[test]
fn reload_command_is_serviced_while_discover_is_pending() {
    let Some(mock) = MockWorker::new("slow_check") else {
        return;
    };
    let Some((handle, mut receiver)) = spawn_actor(&mock, Duration::from_millis(100)) else {
        return;
    };
    let first = collect_until(&mut receiver, Duration::from_secs(3), |events| {
        snapshot_tools(events).len() == 1
    });
    assert_eq!(snapshot_tools(&first), vec![1], "events: {first:?}");
    thread::sleep(Duration::from_millis(350));

    let reload_started = Instant::now();
    assert!(handle.reload());
    let reload_events = collect_until(&mut receiver, Duration::from_secs(1), |events| {
        events
            .iter()
            .any(|event| matches!(event, EngineEvent::Reloading))
    });
    assert!(
        reload_events
            .iter()
            .any(|event| matches!(event, EngineEvent::Reloading)),
        "reload was not serviced: {reload_events:?}"
    );
    assert!(
        reload_started.elapsed() < Duration::from_millis(800),
        "reload waited for the pending discovery: {:?}",
        reload_started.elapsed()
    );

    let recovered = collect_until(&mut receiver, Duration::from_secs(6), |events| {
        !snapshot_tools(events).is_empty()
    });
    assert_eq!(snapshot_tools(&recovered), vec![1], "events: {recovered:?}");
    drop(handle);
}

#[test]
fn injected_protocol_versions_retry_intersection_and_succeed() {
    let Some(mock) = MockWorker::new("version_negotiation") else {
        return;
    };
    let client = EngineClient::connect_with_observers(&mock.config(), None, None, None, None);
    assert!(client.is_ok(), "connect mock client failed");
    let Ok(mut client) = client else {
        return;
    };
    let configured = client
        .set_supported_protocol_versions(vec!["2027-01-01".to_owned(), "2026-07-28".to_owned()]);
    assert!(
        configured.is_ok(),
        "set supported protocol versions failed: {configured:?}"
    );

    let assessment = client.discover_assessment();
    assert!(
        assessment.is_ok(),
        "injected-version discovery failed: {assessment:?}"
    );
    let Ok(assessment) = assessment else {
        return;
    };
    assert!(assessment.report.is_compatible(), "{assessment:?}");
    assert_eq!(
        assessment.report.selected_protocol_version.as_deref(),
        Some("2026-07-28")
    );
    assert_eq!(assessment.attempted_protocol, "2026-07-28");
    assert_eq!(mock.launch_count(), 1);
    assert_eq!(client.pending_request_count(), 0);

    let empty = client.set_supported_protocol_versions(Vec::new());
    assert!(empty.is_err(), "empty supported-version list was accepted");
    drop(client);
}

fn read_results(events: &[EngineEvent]) -> Vec<&maint_desk::backend::ReadCompletion> {
    events
        .iter()
        .filter_map(|event| match event {
            EngineEvent::ReadCompleted(completion) => Some(completion),
            _ => None,
        })
        .collect()
}

#[test]
fn read_only_requests_are_serialized_and_routed_by_request_id() {
    let Some(mock) = MockWorker::new("read_ok") else {
        return;
    };
    let Some((handle, mut receiver)) = spawn_actor(&mock, Duration::from_secs(30)) else {
        return;
    };
    let initial = collect_until(&mut receiver, Duration::from_secs(5), |events| {
        !snapshot_tools(events).is_empty()
    });
    assert_eq!(snapshot_tools(&initial), vec![1], "events: {initial:?}");
    assert!(handle.request_read(41, ReadOperation::QuickAudit));
    assert!(handle.request_read(42, ReadOperation::Telemetry(TelemetryKind::Digest)));
    let events = collect_until(&mut receiver, Duration::from_secs(5), |events| {
        read_results(events).len() == 2
    });
    let results = read_results(&events);
    assert_eq!(results.len(), 2, "events: {events:?}");
    let first = results
        .iter()
        .find(|completion| completion.request_id == 41);
    assert!(first.is_some(), "missing QuickAudit completion");
    if let Some(first) = first {
        let payload = first.result.as_ref();
        assert!(payload.is_ok(), "QuickAudit result: {payload:?}");
        if let Ok(payload) = payload {
            assert_eq!(
                payload.get("verdict").and_then(|v| v.as_str()),
                Some("HEALTHY")
            );
        }
    }
    let second = results
        .iter()
        .find(|completion| completion.request_id == 42);
    assert!(second.is_some(), "missing telemetry completion");
    if let Some(second) = second {
        let payload = second.result.as_ref();
        assert!(payload.is_ok(), "telemetry result: {payload:?}");
        if let Ok(payload) = payload {
            assert_eq!(
                payload.get("schemaVersion").and_then(|v| v.as_str()),
                Some("5.0")
            );
        }
    }
    assert_eq!(mock.launch_count(), 1, "read calls must reuse the worker");
    assert_eq!(handle.metrics().refresh_count, 0);
    drop(handle);
}

#[test]
fn read_only_tool_error_is_returned_to_page_without_reconnect() {
    let Some(mock) = MockWorker::new("read_error") else {
        return;
    };
    let Some((handle, mut receiver)) = spawn_actor(&mock, Duration::from_secs(30)) else {
        return;
    };
    let initial = collect_until(&mut receiver, Duration::from_secs(5), |events| {
        !snapshot_tools(events).is_empty()
    });
    assert_eq!(snapshot_tools(&initial), vec![1], "events: {initial:?}");
    assert!(handle.request_read(71, ReadOperation::Telemetry(TelemetryKind::Logs)));
    let events = collect_until(&mut receiver, Duration::from_secs(5), |events| {
        !read_results(events).is_empty()
    });
    let results = read_results(&events);
    assert_eq!(results.len(), 1, "events: {events:?}");
    if let Some(completion) = results.first() {
        let error = completion.result.as_ref();
        assert!(
            error.is_err(),
            "tool-level error was treated as success: {error:?}"
        );
        if let Err(error) = error {
            assert!(error.contains("E_IO"), "error: {error}");
            assert!(error.contains("uninitialized"), "error: {error}");
        }
    }
    assert_eq!(
        mock.launch_count(),
        1,
        "tool-level error must not reconnect"
    );
    drop(handle);
}
