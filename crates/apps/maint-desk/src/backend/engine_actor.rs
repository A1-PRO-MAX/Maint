//! Long-lived engine actor that owns the resident worker and reloads or refreshes it on change.

use super::compatibility::CompatibilityReport;
use super::engine_client::{
    EngineError, EngineSession, EngineSnapshot, MAX_TOOL_PAGES, NotificationHandler,
    RequestCompletion, RequestWakeHandler, WorkerExitHandler,
};
use super::last_operation::{
    LastOperationCache, default_last_operation_path, load_last_operation,
    save_last_operation_if_changed,
};
use super::logging::DeskLogger;
use super::mcp_worker::WorkerConfig;
use super::metrics::{EngineMetrics, EngineMetricsSnapshot};
use super::notifications::EngineNotification;
use super::read_only::{ReadCompletion, ReadOperation, decode_tool_result};
use super::types::{Discovery, ToolContract, parse_tool_contract_page};
use iced::futures::channel::mpsc::UnboundedSender;
use serde_json::{Map, Value};
use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

/// Default interval for the low-frequency `serverInfo._meta.binaryStale` check.
pub const DEFAULT_CHECK_INTERVAL: Duration = Duration::from_secs(30);
/// Development/test override for the binary-stale check interval, in milliseconds.
pub const CHECK_INTERVAL_ENV: &str = "MAINT_DESK_CHECK_INTERVAL_MS";
const NOTIFICATION_DEBOUNCE: Duration = Duration::from_millis(250);
const CONNECT_RETRY_DELAYS: [Duration; 2] =
    [Duration::from_millis(500), Duration::from_millis(1000)];

/// Events emitted by the engine actor to the UI.
#[derive(Debug, Clone)]
pub enum EngineEvent {
    Reloading,
    Snapshot(Box<EngineSnapshot>),
    Incompatible {
        discovery: Option<Box<Discovery>>,
        report: Box<CompatibilityReport>,
    },
    ReadCompleted(ReadCompletion),
    Failed(String),
}

enum EngineCommand {
    Reload,
    Shutdown,
}

enum EngineInput {
    Command(EngineCommand),
    Notification {
        generation: u64,
        notification: EngineNotification,
    },
    WorkerClosed {
        generation: u64,
    },
    ResponseReady {
        generation: u64,
    },
    Read {
        request_id: u64,
        operation: ReadOperation,
    },
}

struct ActiveRead {
    request_id: u64,
    ui_request_id: u64,
    operation: ReadOperation,
}

struct QueuedRead {
    request_id: u64,
    operation: ReadOperation,
}

enum PendingOperation {
    Check {
        request_id: u64,
        attempted_protocol: String,
    },
    RefreshDiscovery {
        request_id: u64,
        attempted_protocol: String,
    },
    RefreshTools {
        request_id: u64,
        discovery: Box<Discovery>,
        report: CompatibilityReport,
        contracts: Vec<ToolContract>,
        pages: usize,
    },
}

impl PendingOperation {
    fn request_id(&self) -> u64 {
        match self {
            Self::Check { request_id, .. }
            | Self::RefreshDiscovery { request_id, .. }
            | Self::RefreshTools { request_id, .. } => *request_id,
        }
    }
}

/// Read the optional low-frequency check interval override, with a safe minimum.
#[must_use]
pub fn check_interval_from_env() -> Duration {
    std::env::var(CHECK_INTERVAL_ENV)
        .ok()
        .and_then(|value| value.trim().parse::<u64>().ok())
        .filter(|millis| *millis >= 50)
        .map(Duration::from_millis)
        .unwrap_or(DEFAULT_CHECK_INTERVAL)
}

/// Handle to the engine actor thread. Dropping it requests shutdown and joins the actor.
pub struct EngineHandle {
    commands: Sender<EngineInput>,
    join: Option<JoinHandle<()>>,
    metrics: Arc<EngineMetrics>,
}

impl EngineHandle {
    /// Spawn the actor using `WorkerConfig::discover()` on every connection attempt.
    ///
    /// # Errors
    ///
    /// Returns a message when the actor thread cannot be spawned.
    pub fn spawn_default(
        events: UnboundedSender<EngineEvent>,
        check_interval: Duration,
    ) -> Result<Self, String> {
        Self::spawn_actor(
            None,
            events,
            check_interval,
            Some(DeskLogger::default_logger()),
        )
    }

    /// Spawn the actor with a fixed worker configuration (used by tests and future settings).
    ///
    /// # Errors
    ///
    /// Returns a message when the actor thread cannot be spawned.
    pub fn spawn_with_config(
        config: WorkerConfig,
        events: UnboundedSender<EngineEvent>,
        check_interval: Duration,
    ) -> Result<Self, String> {
        Self::spawn_actor(Some(config), events, check_interval, None)
    }

    fn spawn_actor(
        fixed_config: Option<WorkerConfig>,
        events: UnboundedSender<EngineEvent>,
        check_interval: Duration,
        logger: Option<DeskLogger>,
    ) -> Result<Self, String> {
        let (commands, input_receiver) = mpsc::channel();
        let actor_sender = commands.clone();
        let metrics = Arc::new(EngineMetrics::new());
        let actor_metrics = Arc::clone(&metrics);
        let join = thread::Builder::new()
            .name("maint-desk-engine-actor".to_owned())
            .spawn(move || {
                let mut actor = EngineActor {
                    fixed_config,
                    events,
                    input_sender: actor_sender,
                    check_interval,
                    logger,
                    current: None,
                    pending: None,
                    last_saved_cache: None,
                    metrics: actor_metrics,
                    refresh_started: None,
                    read_active: None,
                    read_queue: VecDeque::new(),
                    generation: 0,
                    refresh_due: None,
                };
                actor.run(input_receiver);
            })
            .map_err(|error| format!("failed to start Maint engine actor: {error}"))?;
        Ok(Self {
            commands,
            join: Some(join),
            metrics,
        })
    }

    /// Ask the actor to restart the worker immediately.
    #[must_use]
    pub fn reload(&self) -> bool {
        self.commands
            .send(EngineInput::Command(EngineCommand::Reload))
            .is_ok()
    }

    /// Read the lightweight startup/refresh/reconnect metrics for this actor.
    #[must_use]
    pub fn metrics(&self) -> EngineMetricsSnapshot {
        self.metrics.snapshot()
    }

    /// Queue a typed read-only MCP call. Completion is emitted as [`EngineEvent::ReadCompleted`].
    #[must_use]
    pub fn request_read(&self, request_id: u64, operation: ReadOperation) -> bool {
        self.commands
            .send(EngineInput::Read {
                request_id,
                operation,
            })
            .is_ok()
    }
}

impl Drop for EngineHandle {
    fn drop(&mut self) {
        let _ = self
            .commands
            .send(EngineInput::Command(EngineCommand::Shutdown));
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

struct EngineActor {
    fixed_config: Option<WorkerConfig>,
    events: UnboundedSender<EngineEvent>,
    input_sender: Sender<EngineInput>,
    check_interval: Duration,
    logger: Option<DeskLogger>,
    current: Option<EngineSession>,
    pending: Option<PendingOperation>,
    last_saved_cache: Option<LastOperationCache>,
    metrics: Arc<EngineMetrics>,
    refresh_started: Option<Instant>,
    read_active: Option<ActiveRead>,
    read_queue: VecDeque<QueuedRead>,
    generation: u64,
    refresh_due: Option<Instant>,
}

impl EngineActor {
    fn run(&mut self, inputs: Receiver<EngineInput>) {
        self.info("actor", "engine actor started");
        self.last_saved_cache = load_last_operation(&default_last_operation_path());
        self.connect_and_publish();
        let mut next_check = Instant::now() + self.check_interval;
        loop {
            let now = Instant::now();
            let mut timeout = next_check.saturating_duration_since(now);
            if let Some(due) = self.refresh_due {
                timeout = timeout.min(due.saturating_duration_since(now));
            }
            if let Some(deadline) = self
                .current
                .as_ref()
                .and_then(|session| session.client().next_deadline())
            {
                timeout = timeout.min(deadline.saturating_duration_since(now));
            }
            match inputs.recv_timeout(timeout) {
                Ok(EngineInput::Command(EngineCommand::Reload)) => {
                    self.reload();
                    next_check = Instant::now() + self.check_interval;
                }
                Ok(EngineInput::Command(EngineCommand::Shutdown))
                | Err(RecvTimeoutError::Disconnected) => break,
                Ok(EngineInput::Notification {
                    generation,
                    notification,
                }) => {
                    if generation == self.generation {
                        self.handle_notification(notification);
                    } else {
                        self.info(
                            "notify",
                            &format!(
                                "ignored notification from stale worker generation {generation}"
                            ),
                        );
                    }
                }
                Ok(EngineInput::WorkerClosed { generation }) => {
                    if generation == self.generation {
                        if self.handle_worker_closed() {
                            next_check = Instant::now() + self.check_interval;
                        }
                    } else {
                        self.info(
                            "worker",
                            &format!("ignored worker exit from stale generation {generation}"),
                        );
                    }
                }
                Ok(EngineInput::ResponseReady { generation }) => {
                    if generation == self.generation {
                        if self.poll_ready_completions() {
                            next_check = Instant::now() + self.check_interval;
                        }
                    } else {
                        self.info(
                            "rpc",
                            &format!(
                                "ignored response wake from stale worker generation {generation}"
                            ),
                        );
                    }
                }
                Ok(EngineInput::Read {
                    request_id,
                    operation,
                }) => {
                    self.read_queue.push_back(QueuedRead {
                        request_id,
                        operation,
                    });
                    self.dispatch_reads();
                }
                Err(RecvTimeoutError::Timeout) => {
                    let handled = if self
                        .current
                        .as_ref()
                        .is_some_and(|session| session.client().pending_request_count() > 0)
                    {
                        self.poll_ready_completions()
                    } else {
                        false
                    };
                    if handled {
                        next_check = Instant::now() + self.check_interval;
                    }
                    if self.pending.is_none() {
                        let now = Instant::now();
                        if self.refresh_due.is_some_and(|due| due <= now) {
                            self.refresh_due = None;
                            if self.current.is_some() {
                                self.start_refresh();
                            }
                        } else if now >= next_check {
                            self.start_check();
                            next_check = Instant::now() + self.check_interval;
                        }
                    }
                }
            }
        }
        // Dropping `current` here closes worker stdin and waits for (or kills) the child.
        self.info("metrics", &self.metrics.summary());
    }

    fn emit(&self, event: EngineEvent) {
        let _ = self.events.unbounded_send(event);
    }

    fn info(&self, event: &str, message: &str) {
        if let Some(logger) = &self.logger {
            logger.info(event, message);
        }
    }

    fn warn(&self, event: &str, message: &str) {
        if let Some(logger) = &self.logger {
            logger.warn(event, message);
        }
    }

    fn error(&self, event: &str, message: &str) {
        if let Some(logger) = &self.logger {
            logger.error(event, message);
        }
    }

    fn config(&self) -> Result<WorkerConfig, String> {
        match &self.fixed_config {
            Some(config) => Ok(config.clone()),
            None => WorkerConfig::discover().map_err(|error| error.to_string()),
        }
    }

    fn notification_handler(&self, generation: u64) -> NotificationHandler {
        let input_sender = self.input_sender.clone();
        Arc::new(move |notification| {
            let _ = input_sender.send(EngineInput::Notification {
                generation,
                notification,
            });
        })
    }

    fn worker_exit_handler(&self, generation: u64) -> WorkerExitHandler {
        let input_sender = self.input_sender.clone();
        Arc::new(move || {
            let _ = input_sender.send(EngineInput::WorkerClosed { generation });
        })
    }

    fn request_wake_handler(&self, generation: u64) -> RequestWakeHandler {
        let input_sender = self.input_sender.clone();
        Arc::new(move || {
            let _ = input_sender.send(EngineInput::ResponseReady { generation });
        })
    }

    fn connect_and_publish(&mut self) {
        if self.metrics.startup_completed() {
            self.metrics.record_reconnect();
        }
        self.refresh_started = None;
        let mut retry_index = 0usize;
        loop {
            self.generation = self.generation.wrapping_add(1);
            let generation = self.generation;
            let result = match self.config() {
                Ok(config) => {
                    let handler = self.notification_handler(generation);
                    let exit_handler = self.worker_exit_handler(generation);
                    let wake_handler = self.request_wake_handler(generation);
                    EngineSession::connect_with_observer(
                        &config,
                        self.logger.clone(),
                        Some(handler),
                        Some(exit_handler),
                        Some(wake_handler),
                    )
                    .map_err(MatchConnectError::Engine)
                }
                Err(error) => Err(MatchConnectError::Config(error)),
            };
            match result {
                Ok(session) => {
                    self.publish_session(session);
                    return;
                }
                Err(MatchConnectError::Engine(EngineError::Incompatible { discovery, report })) => {
                    self.warn("engine", &format!("incompatible engine: {report}"));
                    self.emit(EngineEvent::Incompatible { discovery, report });
                    return;
                }
                Err(MatchConnectError::Engine(error)) => {
                    let error_text = error.to_string();
                    if let Some(delay) = CONNECT_RETRY_DELAYS.get(retry_index) {
                        self.warn(
                            "connect",
                            &format!(
                                "attempt {} failed: {error_text}; retrying in {}ms",
                                retry_index + 1,
                                delay.as_millis()
                            ),
                        );
                        std::thread::sleep(*delay);
                        retry_index += 1;
                        continue;
                    }
                    self.error(
                        "connect",
                        &format!("failed after {} attempts: {error_text}", retry_index + 1),
                    );
                    self.emit(EngineEvent::Failed(error_text));
                    return;
                }
                Err(MatchConnectError::Config(error)) => {
                    if let Some(delay) = CONNECT_RETRY_DELAYS.get(retry_index) {
                        self.warn(
                            "connect",
                            &format!(
                                "attempt {} failed: {error}; retrying in {}ms",
                                retry_index + 1,
                                delay.as_millis()
                            ),
                        );
                        std::thread::sleep(*delay);
                        retry_index += 1;
                        continue;
                    }
                    self.error(
                        "connect",
                        &format!("failed after {} attempts: {error}", retry_index + 1),
                    );
                    self.emit(EngineEvent::Failed(error));
                    return;
                }
            }
        }
    }

    fn save_snapshot_cache(&mut self, snapshot: &EngineSnapshot) {
        let cache = LastOperationCache::record_now(&snapshot.discovery, &snapshot.contracts);
        let path = default_last_operation_path();
        match save_last_operation_if_changed(&path, self.last_saved_cache.as_ref(), &cache) {
            Ok(true) => self.last_saved_cache = Some(cache),
            Ok(false) => self.info("cache", "snapshot unchanged; skipped full cache rewrite"),
            Err(error) => self.warn(
                "cache",
                &format!("failed to save last-operation cache: {error}"),
            ),
        }
    }

    fn publish_session(&mut self, session: EngineSession) {
        let snapshot = session.snapshot();
        self.metrics.record_startup();
        self.save_snapshot_cache(&snapshot);
        self.info(
            "engine",
            &format!(
                "connected Maint {} via MCP {} with {} tools",
                snapshot.discovery.server.version,
                snapshot.discovery.default_protocol_version,
                snapshot.contracts.len()
            ),
        );
        self.current = Some(session);
        self.pending = None;
        self.refresh_due = None;
        self.emit(EngineEvent::Snapshot(Box::new(snapshot)));
        self.dispatch_reads();
    }

    fn reload(&mut self) {
        self.refresh_started = None;
        self.cancel_pending_request();
        self.requeue_active_read();
        let previous = self.current.take();
        if previous.is_some() {
            self.info("reload", "binaryStale detected; restarting worker");
            self.emit(EngineEvent::Reloading);
        }
        self.refresh_due = None;
        drop(previous);
        self.connect_and_publish();
    }

    fn cancel_pending_request(&mut self) {
        let Some(pending) = self.pending.take() else {
            return;
        };
        if let Some(session) = self.current.as_mut() {
            let _ = session.client_mut().cancel_request(pending.request_id());
        }
    }

    fn handle_worker_closed(&mut self) -> bool {
        self.refresh_started = None;
        self.pending = None;
        self.requeue_active_read();
        let Some(previous) = self.current.take() else {
            return false;
        };
        self.refresh_due = None;
        self.warn("worker", "stdout closed; reconnecting immediately");
        self.emit(EngineEvent::Failed(
            "the Maint worker closed stdout; reconnecting".to_owned(),
        ));
        drop(previous);
        self.connect_and_publish();
        true
    }

    fn handle_notification(&mut self, notification: EngineNotification) {
        match notification {
            EngineNotification::ToolsListChanged => {
                if self.current.is_none() {
                    self.info(
                        "notify",
                        "tools/list_changed ignored: no active compatible session",
                    );
                } else if self.refresh_due.is_none() {
                    self.refresh_due = Some(Instant::now() + NOTIFICATION_DEBOUNCE);
                    self.info(
                        "notify",
                        &format!(
                            "tools/list_changed received; refreshing in {}ms",
                            NOTIFICATION_DEBOUNCE.as_millis()
                        ),
                    );
                } else {
                    self.info(
                        "notify",
                        "tools/list_changed coalesced with scheduled refresh",
                    );
                }
            }
            EngineNotification::Other(method) => {
                self.info("notify", &format!("ignored notification method={method}"));
            }
        }
    }

    fn poll_ready_completions(&mut self) -> bool {
        let result = match self.current.as_mut() {
            Some(session) => session.client_mut().poll_completions(),
            None => return false,
        };
        match result {
            Ok(completions) => {
                let mut handled = false;
                for completion in completions {
                    handled |= self.handle_completion(completion);
                }
                handled
            }
            Err(error) => {
                let error_text = error.to_string();
                self.reconnect_after_error(
                    "rpc",
                    &format!("engine response routing failed: {error}"),
                    error_text,
                );
                true
            }
        }
    }

    fn handle_completion(&mut self, completion: RequestCompletion) -> bool {
        if self
            .read_active
            .as_ref()
            .is_some_and(|read| read.request_id == completion.id)
        {
            let Some(read) = self.read_active.take() else {
                return false;
            };
            let result = decode_tool_result(completion.result);
            self.emit(EngineEvent::ReadCompleted(ReadCompletion {
                request_id: read.ui_request_id,
                result,
            }));
            self.dispatch_reads();
            return true;
        }
        let Some(pending) = self.pending.as_ref() else {
            return false;
        };
        if pending.request_id() != completion.id {
            return false;
        }
        let Some(pending) = self.pending.take() else {
            return false;
        };
        let result = completion.result;
        match pending {
            PendingOperation::Check {
                attempted_protocol, ..
            } => self.complete_check(attempted_protocol, result),
            PendingOperation::RefreshDiscovery {
                attempted_protocol, ..
            } => self.complete_refresh_discovery(attempted_protocol, result),
            PendingOperation::RefreshTools {
                discovery,
                report,
                contracts,
                pages,
                ..
            } => self.complete_refresh_tools(*discovery, report, contracts, pages, result),
        }
        true
    }

    fn requeue_active_read(&mut self) {
        if let Some(read) = self.read_active.take() {
            self.read_queue.push_front(QueuedRead {
                request_id: read.ui_request_id,
                operation: read.operation,
            });
        }
    }

    fn dispatch_reads(&mut self) {
        if self.read_active.is_some() {
            return;
        }
        while let Some(read) = self.read_queue.pop_front() {
            let Some(session) = self.current.as_mut() else {
                self.read_queue.push_front(read);
                return;
            };
            let params = read.operation.tool_call_params();
            match session.client_mut().start_request_with_timeout(
                "tools/call",
                params,
                Duration::from_secs(30),
            ) {
                Ok(request_id) => {
                    self.read_active = Some(ActiveRead {
                        request_id,
                        ui_request_id: read.request_id,
                        operation: read.operation,
                    });
                    return;
                }
                Err(error) => {
                    self.emit(EngineEvent::ReadCompleted(ReadCompletion {
                        request_id: read.request_id,
                        result: Err(error.to_string()),
                    }));
                }
            }
        }
    }

    fn reconnect_after_error(&mut self, event: &str, message: &str, error_text: String) {
        self.refresh_started = None;
        self.pending = None;
        self.requeue_active_read();
        self.current = None;
        self.refresh_due = None;
        self.warn(event, message);
        self.emit(EngineEvent::Failed(error_text));
        self.connect_and_publish();
    }

    fn complete_check(&mut self, attempted_protocol: String, result: Result<Value, EngineError>) {
        let assessment = match self.current.as_mut() {
            Some(session) => session
                .client_mut()
                .interpret_discovery_response(&attempted_protocol, result),
            None => return,
        };
        match assessment {
            Ok(assessment) => {
                if !assessment.report.is_compatible() {
                    self.current = None;
                    self.refresh_due = None;
                    self.emit(EngineEvent::Incompatible {
                        discovery: assessment.discovery.map(Box::new),
                        report: Box::new(assessment.report),
                    });
                } else if assessment
                    .discovery
                    .as_ref()
                    .is_some_and(|discovery| discovery.server_meta.binary_stale == Some(true))
                {
                    self.reload();
                }
            }
            Err(EngineError::Incompatible { discovery, report }) => {
                self.current = None;
                self.refresh_due = None;
                self.warn("engine", &format!("engine became incompatible: {report}"));
                self.emit(EngineEvent::Incompatible { discovery, report });
            }
            Err(error) => {
                let error_text = error.to_string();
                self.reconnect_after_error(
                    "check",
                    &format!("engine check failed: {error}"),
                    error_text,
                );
            }
        }
    }

    fn complete_refresh_discovery(
        &mut self,
        attempted_protocol: String,
        result: Result<Value, EngineError>,
    ) {
        let assessment = match self.current.as_mut() {
            Some(session) => session
                .client_mut()
                .interpret_discovery_response(&attempted_protocol, result),
            None => return,
        };
        let assessment = match assessment {
            Ok(assessment) => assessment,
            Err(EngineError::Incompatible { discovery, report }) => {
                self.current = None;
                self.refresh_due = None;
                self.warn("engine", &format!("engine became incompatible: {report}"));
                self.emit(EngineEvent::Incompatible { discovery, report });
                return;
            }
            Err(error) => {
                let error_text = error.to_string();
                self.reconnect_after_error(
                    "refresh",
                    &format!("discovery check failed during tools refresh: {error}"),
                    error_text,
                );
                return;
            }
        };
        if !assessment.report.is_compatible() {
            self.current = None;
            self.refresh_due = None;
            self.emit(EngineEvent::Incompatible {
                discovery: assessment.discovery.map(Box::new),
                report: Box::new(assessment.report),
            });
            return;
        }
        let Some(discovery) = assessment.discovery else {
            self.current = None;
            self.refresh_due = None;
            self.emit(EngineEvent::Failed(
                "compatible refresh produced no discovery result".to_owned(),
            ));
            return;
        };
        if discovery.server_meta.binary_stale == Some(true) {
            self.info(
                "refresh",
                "binaryStale detected during tools refresh; reloading worker",
            );
            self.reload();
            return;
        }
        self.start_tools_page(discovery, assessment.report, Vec::new(), None, 0);
    }

    fn start_tools_page(
        &mut self,
        discovery: Discovery,
        report: CompatibilityReport,
        contracts: Vec<ToolContract>,
        cursor: Option<String>,
        pages: usize,
    ) {
        let mut params = Map::new();
        if let Some(cursor) = cursor {
            params.insert("cursor".to_owned(), Value::String(cursor));
        }
        let result = match self.current.as_mut() {
            Some(session) => session.client_mut().start_request("tools/list", params),
            None => return,
        };
        match result {
            Ok(request_id) => {
                self.pending = Some(PendingOperation::RefreshTools {
                    request_id,
                    discovery: Box::new(discovery),
                    report,
                    contracts,
                    pages,
                });
            }
            Err(error) => {
                let error_text = error.to_string();
                self.reconnect_after_error(
                    "refresh",
                    &format!("tools/list refresh failed: {error}"),
                    error_text,
                );
            }
        }
    }

    fn complete_refresh_tools(
        &mut self,
        discovery: Discovery,
        report: CompatibilityReport,
        mut contracts: Vec<ToolContract>,
        pages: usize,
        result: Result<Value, EngineError>,
    ) {
        let value = match result {
            Ok(value) => value,
            Err(error) => {
                let error_text = error.to_string();
                self.reconnect_after_error(
                    "refresh",
                    &format!("tools/list refresh failed: {error}"),
                    error_text,
                );
                return;
            }
        };
        let (mut page, next_cursor) = match parse_tool_contract_page(&value) {
            Ok(page) => page,
            Err(message) => {
                let error = EngineError::Protocol(message);
                let error_text = error.to_string();
                self.reconnect_after_error(
                    "refresh",
                    &format!("tools/list refresh failed: {error}"),
                    error_text,
                );
                return;
            }
        };
        contracts.append(&mut page);
        let pages = pages + 1;
        if let Some(cursor) = next_cursor {
            if pages >= MAX_TOOL_PAGES {
                let error = EngineError::Protocol(format!(
                    "tools/list pagination exceeded {MAX_TOOL_PAGES} pages"
                ));
                let error_text = error.to_string();
                self.reconnect_after_error(
                    "refresh",
                    &format!("tools/list refresh failed: {error}"),
                    error_text,
                );
                return;
            }
            self.start_tools_page(discovery, report, contracts, Some(cursor), pages);
            return;
        }
        let snapshot = {
            let Some(session) = self.current.as_mut() else {
                return;
            };
            session.apply_refresh(discovery, contracts, report);
            session.snapshot()
        };
        if let Some(started) = self.refresh_started.take() {
            self.metrics.record_refresh(started.elapsed());
        }
        self.save_snapshot_cache(&snapshot);
        self.info(
            "refresh",
            &format!(
                "tools/list refresh completed with {} tools",
                snapshot.contracts.len()
            ),
        );
        self.emit(EngineEvent::Snapshot(Box::new(snapshot)));
    }

    fn start_refresh(&mut self) {
        if self.pending.is_some() {
            return;
        }
        self.refresh_started = Some(Instant::now());
        self.info("refresh", "starting tools/list refresh");
        let result = match self.current.as_mut() {
            Some(session) => {
                let attempted = session.client().protocol_version().to_owned();
                session
                    .client_mut()
                    .start_request("server/discover", Map::new())
                    .map(|request_id| (request_id, attempted))
            }
            None => return,
        };
        match result {
            Ok((request_id, attempted_protocol)) => {
                self.pending = Some(PendingOperation::RefreshDiscovery {
                    request_id,
                    attempted_protocol,
                });
            }
            Err(error) => {
                let error_text = error.to_string();
                self.reconnect_after_error(
                    "refresh",
                    &format!("discovery check failed during tools refresh: {error}"),
                    error_text,
                );
            }
        }
    }

    fn start_check(&mut self) {
        if self.pending.is_some() {
            return;
        }
        let result = match self.current.as_mut() {
            Some(session) => {
                let attempted = session.client().protocol_version().to_owned();
                session
                    .client_mut()
                    .start_request("server/discover", Map::new())
                    .map(|request_id| (request_id, attempted))
            }
            None => {
                self.connect_and_publish();
                return;
            }
        };
        match result {
            Ok((request_id, attempted_protocol)) => {
                self.pending = Some(PendingOperation::Check {
                    request_id,
                    attempted_protocol,
                });
            }
            Err(error) => {
                let error_text = error.to_string();
                self.reconnect_after_error(
                    "check",
                    &format!("engine check failed: {error}"),
                    error_text,
                );
            }
        }
    }
}

enum MatchConnectError {
    Engine(EngineError),
    Config(String),
}
