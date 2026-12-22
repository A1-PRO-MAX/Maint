//! Long-lived engine actor that owns the resident worker and reloads or refreshes it on change.

use super::compatibility::CompatibilityReport;
use super::engine_client::{
    EngineError, EngineSession, EngineSnapshot, NotificationHandler, WorkerExitHandler,
};
use super::last_operation::{LastOperationCache, default_last_operation_path, save_last_operation};
use super::logging::DeskLogger;
use super::mcp_worker::WorkerConfig;
use super::notifications::EngineNotification;
use super::types::Discovery;
use iced::futures::channel::mpsc::UnboundedSender;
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
#[derive(Debug)]
pub enum EngineEvent {
    Reloading,
    Snapshot(Box<EngineSnapshot>),
    Incompatible {
        discovery: Option<Box<Discovery>>,
        report: Box<CompatibilityReport>,
    },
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
                    generation: 0,
                    refresh_due: None,
                };
                actor.run(input_receiver);
            })
            .map_err(|error| format!("failed to start Maint engine actor: {error}"))?;
        Ok(Self {
            commands,
            join: Some(join),
        })
    }

    /// Ask the actor to restart the worker immediately.
    #[must_use]
    pub fn reload(&self) -> bool {
        self.commands
            .send(EngineInput::Command(EngineCommand::Reload))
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
    generation: u64,
    refresh_due: Option<Instant>,
}

impl EngineActor {
    fn run(&mut self, inputs: Receiver<EngineInput>) {
        self.info("actor", "engine actor started");
        self.connect_and_publish();
        let mut next_check = Instant::now() + self.check_interval;
        loop {
            let now = Instant::now();
            let mut timeout = next_check.saturating_duration_since(now);
            if let Some(due) = self.refresh_due {
                let refresh_timeout = due.saturating_duration_since(now);
                if refresh_timeout < timeout {
                    timeout = refresh_timeout;
                }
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
                Err(RecvTimeoutError::Timeout) => {
                    let now = Instant::now();
                    if self.refresh_due.is_some_and(|due| due <= now) {
                        self.refresh_due = None;
                        self.refresh_tools();
                    }
                    let now = Instant::now();
                    if now >= next_check {
                        self.check_for_update();
                        next_check = Instant::now() + self.check_interval;
                    }
                }
            }
        }
        // Dropping `current` here closes worker stdin and waits for (or kills) the child.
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

    fn connect_and_publish(&mut self) {
        let mut retry_index = 0usize;
        loop {
            self.generation = self.generation.wrapping_add(1);
            let generation = self.generation;
            let result = match self.config() {
                Ok(config) => {
                    let handler = self.notification_handler(generation);
                    let exit_handler = self.worker_exit_handler(generation);
                    EngineSession::connect_with_observer(
                        &config,
                        self.logger.clone(),
                        Some(handler),
                        Some(exit_handler),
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

    fn save_snapshot_cache(&self, snapshot: &EngineSnapshot) {
        let cache = LastOperationCache::record_now(&snapshot.discovery, &snapshot.contracts);
        if let Err(error) = save_last_operation(&default_last_operation_path(), &cache) {
            self.warn(
                "cache",
                &format!("failed to save last-operation cache: {error}"),
            );
        }
    }

    fn publish_session(&mut self, session: EngineSession) {
        let snapshot = session.snapshot();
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
        self.refresh_due = None;
        self.emit(EngineEvent::Snapshot(Box::new(snapshot)));
    }

    fn reload(&mut self) {
        let previous = self.current.take();
        if previous.is_some() {
            self.info("reload", "binaryStale detected; restarting worker");
            self.emit(EngineEvent::Reloading);
        }
        self.refresh_due = None;
        drop(previous);
        self.connect_and_publish();
    }

    fn handle_worker_closed(&mut self) -> bool {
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

    fn refresh_tools(&mut self) {
        if self.current.is_none() {
            return;
        }
        self.info("refresh", "starting tools/list refresh");
        let result = match self.current.as_mut() {
            Some(session) => session.client_mut().discover_assessment(),
            None => return,
        };
        let assessment = match result {
            Ok(assessment) => assessment,
            Err(EngineError::Incompatible { discovery, report }) => {
                self.current = None;
                self.warn("engine", &format!("engine became incompatible: {report}"));
                self.emit(EngineEvent::Incompatible { discovery, report });
                return;
            }
            Err(error) => {
                self.current = None;
                self.warn(
                    "refresh",
                    &format!("discovery check failed during tools refresh: {error}"),
                );
                self.emit(EngineEvent::Failed(error.to_string()));
                self.connect_and_publish();
                return;
            }
        };
        if !assessment.report.is_compatible() {
            self.current = None;
            self.emit(EngineEvent::Incompatible {
                discovery: assessment.discovery.map(Box::new),
                report: Box::new(assessment.report),
            });
            return;
        }
        let Some(discovery) = assessment.discovery else {
            self.current = None;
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
        let list_result = match self.current.as_mut() {
            Some(session) => session.client_mut().list_tool_contracts(),
            None => return,
        };
        let contracts = match list_result {
            Ok(contracts) => contracts,
            Err(EngineError::Incompatible { discovery, report }) => {
                self.current = None;
                self.emit(EngineEvent::Incompatible { discovery, report });
                return;
            }
            Err(error) => {
                self.current = None;
                self.warn("refresh", &format!("tools/list refresh failed: {error}"));
                self.emit(EngineEvent::Failed(error.to_string()));
                self.connect_and_publish();
                return;
            }
        };
        let snapshot = {
            let Some(session) = self.current.as_mut() else {
                return;
            };
            session.apply_refresh(discovery, contracts, assessment.report);
            session.snapshot()
        };
        self.save_snapshot_cache(&snapshot);
        self.info(
            "refresh",
            &format!(
                "tools/list refresh completed with {} tools",
                snapshot.contracts.len()
            ),
        );
        self.emit(EngineEvent::Snapshot(Box::new(snapshot)));
        self.refresh_due = None;
    }

    fn check_for_update(&mut self) {
        let Some(session) = self.current.as_mut() else {
            self.connect_and_publish();
            return;
        };
        let result = session.client_mut().discover_assessment();
        match result {
            Ok(assessment) => {
                if !assessment.report.is_compatible() {
                    self.current = None;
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
                self.warn("engine", &format!("engine became incompatible: {report}"));
                self.emit(EngineEvent::Incompatible { discovery, report });
            }
            Err(error) => {
                self.current = None;
                self.warn("check", &format!("engine check failed: {error}"));
                self.emit(EngineEvent::Failed(error.to_string()));
                // Read-only M0 worker: recover immediately once, then fall back to the interval.
                self.connect_and_publish();
            }
        }
    }
}

enum MatchConnectError {
    Engine(EngineError),
    Config(String),
}
