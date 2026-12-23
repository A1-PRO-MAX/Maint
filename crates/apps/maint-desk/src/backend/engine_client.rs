//! Synchronous JSON-RPC 2.0 client for the resident stdio MCP worker.

use super::compatibility::{
    CompatibilityIssue, CompatibilityReport, client_protocol_versions,
    report_for_discovery_rpc_error_with_versions,
};
use super::logging::DeskLogger;
use super::mcp_worker::{McpWorker, WorkerConfig, WorkerError};
use super::notifications::EngineNotification;
use super::types::{
    Discovery, MCP_PROTOCOL_VERSION, ToolContract, ToolSummary, parse_tool_contract_page,
    request_frame_with_version,
};
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use std::fmt;
use std::io::{BufRead, BufReader};
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, TryRecvError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

/// Default read timeout for discovery and catalog requests.
pub const READ_TIMEOUT: Duration = Duration::from_secs(10);
pub(crate) const MAX_TOOL_PAGES: usize = 64;

/// Errors surfaced by [`EngineClient`] and [`EngineSession`].
#[derive(Debug)]
pub enum EngineError {
    Worker(WorkerError),
    Protocol(String),
    Timeout {
        method: String,
        waited: Duration,
    },
    WorkerClosed {
        method: String,
    },
    Cancelled {
        method: String,
    },
    Rpc(Box<RpcError>),
    Incompatible {
        discovery: Option<Box<Discovery>>,
        report: Box<CompatibilityReport>,
    },
}

/// Structured JSON-RPC error details, including the v5 error-data extensions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RpcError {
    pub method: String,
    pub code: i64,
    pub message: String,
    pub error_code: Option<String>,
    pub hint: Option<String>,
    pub supported_versions: Vec<String>,
}

/// Discovery result plus the classified compatibility report for that result.
#[derive(Debug, Clone, PartialEq)]
pub struct DiscoveryAssessment {
    pub discovery: Option<Discovery>,
    pub report: CompatibilityReport,
    pub attempted_protocol: String,
}

/// Callback invoked by the reader thread for every server notification.
pub type NotificationHandler = Arc<dyn Fn(EngineNotification) + Send + Sync>;
/// Callback invoked once when the stdout reader of a worker ends or errors.
pub type WorkerExitHandler = Arc<dyn Fn() + Send + Sync>;
/// Callback invoked by the reader thread after a response line is queued.
pub type RequestWakeHandler = Arc<dyn Fn() + Send + Sync>;

/// A routed JSON-RPC completion, or a locally generated timeout/worker-closed result.
#[derive(Debug)]
pub struct RequestCompletion {
    pub id: u64,
    pub method: String,
    pub result: Result<Value, EngineError>,
}

struct PendingRequest {
    method: String,
    started: Instant,
    deadline: Instant,
    timeout: Duration,
}

impl fmt::Display for EngineError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Worker(error) => error.fmt(formatter),
            Self::Protocol(message) => write!(formatter, "Maint engine protocol error: {message}"),
            Self::Timeout { method, waited } => write!(
                formatter,
                "timed out after {:.1}s waiting for the Maint engine response to `{method}`",
                waited.as_secs_f64()
            ),
            Self::WorkerClosed { method } => write!(
                formatter,
                "the Maint engine closed stdout while waiting for `{method}`"
            ),
            Self::Cancelled { method } => {
                write!(
                    formatter,
                    "the Maint engine request `{method}` was cancelled"
                )
            }
            Self::Rpc(error) => {
                write!(
                    formatter,
                    "Maint engine rejected `{}`: {} (JSON-RPC {}",
                    error.method, error.message, error.code
                )?;
                if let Some(error_code) = &error.error_code {
                    write!(formatter, ", {error_code}")?;
                }
                write!(formatter, ")")?;
                if !error.supported_versions.is_empty() {
                    write!(
                        formatter,
                        "; supported protocol versions: {}",
                        error.supported_versions.join(", ")
                    )?;
                }
                if let Some(hint) = &error.hint {
                    write!(formatter, "; hint: {hint}")?;
                }
                Ok(())
            }
            Self::Incompatible { report, .. } => {
                write!(formatter, "Maint engine is incompatible: {report}")
            }
        }
    }
}

impl std::error::Error for EngineError {}

impl From<WorkerError> for EngineError {
    fn from(error: WorkerError) -> Self {
        Self::Worker(error)
    }
}

/// A live connection to one resident Maint stdio MCP worker.
///
/// `EngineClient` is synchronous; requests are issued on the caller's thread and responses are
/// correlated by monotonically increasing JSON-RPC id with a timeout. Every request carries its
/// own `params._meta`; there is no initialize handshake and no session state.
pub struct EngineClient {
    worker: McpWorker,
    lines: Receiver<String>,
    reader: Option<JoinHandle<()>>,
    next_id: u64,
    pending: BTreeMap<u64, PendingRequest>,
    ready: BTreeMap<u64, RequestCompletion>,
    timeout: Duration,
    protocol_version: String,
    supported_protocol_versions: Vec<String>,
    logger: Option<DeskLogger>,
}

impl fmt::Debug for EngineClient {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("EngineClient")
            .field("next_id", &self.next_id)
            .field("pending", &self.pending.keys().collect::<Vec<_>>())
            .field("timeout", &self.timeout)
            .field("protocol_version", &self.protocol_version)
            .field("logging", &self.logger.is_some())
            .finish_non_exhaustive()
    }
}

impl EngineClient {
    /// Spawn the resident worker and start its stdout reader thread.
    ///
    /// # Errors
    ///
    /// Returns a [`WorkerError`] wrapped in [`EngineError::Worker`] on spawn failure.
    pub fn connect(config: &WorkerConfig) -> Result<Self, EngineError> {
        Self::connect_with_logger(config, None)
    }

    /// Spawn the resident worker with an optional MaintDesk JSON-RPC summary logger.
    ///
    /// # Errors
    ///
    /// Returns a [`WorkerError`] wrapped in [`EngineError::Worker`] on spawn failure.
    pub fn connect_with_logger(
        config: &WorkerConfig,
        logger: Option<DeskLogger>,
    ) -> Result<Self, EngineError> {
        Self::connect_with_observer(config, logger, None)
    }

    /// Spawn the worker with optional logging and a server-notification handler.
    ///
    /// # Errors
    ///
    /// Returns a [`WorkerError`] wrapped in [`EngineError::Worker`] on spawn failure.
    pub fn connect_with_observer(
        config: &WorkerConfig,
        logger: Option<DeskLogger>,
        notification_handler: Option<NotificationHandler>,
    ) -> Result<Self, EngineError> {
        Self::connect_with_observers(config, logger, notification_handler, None, None)
    }

    /// Spawn the worker with optional notification and worker-exit observers.
    ///
    /// # Errors
    ///
    /// Returns a [`WorkerError`] wrapped in [`EngineError::Worker`] on spawn failure.
    pub fn connect_with_observers(
        config: &WorkerConfig,
        logger: Option<DeskLogger>,
        notification_handler: Option<NotificationHandler>,
        worker_exit_handler: Option<WorkerExitHandler>,
        request_wake_handler: Option<RequestWakeHandler>,
    ) -> Result<Self, EngineError> {
        let mut worker = McpWorker::spawn(config)?;
        let stdout = worker
            .take_stdout()
            .ok_or(EngineError::Worker(WorkerError::MissingPipe("stdout")))?;
        let (sender, lines) = mpsc::channel::<String>();
        let reader_handler = notification_handler;
        let reader_exit_handler = worker_exit_handler;
        let reader_wake_handler = request_wake_handler;
        let reader = thread::Builder::new()
            .name("maint-desk-mcp-reader".to_owned())
            .spawn(move || {
                for line in BufReader::new(stdout).lines() {
                    let Ok(line) = line else {
                        break;
                    };
                    if line.trim().is_empty() {
                        continue;
                    }
                    let is_notification = match serde_json::from_str::<Value>(&line) {
                        Ok(value) => {
                            if let Some(notification) = EngineNotification::from_value(&value) {
                                if let Some(handler) = &reader_handler {
                                    handler(notification);
                                }
                                true
                            } else {
                                false
                            }
                        }
                        Err(_) => false,
                    };
                    if is_notification {
                        continue;
                    }
                    if sender.send(line).is_err() {
                        break;
                    }
                    if let Some(handler) = &reader_wake_handler {
                        handler();
                    }
                }
                if let Some(handler) = &reader_exit_handler {
                    handler();
                }
            })
            .map_err(|error| {
                EngineError::Worker(WorkerError::ReaderSpawn {
                    message: error.to_string(),
                })
            })?;
        let client = Self {
            worker,
            lines,
            reader: Some(reader),
            next_id: 1,
            pending: BTreeMap::new(),
            ready: BTreeMap::new(),
            timeout: READ_TIMEOUT,
            protocol_version: MCP_PROTOCOL_VERSION.to_owned(),
            supported_protocol_versions: client_protocol_versions(),
            logger,
        };
        if let Some(logger) = &client.logger {
            logger.info("worker", "spawned");
        }
        Ok(client)
    }

    /// Replace the client-supported MCP protocol version list for this connection.
    ///
    /// Used by compatibility tests and future negotiated-allowlist configuration. The first
    /// version is used for the next discovery attempt; higher-priority versions should come first.
    ///
    /// # Errors
    ///
    /// Returns [`EngineError::Protocol`] for an empty/invalid version list or while requests are
    /// still pending.
    pub fn set_supported_protocol_versions(
        &mut self,
        versions: Vec<String>,
    ) -> Result<(), EngineError> {
        if versions.is_empty() || versions.iter().any(|version| version.trim().is_empty()) {
            return Err(EngineError::Protocol(
                "supported protocol version list must not be empty".to_owned(),
            ));
        }
        if !self.pending.is_empty() {
            return Err(EngineError::Protocol(
                "cannot change supported protocol versions while requests are pending".to_owned(),
            ));
        }
        self.protocol_version = versions[0].clone();
        self.supported_protocol_versions = versions;
        Ok(())
    }

    /// Send one JSON-RPC request (stateless `params._meta` is added automatically) and wait for
    /// the response carrying the matching id. Notifications received meanwhile are ignored.
    ///
    /// # Errors
    ///
    /// Returns [`EngineError::Timeout`], [`EngineError::WorkerClosed`], [`EngineError::Rpc`] or
    /// [`EngineError::Protocol`] when the exchange does not produce a valid matching result.
    pub fn send_request(
        &mut self,
        method: &str,
        params: Map<String, Value>,
    ) -> Result<Value, EngineError> {
        let id = self.start_request(method, params)?;
        self.wait_for_request(id)
    }

    /// Queue one request without waiting for its response; returns the JSON-RPC id.
    ///
    /// Use [`Self::poll_completions`] to route responses, observe per-request deadlines,
    /// and retrieve completions.
    ///
    /// # Errors
    ///
    /// Returns [`EngineError::Worker`] if the request cannot be written to the worker, or
    /// [`EngineError::Protocol`] when the request framing fails.
    pub fn start_request(
        &mut self,
        method: &str,
        params: Map<String, Value>,
    ) -> Result<u64, EngineError> {
        self.start_request_with_timeout(method, params, self.timeout)
    }

    /// Queue one request with an independent timeout and return its JSON-RPC id.
    ///
    /// # Errors
    ///
    /// Returns [`EngineError::Worker`] if the request cannot be written to the worker, or
    /// [`EngineError::Protocol`] when the request framing fails or ids are exhausted.
    pub fn start_request_with_timeout(
        &mut self,
        method: &str,
        params: Map<String, Value>,
        timeout: Duration,
    ) -> Result<u64, EngineError> {
        let id = self.next_id;
        let next_id = id.checked_add(1).ok_or_else(|| {
            EngineError::Protocol("JSON-RPC request id space exhausted".to_owned())
        })?;
        let frame = request_frame_with_version(id, method, params, &self.protocol_version);
        let line = serde_json::to_string(&frame).map_err(|error| {
            EngineError::Protocol(format!("failed to encode `{method}` request: {error}"))
        })?;

        let started = Instant::now();
        self.pending.insert(
            id,
            PendingRequest {
                method: method.to_owned(),
                started,
                deadline: started + timeout,
                timeout,
            },
        );
        if let Err(error) = self.worker.send_line(&line) {
            self.pending.remove(&id);
            return Err(EngineError::Worker(error));
        }
        self.next_id = next_id;
        Ok(id)
    }

    /// Route all currently available responses, expire per-request deadlines, and return
    /// completions that have not been consumed yet. Late or cancelled responses are ignored.
    ///
    /// # Errors
    ///
    /// Returns [`EngineError::Protocol`] when a worker response line is not valid JSON.
    pub fn poll_completions(&mut self) -> Result<Vec<RequestCompletion>, EngineError> {
        loop {
            match self.lines.try_recv() {
                Ok(line) => self.handle_incoming_line(&line)?,
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    self.fail_all_pending_worker_closed();
                    break;
                }
            }
        }
        self.expire_pending();
        let ready = std::mem::take(&mut self.ready);
        Ok(ready.into_values().collect())
    }

    /// Cancel a pending request locally; any late response for its id is ignored.
    #[must_use]
    pub fn cancel_request(&mut self, id: u64) -> bool {
        let pending = self.pending.remove(&id);
        let ready = self.ready.remove(&id);
        if let Some(pending) = &pending
            && let Some(logger) = &self.logger
        {
            logger.info(
                "rpc",
                &format!(
                    "method={} outcome=cancelled elapsedMs={}",
                    pending.method,
                    pending.started.elapsed().as_millis()
                ),
            );
        }
        pending.is_some() || ready.is_some()
    }

    /// Earliest deadline among pending requests, for wake-up scheduling by an async caller.
    #[must_use]
    pub fn next_deadline(&self) -> Option<Instant> {
        self.pending.values().map(|pending| pending.deadline).min()
    }

    /// Number of requests still waiting for a response or timeout.
    #[must_use]
    pub fn pending_request_count(&self) -> usize {
        self.pending.len()
    }

    fn wait_for_request(&mut self, id: u64) -> Result<Value, EngineError> {
        loop {
            if let Some(completion) = self.ready.remove(&id) {
                return completion.result;
            }
            let Some(pending) = self.pending.get(&id) else {
                return Err(EngineError::Protocol(format!(
                    "request id {id} is no longer pending"
                )));
            };
            let deadline = pending.deadline;
            let now = Instant::now();
            if now >= deadline {
                if let Some(pending) = self.pending.remove(&id) {
                    let method = pending.method.clone();
                    let waited = pending.timeout;
                    self.complete_request(
                        id,
                        pending,
                        Err(EngineError::Timeout { method, waited }),
                    );
                }
                continue;
            }
            match self
                .lines
                .recv_timeout(deadline.saturating_duration_since(now))
            {
                Ok(line) => {
                    if let Err(error) = self.handle_incoming_line(&line) {
                        self.pending.remove(&id);
                        return Err(error);
                    }
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => {
                    self.fail_all_pending_worker_closed();
                }
            }
        }
    }

    fn handle_incoming_line(&mut self, line: &str) -> Result<(), EngineError> {
        let value: Value = serde_json::from_str(line).map_err(|error| {
            EngineError::Protocol(format!("worker emitted invalid JSON on stdout: {error}"))
        })?;
        let Some(response_id) = value.get("id").and_then(Value::as_u64) else {
            return Ok(());
        };
        let Some(pending) = self.pending.remove(&response_id) else {
            return Ok(());
        };
        let method = pending.method.clone();
        let result = if let Some(error) = value.get("error") {
            Err(rpc_error(&method, error))
        } else if let Some(result) = value.get("result") {
            Ok(result.clone())
        } else {
            Err(EngineError::Protocol(format!(
                "JSON-RPC response for `{method}` has neither `result` nor `error`"
            )))
        };
        self.complete_request(response_id, pending, result);
        Ok(())
    }

    fn complete_request(
        &mut self,
        id: u64,
        pending: PendingRequest,
        result: Result<Value, EngineError>,
    ) {
        if let Some(logger) = &self.logger {
            let elapsed_ms = pending.started.elapsed().as_millis();
            match &result {
                Ok(_) => logger.info(
                    "rpc",
                    &format!(
                        "method={} outcome=ok elapsedMs={elapsed_ms}",
                        pending.method
                    ),
                ),
                Err(error) => logger.warn(
                    "rpc",
                    &format!(
                        "method={} outcome=error kind={} elapsedMs={elapsed_ms}",
                        pending.method,
                        error_summary(error)
                    ),
                ),
            }
        }
        self.ready.insert(
            id,
            RequestCompletion {
                id,
                method: pending.method,
                result,
            },
        );
    }

    fn expire_pending(&mut self) {
        let now = Instant::now();
        let expired: Vec<u64> = self
            .pending
            .iter()
            .filter(|(_, pending)| pending.deadline <= now)
            .map(|(id, _)| *id)
            .collect();
        for id in expired {
            if let Some(pending) = self.pending.remove(&id) {
                let method = pending.method.clone();
                let waited = pending.timeout;
                self.complete_request(id, pending, Err(EngineError::Timeout { method, waited }));
            }
        }
    }

    fn fail_all_pending_worker_closed(&mut self) {
        let pending = std::mem::take(&mut self.pending);
        for (id, pending) in pending {
            let method = pending.method.clone();
            self.complete_request(id, pending, Err(EngineError::WorkerClosed { method }));
        }
    }

    /// Send the stateless `server/discover` request and classify every server reply against the
    /// compiled compatibility baseline.
    ///
    /// Protocol errors (`-32022`, `-32601`, other RPC rejections) and malformed discovery results
    /// are returned as structured [`DiscoveryAssessment`] reports. Only transport failures are
    /// returned as `Err`. One `-32022` response is retried with the highest protocol version
    /// present in both the client allowlist and the server's `supportedVersions`.
    ///
    /// # Errors
    ///
    /// Returns transport errors (worker, timeout, closed pipe, invalid JSON frame).
    pub fn discover_assessment(&mut self) -> Result<DiscoveryAssessment, EngineError> {
        let first = self.discover_once()?;
        if first.report.is_compatible() {
            return Ok(first);
        }
        let protocol_unsupported = first
            .report
            .issues
            .iter()
            .any(|issue| matches!(issue, CompatibilityIssue::ProtocolUnsupported { .. }));
        if protocol_unsupported
            && let Some(next_version) = first.report.selected_protocol_version.clone()
            && next_version != self.protocol_version
        {
            self.protocol_version = next_version;
            return self.discover_once();
        }
        Ok(first)
    }

    fn discover_once(&mut self) -> Result<DiscoveryAssessment, EngineError> {
        let attempted = self.protocol_version.clone();
        let result = self.send_request("server/discover", Map::new());
        self.interpret_discovery_response(&attempted, result)
    }

    pub(crate) fn interpret_discovery_response(
        &mut self,
        attempted: &str,
        result: Result<Value, EngineError>,
    ) -> Result<DiscoveryAssessment, EngineError> {
        let result = match result {
            Ok(result) => result,
            Err(EngineError::Rpc(error)) => {
                let report = report_for_discovery_rpc_error_with_versions(
                    attempted,
                    error.code,
                    error.error_code.as_deref(),
                    &error.message,
                    &error.supported_versions,
                    &self.supported_protocol_versions,
                );
                return Ok(DiscoveryAssessment {
                    discovery: None,
                    report,
                    attempted_protocol: attempted.to_owned(),
                });
            }
            Err(error) => return Err(error),
        };
        let discovery = match Discovery::from_result(&result) {
            Ok(discovery) => discovery,
            Err(message) => {
                return Ok(DiscoveryAssessment {
                    discovery: None,
                    report: CompatibilityReport::contract_drift(vec![format!(
                        "invalid discovery result: {message}"
                    )]),
                    attempted_protocol: attempted.to_owned(),
                });
            }
        };
        let report = CompatibilityReport::assess_with_versions(
            &discovery,
            &self.supported_protocol_versions,
        );
        if let Some(selected) = &report.selected_protocol_version {
            self.protocol_version = selected.clone();
        }
        Ok(DiscoveryAssessment {
            discovery: Some(discovery),
            report,
            attempted_protocol: attempted.to_owned(),
        })
    }

    pub(crate) fn protocol_version(&self) -> &str {
        &self.protocol_version
    }

    /// Send the stateless `server/discover` request and return the discovery only when its
    /// compatibility report is clean.
    ///
    /// # Errors
    ///
    /// Returns any transport error, [`EngineError::Protocol`] for malformed discovery results, or
    /// [`EngineError::Incompatible`] carrying structured compatibility diagnostics.
    pub fn discover(&mut self) -> Result<Discovery, EngineError> {
        let assessment = self.discover_assessment()?;
        if assessment.report.is_compatible() {
            assessment.discovery.ok_or_else(|| {
                EngineError::Protocol(
                    "compatible discovery assessment had no discovery result".to_owned(),
                )
            })
        } else {
            Err(EngineError::Incompatible {
                discovery: assessment.discovery.map(Box::new),
                report: Box::new(assessment.report),
            })
        }
    }

    /// Fetch every `tools/list` page as complete tool contracts, following `nextCursor` until it
    /// is absent.
    ///
    /// # Errors
    ///
    /// Returns any transport error or [`EngineError::Protocol`] for malformed tool pages.
    pub fn list_tool_contracts(&mut self) -> Result<Vec<ToolContract>, EngineError> {
        let mut tools = Vec::new();
        let mut cursor: Option<String> = None;

        for _ in 0..MAX_TOOL_PAGES {
            let mut params = Map::new();
            if let Some(cursor) = &cursor {
                params.insert("cursor".to_owned(), Value::String(cursor.clone()));
            }
            let result = self.send_request("tools/list", params)?;
            let (mut page, next_cursor) =
                parse_tool_contract_page(&result).map_err(EngineError::Protocol)?;
            tools.append(&mut page);
            match next_cursor {
                Some(next) => cursor = Some(next),
                None => return Ok(tools),
            }
        }

        Err(EngineError::Protocol(format!(
            "tools/list pagination exceeded {MAX_TOOL_PAGES} pages"
        )))
    }

    /// Fetch every `tools/list` page as display summaries.
    ///
    /// # Errors
    ///
    /// Returns any transport error or [`EngineError::Protocol`] for malformed tool pages.
    pub fn list_tools(&mut self) -> Result<Vec<ToolSummary>, EngineError> {
        self.list_tool_contracts()
            .map(|contracts| contracts.iter().map(ToolContract::summary).collect())
    }
}

impl Drop for EngineClient {
    fn drop(&mut self) {
        self.worker.shutdown();
        if let Some(reader) = self.reader.take() {
            let _ = reader.join();
        }
        if let Some(logger) = &self.logger {
            logger.info("worker", "stopped");
        }
    }
}

/// A running Maint worker plus the validated discovery result and tool list shown in the shell.
#[derive(Debug)]
pub struct EngineSession {
    client: EngineClient,
    discovery: Discovery,
    tools: Vec<ToolSummary>,
    contracts: Vec<ToolContract>,
    compatibility: CompatibilityReport,
}

/// Cloneable presentation snapshot of a compatible live engine session.
#[derive(Debug, Clone, PartialEq)]
pub struct EngineSnapshot {
    pub discovery: Discovery,
    pub tools: Vec<ToolSummary>,
    pub contracts: Vec<ToolContract>,
    pub compatibility: CompatibilityReport,
}

impl EngineSession {
    /// Spawn, discover, and list tools using explicit worker settings.
    ///
    /// # Errors
    ///
    /// Returns any error from spawning the worker or completing discovery and `tools/list`.
    pub fn connect(config: &WorkerConfig) -> Result<Self, EngineError> {
        Self::connect_with_observer(config, None, None, None, None)
    }

    pub(crate) fn connect_with_observer(
        config: &WorkerConfig,
        logger: Option<DeskLogger>,
        notification_handler: Option<NotificationHandler>,
        worker_exit_handler: Option<WorkerExitHandler>,
        request_wake_handler: Option<RequestWakeHandler>,
    ) -> Result<Self, EngineError> {
        let mut client = EngineClient::connect_with_observers(
            config,
            logger,
            notification_handler,
            worker_exit_handler,
            request_wake_handler,
        )?;
        let assessment = client.discover_assessment()?;
        if !assessment.report.is_compatible() {
            return Err(EngineError::Incompatible {
                discovery: assessment.discovery.map(Box::new),
                report: Box::new(assessment.report),
            });
        }
        let Some(discovery) = assessment.discovery else {
            return Err(EngineError::Protocol(
                "compatible discovery assessment had no discovery result".to_owned(),
            ));
        };
        let contracts = client.list_tool_contracts()?;
        let tools = contracts.iter().map(ToolContract::summary).collect();
        Ok(Self {
            client,
            discovery,
            tools,
            contracts,
            compatibility: assessment.report,
        })
    }

    /// Spawn the engine discovered beside Maint Desk (or via `MAINT_EXE`) and load its catalog.
    ///
    /// # Errors
    ///
    /// Returns any error from locating, spawning or querying the Maint worker.
    pub fn connect_default() -> Result<Self, EngineError> {
        let config = WorkerConfig::discover()?;
        Self::connect(&config)
    }

    #[must_use]
    pub fn client(&self) -> &EngineClient {
        &self.client
    }

    /// Access the resident client for later requests on the same worker.
    #[must_use]
    pub fn client_mut(&mut self) -> &mut EngineClient {
        &mut self.client
    }

    #[must_use]
    pub fn discovery(&self) -> &Discovery {
        &self.discovery
    }

    #[must_use]
    pub fn tools(&self) -> &[ToolSummary] {
        &self.tools
    }

    #[must_use]
    pub fn contracts(&self) -> &[ToolContract] {
        &self.contracts
    }

    #[must_use]
    pub fn compatibility(&self) -> &CompatibilityReport {
        &self.compatibility
    }

    #[must_use]
    pub fn snapshot(&self) -> EngineSnapshot {
        EngineSnapshot {
            discovery: self.discovery.clone(),
            tools: self.tools.clone(),
            contracts: self.contracts.clone(),
            compatibility: self.compatibility.clone(),
        }
    }

    pub(crate) fn apply_refresh(
        &mut self,
        discovery: Discovery,
        contracts: Vec<ToolContract>,
        compatibility: CompatibilityReport,
    ) {
        self.tools = contracts.iter().map(ToolContract::summary).collect();
        self.contracts = contracts;
        self.discovery = discovery;
        self.compatibility = compatibility;
    }
}

fn rpc_error(method: &str, error: &Value) -> EngineError {
    let code = error
        .get("code")
        .and_then(Value::as_i64)
        .unwrap_or_default();
    let message = error
        .get("message")
        .and_then(Value::as_str)
        .unwrap_or("unknown JSON-RPC error")
        .to_owned();
    let data = error.get("data");
    let error_code = data
        .and_then(|value| value.get("errorCode"))
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);
    let hint = data
        .and_then(|value| value.get("hint"))
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);
    let supported_versions = data
        .and_then(|value| value.get("supportedVersions"))
        .and_then(Value::as_array)
        .map(|versions| {
            versions
                .iter()
                .filter_map(Value::as_str)
                .map(ToOwned::to_owned)
                .collect()
        })
        .unwrap_or_default();

    EngineError::Rpc(Box::new(RpcError {
        method: method.to_owned(),
        code,
        message,
        error_code,
        hint,
        supported_versions,
    }))
}

fn error_summary(error: &EngineError) -> String {
    match error {
        EngineError::Worker(_) => "worker".to_owned(),
        EngineError::Protocol(_) => "protocol".to_owned(),
        EngineError::Timeout { .. } => "timeout".to_owned(),
        EngineError::WorkerClosed { .. } => "worker_closed".to_owned(),
        EngineError::Cancelled { .. } => "cancelled".to_owned(),
        EngineError::Rpc(rpc) => format!(
            "rpc_code={} rpc_error_code={}",
            rpc.code,
            rpc.error_code.as_deref().unwrap_or("-")
        ),
        EngineError::Incompatible { .. } => "incompatible".to_owned(),
    }
}
