//! Synchronous JSON-RPC 2.0 client for the resident stdio MCP worker.

use super::compatibility::{
    CompatibilityIssue, CompatibilityReport, report_for_discovery_rpc_error,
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
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

/// Default read timeout for discovery and catalog requests.
pub const READ_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_TOOL_PAGES: usize = 64;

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
    pending: BTreeMap<u64, String>,
    timeout: Duration,
    protocol_version: String,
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
        Self::connect_with_observers(config, logger, notification_handler, None)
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
    ) -> Result<Self, EngineError> {
        let mut worker = McpWorker::spawn(config)?;
        let stdout = worker
            .take_stdout()
            .ok_or(EngineError::Worker(WorkerError::MissingPipe("stdout")))?;
        let (sender, lines) = mpsc::channel::<String>();
        let reader_handler = notification_handler;
        let reader_exit_handler = worker_exit_handler;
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
            timeout: READ_TIMEOUT,
            protocol_version: MCP_PROTOCOL_VERSION.to_owned(),
            logger,
        };
        if let Some(logger) = &client.logger {
            logger.info("worker", "spawned");
        }
        Ok(client)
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
        let started = Instant::now();
        let result = self.send_request_inner(method, params);
        if let Some(logger) = &self.logger {
            let elapsed_ms = started.elapsed().as_millis();
            match &result {
                Ok(_) => logger.info(
                    "rpc",
                    &format!("method={method} outcome=ok elapsedMs={elapsed_ms}"),
                ),
                Err(error) => logger.warn(
                    "rpc",
                    &format!(
                        "method={method} outcome=error kind={} elapsedMs={elapsed_ms}",
                        error_summary(error)
                    ),
                ),
            }
        }
        result
    }

    fn send_request_inner(
        &mut self,
        method: &str,
        params: Map<String, Value>,
    ) -> Result<Value, EngineError> {
        let id = self.next_id;
        let next_id = id.checked_add(1).ok_or_else(|| {
            EngineError::Protocol("JSON-RPC request id space exhausted".to_owned())
        })?;
        let frame = request_frame_with_version(id, method, params, &self.protocol_version);
        let line = serde_json::to_string(&frame).map_err(|error| {
            EngineError::Protocol(format!("failed to encode `{method}` request: {error}"))
        })?;

        self.pending.insert(id, method.to_owned());
        if let Err(error) = self.worker.send_line(&line) {
            self.pending.remove(&id);
            return Err(EngineError::Worker(error));
        }
        self.next_id = next_id;

        let deadline = Instant::now() + self.timeout;
        loop {
            let now = Instant::now();
            if now >= deadline {
                self.pending.remove(&id);
                return Err(EngineError::Timeout {
                    method: method.to_owned(),
                    waited: self.timeout,
                });
            }
            match self
                .lines
                .recv_timeout(deadline.saturating_duration_since(now))
            {
                Ok(line) => {
                    let value: Value = serde_json::from_str(&line).map_err(|error| {
                        EngineError::Protocol(format!(
                            "worker emitted invalid JSON on stdout: {error}"
                        ))
                    })?;
                    let Some(response_id) = value.get("id").and_then(Value::as_u64) else {
                        // A notification (no id); M0 has no notifications to route yet.
                        continue;
                    };
                    if response_id != id {
                        // A late response to an earlier timed-out request; never reuse ids.
                        continue;
                    }
                    self.pending.remove(&id);
                    if let Some(error) = value.get("error") {
                        return Err(rpc_error(method, error));
                    }
                    return value.get("result").cloned().ok_or_else(|| {
                        EngineError::Protocol(format!(
                            "JSON-RPC response for `{method}` has neither `result` nor `error`"
                        ))
                    });
                }
                Err(RecvTimeoutError::Timeout) => {
                    self.pending.remove(&id);
                    return Err(EngineError::Timeout {
                        method: method.to_owned(),
                        waited: self.timeout,
                    });
                }
                Err(RecvTimeoutError::Disconnected) => {
                    self.pending.remove(&id);
                    return Err(EngineError::WorkerClosed {
                        method: method.to_owned(),
                    });
                }
            }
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
        let result = match self.send_request("server/discover", Map::new()) {
            Ok(result) => result,
            Err(EngineError::Rpc(error)) => {
                let report = report_for_discovery_rpc_error(
                    &attempted,
                    error.code,
                    error.error_code.as_deref(),
                    &error.message,
                    &error.supported_versions,
                );
                return Ok(DiscoveryAssessment {
                    discovery: None,
                    report,
                    attempted_protocol: attempted,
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
                    attempted_protocol: attempted,
                });
            }
        };
        let report = CompatibilityReport::assess(&discovery);
        if let Some(selected) = &report.selected_protocol_version {
            self.protocol_version = selected.clone();
        }
        Ok(DiscoveryAssessment {
            discovery: Some(discovery),
            report,
            attempted_protocol: attempted,
        })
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
        Self::connect_with_observer(config, None, None, None)
    }

    pub(crate) fn connect_with_observer(
        config: &WorkerConfig,
        logger: Option<DeskLogger>,
        notification_handler: Option<NotificationHandler>,
        worker_exit_handler: Option<WorkerExitHandler>,
    ) -> Result<Self, EngineError> {
        let mut client = EngineClient::connect_with_observers(
            config,
            logger,
            notification_handler,
            worker_exit_handler,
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
        EngineError::Rpc(rpc) => format!(
            "rpc_code={} rpc_error_code={}",
            rpc.code,
            rpc.error_code.as_deref().unwrap_or("-")
        ),
        EngineError::Incompatible { .. } => "incompatible".to_owned(),
    }
}
