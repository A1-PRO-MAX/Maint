//! Read-only MCP calls exposed to the M1 onboarding, dashboard, and report pages.

use super::engine_client::EngineError;
use serde::Deserialize;
use serde_json::{Map, Value};

/// Telemetry report categories supported by the v5.0.0 `maint_telemetry` tool.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TelemetryKind {
    Digest,
    Logs,
    StorageReclaim,
    MemoryFileCache,
    Sessions,
}

impl TelemetryKind {
    pub const ALL: [Self; 5] = [
        Self::Digest,
        Self::Logs,
        Self::StorageReclaim,
        Self::MemoryFileCache,
        Self::Sessions,
    ];

    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Digest => "digest",
            Self::Logs => "logs",
            Self::StorageReclaim => "storage_reclaim",
            Self::MemoryFileCache => "memory_file_cache",
            Self::Sessions => "sessions",
        }
    }
}

/// The only MCP tool calls M1 is allowed to issue. Variants build their arguments.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadOperation {
    QuickAudit,
    Telemetry(TelemetryKind),
}

impl ReadOperation {
    #[must_use]
    pub fn tool_name(self) -> &'static str {
        match self {
            Self::QuickAudit => "maint_observe",
            Self::Telemetry(_) => "maint_telemetry",
        }
    }

    #[must_use]
    pub fn arguments(self) -> Map<String, Value> {
        let mut arguments = Map::new();
        match self {
            Self::QuickAudit => {
                arguments.insert("action".to_owned(), Value::String("audit".to_owned()));
                arguments.insert("scope".to_owned(), Value::String("Quick".to_owned()));
            }
            Self::Telemetry(kind) => {
                arguments.insert("kind".to_owned(), Value::String(kind.as_str().to_owned()));
                arguments.insert("compact".to_owned(), Value::Bool(true));
                arguments.insert("limit".to_owned(), Value::from(20u64));
                if matches!(kind, TelemetryKind::Digest | TelemetryKind::Logs) {
                    arguments.insert("section".to_owned(), Value::String("all".to_owned()));
                }
            }
        }
        arguments
    }

    /// Build the `tools/call` JSON-RPC params for this operation.
    #[must_use]
    pub fn tool_call_params(self) -> Map<String, Value> {
        let mut params = Map::new();
        params.insert(
            "name".to_owned(),
            Value::String(self.tool_name().to_owned()),
        );
        params.insert("arguments".to_owned(), Value::Object(self.arguments()));
        params
    }
}

/// Result of one read-only tool call, routed back to the UI by request id.
#[derive(Debug, Clone)]
pub struct ReadCompletion {
    pub request_id: u64,
    pub result: Result<Value, String>,
}

/// Extract `structuredContent` from a complete v5 tool result.
///
/// `isError: true` is a normal tool-level failure (for example an uninitialized
/// home); it is returned to the page and must not trigger a worker reconnect.
pub fn decode_tool_result(result: Result<Value, EngineError>) -> Result<Value, String> {
    let value = result.map_err(|error| error.to_string())?;
    let result_type = value
        .get("resultType")
        .and_then(Value::as_str)
        .unwrap_or("complete");
    if result_type != "complete" {
        return Err(format!(
            "M1 read-only call requires resultType=complete, got {result_type}"
        ));
    }
    let structured = value.get("structuredContent").cloned();
    let is_error = value
        .get("isError")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if is_error {
        return Err(structured
            .as_ref()
            .map_or_else(|| "tool returned isError=true".to_owned(), tool_error_text));
    }
    structured.ok_or_else(|| "tool result has no structuredContent".to_owned())
}

fn tool_error_text(structured: &Value) -> String {
    let code = structured.get("errorCode").and_then(Value::as_str);
    let message = structured.get("message").and_then(Value::as_str);
    match (code, message) {
        (Some(code), Some(message)) => format!("{code}: {message}"),
        (None, Some(message)) => message.to_owned(),
        _ => structured.to_string(),
    }
}

/// Typed dashboard projection of the v5.0.0 Quick audit `structuredContent`.
#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct AuditSummary {
    pub ok: bool,
    pub verdict: String,
    pub scope: String,
    pub duration_sec: f64,
    pub timestamp: String,
    pub version: String,
    pub constraints_passed: String,
    pub commit_pct: f64,
    pub system_free_gib: f64,
    pub mem_used_gib: f64,
    pub dev_free_gib: f64,
    pub gpu_temp_celsius: Option<f64>,
    pub max_disk_latency_ms: f64,
    pub zones_scanned: Vec<String>,
    pub zones_cached: Vec<String>,
    pub anomalies: Vec<Value>,
    pub next_actions: Vec<Value>,
    pub exit_code: i32,
}

impl AuditSummary {
    pub fn from_payload(payload: &Value) -> Result<Self, String> {
        let summary: Self = serde_json::from_str(&payload.to_string())
            .map_err(|error| format!("unexpected Quick audit payload: {error}"))?;
        if !summary.ok {
            let message = payload
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("Quick audit returned ok=false");
            return Err(message.to_owned());
        }
        Ok(summary)
    }
}
