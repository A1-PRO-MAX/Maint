#[cfg(feature = "regex-rules")]
use crate::config::catalog::ERROR_CODE_REGEX;
use crate::config::catalog::{
    ERROR_CODE_APPROVAL_REQUIRED, ERROR_CODE_CANCELLED, ERROR_CODE_DATABASE,
    ERROR_CODE_EXTERNAL_CMD, ERROR_CODE_INVALID_CONFIG, ERROR_CODE_IO, ERROR_CODE_JSON,
    ERROR_CODE_LOCK_TIMEOUT, ERROR_CODE_NOT_EXPOSED, ERROR_CODE_PROTECTED_PATH,
    ERROR_CODE_REQUIRES_ADMIN, ERROR_CODE_VERDICT_FAILED, ERROR_CODE_WIN32, EXIT_CODE_ATTENTION,
    EXIT_CODE_CANCELLED, EXIT_CODE_CRITICAL_OR_AUTH, EXIT_CODE_INVALID_ARGS,
    EXIT_CODE_RUNTIME_ERROR, HINT_APPROVAL_REQUIRED, HINT_CANCELLED, HINT_GOVERNANCE_DENIED,
    HINT_INSPECT_RUNTIME_LOGS, HINT_INVALID_CONFIG, HINT_LOCK_TIMEOUT, HINT_NOT_EXPOSED,
    HINT_PROTECTED_PATH, HINT_REQUIRES_ADMIN, HINT_VERDICT_FAILED,
};
use std::path::PathBuf;
use thiserror::Error;

/// Canonical typed error hierarchy for `maint-*` crates.
#[derive(Debug, Error)]
pub enum MaintError {
    #[error("I/O error on {path}: {source}")]
    IoPath {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON parse/serialize error: {0}")]
    Json(#[from] serde_json::Error),

    #[cfg(feature = "regex-rules")]
    #[error("Regex compile error: {0}")]
    Regex(#[from] regex::Error),

    #[error("Win32 API call `{api}` failed (code={code}): {detail}")]
    Win32 {
        api: &'static str,
        code: u32,
        detail: String,
    },

    #[error("Administrator privileges required for `{op}`")]
    RequiresAdmin { op: &'static str },

    #[error("Protected path refused `{path}`")]
    ProtectedPath { path: String },

    #[error("Invalid configuration or argument: {0}")]
    InvalidConfig(String),

    #[error("External process `{cmd}` failed (exit={exit_code}): {stderr}")]
    ExternalCommand {
        cmd: String,
        exit_code: i32,
        stderr: String,
    },

    #[error("Storage/database error: {0}")]
    Database(String),

    #[error("Timed out acquiring mutex `{name}` after {timeout_ms}ms")]
    LockTimeout { name: String, timeout_ms: u32 },

    #[error("Operation `{op_id}` cancelled: {reason}")]
    Cancelled { op_id: String, reason: String },

    #[error("Operation `{method}` is not exposed under active profile/tier")]
    MethodNotExposed { method: String },

    #[error("Explicit approval (`--approve` / `dryRun=false, approve=true`) required for `{op}`")]
    ApprovalRequired { op: String },

    #[error("Governance kernel refused ({error_code}/{code_num}): {detail}")]
    GovernanceDenied {
        code_num: u16,
        error_code: &'static str,
        exit_code: i32,
        retryable: bool,
        detail: String,
    },

    #[error("Verification or audit verdict failed: {detail}")]
    VerdictFailed { detail: String },
}

#[cfg(feature = "sqlite")]
impl From<rusqlite::Error> for MaintError {
    fn from(e: rusqlite::Error) -> Self {
        Self::Database(e.to_string())
    }
}

pub type Result<T> = std::result::Result<T, MaintError>;

/// Machine-readable typed error envelope emitted by `--format json|jsonl` and MCP adapters.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct MaintErrorEnvelope {
    pub ok: bool,
    #[serde(rename = "exitCode")]
    pub exit_code: i32,
    #[serde(rename = "errorCode")]
    pub error_code: String,
    pub message: String,
    pub retryable: bool,
    pub hint: String,
    #[serde(rename = "traceId", default, skip_serializing_if = "Option::is_none")]
    pub trace_id: Option<String>,
    #[serde(rename = "opId", default, skip_serializing_if = "Option::is_none")]
    pub op_id: Option<String>,
}

impl MaintError {
    /// Semantic process exit code (`1` runtime, `10` verdict, `20` privilege/policy, `30` invalid config/plan, `130` cancelled).
    #[must_use]
    pub fn exit_code(&self) -> i32 {
        match self {
            Self::VerdictFailed { .. } => EXIT_CODE_ATTENTION,
            Self::RequiresAdmin { .. }
            | Self::ProtectedPath { .. }
            | Self::MethodNotExposed { .. }
            | Self::ApprovalRequired { .. } => EXIT_CODE_CRITICAL_OR_AUTH,
            Self::InvalidConfig(_) => EXIT_CODE_INVALID_ARGS,
            Self::GovernanceDenied { exit_code, .. } => *exit_code,
            Self::Cancelled { .. } => EXIT_CODE_CANCELLED,
            _ => EXIT_CODE_RUNTIME_ERROR,
        }
    }

    /// Stable machine error identifier.
    #[must_use]
    pub fn error_code(&self) -> &'static str {
        match self {
            Self::IoPath { .. } | Self::Io(_) => ERROR_CODE_IO,
            Self::Json(_) => ERROR_CODE_JSON,
            #[cfg(feature = "regex-rules")]
            Self::Regex(_) => ERROR_CODE_REGEX,
            Self::Win32 { .. } => ERROR_CODE_WIN32,
            Self::RequiresAdmin { .. } => ERROR_CODE_REQUIRES_ADMIN,
            Self::ProtectedPath { .. } => ERROR_CODE_PROTECTED_PATH,
            Self::InvalidConfig(_) => ERROR_CODE_INVALID_CONFIG,
            Self::ExternalCommand { .. } => ERROR_CODE_EXTERNAL_CMD,
            Self::Database(_) => ERROR_CODE_DATABASE,
            Self::LockTimeout { .. } => ERROR_CODE_LOCK_TIMEOUT,
            Self::Cancelled { .. } => ERROR_CODE_CANCELLED,
            Self::MethodNotExposed { .. } => ERROR_CODE_NOT_EXPOSED,
            Self::ApprovalRequired { .. } => ERROR_CODE_APPROVAL_REQUIRED,
            Self::GovernanceDenied { error_code, .. } => error_code,
            Self::VerdictFailed { .. } => ERROR_CODE_VERDICT_FAILED,
        }
    }

    /// Convert error into structured [`MaintErrorEnvelope`] for automated agents.
    #[must_use]
    pub fn to_envelope(&self) -> MaintErrorEnvelope {
        let hint = match self {
            Self::RequiresAdmin { .. } => HINT_REQUIRES_ADMIN,
            Self::ProtectedPath { .. } => HINT_PROTECTED_PATH,
            Self::InvalidConfig(_) => HINT_INVALID_CONFIG,
            Self::LockTimeout { .. } => HINT_LOCK_TIMEOUT,
            Self::Cancelled { .. } => HINT_CANCELLED,
            Self::MethodNotExposed { .. } => HINT_NOT_EXPOSED,
            Self::ApprovalRequired { .. } => HINT_APPROVAL_REQUIRED,
            Self::GovernanceDenied { .. } => HINT_GOVERNANCE_DENIED,
            Self::VerdictFailed { .. } => HINT_VERDICT_FAILED,
            _ => HINT_INSPECT_RUNTIME_LOGS,
        };
        let tc = crate::logging::current_trace_context();
        let retryable = match self {
            Self::LockTimeout { .. } | Self::Cancelled { .. } => true,
            Self::GovernanceDenied { retryable, .. } => *retryable,
            _ => false,
        };
        MaintErrorEnvelope {
            ok: false,
            exit_code: self.exit_code(),
            error_code: self.error_code().to_owned(),
            message: self.to_string(),
            retryable,
            hint: hint.to_owned(),
            trace_id: tc.trace_id,
            op_id: tc.parent_op_id,
        }
    }
}
