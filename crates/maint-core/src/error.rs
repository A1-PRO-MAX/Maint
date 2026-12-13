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
            Self::VerdictFailed { .. } => 10,
            Self::RequiresAdmin { .. }
            | Self::ProtectedPath { .. }
            | Self::MethodNotExposed { .. }
            | Self::ApprovalRequired { .. } => 20,
            Self::InvalidConfig(_) => 30,
            Self::Cancelled { .. } => 130,
            _ => 1,
        }
    }

    /// Stable machine error identifier.
    #[must_use]
    pub fn error_code(&self) -> &'static str {
        match self {
            Self::IoPath { .. } | Self::Io(_) => "E_IO",
            Self::Json(_) => "E_JSON",
            #[cfg(feature = "regex-rules")]
            Self::Regex(_) => "E_REGEX",
            Self::Win32 { .. } => "E_WIN32",
            Self::RequiresAdmin { .. } => "E_REQUIRES_ADMIN",
            Self::ProtectedPath { .. } => "E_PROTECTED_PATH",
            Self::InvalidConfig(_) => "E_INVALID_CONFIG",
            Self::ExternalCommand { .. } => "E_EXTERNAL_CMD",
            Self::Database(_) => "E_DATABASE",
            Self::LockTimeout { .. } => "E_LOCK_TIMEOUT",
            Self::Cancelled { .. } => "E_CANCELLED",
            Self::MethodNotExposed { .. } => "E_NOT_EXPOSED",
            Self::ApprovalRequired { .. } => "E_APPROVAL_REQUIRED",
            Self::VerdictFailed { .. } => "E_VERDICT_FAILED",
        }
    }

    /// Convert error into structured [`MaintErrorEnvelope`] for automated agents.
    #[must_use]
    pub fn to_envelope(&self) -> MaintErrorEnvelope {
        let hint = match self {
            Self::RequiresAdmin { .. } => {
                "Re-run elevated via `maint uac-batch` or Task Scheduler Highest IL"
            }
            Self::ProtectedPath { .. } => {
                "Target falls inside `policy.protected_prefixes` and was refused"
            }
            Self::InvalidConfig(_) => {
                "Check config/plan format using `maint schema` or `maint capabilities`"
            }
            Self::LockTimeout { .. } => {
                "Another maintenance worker holds the named mutex; retry cleanly"
            }
            Self::Cancelled { .. } => {
                "Operation was cancelled cooperatively; re-run or resume when ready"
            }
            Self::MethodNotExposed { .. } => {
                "Inspect active profile/policy via `maint capabilities` or `maint://protocol/catalog`"
            }
            Self::ApprovalRequired { .. } => {
                "Preview first with dry-run, then re-run with `--approve` (or `dryRun=false, approve=true`)"
            }
            Self::VerdictFailed { .. } => {
                "Inspect constraint rows in the structured audit/verification report"
            }
            _ => "Inspect runtime logs via `maint report logs --hours 24`",
        };
        let tc = crate::logging::current_trace_context();
        MaintErrorEnvelope {
            ok: false,
            exit_code: self.exit_code(),
            error_code: self.error_code().to_owned(),
            message: self.to_string(),
            retryable: matches!(self, Self::LockTimeout { .. } | Self::Cancelled { .. }),
            hint: hint.to_owned(),
            trace_id: tc.trace_id,
            op_id: tc.parent_op_id,
        }
    }
}
