//! Canonical OS-agnostic CLI/NDJSON wire protocol contract (`maint.stream.v1`, semantic exit codes,
//! and machine-readable `MaintErrorEnvelope` schema SSOT).

use serde_json::{Value, json};

/// Canonical semantic exit code table shared by CLI frontends, schema introspection, and automation harnesses.
#[must_use]
pub fn canonical_exit_codes_json() -> Value {
    json!({
        "0": "Healthy / succeeded cleanly",
        "1": "Unhandled runtime or platform IO failure",
        "10": "Audit or verification constraint breach (`verdict != HEALTHY`)",
        "20": "Missing elevated privilege or protected path blocked (`E_REQUIRES_ADMIN` / `E_PROTECTED_PATH`)",
        "30": "Invalid CLI argument, expired/tampered plan, or config schema violation (`E_INVALID_CONFIG`)",
        "130": "Cooperative cancellation (`Ctrl+C` / `notifications/cancelled`)"
    })
}

/// Canonical JSON shape descriptor for [`maint_core::error::MaintErrorEnvelope`].
#[must_use]
pub fn canonical_error_envelope_schema_json() -> Value {
    json!({
        "ok": false,
        "exitCode": "i32 (1|20|30|130; 10 for CLI verdict/contract failures)",
        "errorCode": "string",
        "message": "string",
        "retryable": "bool",
        "hint": "string",
        "traceId": "string (32-char W3C trace id)",
        "opId": "string (operation span id)"
    })
}

/// Build an `E_INVALID_ARGS` parse error envelope bound to the current trace context (exit code `30`).
#[must_use]
pub fn build_parse_error_envelope(msg: &str) -> maint_core::error::MaintErrorEnvelope {
    let tc = maint_core::current_trace_context();
    maint_core::error::MaintErrorEnvelope {
        ok: false,
        exit_code: 30,
        error_code: "E_INVALID_ARGS".to_owned(),
        message: msg.trim().to_owned(),
        retryable: false,
        hint: "Run `maint --help` or `maint schema` for command contract".to_owned(),
        trace_id: tc.trace_id,
        op_id: tc.parent_op_id,
    }
}
