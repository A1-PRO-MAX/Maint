//! Centralized protocol-layer string constants, RPC error descriptors, and MCP resource URIs (SSOT).

pub use maint_core::config::catalog::{
    ERROR_CODE_CANCELLED, ERROR_CODE_INVALID_ARGS, ERROR_CODE_RESOURCE_NOT_FOUND,
    ERROR_CODE_RPC_INTERNAL, ERROR_CODE_RPC_INVALID_REQUEST, ERROR_CODE_RPC_METHOD_NOT_FOUND,
    ERROR_CODE_RPC_PARSE, ERROR_CODE_RUNTIME, EXIT_CODE_ATTENTION, EXIT_CODE_CANCELLED,
    EXIT_CODE_CRITICAL_OR_AUTH, EXIT_CODE_INVALID_ARGS, EXIT_CODE_OK, EXIT_CODE_RUNTIME_ERROR,
    HINT_INSPECT_RUNTIME_LOGS, HINT_PARSE_ARGS,
};
pub use maint_core::strings::{EMPTY_JSON_OBJECT, OUTCOME_ALLOW, OUTCOME_DENY};

pub const URI_MCP_PROTOCOL_CATALOG: &str = "maint://protocol/catalog";
pub const MIME_APPLICATION_JSON: &str = "application/json";
pub const MCP_CURSOR_OFFSET_PREFIX: &str = "off:";
pub const TRUNCATE_REASON_CEILING: &str = "payload_ceiling";
pub const TRUNCATE_REASON_SUMMARY: &str = "payload_ceiling_summary";
pub const NON_UTF8_JSON_CHUNK_ERR: &str = "non_utf8_json_chunk";
pub const AUDIENCE_ASSISTANT: &str = "assistant";
pub const RESOURCE_LINK_TYPE: &str = "resource_link";
pub const CONTENT_TYPE_TEXT: &str = "text";

pub const HINT_RPC_PARSE: &str = "Verify valid UTF-8 JSON-RPC 2.0 syntax.";
pub const HINT_RPC_INVALID_REQUEST: &str = "Include jsonrpc='2.0' and a non-empty method field.";
pub const HINT_RPC_METHOD_NOT_FOUND: &str =
    "Call `server/discover` or `initialize` to inspect supported methods and extensions.";
pub const HINT_RPC_INVALID_ARGS: &str =
    "Inspect the tool or method schema via `tools/list` or `maint://protocol/catalog`.";
pub const HINT_RPC_RESOURCE_NOT_FOUND: &str =
    "List available URIs via `resources/list` or `resources/templates/list`.";
pub const HINT_RPC_CANCELLED: &str = "Operation was cooperatively cancelled; retry when ready.";
pub const HINT_RPC_INTERNAL: &str = "Inspect runtime logs via `maint_telemetry(kind='logs')`.";
