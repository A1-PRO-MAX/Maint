//! Hard bounds for the strict JSON / JSON-RPC / MCP wire layer (no unbounded growth).

/// Maximum raw JSON document size accepted from the wire (64 KiB).
pub const MAX_JSON_BYTES: usize = 65_536;
/// Maximum JSON container nesting depth.
pub const MAX_JSON_DEPTH: usize = 16;
/// Maximum cumulative object keys across one document.
pub const MAX_JSON_KEYS: usize = 1_024;
/// Maximum decoded UTF-8 string length (16 KiB).
pub const MAX_JSON_STRING_BYTES: usize = 16_384;
/// Maximum frames in a JSON-RPC batch.
pub const MAX_RPC_BATCH_FRAMES: usize = 64;
/// Maximum JSON-RPC method name bytes.
pub const MAX_RPC_METHOD_BYTES: usize = 128;
/// Maximum pagination cursor bytes.
pub const MAX_CURSOR_BYTES: usize = 256;
/// Maximum tool / resource name bytes.
pub const MAX_TOOL_NAME_BYTES: usize = 128;
/// Maximum logging level token bytes.
pub const MAX_LOG_LEVEL_BYTES: usize = 16;
/// Maximum URI string bytes accepted from JSON (bounded by ABI canonical URI).
pub const MAX_URI_JSON_BYTES: usize = 128;
/// Maximum tool-call arguments JSON size.
pub const MAX_ARGS_JSON_BYTES: usize = 16_384;
/// Maximum approval tool-name / target-URI display bytes.
pub const MAX_APPROVAL_SUMMARY_BYTES: usize = 512;

/// Immutable JSON parser limits (configurable for property/fuzz tests).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JsonLimits {
    pub max_bytes: usize,
    pub max_depth: usize,
    pub max_keys: usize,
    pub max_string_bytes: usize,
}

impl Default for JsonLimits {
    fn default() -> Self {
        Self::STRICT
    }
}

impl JsonLimits {
    pub const STRICT: Self = Self {
        max_bytes: MAX_JSON_BYTES,
        max_depth: MAX_JSON_DEPTH,
        max_keys: MAX_JSON_KEYS,
        max_string_bytes: MAX_JSON_STRING_BYTES,
    };
}
