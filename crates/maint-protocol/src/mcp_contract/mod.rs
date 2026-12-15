//! OS-agnostic Single Source of Truth (SSOT) for MCP tool capability clusters, canonical `outputSchema`
//! definitions, shared parameter validation, payload ceilings, secret-safe error envelopes, and JSON-RPC 2.0 dispatch.

pub mod catalog;
pub mod dispatch;
pub mod envelope;
pub mod schema;

use serde::Serialize;

/// Maximum line size (bytes) accepted from `maint mcp-serve` stdio JSON-RPC input.
pub const MAX_MCP_STDIO_LINE_BYTES: usize = 1024 * 1024;

/// Maximum serialized `structuredContent` payload ceiling before truncation + resource spillover.
pub const MAX_MCP_RESPONSE_BYTES: usize = 1536 * 1024;

/// Supported MCP protocol negotiation order (newest preferred; `v3.6.0` adds stateless `2026-07-28` alongside `2025-11-25` & `2025-06-18`).
pub const SUPPORTED_MCP_VERSIONS: [&str; 3] = ["2026-07-28", "2025-11-25", "2025-06-18"];

/// Official MCP `2026-07-28` async Tasks extension identifier.
pub const MCP_TASKS_EXTENSION_ID: &str = "io.modelcontextprotocol/tasks";

/// Default client/gateway cache TTL (ms) advertised on catalog list responses (`tools/list`, `resources/list`, `prompts/list`).
pub const MCP_CATALOG_TTL_MS: u64 = 60_000;

/// Canonical MCP `logging/setLevel` severity names (RFC 5424 order).
pub const SUPPORTED_MCP_LOG_LEVELS: [&str; 8] = [
    "debug",
    "info",
    "notice",
    "warning",
    "error",
    "critical",
    "alert",
    "emergency",
];

/// Canonical orthogonal capability clusters governing all 6 physical `maint_*` MCP tools (v1.14.2 converged matrix).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum McpToolCluster {
    Observe,
    Telemetry,
    Remediate,
    StoragePolicy,
    ControlPlane,
    Extensions,
}

impl McpToolCluster {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Observe => "observe",
            Self::Telemetry => "telemetry",
            Self::Remediate => "remediate",
            Self::StoragePolicy => "storage_policy",
            Self::ControlPlane => "control_plane",
            Self::Extensions => "extensions",
        }
    }

    #[must_use]
    pub const fn description(self) -> &'static str {
        match self {
            Self::Observe => "T0 read-only host/repo audits, capabilities, and hardware probes",
            Self::Telemetry => {
                "T0/T1 read-only log/report/digest telemetry, context budget, and OpenTelemetry export"
            }
            Self::Remediate => {
                "T1–T3 dry-run/approve-gated cleanup, AutoGC, BLAKE3/ReFS dedup, quarantine plans, and UAC batches"
            }
            Self::StoragePolicy => {
                "T0/T1 recognition zones, AutoGC path policies, and agent session lifecycle governance"
            }
            Self::ControlPlane => {
                "T0–T2 configuration plane, Dual-IL daemon orchestration, scheduled tasks, and network stacks"
            }
            Self::Extensions => {
                "T0/T1 third-party companion process supervision, health probes, and pause/resume controls"
            }
        }
    }
}

/// All canonical MCP capability clusters in deterministic catalog order.
pub const ALL_MCP_CLUSTERS: [McpToolCluster; 6] = [
    McpToolCluster::Observe,
    McpToolCluster::Telemetry,
    McpToolCluster::Remediate,
    McpToolCluster::StoragePolicy,
    McpToolCluster::ControlPlane,
    McpToolCluster::Extensions,
];

pub use catalog::{
    MCP_TOOL_CATALOG, McpToolCatalogEntry, McpToolProjection, ParsedMaintResourceUri,
    canonical_open_bus_resource_templates, canonical_open_bus_resource_uris,
    canonical_open_bus_resources, mcp_catalog_entry, mcp_tool_cluster, parse_maint_resource_uri,
    project_mcp_tools, project_open_bus_tools_arc, project_open_bus_tools_cached,
};
pub use dispatch::{McpBackendEngine, dispatch_mcp_jsonrpc_with_ctx};
pub use envelope::{
    LimitedStringWriter, McpToolCallErr, McpToolCallResult, bound_mcp_response_payload,
    build_mcp_protocol_catalog_payload, build_redacted_error_envelope, build_rpc_protocol_err,
    filter_mcp_tools, filter_mcp_tools_ref, format_mcp_resource_read_ok, format_mcp_tool_call_err,
    format_mcp_tool_call_ok, negotiate_mcp_protocol_version, paginate_mcp_array,
    redact_error_envelope, try_to_json_string_bounded,
};
pub use schema::{
    build_output_schema, canonical_tool_output_schema, validate_clustered_action_args,
    validate_reports_kind_section,
};
