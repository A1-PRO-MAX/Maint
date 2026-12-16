//! OS-agnostic wire protocol contracts for `Maint`:
//! MCP 2.0 clustered tool/resource projections, Open Bus HTTP/SSE/Named-Pipe route contracts,
//! CloudEvents v1.0 type catalog, and the unified Operation IR & Service Envelope SSOT.

#![forbid(unsafe_code)]

pub mod governance_config;
pub mod governance_ir;
pub mod mcp_contract;
pub mod open_bus_contract;
pub mod operation_ir;
pub mod stream_wire;
pub mod transport;

/// Re-export bare-metal `#![no_std]` + `alloc` Ring 0 wire protocol (V2) and the hosted
/// Ring 1 MCP bridge for opt-in experimental boundary tests.
#[cfg(feature = "experimental-ring0")]
#[doc(hidden)]
pub use maint_ring0_mcp_bridge as kernel_mcp_bridge;
#[cfg(feature = "experimental-ring0")]
#[doc(hidden)]
pub use maint_ring0_wire_proto as kernel_wire_proto;

pub use governance_config::{
    GovernancePresetDescriptor, MAX_MCP_RESOURCE_BYTES, OPEN_BUS_SERVER_NAME,
    build_governance_presets_payload, governance_profile_json_schema,
};
pub use governance_ir::{
    AuditMetricBag, CompareOp, DeclarativeConstraintRule, evaluate_declarative_rule,
    validate_declarative_rule_bindings,
};

pub use mcp_contract::{
    ALL_MCP_CLUSTERS, LimitedStringWriter, MAX_MCP_RESPONSE_BYTES, MAX_MCP_STDIO_LINE_BYTES,
    MCP_CATALOG_TTL_MS, MCP_TASKS_EXTENSION_ID, MCP_TOOL_CATALOG, McpBackendEngine, McpToolCallErr,
    McpToolCallResult, McpToolCatalogEntry, McpToolCluster, McpToolProjection,
    ParsedMaintResourceUri, SUPPORTED_MCP_LOG_LEVELS, SUPPORTED_MCP_VERSIONS,
    bound_mcp_response_payload, build_mcp_protocol_catalog_payload, build_redacted_error_envelope,
    build_rpc_protocol_err, canonical_open_bus_resource_templates,
    canonical_open_bus_resource_uris, canonical_open_bus_resources, canonical_tool_output_schema,
    dispatch_mcp_jsonrpc_with_ctx, filter_mcp_tools, filter_mcp_tools_ref,
    format_mcp_resource_read_ok, format_mcp_tool_call_err, format_mcp_tool_call_ok,
    mcp_catalog_entry, mcp_tool_cluster, negotiate_mcp_protocol_version, paginate_mcp_array,
    parse_maint_resource_uri, project_mcp_tools, project_open_bus_tools_arc,
    project_open_bus_tools_cached, redact_error_envelope, try_to_json_string_bounded,
    validate_clustered_action_args, validate_reports_kind_section,
};
pub use open_bus_contract::{
    CLOUD_EVENT_AUDIT_COMPLETED, CLOUD_EVENT_CONFIG_RELOADED, CLOUD_EVENT_CONNECTED,
    CLOUD_EVENT_DIGEST_READY, CLOUD_EVENT_GC_COMPLETED, CLOUD_EVENT_LOG_ALERT, CLOUD_EVENT_OVERRUN,
    CLOUD_EVENT_TYPES, OPEN_BUS_CLOUD_EVENT_TYPES, OPEN_BUS_DISCOVERY_MCP_RESOURCES,
    OPEN_BUS_DISCOVERY_SCHEMA_VERSION, OPEN_BUS_PROTOCOLS, OPEN_BUS_ROUTES, OpenBusRouteSpec,
    WELL_KNOWN_AGENT_CARD_PATH, WELL_KNOWN_MCP_PATH,
};
pub use operation_ir::{
    OP_DOMAIN_ADMIN, OP_DOMAIN_CONTROL, OP_DOMAIN_GOVERNANCE, OP_DOMAIN_OBSERVE,
    OP_DOMAIN_REMEDIATE, OP_DOMAIN_TELEMETRY, OPERATION_REGISTRY, OperationDescriptor, OperationId,
    ServiceEnvelope, StructuredBusRequestMeta, fnv1a64_bytes, fnv1a64_str, lookup_cli_operation,
    lookup_http_operation, lookup_mcp_operation, lookup_mcp_operation_with_target,
    lookup_operation_by_id, lookup_operation_by_name, operation_tier_label,
};
pub use stream_wire::{
    build_parse_error_envelope, canonical_error_envelope_schema_json, canonical_exit_codes_json,
};
pub use transport::{
    AgentMessageChannel, AgentWireFrame, MemoryAgentChannel, TransportDescriptor,
    serve_channel_sync,
};
