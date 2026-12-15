//! OS-agnostic wire protocol contracts for `Maint`:
//! MCP 2.0 clustered tool/resource projections, Open Bus HTTP/SSE/Named-Pipe route contracts,
//! CloudEvents v1.0 type catalog, and the unified Operation IR & Service Envelope SSOT.

#![forbid(unsafe_code)]

pub mod governance_ir;
pub mod mcp_contract;
pub mod open_bus_contract;
pub mod operation_ir;
pub mod stream_wire;
pub mod transport;

/// Re-export bare-metal `#![no_std]` + `alloc` Global-MCP OS Kernel wire & pluggable domain router.
pub use mcp_kernel_wire as kernel_wire;

pub use governance_ir::{
    AuditMetricBag, CompareOp, DeclarativeConstraintRule, evaluate_declarative_rule,
    validate_declarative_rule_bindings,
};

pub use mcp_contract::{
    ALL_MCP_CLUSTERS, MAX_MCP_RESPONSE_BYTES, MAX_MCP_STDIO_LINE_BYTES, MCP_CATALOG_TTL_MS,
    MCP_TASKS_EXTENSION_ID, MCP_TOOL_CATALOG, McpBackendEngine, McpToolCallErr, McpToolCallResult,
    McpToolCatalogEntry, McpToolCluster, McpToolProjection, ParsedMaintResourceUri,
    SUPPORTED_MCP_LOG_LEVELS, SUPPORTED_MCP_VERSIONS, bound_mcp_response_payload,
    build_mcp_protocol_catalog_payload, build_redacted_error_envelope, build_rpc_protocol_err,
    canonical_open_bus_resource_templates, canonical_open_bus_resource_uris,
    canonical_open_bus_resources, canonical_tool_output_schema, dispatch_mcp_jsonrpc_with_ctx,
    filter_mcp_tools, filter_mcp_tools_ref, format_mcp_resource_read_ok, format_mcp_tool_call_err,
    format_mcp_tool_call_ok, mcp_catalog_entry, mcp_tool_cluster, negotiate_mcp_protocol_version,
    paginate_mcp_array, parse_maint_resource_uri, project_mcp_tools, project_open_bus_tools_arc,
    project_open_bus_tools_cached, redact_error_envelope, validate_clustered_action_args,
    validate_reports_kind_section,
};
pub use open_bus_contract::{
    CLOUD_EVENT_AUDIT_COMPLETED, CLOUD_EVENT_CONFIG_RELOADED, CLOUD_EVENT_CONNECTED,
    CLOUD_EVENT_DIGEST_READY, CLOUD_EVENT_GC_COMPLETED, CLOUD_EVENT_LOG_ALERT, CLOUD_EVENT_OVERRUN,
    CLOUD_EVENT_TYPES, OPEN_BUS_CLOUD_EVENT_TYPES, OPEN_BUS_DISCOVERY_MCP_RESOURCES,
    OPEN_BUS_DISCOVERY_SCHEMA_VERSION, OPEN_BUS_PROTOCOLS, OPEN_BUS_ROUTES, OpenBusRouteSpec,
    WELL_KNOWN_AGENT_CARD_PATH, WELL_KNOWN_MCP_PATH,
};
pub use operation_ir::{
    OPERATION_REGISTRY, OperationDescriptor, ServiceEnvelope, lookup_cli_operation,
    lookup_http_operation, lookup_mcp_operation, lookup_mcp_operation_with_target,
    operation_tier_label,
};
pub use stream_wire::{
    build_parse_error_envelope, canonical_error_envelope_schema_json, canonical_exit_codes_json,
};
pub use transport::{
    AgentMessageChannel, AgentWireFrame, MemoryAgentChannel, TransportDescriptor,
    serve_channel_sync,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fuzz_seed_regression_smoke() {
        let seeds = [
            "",
            "maint://reports/audit-latest.json",
            "maint://../../../etc/passwd",
            "2026-07-28",
            "invalid-version\0\r\n",
            r#"{"action":"audit","scope":"Quick"}"#,
            r#"{"action":"plan","target":"clean","dryRun":true}"#,
            r#"[1,2,3,4,5]"#,
        ];
        for seed in seeds {
            let _ = parse_maint_resource_uri(seed);
            let _ = negotiate_mcp_protocol_version(seed);
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(seed) {
                let act = val
                    .get("action")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("");
                let _ = validate_clustered_action_args("maint_observe", act, &val);
                let _ = validate_clustered_action_args("maint_remediate", act, &val);
                let _ = paginate_mcp_array(val, Some(seed), 16);
            }
        }
    }
}
