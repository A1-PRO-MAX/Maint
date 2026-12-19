//! Single Source of Truth (SSOT) Operation IR, numeric [`OperationId`] opcode routing,
//! and structured service response envelope shared across CLI, Stdio MCP, Open Bus, and Kernel Governance.

pub mod op_id;
pub mod registry;

use serde::{Deserialize, Serialize};

pub use op_id::{
    OP_DOMAIN_ADMIN, OP_DOMAIN_CONTROL, OP_DOMAIN_GOVERNANCE, OP_DOMAIN_OBSERVE,
    OP_DOMAIN_REMEDIATE, OP_DOMAIN_TELEMETRY, OperationId, StructuredBusRequestMeta, fnv1a64_bytes,
    fnv1a64_str,
};
pub use registry::{
    OPERATION_REGISTRY, OperationDescriptor, lookup_operation_by_id, lookup_operation_by_name,
    operation_tier_label,
};

/// Canonical structured response envelope for typed service operations.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceEnvelope<T> {
    pub schema: &'static str,
    pub ok: bool,
    pub op_id: String,
    pub trace_id: String,
    pub generated_at_utc: String,
    pub data: T,
}

impl<T> ServiceEnvelope<T> {
    #[must_use]
    pub fn ok(schema: &'static str, op_id: String, trace_id: String, data: T) -> Self {
        Self {
            schema,
            ok: true,
            op_id,
            trace_id,
            generated_at_utc: maint_core::now_iso_utc(),
            data,
        }
    }
}

/// Look up an operation descriptor by CLI command and optional subcommand.
#[must_use]
pub fn lookup_cli_operation(
    command: &str,
    subcommand: Option<&str>,
) -> Option<&'static OperationDescriptor> {
    if let Some(sub) = subcommand
        && let Some(exact) = OPERATION_REGISTRY
            .iter()
            .find(|op| op.cli_command == Some(command) && op.cli_subcommand == Some(sub))
    {
        return Some(exact);
    }
    OPERATION_REGISTRY
        .iter()
        .find(|op| op.cli_command == Some(command) && op.cli_subcommand.is_none())
}

/// Look up an operation descriptor by MCP tool name, action, and optional `target`/`section` discriminator.
#[must_use]
pub fn lookup_mcp_operation_with_target(
    tool: &str,
    action: Option<&str>,
    target: Option<&str>,
) -> Option<&'static OperationDescriptor> {
    if let (Some(act), Some(tgt)) = (action, target)
        && let Some(exact) = OPERATION_REGISTRY.iter().find(|op| {
            op.mcp_tool == Some(tool) && op.mcp_action == Some(act) && op.mcp_target == Some(tgt)
        })
    {
        return Some(exact);
    }
    lookup_mcp_operation(tool, action)
}

/// Look up an operation descriptor by MCP tool name and action.
#[must_use]
pub fn lookup_mcp_operation(
    tool: &str,
    action: Option<&str>,
) -> Option<&'static OperationDescriptor> {
    if let Some(act) = action
        && let Some(exact) = OPERATION_REGISTRY.iter().find(|op| {
            op.mcp_tool == Some(tool) && op.mcp_action == Some(act) && op.mcp_target.is_none()
        })
    {
        return Some(exact);
    }
    if let Some(act) = action
        && let Some(fallback) = OPERATION_REGISTRY
            .iter()
            .find(|op| op.mcp_tool == Some(tool) && op.mcp_action == Some(act))
    {
        return Some(fallback);
    }
    OPERATION_REGISTRY
        .iter()
        .find(|op| op.mcp_tool == Some(tool) && op.mcp_action.is_none())
}

/// Look up an operation descriptor by Open Bus HTTP route path.
#[must_use]
pub fn lookup_http_operation(path: &str) -> Option<&'static OperationDescriptor> {
    OPERATION_REGISTRY
        .iter()
        .find(|op| op.http_route == Some(path))
}
