//! Single Source of Truth (SSOT) Operation IR & structured service response envelope shared
//! across CLI (`maint schema`), Stdio MCP, Open Bus HTTP/MCP, and Named Pipe transports.

use maint_core::ExposureTier;
use serde::{Deserialize, Serialize};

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

/// Compile-time SSOT descriptor binding a logical Maint operation across CLI, MCP, and Open Bus.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OperationDescriptor {
    pub id: &'static str,
    pub cli_command: &'static str,
    pub cli_subcommand: Option<&'static str>,
    pub mcp_tool: Option<&'static str>,
    pub mcp_action: Option<&'static str>,
    pub http_route: Option<&'static str>,
    pub tier: ExposureTier,
    pub cli_tier_label: &'static str,
    pub requires_approval: bool,
    pub supports_stream: bool,
    pub schema_id: &'static str,
}

/// Canonical CLI tier string labels used by `maint schema`.
#[must_use]
pub const fn operation_tier_label(tier: ExposureTier, requires_approval: bool) -> &'static str {
    match (tier, requires_approval) {
        (ExposureTier::T0ReadOnly, _) => "T0_READONLY",
        (ExposureTier::T1Reversible, false) => "T1_USER_AUTO_SAFE",
        (ExposureTier::T1Reversible, true) => "T2_USER_APPROVAL_GATED",
        (ExposureTier::T2Elevated, _) => "T3_ELEVATED_BATCH",
    }
}

/// Unified static Operation Registry mapping top-level & nested operations across all transports.
pub const OPERATION_REGISTRY: &[OperationDescriptor] = &[
    // --- T0 Read-Only Observation & Telemetry ---
    OperationDescriptor {
        id: "observe.audit",
        cli_command: "audit",
        cli_subcommand: None,
        mcp_tool: Some("maint_observe"),
        mcp_action: Some("audit"),
        http_route: Some("/v1/reports/audit-latest"),
        tier: ExposureTier::T0ReadOnly,
        cli_tier_label: "T0_READONLY",
        requires_approval: false,
        supports_stream: true,
        schema_id: "maint.observe.audit.v1",
    },
    OperationDescriptor {
        id: "observe.capabilities",
        cli_command: "capabilities",
        cli_subcommand: None,
        mcp_tool: Some("maint_observe"),
        mcp_action: Some("inspect"),
        http_route: Some("/v1/runtime/capabilities"),
        tier: ExposureTier::T0ReadOnly,
        cli_tier_label: "T0_READONLY",
        requires_approval: false,
        supports_stream: false,
        schema_id: "maint.observe.capabilities.v1",
    },
    OperationDescriptor {
        id: "observe.schema",
        cli_command: "schema",
        cli_subcommand: None,
        mcp_tool: None,
        mcp_action: None,
        http_route: Some("/v1/telemetry/schema"),
        tier: ExposureTier::T0ReadOnly,
        cli_tier_label: "T0_READONLY",
        requires_approval: false,
        supports_stream: false,
        schema_id: "maint.protocol.schema.v1",
    },
    OperationDescriptor {
        id: "observe.report",
        cli_command: "report",
        cli_subcommand: None,
        mcp_tool: Some("maint_telemetry"),
        mcp_action: None,
        http_route: Some("/v1/telemetry/snapshot"),
        tier: ExposureTier::T0ReadOnly,
        cli_tier_label: "T0_READONLY",
        requires_approval: false,
        supports_stream: false,
        schema_id: "maint.telemetry.report.v1",
    },
    OperationDescriptor {
        id: "observe.context",
        cli_command: "context",
        cli_subcommand: None,
        mcp_tool: Some("maint_observe"),
        mcp_action: Some("inspect"),
        http_route: None,
        tier: ExposureTier::T0ReadOnly,
        cli_tier_label: "T0_READONLY",
        requires_approval: false,
        supports_stream: false,
        schema_id: "maint.observe.context.v1",
    },
    OperationDescriptor {
        id: "observe.net_verify",
        cli_command: "net-verify",
        cli_subcommand: None,
        mcp_tool: Some("maint_observe"),
        mcp_action: Some("inspect"),
        http_route: None,
        tier: ExposureTier::T0ReadOnly,
        cli_tier_label: "T0_READONLY",
        requires_approval: false,
        supports_stream: false,
        schema_id: "maint.observe.net_verify.v1",
    },
    OperationDescriptor {
        id: "observe.tz_probe",
        cli_command: "tz-probe",
        cli_subcommand: None,
        mcp_tool: Some("maint_observe"),
        mcp_action: Some("inspect"),
        http_route: None,
        tier: ExposureTier::T0ReadOnly,
        cli_tier_label: "T0_READONLY",
        requires_approval: false,
        supports_stream: false,
        schema_id: "maint.observe.tz_probe.v1",
    },
    OperationDescriptor {
        id: "observe.docs_verify",
        cli_command: "docs-verify",
        cli_subcommand: None,
        mcp_tool: Some("maint_observe"),
        mcp_action: Some("inspect"),
        http_route: None,
        tier: ExposureTier::T0ReadOnly,
        cli_tier_label: "T0_READONLY",
        requires_approval: false,
        supports_stream: false,
        schema_id: "maint.observe.docs_verify.v1",
    },
    OperationDescriptor {
        id: "observe.releases",
        cli_command: "releases",
        cli_subcommand: None,
        mcp_tool: Some("maint_observe"),
        mcp_action: Some("inspect"),
        http_route: None,
        tier: ExposureTier::T0ReadOnly,
        cli_tier_label: "T0_READONLY",
        requires_approval: false,
        supports_stream: false,
        schema_id: "maint.observe.releases.v1",
    },
    OperationDescriptor {
        id: "observe.verify_prod",
        cli_command: "verify-prod",
        cli_subcommand: None,
        mcp_tool: Some("maint_observe"),
        mcp_action: Some("inspect"),
        http_route: None,
        tier: ExposureTier::T0ReadOnly,
        cli_tier_label: "T0_READONLY",
        requires_approval: false,
        supports_stream: false,
        schema_id: "maint.observe.verify_prod.v1",
    },
    OperationDescriptor {
        id: "observe.digest",
        cli_command: "digest",
        cli_subcommand: None,
        mcp_tool: Some("maint_telemetry"),
        mcp_action: None,
        http_route: Some("/v1/telemetry/snapshot"),
        tier: ExposureTier::T0ReadOnly,
        cli_tier_label: "T0_READONLY",
        requires_approval: false,
        supports_stream: false,
        schema_id: "maint.telemetry.digest.v1",
    },
    // --- T1 Reversible Remediation ---
    OperationDescriptor {
        id: "remediate.plan",
        cli_command: "plan",
        cli_subcommand: None,
        mcp_tool: Some("maint_remediate"),
        mcp_action: Some("plan"),
        http_route: None,
        tier: ExposureTier::T0ReadOnly,
        cli_tier_label: "T0_READONLY",
        requires_approval: false,
        supports_stream: true,
        schema_id: "maint.remediate.plan.v1",
    },
    OperationDescriptor {
        id: "remediate.apply",
        cli_command: "apply",
        cli_subcommand: None,
        mcp_tool: Some("maint_remediate"),
        mcp_action: Some("apply_plan"),
        http_route: None,
        tier: ExposureTier::T1Reversible,
        cli_tier_label: "T1_USER_AUTO_SAFE",
        requires_approval: true,
        supports_stream: false,
        schema_id: "maint.remediate.apply.v1",
    },
    OperationDescriptor {
        id: "remediate.rollback",
        cli_command: "rollback",
        cli_subcommand: None,
        mcp_tool: Some("maint_remediate"),
        mcp_action: Some("rollback_plan"),
        http_route: None,
        tier: ExposureTier::T1Reversible,
        cli_tier_label: "T1_USER_AUTO_SAFE",
        requires_approval: false,
        supports_stream: false,
        schema_id: "maint.remediate.rollback.v1",
    },
    OperationDescriptor {
        id: "remediate.clean",
        cli_command: "clean",
        cli_subcommand: None,
        mcp_tool: Some("maint_remediate"),
        mcp_action: Some("clean"),
        http_route: None,
        tier: ExposureTier::T1Reversible,
        cli_tier_label: "T1_USER_AUTO_SAFE",
        requires_approval: true,
        supports_stream: false,
        schema_id: "maint.remediate.clean.v1",
    },
    OperationDescriptor {
        id: "remediate.autogc",
        cli_command: "autogc",
        cli_subcommand: None,
        mcp_tool: Some("maint_remediate"),
        mcp_action: Some("autogc"),
        http_route: None,
        tier: ExposureTier::T1Reversible,
        cli_tier_label: "T1_USER_AUTO_SAFE",
        requires_approval: true,
        supports_stream: true,
        schema_id: "maint.remediate.autogc.v1",
    },
    OperationDescriptor {
        id: "remediate.governor",
        cli_command: "governor",
        cli_subcommand: None,
        mcp_tool: Some("maint_remediate"),
        mcp_action: Some("governor"),
        http_route: None,
        tier: ExposureTier::T1Reversible,
        cli_tier_label: "T1_USER_AUTO_SAFE",
        requires_approval: true,
        supports_stream: false,
        schema_id: "maint.remediate.governor.v1",
    },
    OperationDescriptor {
        id: "remediate.dedup",
        cli_command: "dedup",
        cli_subcommand: None,
        mcp_tool: Some("maint_remediate"),
        mcp_action: Some("dedup"),
        http_route: None,
        tier: ExposureTier::T1Reversible,
        cli_tier_label: "T1_USER_AUTO_SAFE",
        requires_approval: true,
        supports_stream: true,
        schema_id: "maint.remediate.dedup.v1",
    },
    OperationDescriptor {
        id: "remediate.distill",
        cli_command: "distill",
        cli_subcommand: None,
        mcp_tool: Some("maint_remediate"),
        mcp_action: Some("distill"),
        http_route: None,
        tier: ExposureTier::T1Reversible,
        cli_tier_label: "T1_USER_AUTO_SAFE",
        requires_approval: false,
        supports_stream: false,
        schema_id: "maint.remediate.distill.v1",
    },
    // --- Control Plane & Elevated ---
    OperationDescriptor {
        id: "control.daemon.status",
        cli_command: "daemon",
        cli_subcommand: Some("status"),
        mcp_tool: Some("maint_control_plane"),
        mcp_action: Some("daemon.status"),
        http_route: Some("/v1/runtime/daemons"),
        tier: ExposureTier::T0ReadOnly,
        cli_tier_label: "T0_READONLY",
        requires_approval: false,
        supports_stream: false,
        schema_id: "maint.control.daemon.status.v1",
    },
    OperationDescriptor {
        id: "control.daemon.reload",
        cli_command: "daemon",
        cli_subcommand: Some("reload"),
        mcp_tool: Some("maint_control_plane"),
        mcp_action: Some("daemon.reload"),
        http_route: None,
        tier: ExposureTier::T1Reversible,
        cli_tier_label: "T1_USER_AUTO_SAFE",
        requires_approval: true,
        supports_stream: false,
        schema_id: "maint.control.daemon.reload.v1",
    },
    OperationDescriptor {
        id: "control.config.domains",
        cli_command: "config",
        cli_subcommand: Some("domains"),
        mcp_tool: Some("maint_control_plane"),
        mcp_action: Some("config.domains"),
        http_route: Some("/v1/config/domains"),
        tier: ExposureTier::T0ReadOnly,
        cli_tier_label: "T0_READONLY",
        requires_approval: false,
        supports_stream: false,
        schema_id: "maint.control.config.domains.v1",
    },
    OperationDescriptor {
        id: "control.config.get",
        cli_command: "config",
        cli_subcommand: Some("get"),
        mcp_tool: Some("maint_control_plane"),
        mcp_action: Some("config.get"),
        http_route: None,
        tier: ExposureTier::T0ReadOnly,
        cli_tier_label: "T0_READONLY",
        requires_approval: false,
        supports_stream: false,
        schema_id: "maint.control.config.get.v1",
    },
    OperationDescriptor {
        id: "control.config.patch",
        cli_command: "config",
        cli_subcommand: Some("patch"),
        mcp_tool: Some("maint_control_plane"),
        mcp_action: Some("config.patch"),
        http_route: None,
        tier: ExposureTier::T1Reversible,
        cli_tier_label: "T1_USER_AUTO_SAFE",
        requires_approval: true,
        supports_stream: false,
        schema_id: "maint.control.config.patch.v1",
    },
    OperationDescriptor {
        id: "control.config.split_local",
        cli_command: "config",
        cli_subcommand: Some("split-local"),
        mcp_tool: None,
        mcp_action: None,
        http_route: None,
        tier: ExposureTier::T1Reversible,
        cli_tier_label: "T2_USER_APPROVAL_GATED",
        requires_approval: true,
        supports_stream: false,
        schema_id: "maint.control.config.split_local.v1",
    },
    OperationDescriptor {
        id: "admin.deploy",
        cli_command: "deploy",
        cli_subcommand: None,
        mcp_tool: None,
        mcp_action: None,
        http_route: None,
        tier: ExposureTier::T2Elevated,
        cli_tier_label: "T3_ELEVATED_BATCH",
        requires_approval: true,
        supports_stream: false,
        schema_id: "maint.admin.deploy.v1",
    },
    OperationDescriptor {
        id: "admin.uac_batch",
        cli_command: "uac-batch",
        cli_subcommand: None,
        mcp_tool: None,
        mcp_action: None,
        http_route: None,
        tier: ExposureTier::T2Elevated,
        cli_tier_label: "T3_ELEVATED_BATCH",
        requires_approval: true,
        supports_stream: false,
        schema_id: "maint.admin.uac_batch.v1",
    },
];

/// Look up an operation descriptor by CLI command and optional subcommand.
#[must_use]
pub fn lookup_cli_operation(
    command: &str,
    subcommand: Option<&str>,
) -> Option<&'static OperationDescriptor> {
    if let Some(sub) = subcommand
        && let Some(exact) = OPERATION_REGISTRY
            .iter()
            .find(|op| op.cli_command == command && op.cli_subcommand == Some(sub))
    {
        return Some(exact);
    }
    OPERATION_REGISTRY
        .iter()
        .find(|op| op.cli_command == command && op.cli_subcommand.is_none())
}

/// Look up an operation descriptor by MCP tool name and action.
#[must_use]
pub fn lookup_mcp_operation(
    tool: &str,
    action: Option<&str>,
) -> Option<&'static OperationDescriptor> {
    if let Some(act) = action
        && let Some(exact) = OPERATION_REGISTRY
            .iter()
            .find(|op| op.mcp_tool == Some(tool) && op.mcp_action == Some(act))
    {
        return Some(exact);
    }
    OPERATION_REGISTRY
        .iter()
        .find(|op| op.mcp_tool == Some(tool) && op.mcp_action.is_none())
}
