//! Single Source of Truth (SSOT) Operation IR & structured service response envelope shared
//! across CLI (`maint schema`), Stdio MCP, Open Bus HTTP/MCP, and transport-agnostic channels.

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
    pub mcp_target: Option<&'static str>,
    pub http_route: Option<&'static str>,
    pub tier: ExposureTier,
    pub cli_tier_label: &'static str,
    pub requires_approval: bool,
    pub supports_stream: bool,
    pub idempotent: bool,
    pub destructive: bool,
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

macro_rules! op_desc {
    (
        id: $id:literal,
        cli: ($cmd:literal, $sub:expr),
        mcp: ($tool:expr, $act:expr, $tgt:expr),
        http: $http:expr,
        tier: ($tier:expr, $label:literal),
        flags: ($approve:expr, $stream:expr, $idem:expr, $destr:expr),
        schema: $schema:literal
    ) => {
        OperationDescriptor {
            id: $id,
            cli_command: $cmd,
            cli_subcommand: $sub,
            mcp_tool: $tool,
            mcp_action: $act,
            mcp_target: $tgt,
            http_route: $http,
            tier: $tier,
            cli_tier_label: $label,
            requires_approval: $approve,
            supports_stream: $stream,
            idempotent: $idem,
            destructive: $destr,
            schema_id: $schema,
        }
    };
}

/// Unified static Operation Registry mapping top-level & subcommand operations across CLI, MCP, and Open Bus.
pub const OPERATION_REGISTRY: &[OperationDescriptor] = &[
    // --- T0 Read-Only Observation & Telemetry ---
    op_desc!(id: "observe.audit", cli: ("audit", None), mcp: (Some("maint_observe"), Some("audit"), None), http: Some("/v1/reports/audit-latest"), tier: (ExposureTier::T0ReadOnly, "T0_READONLY"), flags: (false, true, true, false), schema: "maint.observe.audit.v1"),
    op_desc!(id: "observe.capabilities", cli: ("capabilities", None), mcp: (Some("maint_observe"), Some("inspect"), Some("capabilities")), http: Some("/v1/runtime/capabilities"), tier: (ExposureTier::T0ReadOnly, "T0_READONLY"), flags: (false, false, true, false), schema: "maint.observe.capabilities.v1"),
    op_desc!(id: "observe.schema", cli: ("schema", None), mcp: (None, None, None), http: Some("/v1/telemetry/schema"), tier: (ExposureTier::T0ReadOnly, "T0_READONLY"), flags: (false, false, true, false), schema: "maint.protocol.schema.v1"),
    op_desc!(id: "observe.report", cli: ("report", None), mcp: (Some("maint_telemetry"), Some("logs"), None), http: Some("/v1/reports/logs"), tier: (ExposureTier::T0ReadOnly, "T0_READONLY"), flags: (false, false, true, false), schema: "maint.telemetry.report.v1"),
    op_desc!(id: "observe.report.gc", cli: ("report", Some("gc")), mcp: (Some("maint_telemetry"), Some("gc"), None), http: Some("/v1/reports/gc-trend"), tier: (ExposureTier::T0ReadOnly, "T0_READONLY"), flags: (false, false, true, false), schema: "maint.telemetry.gc.v1"),
    op_desc!(id: "observe.report.memcache", cli: ("report", Some("memcache")), mcp: (Some("maint_telemetry"), Some("memcache"), None), http: Some("/v1/reports/memcache"), tier: (ExposureTier::T0ReadOnly, "T0_READONLY"), flags: (false, false, true, false), schema: "maint.telemetry.memcache.v1"),
    op_desc!(id: "observe.report.logs", cli: ("report", Some("logs")), mcp: (Some("maint_telemetry"), Some("logs"), Some("summary")), http: Some("/v1/reports/logs"), tier: (ExposureTier::T0ReadOnly, "T0_READONLY"), flags: (false, false, true, false), schema: "maint.telemetry.logs.v1"),
    op_desc!(id: "observe.report.sessions", cli: ("report", Some("sessions")), mcp: (Some("maint_telemetry"), Some("sessions"), None), http: None, tier: (ExposureTier::T0ReadOnly, "T0_READONLY"), flags: (false, false, true, false), schema: "maint.telemetry.sessions.v1"),
    op_desc!(id: "observe.report.digest", cli: ("report", Some("digest")), mcp: (Some("maint_telemetry"), Some("digest"), None), http: Some("/v1/telemetry/snapshot"), tier: (ExposureTier::T0ReadOnly, "T0_READONLY"), flags: (false, false, true, false), schema: "maint.telemetry.digest.v1"),
    op_desc!(id: "observe.digest", cli: ("digest", None), mcp: (Some("maint_telemetry"), Some("digest"), Some("snapshot")), http: Some("/v1/telemetry/snapshot"), tier: (ExposureTier::T0ReadOnly, "T0_READONLY"), flags: (false, false, true, false), schema: "maint.telemetry.digest.v1"),
    op_desc!(id: "observe.context", cli: ("context", None), mcp: (Some("maint_observe"), Some("inspect"), Some("context")), http: None, tier: (ExposureTier::T0ReadOnly, "T0_READONLY"), flags: (false, false, true, false), schema: "maint.observe.context.v1"),
    op_desc!(id: "observe.net_verify", cli: ("net-verify", None), mcp: (Some("maint_observe"), Some("inspect"), Some("net_verify")), http: None, tier: (ExposureTier::T0ReadOnly, "T0_READONLY"), flags: (false, false, true, false), schema: "maint.observe.net_verify.v1"),
    op_desc!(id: "observe.tz_probe", cli: ("tz-probe", None), mcp: (Some("maint_observe"), Some("inspect"), Some("tz_probe")), http: None, tier: (ExposureTier::T0ReadOnly, "T0_READONLY"), flags: (false, false, true, false), schema: "maint.observe.tz_probe.v1"),
    op_desc!(id: "observe.docs_verify", cli: ("docs-verify", None), mcp: (Some("maint_observe"), Some("inspect"), Some("docs_verify")), http: None, tier: (ExposureTier::T0ReadOnly, "T0_READONLY"), flags: (false, false, true, false), schema: "maint.observe.docs_verify.v1"),
    op_desc!(id: "observe.releases", cli: ("releases", None), mcp: (Some("maint_observe"), Some("inspect"), Some("releases")), http: None, tier: (ExposureTier::T0ReadOnly, "T0_READONLY"), flags: (false, false, true, false), schema: "maint.observe.releases.v1"),
    op_desc!(id: "observe.verify_prod", cli: ("verify-prod", None), mcp: (Some("maint_observe"), Some("inspect"), Some("verify_prod")), http: None, tier: (ExposureTier::T0ReadOnly, "T0_READONLY"), flags: (false, false, true, false), schema: "maint.observe.verify_prod.v1"),
    op_desc!(id: "observe.telemetry_discovery", cli: ("schema", Some("discovery")), mcp: (Some("maint_observe"), Some("inspect"), Some("telemetry_discovery")), http: Some("/v1/telemetry/discovery"), tier: (ExposureTier::T0ReadOnly, "T0_READONLY"), flags: (false, false, true, false), schema: "maint.telemetry.discovery.v1"),
    op_desc!(id: "observe.logs_health", cli: ("report", Some("logs-health")), mcp: (Some("maint_observe"), Some("inspect"), Some("logs_health")), http: Some("/v1/logs/health"), tier: (ExposureTier::T0ReadOnly, "T0_READONLY"), flags: (false, false, true, false), schema: "maint.logs.health.v1"),
    op_desc!(id: "observe.self_test", cli: ("self-test", None), mcp: (None, None, None), http: None, tier: (ExposureTier::T0ReadOnly, "T0_READONLY"), flags: (false, false, true, false), schema: "maint.observe.self_test.v1"),
    // --- T1 Reversible Remediation ---
    op_desc!(id: "remediate.plan", cli: ("plan", None), mcp: (Some("maint_remediate"), Some("plan"), None), http: None, tier: (ExposureTier::T0ReadOnly, "T0_READONLY"), flags: (false, true, true, false), schema: "maint.remediate.plan.v1"),
    op_desc!(id: "remediate.apply", cli: ("apply", None), mcp: (Some("maint_remediate"), Some("apply_plan"), None), http: None, tier: (ExposureTier::T1Reversible, "T1_USER_AUTO_SAFE"), flags: (true, false, false, true), schema: "maint.remediate.apply.v1"),
    op_desc!(id: "remediate.rollback", cli: ("rollback", None), mcp: (Some("maint_remediate"), Some("rollback_plan"), None), http: None, tier: (ExposureTier::T1Reversible, "T1_USER_AUTO_SAFE"), flags: (false, false, true, false), schema: "maint.remediate.rollback.v1"),
    op_desc!(id: "remediate.purge_quarantine", cli: ("plan", Some("purge")), mcp: (Some("maint_remediate"), Some("purge_quarantine"), None), http: None, tier: (ExposureTier::T1Reversible, "T1_USER_AUTO_SAFE"), flags: (true, false, false, true), schema: "maint.remediate.purge_quarantine.v1"),
    op_desc!(id: "remediate.clean", cli: ("clean", None), mcp: (Some("maint_remediate"), Some("clean"), None), http: None, tier: (ExposureTier::T1Reversible, "T1_USER_AUTO_SAFE"), flags: (true, false, false, true), schema: "maint.remediate.clean.v1"),
    op_desc!(id: "remediate.autogc", cli: ("autogc", None), mcp: (Some("maint_remediate"), Some("autogc"), None), http: None, tier: (ExposureTier::T1Reversible, "T1_USER_AUTO_SAFE"), flags: (true, true, false, true), schema: "maint.remediate.autogc.v1"),
    op_desc!(id: "remediate.governor", cli: ("governor", None), mcp: (Some("maint_remediate"), Some("governor"), None), http: None, tier: (ExposureTier::T1Reversible, "T1_USER_AUTO_SAFE"), flags: (true, false, true, false), schema: "maint.remediate.governor.v1"),
    op_desc!(id: "remediate.dedup", cli: ("dedup", None), mcp: (Some("maint_remediate"), Some("dedup"), None), http: None, tier: (ExposureTier::T1Reversible, "T1_USER_AUTO_SAFE"), flags: (true, true, true, false), schema: "maint.remediate.dedup.v1"),
    op_desc!(id: "remediate.distill", cli: ("distill", None), mcp: (Some("maint_remediate"), Some("distill"), None), http: None, tier: (ExposureTier::T1Reversible, "T1_USER_AUTO_SAFE"), flags: (false, false, true, false), schema: "maint.remediate.distill.v1"),
    // --- Control Plane: Daemon ---
    op_desc!(id: "control.daemon", cli: ("daemon", None), mcp: (Some("maint_control_plane"), None, None), http: Some("/v1/runtime/daemons"), tier: (ExposureTier::T1Reversible, "T1_MIXED_SUBCOMMAND"), flags: (false, false, true, false), schema: "maint.control.daemon.v1"),
    op_desc!(id: "control.daemon.status", cli: ("daemon", Some("status")), mcp: (Some("maint_control_plane"), Some("daemon.status"), None), http: Some("/v1/runtime/daemons"), tier: (ExposureTier::T0ReadOnly, "T0_READONLY"), flags: (false, false, true, false), schema: "maint.control.daemon.status.v1"),
    op_desc!(id: "control.daemon.reload", cli: ("daemon", Some("reload")), mcp: (Some("maint_control_plane"), Some("daemon.reload"), None), http: None, tier: (ExposureTier::T1Reversible, "T1_USER_AUTO_SAFE"), flags: (true, false, true, false), schema: "maint.control.daemon.reload.v1"),
    // --- Control Plane: Config ---
    op_desc!(id: "control.config", cli: ("config", None), mcp: (Some("maint_control_plane"), Some("config.inventory"), None), http: Some("/v1/config/domains"), tier: (ExposureTier::T1Reversible, "T1_MIXED_SUBCOMMAND"), flags: (false, false, true, false), schema: "maint.control.config.v1"),
    op_desc!(id: "control.config.inventory", cli: ("config", Some("inventory")), mcp: (Some("maint_control_plane"), Some("config.inventory"), None), http: None, tier: (ExposureTier::T0ReadOnly, "T0_READONLY"), flags: (false, false, true, false), schema: "maint.control.config.inventory.v1"),
    op_desc!(id: "control.config.domains", cli: ("config", Some("domains")), mcp: (Some("maint_control_plane"), Some("config.domains"), None), http: Some("/v1/config/domains"), tier: (ExposureTier::T0ReadOnly, "T0_READONLY"), flags: (false, false, true, false), schema: "maint.control.config.domains.v1"),
    op_desc!(id: "control.config.get", cli: ("config", Some("get")), mcp: (Some("maint_control_plane"), Some("config.get"), None), http: None, tier: (ExposureTier::T0ReadOnly, "T0_READONLY"), flags: (false, false, true, false), schema: "maint.control.config.get.v1"),
    op_desc!(id: "control.config.schema", cli: ("config", Some("schema")), mcp: (Some("maint_control_plane"), Some("config.schema"), None), http: None, tier: (ExposureTier::T0ReadOnly, "T0_READONLY"), flags: (false, false, true, false), schema: "maint.control.config.schema.v1"),
    op_desc!(id: "control.config.doctor", cli: ("config", Some("doctor")), mcp: (Some("maint_control_plane"), Some("config.doctor"), None), http: None, tier: (ExposureTier::T0ReadOnly, "T0_READONLY"), flags: (false, false, true, false), schema: "maint.control.config.doctor.v1"),
    op_desc!(id: "control.config.patch", cli: ("config", Some("patch")), mcp: (Some("maint_control_plane"), Some("config.patch"), None), http: None, tier: (ExposureTier::T1Reversible, "T1_USER_AUTO_SAFE"), flags: (true, false, true, false), schema: "maint.control.config.patch.v1"),
    op_desc!(id: "control.config.reset_overlay", cli: ("config", Some("reset-overlay")), mcp: (Some("maint_control_plane"), Some("config.reset_overlay"), None), http: None, tier: (ExposureTier::T1Reversible, "T1_USER_AUTO_SAFE"), flags: (true, false, false, true), schema: "maint.control.config.reset_overlay.v1"),
    op_desc!(id: "control.config.split_local", cli: ("config", Some("split-local")), mcp: (None, None, None), http: None, tier: (ExposureTier::T1Reversible, "T2_USER_APPROVAL_GATED"), flags: (true, false, false, false), schema: "maint.control.config.split_local.v1"),
    // --- Control Plane: Zones & Storage Policy ---
    op_desc!(id: "control.zones", cli: ("zones", None), mcp: (Some("maint_storage_policy"), None, None), http: None, tier: (ExposureTier::T1Reversible, "T1_MIXED_SUBCOMMAND"), flags: (false, false, true, false), schema: "maint.control.zones.v1"),
    op_desc!(id: "control.zones.list", cli: ("zones", Some("list")), mcp: (Some("maint_storage_policy"), Some("list"), None), http: None, tier: (ExposureTier::T0ReadOnly, "T0_READONLY"), flags: (false, false, true, false), schema: "maint.control.zones.list.v1"),
    op_desc!(id: "control.zones.probe", cli: ("zones", Some("probe")), mcp: (Some("maint_observe"), Some("inspect"), Some("zones")), http: None, tier: (ExposureTier::T0ReadOnly, "T0_READONLY"), flags: (false, false, true, false), schema: "maint.control.zones.probe.v1"),
    op_desc!(id: "control.zones.discover_autogc", cli: ("zones", Some("discover-autogc")), mcp: (Some("maint_observe"), Some("inspect"), Some("autogc")), http: None, tier: (ExposureTier::T0ReadOnly, "T0_READONLY"), flags: (false, false, true, false), schema: "maint.control.zones.discover_autogc.v1"),
    op_desc!(id: "control.zones.register_autogc", cli: ("zones", Some("register-autogc")), mcp: (Some("maint_storage_policy"), Some("register_autogc_path"), None), http: None, tier: (ExposureTier::T1Reversible, "T1_USER_AUTO_SAFE"), flags: (true, false, true, false), schema: "maint.control.zones.register_autogc.v1"),
    op_desc!(id: "control.zones.unregister_autogc", cli: ("zones", Some("unregister-autogc")), mcp: (Some("maint_storage_policy"), Some("unregister_autogc_path"), None), http: None, tier: (ExposureTier::T1Reversible, "T1_USER_AUTO_SAFE"), flags: (true, false, true, true), schema: "maint.control.zones.unregister_autogc.v1"),
    // --- Control Plane: Tasks ---
    op_desc!(id: "control.tasks", cli: ("tasks", None), mcp: (Some("maint_control_plane"), Some("tasks.status"), None), http: None, tier: (ExposureTier::T1Reversible, "T1_MIXED_SUBCOMMAND"), flags: (false, false, true, false), schema: "maint.control.tasks.v1"),
    op_desc!(id: "control.tasks.status", cli: ("tasks", Some("status")), mcp: (Some("maint_control_plane"), Some("tasks.status"), None), http: None, tier: (ExposureTier::T0ReadOnly, "T0_READONLY"), flags: (false, false, true, false), schema: "maint.control.tasks.status.v1"),
    op_desc!(id: "control.tasks.register", cli: ("tasks", Some("register")), mcp: (Some("maint_control_plane"), Some("tasks.register"), None), http: None, tier: (ExposureTier::T1Reversible, "T2_USER_APPROVAL_GATED"), flags: (true, false, true, false), schema: "maint.control.tasks.register.v1"),
    op_desc!(id: "control.tasks.unregister", cli: ("tasks", Some("unregister")), mcp: (Some("maint_control_plane"), Some("tasks.unregister"), None), http: None, tier: (ExposureTier::T1Reversible, "T2_USER_APPROVAL_GATED"), flags: (true, false, false, true), schema: "maint.control.tasks.unregister.v1"),
    op_desc!(id: "control.tasks.run", cli: ("tasks", Some("run")), mcp: (Some("maint_control_plane"), Some("tasks.run"), None), http: None, tier: (ExposureTier::T1Reversible, "T1_USER_AUTO_SAFE"), flags: (true, false, false, false), schema: "maint.control.tasks.run.v1"),
    op_desc!(id: "control.tasks.stop", cli: ("tasks", Some("stop")), mcp: (Some("maint_control_plane"), Some("tasks.stop"), None), http: None, tier: (ExposureTier::T1Reversible, "T1_USER_AUTO_SAFE"), flags: (true, false, true, false), schema: "maint.control.tasks.stop.v1"),
    op_desc!(id: "control.tasks.enable", cli: ("tasks", Some("enable")), mcp: (Some("maint_control_plane"), Some("tasks.enable"), None), http: None, tier: (ExposureTier::T1Reversible, "T1_USER_AUTO_SAFE"), flags: (true, false, true, false), schema: "maint.control.tasks.enable.v1"),
    op_desc!(id: "control.tasks.disable", cli: ("tasks", Some("disable")), mcp: (Some("maint_control_plane"), Some("tasks.disable"), None), http: None, tier: (ExposureTier::T1Reversible, "T1_USER_AUTO_SAFE"), flags: (true, false, true, false), schema: "maint.control.tasks.disable.v1"),
    op_desc!(id: "control.tasks.install", cli: ("tasks", Some("install")), mcp: (Some("maint_control_plane"), Some("tasks.install_all"), None), http: None, tier: (ExposureTier::T2Elevated, "T3_ELEVATED_BATCH"), flags: (true, false, true, false), schema: "maint.control.tasks.install.v1"),
    op_desc!(id: "control.tasks.uninstall", cli: ("tasks", Some("uninstall")), mcp: (Some("maint_control_plane"), Some("tasks.uninstall_all"), None), http: None, tier: (ExposureTier::T2Elevated, "T3_ELEVATED_BATCH"), flags: (true, false, false, true), schema: "maint.control.tasks.uninstall.v1"),
    // --- Control Plane: Companion & Extensions ---
    op_desc!(id: "control.companion", cli: ("companion", None), mcp: (Some("maint_extensions"), None, None), http: Some("/v1/extensions/topology"), tier: (ExposureTier::T1Reversible, "T1_MIXED_SUBCOMMAND"), flags: (false, false, true, false), schema: "maint.control.companion.v1"),
    op_desc!(id: "control.companion.status", cli: ("companion", Some("status")), mcp: (Some("maint_extensions"), Some("list_companions"), None), http: None, tier: (ExposureTier::T0ReadOnly, "T0_READONLY"), flags: (false, false, true, false), schema: "maint.control.companion.status.v1"),
    op_desc!(id: "control.companion.logs", cli: ("companion", Some("logs")), mcp: (Some("maint_extensions"), Some("companion_logs"), None), http: None, tier: (ExposureTier::T0ReadOnly, "T0_READONLY"), flags: (false, false, true, false), schema: "maint.control.companion.logs.v1"),
    op_desc!(id: "control.companion.topology", cli: ("companion", Some("topology")), mcp: (Some("maint_extensions"), Some("topology"), None), http: Some("/v1/extensions/topology"), tier: (ExposureTier::T0ReadOnly, "T0_READONLY"), flags: (false, false, true, false), schema: "maint.control.companion.topology.v1"),
    op_desc!(id: "control.companion.register", cli: ("companion", Some("register")), mcp: (Some("maint_extensions"), Some("register_companion"), None), http: None, tier: (ExposureTier::T1Reversible, "T1_USER_AUTO_SAFE"), flags: (true, false, true, false), schema: "maint.control.companion.register.v1"),
    op_desc!(id: "control.companion.remove", cli: ("companion", Some("remove")), mcp: (Some("maint_extensions"), Some("remove_companion"), None), http: None, tier: (ExposureTier::T1Reversible, "T1_USER_AUTO_SAFE"), flags: (true, false, false, true), schema: "maint.control.companion.remove.v1"),
    op_desc!(id: "control.companion.pause", cli: ("companion", Some("pause")), mcp: (Some("maint_extensions"), Some("pause_companion"), None), http: None, tier: (ExposureTier::T1Reversible, "T1_USER_AUTO_SAFE"), flags: (true, false, true, false), schema: "maint.control.companion.pause.v1"),
    op_desc!(id: "control.companion.resume", cli: ("companion", Some("resume")), mcp: (Some("maint_extensions"), Some("resume_companion"), None), http: None, tier: (ExposureTier::T1Reversible, "T1_USER_AUTO_SAFE"), flags: (true, false, true, false), schema: "maint.control.companion.resume.v1"),
    op_desc!(id: "control.companion.sync", cli: ("companion", Some("sync")), mcp: (Some("maint_extensions"), Some("sync_companion"), None), http: None, tier: (ExposureTier::T1Reversible, "T1_USER_AUTO_SAFE"), flags: (true, false, true, false), schema: "maint.control.companion.sync.v1"),
    op_desc!(id: "control.companion.stop", cli: ("companion", Some("stop")), mcp: (Some("maint_extensions"), Some("stop_companion"), None), http: None, tier: (ExposureTier::T1Reversible, "T1_USER_AUTO_SAFE"), flags: (true, false, false, true), schema: "maint.control.companion.stop.v1"),
    op_desc!(id: "control.companion.circuit_reset", cli: ("companion", Some("circuit-reset")), mcp: (Some("maint_extensions"), Some("reset_companion_circuit"), None), http: None, tier: (ExposureTier::T1Reversible, "T1_USER_AUTO_SAFE"), flags: (true, false, true, false), schema: "maint.control.companion.circuit_reset.v1"),
    // --- Control Plane: Network Stacks ---
    op_desc!(id: "control.net_stacks", cli: ("net-stacks", None), mcp: (Some("maint_control_plane"), Some("net.get_stacks"), None), http: Some("/v1/network/compiled"), tier: (ExposureTier::T1Reversible, "T1_MIXED_SUBCOMMAND"), flags: (false, false, true, false), schema: "maint.control.net_stacks.v1"),
    op_desc!(id: "control.net_stacks.status", cli: ("net-stacks", Some("status")), mcp: (Some("maint_control_plane"), Some("net.get_stacks"), None), http: Some("/v1/network/compiled"), tier: (ExposureTier::T0ReadOnly, "T0_READONLY"), flags: (false, false, true, false), schema: "maint.control.net_stacks.status.v1"),
    op_desc!(id: "control.net_stacks.diff", cli: ("net-stacks", Some("diff")), mcp: (Some("maint_control_plane"), Some("net.diff_stacks"), None), http: None, tier: (ExposureTier::T0ReadOnly, "T0_READONLY"), flags: (false, false, true, false), schema: "maint.control.net_stacks.diff.v1"),
    op_desc!(id: "control.net_stacks.env", cli: ("net-stacks", Some("env")), mcp: (Some("maint_control_plane"), Some("net.compile_diagnostics"), None), http: None, tier: (ExposureTier::T0ReadOnly, "T0_READONLY"), flags: (false, false, true, false), schema: "maint.control.net_stacks.env.v1"),
    op_desc!(id: "control.net_stacks.register", cli: ("net-stacks", Some("register")), mcp: (Some("maint_control_plane"), Some("net.register_stack"), None), http: None, tier: (ExposureTier::T1Reversible, "T2_USER_APPROVAL_GATED"), flags: (true, false, true, false), schema: "maint.control.net_stacks.register.v1"),
    op_desc!(id: "control.net_stacks.remove", cli: ("net-stacks", Some("remove")), mcp: (Some("maint_control_plane"), Some("net.remove_stack"), None), http: None, tier: (ExposureTier::T1Reversible, "T2_USER_APPROVAL_GATED"), flags: (true, false, false, true), schema: "maint.control.net_stacks.remove.v1"),
    op_desc!(id: "control.net_stacks.rollback", cli: ("net-stacks", Some("rollback")), mcp: (Some("maint_control_plane"), Some("net.rollback_lkg"), None), http: None, tier: (ExposureTier::T1Reversible, "T2_USER_APPROVAL_GATED"), flags: (true, false, true, false), schema: "maint.control.net_stacks.rollback.v1"),
    op_desc!(id: "control.net_stacks.sync", cli: ("net-stacks", Some("sync")), mcp: (Some("maint_control_plane"), Some("net.sync_stacks"), None), http: None, tier: (ExposureTier::T1Reversible, "T1_USER_AUTO_SAFE"), flags: (true, false, true, false), schema: "maint.control.net_stacks.sync.v1"),
    // --- Control Plane: General & Elevated ---
    op_desc!(id: "control.init", cli: ("init", None), mcp: (None, None, None), http: None, tier: (ExposureTier::T1Reversible, "T1_USER_AUTO_SAFE"), flags: (false, false, true, false), schema: "maint.control.init.v1"),
    op_desc!(id: "control.manual", cli: ("manual", None), mcp: (None, None, None), http: None, tier: (ExposureTier::T1Reversible, "T1_USER_AUTO_SAFE"), flags: (false, false, true, false), schema: "maint.control.manual.v1"),
    op_desc!(id: "control.sync_devmem", cli: ("sync-devmem", None), mcp: (None, None, None), http: None, tier: (ExposureTier::T1Reversible, "T1_USER_AUTO_SAFE"), flags: (false, false, true, false), schema: "maint.control.sync_devmem.v1"),
    op_desc!(id: "control.token_ledger", cli: ("token-ledger", None), mcp: (None, None, None), http: None, tier: (ExposureTier::T1Reversible, "T1_USER_AUTO_SAFE"), flags: (false, false, true, false), schema: "maint.control.token_ledger.v1"),
    op_desc!(id: "control.mcp_serve", cli: ("mcp-serve", None), mcp: (None, None, None), http: Some("/mcp"), tier: (ExposureTier::T1Reversible, "T1_USER_AUTO_SAFE"), flags: (false, true, true, false), schema: "maint.control.mcp_serve.v1"),
    op_desc!(id: "admin.deploy", cli: ("deploy", None), mcp: (None, None, None), http: None, tier: (ExposureTier::T2Elevated, "T3_ELEVATED_BATCH"), flags: (true, false, false, true), schema: "maint.admin.deploy.v1"),
    op_desc!(id: "admin.uac_batch", cli: ("uac-batch", None), mcp: (None, None, None), http: None, tier: (ExposureTier::T2Elevated, "T3_ELEVATED_BATCH"), flags: (true, false, false, true), schema: "maint.admin.uac_batch.v1"),
    op_desc!(id: "admin.uac_worker", cli: ("uac-worker", None), mcp: (None, None, None), http: None, tier: (ExposureTier::T2Elevated, "T3_ELEVATED_BATCH"), flags: (true, false, false, true), schema: "maint.admin.uac_worker.v1"),
    op_desc!(id: "admin.doh", cli: ("doh", None), mcp: (None, None, None), http: None, tier: (ExposureTier::T2Elevated, "T3_ELEVATED_BATCH"), flags: (true, false, false, false), schema: "maint.admin.doh.v1"),
    op_desc!(id: "admin.doh.check", cli: ("doh", Some("check")), mcp: (None, None, None), http: None, tier: (ExposureTier::T0ReadOnly, "T0_READONLY"), flags: (false, false, true, false), schema: "maint.admin.doh.check.v1"),
    op_desc!(id: "admin.doh.status", cli: ("doh", Some("status")), mcp: (None, None, None), http: None, tier: (ExposureTier::T0ReadOnly, "T0_READONLY"), flags: (false, false, true, false), schema: "maint.admin.doh.status.v1"),
    op_desc!(id: "admin.doh.selftest", cli: ("doh", Some("selftest")), mcp: (None, None, None), http: None, tier: (ExposureTier::T0ReadOnly, "T0_READONLY"), flags: (false, false, true, false), schema: "maint.admin.doh.selftest.v1"),
    op_desc!(id: "admin.doh.ensure", cli: ("doh", Some("ensure")), mcp: (None, None, None), http: None, tier: (ExposureTier::T2Elevated, "T3_ELEVATED_BATCH"), flags: (true, false, true, false), schema: "maint.admin.doh.ensure.v1"),
    op_desc!(id: "admin.doh.apply", cli: ("doh", Some("apply")), mcp: (None, None, None), http: None, tier: (ExposureTier::T2Elevated, "T3_ELEVATED_BATCH"), flags: (true, false, true, false), schema: "maint.admin.doh.apply.v1"),
    op_desc!(id: "admin.doh.restore", cli: ("doh", Some("restore")), mcp: (None, None, None), http: None, tier: (ExposureTier::T2Elevated, "T3_ELEVATED_BATCH"), flags: (true, false, true, false), schema: "maint.admin.doh.restore.v1"),
    op_desc!(id: "admin.doh.nudge", cli: ("doh", Some("nudge")), mcp: (None, None, None), http: None, tier: (ExposureTier::T2Elevated, "T3_ELEVATED_BATCH"), flags: (true, false, true, false), schema: "maint.admin.doh.nudge.v1"),
    op_desc!(id: "admin.harden", cli: ("harden", None), mcp: (None, None, None), http: None, tier: (ExposureTier::T2Elevated, "T3_ELEVATED_BATCH"), flags: (true, false, false, true), schema: "maint.admin.harden.v1"),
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn operation_registry_ids_and_mcp_targets_are_unique() {
        let mut ids = BTreeSet::new();
        let mut cli_keys = BTreeSet::new();
        let mut mcp_triples = BTreeSet::new();
        for op in OPERATION_REGISTRY {
            assert!(ids.insert(op.id), "duplicate op id {}", op.id);
            assert!(
                cli_keys.insert((op.cli_command, op.cli_subcommand)),
                "duplicate cli key ({}, {:?})",
                op.cli_command,
                op.cli_subcommand
            );
            if let (Some(t), Some(a), Some(tgt)) = (op.mcp_tool, op.mcp_action, op.mcp_target) {
                assert!(
                    mcp_triples.insert((t, a, tgt)),
                    "duplicate mcp triple ({t}, {a}, {tgt})"
                );
            }
        }
        assert_eq!(
            lookup_mcp_operation_with_target("maint_observe", Some("inspect"), Some("tz_probe"))
                .map(|o| o.id),
            Some("observe.tz_probe")
        );
        assert_eq!(
            lookup_http_operation("/v1/runtime/capabilities").map(|o| o.id),
            Some("observe.capabilities")
        );
    }
}
