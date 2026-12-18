//! Compile-time static [`OPERATION_REGISTRY`] with domain-grouped numeric [`OperationId`]s
//! and compile-time sorted index tables for zero-allocation O(log N) lookup.

use maint_core::ExposureTier;

use super::op_id::{OperationId, fnv1a64_str};

/// Compile-time SSOT descriptor binding a logical Maint operation across CLI, MCP, Open Bus, and Kernel Governance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OperationDescriptor {
    pub op_code: OperationId,
    pub id: &'static str,
    pub id_hash: u64,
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
        code: $code:literal,
        id: $id:literal,
        cli: ($cmd:literal, $sub:expr),
        mcp: ($tool:expr, $act:expr, $tgt:expr),
        http: $http:expr,
        tier: ($tier:expr, $label:literal),
        flags: ($approve:expr, $stream:expr, $idem:expr, $destr:expr),
        schema: $schema:literal
    ) => {
        OperationDescriptor {
            op_code: OperationId($code),
            id: $id,
            id_hash: fnv1a64_str($id),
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

/// Unified static Operation Registry mapping top-level & subcommand operations across CLI, MCP, Open Bus, and Kernel Governance.
pub const OPERATION_REGISTRY: &[OperationDescriptor] = &[
    // --- 0x01xx Observe & 0x02xx Telemetry (T0 Read-Only) ---
    op_desc!(code: 0x0101, id: "observe.audit", cli: ("audit", None), mcp: (Some("maint_observe"), Some("audit"), None), http: Some("/v1/reports/audit-latest"), tier: (ExposureTier::T0ReadOnly, "T0_READONLY"), flags: (false, true, true, false), schema: "maint.observe.audit.v1"),
    op_desc!(code: 0x0102, id: "observe.capabilities", cli: ("capabilities", None), mcp: (Some("maint_observe"), Some("inspect"), Some("capabilities")), http: Some("/v1/runtime/capabilities"), tier: (ExposureTier::T0ReadOnly, "T0_READONLY"), flags: (false, false, true, false), schema: "maint.observe.capabilities.v1"),
    op_desc!(code: 0x0103, id: "observe.schema", cli: ("schema", None), mcp: (None, None, None), http: Some("/v1/telemetry/schema"), tier: (ExposureTier::T0ReadOnly, "T0_READONLY"), flags: (false, false, true, false), schema: "maint.protocol.schema.v1"),
    op_desc!(code: 0x0201, id: "observe.report", cli: ("report", None), mcp: (Some("maint_telemetry"), Some("logs"), None), http: Some("/v1/reports/logs"), tier: (ExposureTier::T0ReadOnly, "T0_READONLY"), flags: (false, false, true, false), schema: "maint.telemetry.report.v1"),
    op_desc!(code: 0x0202, id: "observe.report.gc", cli: ("report", Some("gc")), mcp: (Some("maint_telemetry"), Some("gc"), None), http: Some("/v1/reports/gc-trend"), tier: (ExposureTier::T0ReadOnly, "T0_READONLY"), flags: (false, false, true, false), schema: "maint.telemetry.gc.v1"),
    op_desc!(code: 0x0203, id: "observe.report.memcache", cli: ("report", Some("memcache")), mcp: (Some("maint_telemetry"), Some("memcache"), None), http: Some("/v1/reports/memcache"), tier: (ExposureTier::T0ReadOnly, "T0_READONLY"), flags: (false, false, true, false), schema: "maint.telemetry.memcache.v1"),
    op_desc!(code: 0x0204, id: "observe.report.logs", cli: ("report", Some("logs")), mcp: (Some("maint_telemetry"), Some("logs"), Some("summary")), http: Some("/v1/reports/logs"), tier: (ExposureTier::T0ReadOnly, "T0_READONLY"), flags: (false, false, true, false), schema: "maint.telemetry.logs.v1"),
    op_desc!(code: 0x0205, id: "observe.report.sessions", cli: ("report", Some("sessions")), mcp: (Some("maint_telemetry"), Some("sessions"), None), http: None, tier: (ExposureTier::T0ReadOnly, "T0_READONLY"), flags: (false, false, true, false), schema: "maint.telemetry.sessions.v1"),
    op_desc!(code: 0x0206, id: "observe.report.digest", cli: ("report", Some("digest")), mcp: (Some("maint_telemetry"), Some("digest"), None), http: Some("/v1/telemetry/snapshot"), tier: (ExposureTier::T0ReadOnly, "T0_READONLY"), flags: (false, false, true, false), schema: "maint.telemetry.digest.v1"),
    op_desc!(code: 0x0207, id: "observe.digest", cli: ("digest", None), mcp: (Some("maint_telemetry"), Some("digest"), Some("snapshot")), http: Some("/v1/telemetry/snapshot"), tier: (ExposureTier::T0ReadOnly, "T0_READONLY"), flags: (false, false, true, false), schema: "maint.telemetry.digest.v1"),
    op_desc!(code: 0x0104, id: "observe.context", cli: ("context", None), mcp: (Some("maint_observe"), Some("inspect"), Some("context")), http: None, tier: (ExposureTier::T0ReadOnly, "T0_READONLY"), flags: (false, false, true, false), schema: "maint.observe.context.v1"),
    op_desc!(code: 0x0105, id: "observe.net_verify", cli: ("net-verify", None), mcp: (Some("maint_observe"), Some("inspect"), Some("net_verify")), http: None, tier: (ExposureTier::T0ReadOnly, "T0_READONLY"), flags: (false, false, true, false), schema: "maint.observe.net_verify.v1"),
    op_desc!(code: 0x0106, id: "observe.tz_probe", cli: ("tz-probe", None), mcp: (Some("maint_observe"), Some("inspect"), Some("tz_probe")), http: None, tier: (ExposureTier::T0ReadOnly, "T0_READONLY"), flags: (false, false, true, false), schema: "maint.observe.tz_probe.v1"),
    op_desc!(code: 0x0107, id: "observe.docs_verify", cli: ("docs-verify", None), mcp: (Some("maint_observe"), Some("inspect"), Some("docs_verify")), http: None, tier: (ExposureTier::T0ReadOnly, "T0_READONLY"), flags: (false, false, true, false), schema: "maint.observe.docs_verify.v1"),
    op_desc!(code: 0x0108, id: "observe.releases", cli: ("releases", None), mcp: (Some("maint_observe"), Some("inspect"), Some("releases")), http: None, tier: (ExposureTier::T0ReadOnly, "T0_READONLY"), flags: (false, false, true, false), schema: "maint.observe.releases.v1"),
    op_desc!(code: 0x0109, id: "observe.verify_prod", cli: ("verify-prod", None), mcp: (Some("maint_observe"), Some("inspect"), Some("verify_prod")), http: None, tier: (ExposureTier::T0ReadOnly, "T0_READONLY"), flags: (false, false, true, false), schema: "maint.observe.verify_prod.v1"),
    op_desc!(code: 0x0208, id: "observe.telemetry_discovery", cli: ("schema", Some("discovery")), mcp: (Some("maint_observe"), Some("inspect"), Some("telemetry_discovery")), http: Some("/v1/telemetry/discovery"), tier: (ExposureTier::T0ReadOnly, "T0_READONLY"), flags: (false, false, true, false), schema: "maint.telemetry.discovery.v1"),
    op_desc!(code: 0x0209, id: "observe.logs_health", cli: ("report", Some("logs-health")), mcp: (Some("maint_observe"), Some("inspect"), Some("logs_health")), http: Some("/v1/logs/health"), tier: (ExposureTier::T0ReadOnly, "T0_READONLY"), flags: (false, false, true, false), schema: "maint.logs.health.v1"),
    op_desc!(code: 0x020A, id: "observe.telemetry", cli: ("audit", Some("telemetry")), mcp: (Some("maint_observe"), Some("inspect"), Some("telemetry")), http: None, tier: (ExposureTier::T0ReadOnly, "T0_READONLY"), flags: (false, false, true, false), schema: "maint.observe.telemetry.v1"),
    op_desc!(code: 0x010A, id: "observe.peers", cli: ("audit", Some("peers")), mcp: (Some("maint_observe"), Some("inspect"), Some("peers")), http: None, tier: (ExposureTier::T0ReadOnly, "T0_READONLY"), flags: (false, false, true, false), schema: "maint.observe.peers.v1"),
    // --- 0x04xx Control Plane (Peer/Bus/Scope) & 0x05xx Governance ---
    op_desc!(code: 0x0401, id: "control.peer_status", cli: ("peer", Some("status")), mcp: (Some("maint_control_plane"), Some("peer.status"), None), http: None, tier: (ExposureTier::T0ReadOnly, "T0_READONLY"), flags: (false, false, true, false), schema: "maint.control.peer_status.v1"),
    op_desc!(code: 0x0402, id: "control.peer_dispatch", cli: ("peer", Some("dispatch")), mcp: (Some("maint_control_plane"), Some("peer.dispatch"), None), http: None, tier: (ExposureTier::T1Reversible, "T1_USER_AUTO_SAFE"), flags: (true, false, true, false), schema: "maint.control.peer_dispatch.v1"),
    op_desc!(code: 0x0403, id: "control.peer_wake", cli: ("peer", Some("wake")), mcp: (Some("maint_control_plane"), Some("peer.wake"), None), http: None, tier: (ExposureTier::T1Reversible, "T1_USER_AUTO_SAFE"), flags: (true, false, true, false), schema: "maint.control.peer_wake.v1"),
    op_desc!(code: 0x0404, id: "control.bus_wake", cli: ("bus", Some("wake")), mcp: (Some("maint_control_plane"), Some("bus.wake"), None), http: None, tier: (ExposureTier::T1Reversible, "T1_USER_AUTO_SAFE"), flags: (true, false, true, false), schema: "maint.control.bus_wake.v1"),
    op_desc!(code: 0x0501, id: "control.scope_check", cli: ("scope", Some("check")), mcp: (Some("maint_control_plane"), Some("scope.check"), None), http: None, tier: (ExposureTier::T0ReadOnly, "T0_READONLY"), flags: (false, false, true, false), schema: "maint.control.scope_check.v1"),
    op_desc!(code: 0x0502, id: "control.gov.presets", cli: ("gov", Some("presets")), mcp: (Some("maint_control_plane"), Some("gov.presets"), None), http: None, tier: (ExposureTier::T0ReadOnly, "T0_READONLY"), flags: (false, false, true, false), schema: "maint.control.gov.presets.v4"),
    op_desc!(code: 0x0503, id: "control.gov.inspect", cli: ("gov", Some("inspect")), mcp: (Some("maint_control_plane"), Some("gov.inspect"), None), http: None, tier: (ExposureTier::T0ReadOnly, "T0_READONLY"), flags: (false, false, true, false), schema: "maint.control.gov.inspect.v4"),
    op_desc!(code: 0x0504, id: "control.gov.plan_apply", cli: ("gov", Some("plan-apply")), mcp: (Some("maint_control_plane"), Some("gov.plan_apply"), None), http: None, tier: (ExposureTier::T0ReadOnly, "T0_READONLY"), flags: (false, false, true, false), schema: "maint.control.gov.plan_apply.v4"),
    op_desc!(code: 0x0505, id: "control.gov.apply", cli: ("gov", Some("apply")), mcp: (Some("maint_control_plane"), Some("gov.apply"), None), http: None, tier: (ExposureTier::T1Reversible, "T1_USER_AUTO_SAFE"), flags: (true, false, true, false), schema: "maint.control.gov.apply.v4"),
    op_desc!(code: 0x0506, id: "control.gov.rollback", cli: ("gov", Some("rollback")), mcp: (Some("maint_control_plane"), Some("gov.rollback"), None), http: None, tier: (ExposureTier::T1Reversible, "T1_USER_AUTO_SAFE"), flags: (true, false, true, false), schema: "maint.control.gov.rollback.v4"),
    op_desc!(code: 0x010B, id: "observe.self_test", cli: ("self-test", None), mcp: (None, None, None), http: None, tier: (ExposureTier::T0ReadOnly, "T0_READONLY"), flags: (false, false, true, false), schema: "maint.observe.self_test.v1"),
    // --- 0x03xx Reversible Remediation ---
    op_desc!(code: 0x0301, id: "remediate.plan", cli: ("plan", None), mcp: (Some("maint_remediate"), Some("plan"), None), http: None, tier: (ExposureTier::T0ReadOnly, "T0_READONLY"), flags: (false, true, true, false), schema: "maint.remediate.plan.v1"),
    op_desc!(code: 0x0302, id: "remediate.apply", cli: ("apply", None), mcp: (Some("maint_remediate"), Some("apply_plan"), None), http: None, tier: (ExposureTier::T1Reversible, "T1_USER_AUTO_SAFE"), flags: (true, false, false, true), schema: "maint.remediate.apply.v1"),
    op_desc!(code: 0x0303, id: "remediate.rollback", cli: ("rollback", None), mcp: (Some("maint_remediate"), Some("rollback_plan"), None), http: None, tier: (ExposureTier::T1Reversible, "T1_USER_AUTO_SAFE"), flags: (false, false, true, false), schema: "maint.remediate.rollback.v1"),
    op_desc!(code: 0x0304, id: "remediate.purge_quarantine", cli: ("plan", Some("purge")), mcp: (Some("maint_remediate"), Some("purge_quarantine"), None), http: None, tier: (ExposureTier::T1Reversible, "T1_USER_AUTO_SAFE"), flags: (true, false, false, true), schema: "maint.remediate.purge_quarantine.v1"),
    op_desc!(code: 0x0305, id: "remediate.clean", cli: ("clean", None), mcp: (Some("maint_remediate"), Some("clean"), None), http: None, tier: (ExposureTier::T1Reversible, "T1_USER_AUTO_SAFE"), flags: (true, false, false, true), schema: "maint.remediate.clean.v1"),
    op_desc!(code: 0x0306, id: "remediate.autogc", cli: ("autogc", None), mcp: (Some("maint_remediate"), Some("autogc"), None), http: None, tier: (ExposureTier::T1Reversible, "T1_USER_AUTO_SAFE"), flags: (true, true, false, true), schema: "maint.remediate.autogc.v1"),
    op_desc!(code: 0x0307, id: "remediate.governor", cli: ("governor", None), mcp: (Some("maint_remediate"), Some("governor"), None), http: None, tier: (ExposureTier::T1Reversible, "T1_USER_AUTO_SAFE"), flags: (true, false, true, false), schema: "maint.remediate.governor.v1"),
    op_desc!(code: 0x0308, id: "remediate.dedup", cli: ("dedup", None), mcp: (Some("maint_remediate"), Some("dedup"), None), http: None, tier: (ExposureTier::T1Reversible, "T1_USER_AUTO_SAFE"), flags: (true, true, true, false), schema: "maint.remediate.dedup.v1"),
    op_desc!(code: 0x0309, id: "remediate.distill", cli: ("distill", None), mcp: (Some("maint_remediate"), Some("distill"), None), http: None, tier: (ExposureTier::T1Reversible, "T1_USER_AUTO_SAFE"), flags: (false, false, true, false), schema: "maint.remediate.distill.v1"),
    // --- 0x04xx Control Plane: Daemon ---
    op_desc!(code: 0x0410, id: "control.daemon", cli: ("daemon", None), mcp: (Some("maint_control_plane"), None, None), http: Some("/v1/runtime/daemons"), tier: (ExposureTier::T1Reversible, "T1_MIXED_SUBCOMMAND"), flags: (false, false, true, false), schema: "maint.control.daemon.v1"),
    op_desc!(code: 0x0411, id: "control.daemon.status", cli: ("daemon", Some("status")), mcp: (Some("maint_control_plane"), Some("daemon.status"), None), http: Some("/v1/runtime/daemons"), tier: (ExposureTier::T0ReadOnly, "T0_READONLY"), flags: (false, false, true, false), schema: "maint.control.daemon.status.v1"),
    op_desc!(code: 0x0412, id: "control.daemon.reload", cli: ("daemon", Some("reload")), mcp: (Some("maint_control_plane"), Some("daemon.reload"), None), http: None, tier: (ExposureTier::T1Reversible, "T1_USER_AUTO_SAFE"), flags: (true, false, true, false), schema: "maint.control.daemon.reload.v1"),
    // --- 0x04xx Control Plane: Config ---
    op_desc!(code: 0x0420, id: "control.config", cli: ("config", None), mcp: (Some("maint_control_plane"), Some("config.inventory"), None), http: Some("/v1/config/domains"), tier: (ExposureTier::T1Reversible, "T1_MIXED_SUBCOMMAND"), flags: (false, false, true, false), schema: "maint.control.config.v1"),
    op_desc!(code: 0x0421, id: "control.config.inventory", cli: ("config", Some("inventory")), mcp: (Some("maint_control_plane"), Some("config.inventory"), None), http: None, tier: (ExposureTier::T0ReadOnly, "T0_READONLY"), flags: (false, false, true, false), schema: "maint.control.config.inventory.v1"),
    op_desc!(code: 0x0422, id: "control.config.domains", cli: ("config", Some("domains")), mcp: (Some("maint_control_plane"), Some("config.domains"), None), http: Some("/v1/config/domains"), tier: (ExposureTier::T0ReadOnly, "T0_READONLY"), flags: (false, false, true, false), schema: "maint.control.config.domains.v1"),
    op_desc!(code: 0x0423, id: "control.config.get", cli: ("config", Some("get")), mcp: (Some("maint_control_plane"), Some("config.get"), None), http: None, tier: (ExposureTier::T0ReadOnly, "T0_READONLY"), flags: (false, false, true, false), schema: "maint.control.config.get.v1"),
    op_desc!(code: 0x0424, id: "control.config.schema", cli: ("config", Some("schema")), mcp: (Some("maint_control_plane"), Some("config.schema"), None), http: None, tier: (ExposureTier::T0ReadOnly, "T0_READONLY"), flags: (false, false, true, false), schema: "maint.control.config.schema.v1"),
    op_desc!(code: 0x0425, id: "control.config.doctor", cli: ("config", Some("doctor")), mcp: (Some("maint_control_plane"), Some("config.doctor"), None), http: None, tier: (ExposureTier::T0ReadOnly, "T0_READONLY"), flags: (false, false, true, false), schema: "maint.control.config.doctor.v1"),
    op_desc!(code: 0x0426, id: "control.config.patch", cli: ("config", Some("patch")), mcp: (Some("maint_control_plane"), Some("config.patch"), None), http: None, tier: (ExposureTier::T1Reversible, "T1_USER_AUTO_SAFE"), flags: (true, false, true, false), schema: "maint.control.config.patch.v1"),
    op_desc!(code: 0x0427, id: "control.config.reset_overlay", cli: ("config", Some("reset-overlay")), mcp: (Some("maint_control_plane"), Some("config.reset_overlay"), None), http: None, tier: (ExposureTier::T1Reversible, "T1_USER_AUTO_SAFE"), flags: (true, false, false, true), schema: "maint.control.config.reset_overlay.v1"),
    op_desc!(code: 0x0428, id: "control.config.split_local", cli: ("config", Some("split-local")), mcp: (None, None, None), http: None, tier: (ExposureTier::T1Reversible, "T2_USER_APPROVAL_GATED"), flags: (true, false, false, false), schema: "maint.control.config.split_local.v1"),
    // --- 0x04xx Control Plane: Zones & Storage Policy ---
    op_desc!(code: 0x0430, id: "control.zones", cli: ("zones", None), mcp: (Some("maint_storage_policy"), None, None), http: None, tier: (ExposureTier::T1Reversible, "T1_MIXED_SUBCOMMAND"), flags: (false, false, true, false), schema: "maint.control.zones.v1"),
    op_desc!(code: 0x0431, id: "control.zones.list", cli: ("zones", Some("list")), mcp: (Some("maint_storage_policy"), Some("list"), None), http: None, tier: (ExposureTier::T0ReadOnly, "T0_READONLY"), flags: (false, false, true, false), schema: "maint.control.zones.list.v1"),
    op_desc!(code: 0x0432, id: "control.zones.probe", cli: ("zones", Some("probe")), mcp: (Some("maint_observe"), Some("inspect"), Some("zones")), http: None, tier: (ExposureTier::T0ReadOnly, "T0_READONLY"), flags: (false, false, true, false), schema: "maint.control.zones.probe.v1"),
    op_desc!(code: 0x0433, id: "control.zones.discover_autogc", cli: ("zones", Some("discover-autogc")), mcp: (Some("maint_observe"), Some("inspect"), Some("autogc")), http: None, tier: (ExposureTier::T0ReadOnly, "T0_READONLY"), flags: (false, false, true, false), schema: "maint.control.zones.discover_autogc.v1"),
    op_desc!(code: 0x0434, id: "control.zones.register_autogc", cli: ("zones", Some("register-autogc")), mcp: (Some("maint_storage_policy"), Some("register_autogc_path"), None), http: None, tier: (ExposureTier::T1Reversible, "T1_USER_AUTO_SAFE"), flags: (true, false, true, false), schema: "maint.control.zones.register_autogc.v1"),
    op_desc!(code: 0x0435, id: "control.zones.unregister_autogc", cli: ("zones", Some("unregister-autogc")), mcp: (Some("maint_storage_policy"), Some("unregister_autogc_path"), None), http: None, tier: (ExposureTier::T1Reversible, "T1_USER_AUTO_SAFE"), flags: (true, false, true, true), schema: "maint.control.zones.unregister_autogc.v1"),
    // --- 0x04xx Control Plane: Tasks ---
    op_desc!(code: 0x0440, id: "control.tasks", cli: ("tasks", None), mcp: (Some("maint_control_plane"), Some("tasks.status"), None), http: None, tier: (ExposureTier::T1Reversible, "T1_MIXED_SUBCOMMAND"), flags: (false, false, true, false), schema: "maint.control.tasks.v1"),
    op_desc!(code: 0x0441, id: "control.tasks.status", cli: ("tasks", Some("status")), mcp: (Some("maint_control_plane"), Some("tasks.status"), None), http: None, tier: (ExposureTier::T0ReadOnly, "T0_READONLY"), flags: (false, false, true, false), schema: "maint.control.tasks.status.v1"),
    op_desc!(code: 0x0442, id: "control.tasks.register", cli: ("tasks", Some("register")), mcp: (Some("maint_control_plane"), Some("tasks.register"), None), http: None, tier: (ExposureTier::T1Reversible, "T2_USER_APPROVAL_GATED"), flags: (true, false, true, false), schema: "maint.control.tasks.register.v1"),
    op_desc!(code: 0x0443, id: "control.tasks.unregister", cli: ("tasks", Some("unregister")), mcp: (Some("maint_control_plane"), Some("tasks.unregister"), None), http: None, tier: (ExposureTier::T1Reversible, "T2_USER_APPROVAL_GATED"), flags: (true, false, false, true), schema: "maint.control.tasks.unregister.v1"),
    op_desc!(code: 0x0444, id: "control.tasks.run", cli: ("tasks", Some("run")), mcp: (Some("maint_control_plane"), Some("tasks.run"), None), http: None, tier: (ExposureTier::T1Reversible, "T1_USER_AUTO_SAFE"), flags: (true, false, false, false), schema: "maint.control.tasks.run.v1"),
    op_desc!(code: 0x0445, id: "control.tasks.stop", cli: ("tasks", Some("stop")), mcp: (Some("maint_control_plane"), Some("tasks.stop"), None), http: None, tier: (ExposureTier::T1Reversible, "T1_USER_AUTO_SAFE"), flags: (true, false, true, false), schema: "maint.control.tasks.stop.v1"),
    op_desc!(code: 0x0446, id: "control.tasks.enable", cli: ("tasks", Some("enable")), mcp: (Some("maint_control_plane"), Some("tasks.enable"), None), http: None, tier: (ExposureTier::T1Reversible, "T1_USER_AUTO_SAFE"), flags: (true, false, true, false), schema: "maint.control.tasks.enable.v1"),
    op_desc!(code: 0x0447, id: "control.tasks.disable", cli: ("tasks", Some("disable")), mcp: (Some("maint_control_plane"), Some("tasks.disable"), None), http: None, tier: (ExposureTier::T1Reversible, "T1_USER_AUTO_SAFE"), flags: (true, false, true, false), schema: "maint.control.tasks.disable.v1"),
    op_desc!(code: 0x0448, id: "control.tasks.install", cli: ("tasks", Some("install")), mcp: (Some("maint_control_plane"), Some("tasks.install_all"), None), http: None, tier: (ExposureTier::T2Elevated, "T3_ELEVATED_BATCH"), flags: (true, false, true, false), schema: "maint.control.tasks.install.v1"),
    op_desc!(code: 0x0449, id: "control.tasks.uninstall", cli: ("tasks", Some("uninstall")), mcp: (Some("maint_control_plane"), Some("tasks.uninstall_all"), None), http: None, tier: (ExposureTier::T2Elevated, "T3_ELEVATED_BATCH"), flags: (true, false, false, true), schema: "maint.control.tasks.uninstall.v1"),
    // --- 0x04xx Control Plane: Companion & Extensions ---
    op_desc!(code: 0x0450, id: "control.companion", cli: ("companion", None), mcp: (Some("maint_extensions"), None, None), http: Some("/v1/extensions/topology"), tier: (ExposureTier::T1Reversible, "T1_MIXED_SUBCOMMAND"), flags: (false, false, true, false), schema: "maint.control.companion.v1"),
    op_desc!(code: 0x0451, id: "control.companion.status", cli: ("companion", Some("status")), mcp: (Some("maint_extensions"), Some("list_companions"), None), http: None, tier: (ExposureTier::T0ReadOnly, "T0_READONLY"), flags: (false, false, true, false), schema: "maint.control.companion.status.v1"),
    op_desc!(code: 0x0452, id: "control.companion.logs", cli: ("companion", Some("logs")), mcp: (Some("maint_extensions"), Some("companion_logs"), None), http: None, tier: (ExposureTier::T0ReadOnly, "T0_READONLY"), flags: (false, false, true, false), schema: "maint.control.companion.logs.v1"),
    op_desc!(code: 0x0453, id: "control.companion.topology", cli: ("companion", Some("topology")), mcp: (Some("maint_extensions"), Some("topology"), None), http: Some("/v1/extensions/topology"), tier: (ExposureTier::T0ReadOnly, "T0_READONLY"), flags: (false, false, true, false), schema: "maint.control.companion.topology.v1"),
    op_desc!(code: 0x0454, id: "control.companion.register", cli: ("companion", Some("register")), mcp: (Some("maint_extensions"), Some("register_companion"), None), http: None, tier: (ExposureTier::T1Reversible, "T1_USER_AUTO_SAFE"), flags: (true, false, true, false), schema: "maint.control.companion.register.v1"),
    op_desc!(code: 0x0455, id: "control.companion.remove", cli: ("companion", Some("remove")), mcp: (Some("maint_extensions"), Some("remove_companion"), None), http: None, tier: (ExposureTier::T1Reversible, "T1_USER_AUTO_SAFE"), flags: (true, false, false, true), schema: "maint.control.companion.remove.v1"),
    op_desc!(code: 0x0456, id: "control.companion.pause", cli: ("companion", Some("pause")), mcp: (Some("maint_extensions"), Some("pause_companion"), None), http: None, tier: (ExposureTier::T1Reversible, "T1_USER_AUTO_SAFE"), flags: (true, false, true, false), schema: "maint.control.companion.pause.v1"),
    op_desc!(code: 0x0457, id: "control.companion.resume", cli: ("companion", Some("resume")), mcp: (Some("maint_extensions"), Some("resume_companion"), None), http: None, tier: (ExposureTier::T1Reversible, "T1_USER_AUTO_SAFE"), flags: (true, false, true, false), schema: "maint.control.companion.resume.v1"),
    op_desc!(code: 0x0458, id: "control.companion.sync", cli: ("companion", Some("sync")), mcp: (Some("maint_extensions"), Some("sync_companion"), None), http: None, tier: (ExposureTier::T1Reversible, "T1_USER_AUTO_SAFE"), flags: (true, false, true, false), schema: "maint.control.companion.sync.v1"),
    op_desc!(code: 0x0459, id: "control.companion.stop", cli: ("companion", Some("stop")), mcp: (Some("maint_extensions"), Some("stop_companion"), None), http: None, tier: (ExposureTier::T1Reversible, "T1_USER_AUTO_SAFE"), flags: (true, false, false, true), schema: "maint.control.companion.stop.v1"),
    op_desc!(code: 0x045A, id: "control.companion.circuit_reset", cli: ("companion", Some("circuit-reset")), mcp: (Some("maint_extensions"), Some("reset_companion_circuit"), None), http: None, tier: (ExposureTier::T1Reversible, "T1_USER_AUTO_SAFE"), flags: (true, false, true, false), schema: "maint.control.companion.circuit_reset.v1"),
    // --- 0x04xx Control Plane: Network Stacks ---
    op_desc!(code: 0x0460, id: "control.net_stacks", cli: ("net-stacks", None), mcp: (Some("maint_control_plane"), Some("net.get_stacks"), None), http: Some("/v1/network/compiled"), tier: (ExposureTier::T1Reversible, "T1_MIXED_SUBCOMMAND"), flags: (false, false, true, false), schema: "maint.control.net_stacks.v1"),
    op_desc!(code: 0x0461, id: "control.net_stacks.status", cli: ("net-stacks", Some("status")), mcp: (Some("maint_control_plane"), Some("net.get_stacks"), None), http: Some("/v1/network/compiled"), tier: (ExposureTier::T0ReadOnly, "T0_READONLY"), flags: (false, false, true, false), schema: "maint.control.net_stacks.status.v1"),
    op_desc!(code: 0x0462, id: "control.net_stacks.diff", cli: ("net-stacks", Some("diff")), mcp: (Some("maint_control_plane"), Some("net.diff_stacks"), None), http: None, tier: (ExposureTier::T0ReadOnly, "T0_READONLY"), flags: (false, false, true, false), schema: "maint.control.net_stacks.diff.v1"),
    op_desc!(code: 0x0463, id: "control.net_stacks.env", cli: ("net-stacks", Some("env")), mcp: (Some("maint_control_plane"), Some("net.compile_diagnostics"), None), http: None, tier: (ExposureTier::T0ReadOnly, "T0_READONLY"), flags: (false, false, true, false), schema: "maint.control.net_stacks.env.v1"),
    op_desc!(code: 0x0464, id: "control.net_stacks.register", cli: ("net-stacks", Some("register")), mcp: (Some("maint_control_plane"), Some("net.register_stack"), None), http: None, tier: (ExposureTier::T1Reversible, "T2_USER_APPROVAL_GATED"), flags: (true, false, true, false), schema: "maint.control.net_stacks.register.v1"),
    op_desc!(code: 0x0465, id: "control.net_stacks.remove", cli: ("net-stacks", Some("remove")), mcp: (Some("maint_control_plane"), Some("net.remove_stack"), None), http: None, tier: (ExposureTier::T1Reversible, "T2_USER_APPROVAL_GATED"), flags: (true, false, false, true), schema: "maint.control.net_stacks.remove.v1"),
    op_desc!(code: 0x0466, id: "control.net_stacks.rollback", cli: ("net-stacks", Some("rollback")), mcp: (Some("maint_control_plane"), Some("net.rollback_lkg"), None), http: None, tier: (ExposureTier::T1Reversible, "T2_USER_APPROVAL_GATED"), flags: (true, false, true, false), schema: "maint.control.net_stacks.rollback.v1"),
    op_desc!(code: 0x0467, id: "control.net_stacks.sync", cli: ("net-stacks", Some("sync")), mcp: (Some("maint_control_plane"), Some("net.sync_stacks"), None), http: None, tier: (ExposureTier::T1Reversible, "T1_USER_AUTO_SAFE"), flags: (true, false, true, false), schema: "maint.control.net_stacks.sync.v1"),
    // --- 0x04xx General Control & 0x06xx Elevated Admin ---
    op_desc!(code: 0x0470, id: "control.init", cli: ("init", None), mcp: (None, None, None), http: None, tier: (ExposureTier::T1Reversible, "T1_USER_AUTO_SAFE"), flags: (false, false, true, false), schema: "maint.control.init.v1"),
    op_desc!(code: 0x0471, id: "control.manual", cli: ("manual", None), mcp: (None, None, None), http: None, tier: (ExposureTier::T1Reversible, "T1_USER_AUTO_SAFE"), flags: (false, false, true, false), schema: "maint.control.manual.v1"),
    op_desc!(code: 0x0472, id: "control.sync_memory_bridge", cli: ("sync-memory-bridge", None), mcp: (None, None, None), http: None, tier: (ExposureTier::T1Reversible, "T1_USER_AUTO_SAFE"), flags: (false, false, true, false), schema: "maint.control.sync_memory_bridge.v1"),
    op_desc!(code: 0x0473, id: "control.token_ledger", cli: ("token-ledger", None), mcp: (None, None, None), http: None, tier: (ExposureTier::T1Reversible, "T1_USER_AUTO_SAFE"), flags: (false, false, true, false), schema: "maint.control.token_ledger.v1"),
    op_desc!(code: 0x0474, id: "control.mcp_serve", cli: ("mcp-serve", None), mcp: (None, None, None), http: Some("/mcp"), tier: (ExposureTier::T1Reversible, "T1_USER_AUTO_SAFE"), flags: (false, true, true, false), schema: "maint.control.mcp_serve.v1"),
    op_desc!(code: 0x0601, id: "admin.deploy", cli: ("deploy", None), mcp: (None, None, None), http: None, tier: (ExposureTier::T2Elevated, "T3_ELEVATED_BATCH"), flags: (true, false, false, true), schema: "maint.admin.deploy.v1"),
    op_desc!(code: 0x0602, id: "admin.uac_batch", cli: ("uac-batch", None), mcp: (None, None, None), http: None, tier: (ExposureTier::T2Elevated, "T3_ELEVATED_BATCH"), flags: (true, false, false, true), schema: "maint.admin.uac_batch.v1"),
    op_desc!(code: 0x0603, id: "admin.uac_worker", cli: ("uac-worker", None), mcp: (None, None, None), http: None, tier: (ExposureTier::T2Elevated, "T3_ELEVATED_BATCH"), flags: (true, false, false, true), schema: "maint.admin.uac_worker.v1"),
    op_desc!(code: 0x0604, id: "admin.doh", cli: ("doh", None), mcp: (None, None, None), http: None, tier: (ExposureTier::T2Elevated, "T3_ELEVATED_BATCH"), flags: (true, false, false, false), schema: "maint.admin.doh.v1"),
    op_desc!(code: 0x0605, id: "admin.doh.check", cli: ("doh", Some("check")), mcp: (None, None, None), http: None, tier: (ExposureTier::T0ReadOnly, "T0_READONLY"), flags: (false, false, true, false), schema: "maint.admin.doh.check.v1"),
    op_desc!(code: 0x0606, id: "admin.doh.status", cli: ("doh", Some("status")), mcp: (None, None, None), http: None, tier: (ExposureTier::T0ReadOnly, "T0_READONLY"), flags: (false, false, true, false), schema: "maint.admin.doh.status.v1"),
    op_desc!(code: 0x0607, id: "admin.doh.selftest", cli: ("doh", Some("selftest")), mcp: (None, None, None), http: None, tier: (ExposureTier::T0ReadOnly, "T0_READONLY"), flags: (false, false, true, false), schema: "maint.admin.doh.selftest.v1"),
    op_desc!(code: 0x0608, id: "admin.doh.ensure", cli: ("doh", Some("ensure")), mcp: (None, None, None), http: None, tier: (ExposureTier::T2Elevated, "T3_ELEVATED_BATCH"), flags: (true, false, true, false), schema: "maint.admin.doh.ensure.v1"),
    op_desc!(code: 0x0609, id: "admin.doh.apply", cli: ("doh", Some("apply")), mcp: (None, None, None), http: None, tier: (ExposureTier::T2Elevated, "T3_ELEVATED_BATCH"), flags: (true, false, true, false), schema: "maint.admin.doh.apply.v1"),
    op_desc!(code: 0x060A, id: "admin.doh.restore", cli: ("doh", Some("restore")), mcp: (None, None, None), http: None, tier: (ExposureTier::T2Elevated, "T3_ELEVATED_BATCH"), flags: (true, false, true, false), schema: "maint.admin.doh.restore.v1"),
    op_desc!(code: 0x060B, id: "admin.doh.nudge", cli: ("doh", Some("nudge")), mcp: (None, None, None), http: None, tier: (ExposureTier::T2Elevated, "T3_ELEVATED_BATCH"), flags: (true, false, true, false), schema: "maint.admin.doh.nudge.v1"),
    op_desc!(code: 0x060C, id: "admin.harden", cli: ("harden", None), mcp: (None, None, None), http: None, tier: (ExposureTier::T2Elevated, "T3_ELEVATED_BATCH"), flags: (true, false, false, true), schema: "maint.admin.harden.v1"),
];

const OP_COUNT: usize = OPERATION_REGISTRY.len();

const fn build_sorted_code_index() -> [(u16, u16); OP_COUNT] {
    let mut arr = [(0u16, 0u16); OP_COUNT];
    let mut i = 0usize;
    while i < OP_COUNT {
        arr[i] = (OPERATION_REGISTRY[i].op_code.0, i as u16);
        i += 1;
    }
    // Compile-time insertion sort (O(N^2) at const-eval over ~100 entries).
    let mut a = 1usize;
    while a < OP_COUNT {
        let key = arr[a];
        let mut b = a;
        while b > 0 && arr[b - 1].0 > key.0 {
            arr[b] = arr[b - 1];
            b -= 1;
        }
        arr[b] = key;
        a += 1;
    }
    arr
}

const fn build_sorted_name_hash_index() -> [(u64, u16); OP_COUNT] {
    let mut arr = [(0u64, 0u16); OP_COUNT];
    let mut i = 0usize;
    while i < OP_COUNT {
        arr[i] = (OPERATION_REGISTRY[i].id_hash, i as u16);
        i += 1;
    }
    let mut a = 1usize;
    while a < OP_COUNT {
        let key = arr[a];
        let mut b = a;
        while b > 0 && arr[b - 1].0 > key.0 {
            arr[b] = arr[b - 1];
            b -= 1;
        }
        arr[b] = key;
        a += 1;
    }
    arr
}

const OP_BY_CODE_SORTED: [(u16, u16); OP_COUNT] = build_sorted_code_index();
const OP_BY_HASH_SORTED: [(u64, u16); OP_COUNT] = build_sorted_name_hash_index();

// Compile-time bijection invariant: all numeric opcodes are non-zero and strictly unique.
const _: () = {
    let mut i = 0usize;
    while i < OP_COUNT {
        assert!(OP_BY_CODE_SORTED[i].0 != 0);
        if i > 0 {
            assert!(OP_BY_CODE_SORTED[i].0 > OP_BY_CODE_SORTED[i - 1].0);
        }
        i += 1;
    }
};

/// Zero-allocation O(log N) lookup by numeric [`OperationId`] (<= 7 comparisons).
#[inline]
#[must_use]
pub fn lookup_operation_by_id(op_id: OperationId) -> Option<&'static OperationDescriptor> {
    let pos = OP_BY_CODE_SORTED
        .binary_search_by_key(&op_id.0, |&(code, _)| code)
        .ok()?;
    Some(&OPERATION_REGISTRY[OP_BY_CODE_SORTED[pos].1 as usize])
}

/// Zero-allocation O(log N) lookup by canonical string operation ID (e.g. `"observe.capabilities"`).
#[inline]
#[must_use]
pub fn lookup_operation_by_name(id: &str) -> Option<&'static OperationDescriptor> {
    let h = fnv1a64_str(id);
    let mut pos = OP_BY_HASH_SORTED.partition_point(|&(hash, _)| hash < h);
    while pos < OP_COUNT && OP_BY_HASH_SORTED[pos].0 == h {
        let desc = &OPERATION_REGISTRY[OP_BY_HASH_SORTED[pos].1 as usize];
        if desc.id == id {
            return Some(desc);
        }
        pos += 1;
    }
    None
}
