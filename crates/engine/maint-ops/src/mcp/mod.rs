use crate::agent_ops::{
    build_capabilities_payload, build_daemon_status_payload, resolve_setup_dir,
};
use crate::config::{
    ConfigTargetKind, config_domains, config_get, config_inventory, config_patch_or_set,
    config_reset_overlay, config_schema_summary, resolve_target_and_domain,
};
use crate::services::trigger_daemon_reload_and_verify;
use crate::tasks::{
    TaskControlOp, run_task_control, run_task_register_scoped, run_task_unregister_scoped,
    run_tasks_install_with_opts, run_tasks_status_filtered, run_tasks_uninstall_with_opts,
};
use crate::verify::{VerifyProdOpts, run_verify_prod};
#[cfg(feature = "telemetry-digest")]
use maint_bus::parse_digest_window_query;
use maint_core::ExecutionContext;
use maint_core::config::{
    AgentAdapterSpec, AutoGcCfg, CustomCommandMeasureSpec, CustomProjectMarkerSpec,
    DaemonScheduleCfg, HardwareGuardCfg, McpProfileCfg, NetworkProfileCfg, OutPaths, Policy,
    PortsConfig, ScanZoneCfg, SessionGovernanceCfg, TelemetryDigestCfg, ThresholdsCfg, WslCleanCfg,
    expand_env_vars, local_overlay_path,
};
use maint_core::error::{MaintError, MaintErrorEnvelope};
use maint_core::platform_dto::{AuditScope, PlanTarget};
use maint_core::rules::{
    AutoGcPathRuleSpec, RecognitionZoneSpec, RegisteredRuleSpec, RuleMatcherSpec,
    validate_zones_rules_and_autogc,
};
use maint_core::sync::read_json_no_bom;
#[cfg(windows)]
use maint_core::sync::write_atomic_utf8;
use maint_observe::adapters::resolve_effective_adapters_for_home;
#[cfg(windows)]
use maint_observe::audit::docs::verify_docs_contract;
#[cfg(windows)]
use maint_observe::audit::{AuditOpts, run_audit_with_sink};
#[cfg(windows)]
use maint_observe::clean_catalog::{
    build_host_path_env, effective_recognition_zones, effective_registered_rules_cow,
};
use maint_observe::context_telemetry::invoke_context_audit;
#[cfg(windows)]
use maint_observe::discovery::{
    apply_discovered_extensions_to_local_overlay, discover_suggested_extensions, probe_capabilities,
};
use maint_observe::logs::{
    LogFilterOpts, build_log_health_snapshot, format_logs_agent_summary_value,
    get_maint_log_analytics,
};
#[cfg(windows)]
use maint_observe::probe_engine::{discover_autogc_candidate_paths, preview_mcp_probe};
use maint_observe::session_lifecycle::evaluate_session_lifecycle_due;
#[cfg(feature = "telemetry-digest")]
use maint_observe::telemetry_digest::{
    DigestWindowQuery, build_open_bus_discovery_payload, build_otlp_metrics_json,
    build_telemetry_asyncapi_3_0_with, build_telemetry_digest_report, filter_curves_by_domain,
    read_latest_push_seq, render_openmetrics_1_0,
};
use maint_protocol::{
    McpBackendEngine, McpToolCallErr, McpToolCallResult, McpToolProjection,
    SUPPORTED_MCP_LOG_LEVELS, canonical_open_bus_resource_templates, canonical_open_bus_resources,
    dispatch_mcp_jsonrpc_with_ctx, project_mcp_tools,
};
#[cfg(windows)]
use maint_remediate::autogc::{AutoGcOpts, run_auto_gc_with_sink};
#[cfg(windows)]
use maint_remediate::clean::{CleanOpts, run_clean};
use maint_remediate::dedup::{DedupExecutionMode, DedupOpts, run_dedup_with_sink};
#[cfg(windows)]
use maint_remediate::governor::{GovernorOpts, run_runtime_governor};
#[cfg(windows)]
use maint_remediate::plan_engine::{
    PlanBuildOpts, SessionLifecyclePlanOpts, apply_plan_file, build_plan_from_scan_opts,
    purge_expired_plan_quarantines, rollback_plan_file, run_session_lifecycle_op,
};
#[cfg(windows)]
use maint_remediate::sessions_pipeline::{
    SessionLifecycleOpts, UnifiedPipelineOpts, run_session_lifecycle_tick, run_unified_pipeline,
};
use maint_sessions::catalog::{
    export_normalized_ir_jsonl, list_cold_archives, open_sessions_catalog_readonly,
    query_recent_subagent_sessions, search_sessions_fts,
};
use maint_sessions::usage_ledger::{
    IngestStats, build_token_analytics, open_ledger_readonly, usage_ledger_db_path,
};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

#[doc(hidden)]
pub mod arg_extract;
mod dispatch;
mod handlers_config;
mod handlers_ops;
mod resources;
mod tasks;

use arg_extract::{FromJsonArgs, JsonArgs};

use dispatch::dispatch_tool_call;
use handlers_config::{
    handle_config_control_action, handle_gov_control_action, handle_maint_extensions,
    handle_maint_storage_policy, handle_net_control_action,
};
use handlers_ops::{handle_maint_reports, handle_remediate_action};
use resources::{get_mcp_prompt, is_known_resource_uri, read_mcp_resource};

static STARTUP_EXE_SIG: OnceLock<(u64, u128)> = OnceLock::new();

fn current_exe_stat_sig() -> Option<(u64, u128)> {
    let exe = std::env::current_exe().ok()?;
    let meta = std::fs::metadata(exe).ok()?;
    let mtime_ns = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_nanos());
    Some((meta.len(), mtime_ns))
}

pub fn record_startup_exe_sig() {
    let _ = STARTUP_EXE_SIG.get_or_init(|| current_exe_stat_sig().unwrap_or((0, 0)));
}

#[must_use]
pub fn detect_running_binary_stale() -> bool {
    let Some(start) = STARTUP_EXE_SIG.get().copied() else {
        return false;
    };
    if start == (0, 0) {
        return false;
    }
    current_exe_stat_sig().is_some_and(|cur| cur != (0, 0) && cur != start)
}

fn tool_resource_link(name: &str, args: &Value) -> Option<(&'static str, &'static str)> {
    match name {
        "maint_observe" => {
            if let Some(t) = args.get("target").and_then(Value::as_str) {
                match t {
                    "capabilities" => Some(("maint://config/capabilities", "Host Capabilities")),
                    "daemons" => Some(("maint://runtime/daemons", "Dual-IL Daemon State")),
                    "context" => Some(("maint://config/extensions", "Context Governance")),
                    _ => None,
                }
            } else {
                Some(("maint://reports/audit-latest", "Latest Audit Report"))
            }
        }
        "maint_telemetry" => match args.get("kind").and_then(Value::as_str) {
            Some("digest") => Some(("maint://telemetry/snapshot", "Telemetry Snapshot V1")),
            Some("gc") => Some(("maint://reports/gc-trend", "GC Trend Report")),
            Some("memcache") => Some(("maint://reports/memcache", "MemCache Report")),
            Some("logs") => Some(("maint://logs/health", "Log Health Snapshot")),
            _ => None,
        },
        _ => None,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum McpExposureProfile {
    Core,
    Standard,
    Full,
}

impl McpExposureProfile {
    #[must_use]
    pub fn from_str_opt(raw: Option<&str>) -> Self {
        match raw
            .unwrap_or("standard")
            .trim()
            .to_ascii_lowercase()
            .as_str()
        {
            "core" | "minimal" => Self::Core,
            "full" | "all" => Self::Full,
            _ => Self::Standard,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct McpExposureContext {
    pub profile: McpExposureProfile,
    pub workspace_role: maint_core::WorkspaceRoleScope,
    pub expose_mutations: bool,
    pub default_dry_run: bool,
    pub summary_only_plans: bool,
    pub proxy_configured: bool,
    pub prod_initialized: bool,
    pub manual_present: bool,
    pub extensions_configured: bool,
    pub extensions_exposure: &'static str,
    pub telemetry_enabled: bool,
    pub schema_discovery_enabled: bool,
}

impl McpExposureContext {
    pub(crate) fn should_expose_extensions(&self) -> bool {
        match self.extensions_exposure {
            "off" => false,
            "always" => self.profile != McpExposureProfile::Core && self.expose_mutations,
            "full_only" => self.profile == McpExposureProfile::Full,
            _ => {
                self.profile == McpExposureProfile::Full
                    || (self.profile == McpExposureProfile::Standard
                        && self.expose_mutations
                        && self.extensions_configured)
            }
        }
    }
}

pub static MCP_SESSION_LOG_RANK: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(3);
/// Bitmask of negotiated MCP client capabilities (`bit 0 = elicitation`, `bit 1 = sampling`, `bit 2 = roots`).
pub static MCP_CLIENT_CAPS: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);

#[must_use]
pub fn current_mcp_log_rank() -> u8 {
    MCP_SESSION_LOG_RANK.load(std::sync::atomic::Ordering::Relaxed)
}

#[must_use]
pub fn mcp_client_supports_elicitation() -> bool {
    (MCP_CLIENT_CAPS.load(std::sync::atomic::Ordering::Relaxed) & 0b001) != 0
}

#[must_use]
pub fn mcp_log_level_rank(raw: &str) -> u8 {
    match raw {
        "debug" => maint_core::logging::LogLevel::Debug.rank(),
        "warning" => maint_core::logging::LogLevel::Warn.rank(),
        "error" => maint_core::logging::LogLevel::Error.rank(),
        "critical" | "alert" | "emergency" => maint_core::logging::LogLevel::Fatal.rank(),
        _ => maint_core::logging::LogLevel::Info.rank(),
    }
}

pub(crate) fn cached_policy_or_default(main_dir: &Path) -> std::sync::Arc<Policy> {
    maint_core::config_plane::global_config_plane_pool()
        .snapshot_for(main_dir)
        .map(|s| s.policy)
        .unwrap_or_else(|_| std::sync::Arc::new(Policy::default()))
}

#[must_use]
pub fn compute_exposure_context(
    main_dir: &Path,
    profile_override: Option<McpExposureProfile>,
) -> McpExposureContext {
    let snap_opt = maint_core::config_plane::global_config_plane_pool()
        .snapshot_for(main_dir)
        .ok();
    let pol = snap_opt
        .as_ref()
        .map(|s| std::sync::Arc::clone(&s.policy))
        .unwrap_or_else(|| std::sync::Arc::new(Policy::default()));
    let net = snap_opt
        .as_ref()
        .map(|s| std::sync::Arc::clone(&s.network))
        .unwrap_or_else(|| std::sync::Arc::new(maint_core::config::NetworkConfig::default()));
    let obs = snap_opt
        .as_ref()
        .map(|s| std::sync::Arc::clone(&s.observability))
        .unwrap_or_else(|| std::sync::Arc::new(maint_core::config::LoggingPolicy::default()));
    let profile = profile_override
        .unwrap_or_else(|| McpExposureProfile::from_str_opt(Some(&pol.mcp.profile)));
    let proxy_configured = net.profile.enabled && net.is_ports_configured();
    let hp = maint_core::HomePaths::new(main_dir);
    let prod_initialized = hp.policy().is_file() || hp.deployments_ledger().is_file();
    let manual_raw = pol.manual_path.trim();
    let manual_present =
        !manual_raw.is_empty() && Path::new(&expand_env_vars(manual_raw)).is_file();
    let extensions_configured = !pol.agent_adapters.is_empty()
        || !pol.custom_measures.is_empty()
        || !pol.custom_project_markers.is_empty()
        || !pol.blindspot_vendor_safelist_extra.is_empty()
        || !pol.dev_drive_skip_dirs_extra.is_empty()
        || pol.memory_bridge_active()
        || pol.context_governance.enabled == Some(true)
        || pol.inference_governance.enabled == Some(true);
    let extensions_exposure = {
        let s = pol.mcp.extensions_exposure.trim();
        if s.eq_ignore_ascii_case("off") {
            "off"
        } else if s.eq_ignore_ascii_case("always") {
            "always"
        } else if s.eq_ignore_ascii_case("full_only") {
            "full_only"
        } else {
            "auto"
        }
    };
    McpExposureContext {
        profile,
        workspace_role: pol.mcp.workspace_role,
        expose_mutations: pol.mcp.expose_mutation_tools,
        default_dry_run: pol.mcp.default_dry_run,
        summary_only_plans: pol.mcp.summary_only_plans,
        proxy_configured,
        prod_initialized,
        manual_present,
        extensions_configured,
        extensions_exposure,
        telemetry_enabled: obs.telemetry_digest.enabled,
        schema_discovery_enabled: obs.telemetry_digest.schema_discovery_enabled,
    }
}

pub(crate) fn dynamic_inspect_targets(ctx: &McpExposureContext) -> Vec<&'static str> {
    let mut targets = vec![
        "capabilities",
        "telemetry",
        "peers",
        "daemons",
        "tasks",
        "context",
        "dedup",
        "path_collisions",
        "eventlog",
        "extensions",
        "tz_probe",
        "docs_verify",
        "token_ledger",
        "probe_candidate",
        "autogc_paths",
    ];
    if ctx.proxy_configured {
        targets.push("net");
        targets.push("doh_status");
    }
    if ctx.prod_initialized {
        targets.push("verify_prod");
        targets.push("releases");
    }
    targets
}

fn parse_val(raw: &str) -> Value {
    serde_json::from_str(raw).unwrap_or(Value::Null)
}

fn parse_array(raw: &str) -> Vec<Value> {
    match parse_val(raw) {
        Value::Array(items) => items,
        _ => Vec::new(),
    }
}

pub fn tool_defs(ctx: &McpExposureContext) -> Value {
    let targets = dynamic_inspect_targets(ctx);
    project_mcp_tools(McpToolProjection::Stdio {
        is_core_profile: ctx.profile == McpExposureProfile::Core,
        expose_mutations: ctx.expose_mutations,
        expose_extensions: ctx.should_expose_extensions(),
        default_dry_run: ctx.default_dry_run,
        summary_only_plans: ctx.summary_only_plans,
        inspect_targets: &targets,
    })
}

const STDIO_EXTRA_RESOURCES_JSON: &str = r#"[{"uri":"maint://config/catalog","name":"config_catalog","title":"Consolidated 5-Target Configuration Inventory & Hashes","mimeType":"application/json"},{"uri":"maint://config/target/policy","name":"config_policy","title":"Config Target: policy.json (+ policy.local.json)","mimeType":"application/json"},{"uri":"maint://config/target/network","name":"config_network","title":"Config Target: network.json (+ network.local.json)","mimeType":"application/json"},{"uri":"maint://config/target/logging_policy","name":"config_logging_policy","title":"Config Target: logging-policy.json (+ logging-policy.local.json)","mimeType":"application/json"},{"uri":"maint://config/target/catalog_overrides","name":"config_catalog_overrides","title":"Config Target: Compiled SSOT + catalog-overrides.local.json","mimeType":"application/json"},{"uri":"maint://config/target/third_party_extensions","name":"config_third_party_extensions","title":"Config Target: third-party-extensions.json (Medium-IL User Scope)","mimeType":"application/json"},{"uri":"maint://config/zones","name":"recognition_zones","title":"Effective Recognition Zones Registry","mimeType":"application/json"},{"uri":"maint://config/rules","name":"cleanup_rules","title":"Effective Probe & Cleanup Rules Registry","mimeType":"application/json"},{"uri":"maint://config/extensions","name":"extensions_registry","title":"Agent Adapters, Optional Components & Custom Measures","mimeType":"application/json"},{"uri":"maint://extensions/topology","name":"extensions_topology","title":"Extension Dependency DAG & Live Lifecycle Topology","mimeType":"application/json"},{"uri":"maint://config/schema","name":"cli_mcp_schema","title":"CLI & MCP Schema Contract","mimeType":"application/json"},{"uri":"maint://reports/audit-history","name":"audit_history","title":"Audit History Metrics Time-Series","mimeType":"application/json"},{"uri":"maint://reports/autogc-latest","name":"autogc_latest","title":"Latest Auto-GC Report","mimeType":"application/json"},{"uri":"maint://reports/memcache","name":"memcache_report","title":"Memory Cache & Runtime Trend Report","mimeType":"application/json"},{"uri":"maint://reports/gc-trend","name":"gc_trend_report","title":"Auto-GC & Disk Clean Reclaim Trend","mimeType":"application/json"},{"uri":"maint://analytics/sessions","name":"sessions_report","title":"AI Assistant Sessions & Token Analytics","mimeType":"text/markdown"},{"uri":"maint://analytics/session-lifecycle","name":"session_lifecycle","title":"AI Session Opt-In Lifecycle Policy & State","mimeType":"application/json"},{"uri":"maint://analytics/sessions-ir","name":"sessions_ir","title":"Normalized AI Session IR Stream (JSONL)","mimeType":"application/x-ndjson"},{"uri":"maint://config/gateway-interop","name":"gateway_interop","title":"Session Governance & Gateway Interop Profile","mimeType":"application/json"}]"#;

#[cfg(feature = "telemetry-digest")]
const STDIO_TELEMETRY_EXTRA_JSON: &str = r#"{"uri":"maint://telemetry/push-stream","name":"telemetry_push_stream","title":"CNCF CloudEvents v1.0 Push Stream (NDJSON)","mimeType":"application/x-ndjson"}"#;

pub(crate) fn resource_defs(ctx: &McpExposureContext) -> Value {
    use std::sync::OnceLock;
    static EXTRA_RES: OnceLock<Vec<Value>> = OnceLock::new();
    #[cfg(feature = "telemetry-digest")]
    static TEL_EXTRA_RES: OnceLock<Value> = OnceLock::new();
    static DEPLOY_RES: OnceLock<Value> = OnceLock::new();
    static MANUAL_RES: OnceLock<Value> = OnceLock::new();

    #[cfg(feature = "telemetry-digest")]
    let tel_on = ctx.telemetry_enabled;
    #[cfg(not(feature = "telemetry-digest"))]
    let tel_on = false;

    let mut res = match canonical_open_bus_resources(tel_on, tel_on && ctx.schema_discovery_enabled)
    {
        Value::Array(items) => items,
        _ => Vec::new(),
    };
    res.extend(
        EXTRA_RES
            .get_or_init(|| parse_array(STDIO_EXTRA_RESOURCES_JSON))
            .iter()
            .cloned(),
    );
    #[cfg(feature = "telemetry-digest")]
    if ctx.telemetry_enabled {
        res.push(
            TEL_EXTRA_RES
                .get_or_init(|| parse_val(STDIO_TELEMETRY_EXTRA_JSON))
                .clone(),
        );
    }
    if ctx.prod_initialized {
        res.push(
            DEPLOY_RES
                .get_or_init(|| {
                    parse_val(
                        r#"{"uri":"maint://releases/deployments","name":"deployments_ledger","title":"Production Deployments Ledger (last 20)","mimeType":"application/json"}"#,
                    )
                })
                .clone(),
        );
    }
    if ctx.manual_present {
        res.push(
            MANUAL_RES
                .get_or_init(|| {
                    parse_val(
                        r#"{"uri":"maint://manual/guide","name":"host_manual","title":"Host Maintenance Manual Anchor","mimeType":"text/markdown"}"#,
                    )
                })
                .clone(),
        );
    }
    Value::Array(res)
}

const STDIO_EXTRA_TEMPLATES_JSON: &str = r#"[{"uriTemplate":"maint://config/target/{target}","name":"config_target","title":"Inspect Maint Config Target","description":"Read effective JSON for one of the 5 consolidated Maint configuration targets (policy, network, logging_policy, catalog_overrides, third_party_extensions).","mimeType":"application/json"},{"uriTemplate":"maint://reports/memcache{?hours}","name":"windowed_memcache_report","title":"Windowed Memory Cache Trend Report","description":"Query headless Maint memory cache hit-rate and runtime trend analytics for the requested trailing hours.","mimeType":"application/json"}]"#;

pub(crate) fn resource_template_defs(ctx: &McpExposureContext) -> Value {
    use std::sync::OnceLock;
    static EXTRA_TMPLS: OnceLock<Vec<Value>> = OnceLock::new();

    #[cfg(feature = "telemetry-digest")]
    let tel_on = ctx.telemetry_enabled;
    #[cfg(not(feature = "telemetry-digest"))]
    let tel_on = false;

    let mut templates = match canonical_open_bus_resource_templates(tel_on) {
        Value::Array(items) => items,
        _ => Vec::new(),
    };
    templates.extend(
        EXTRA_TMPLS
            .get_or_init(|| parse_array(STDIO_EXTRA_TEMPLATES_JSON))
            .iter()
            .cloned(),
    );
    Value::Array(templates)
}

const PROMPTS_JSON: &str = r#"[{"name":"maint_routine_checkup","title":"Routine Host Health Checkup","description":"Guided safe checkup workflow matching the host maintenance manual.","arguments":[{"name":"scope","description":"Audit scope (Quick | Full | Security | Network | Context)","required":false}]},{"name":"maint_disk_triage","title":"Disk & Dev Drive Pressure Triage","description":"Investigate Dev Drive / system drive pressure and stage reversible cleanup plans.","arguments":[]}]"#;

pub(crate) fn prompt_defs() -> Value {
    static PROMPTS: std::sync::OnceLock<Value> = std::sync::OnceLock::new();
    PROMPTS.get_or_init(|| parse_val(PROMPTS_JSON)).clone()
}

fn map_error_envelope(err: anyhow::Error) -> MaintErrorEnvelope {
    maint_protocol::build_redacted_error_envelope(
        err.downcast_ref::<MaintError>(),
        || err.to_string(),
        "Inspect logs via `maint_telemetry(kind='logs')` or verify arguments.",
    )
}

#[doc(hidden)]
pub struct ToolRpcErr(Box<MaintErrorEnvelope>);

impl ToolRpcErr {
    #[inline]
    fn new(env: MaintErrorEnvelope) -> Self {
        Self(Box::new(env))
    }
}

impl From<anyhow::Error> for ToolRpcErr {
    fn from(err: anyhow::Error) -> Self {
        Self::new(map_error_envelope(err))
    }
}

#[doc(hidden)]
pub enum DispatchErr {
    Protocol(i64, String),
    Tool(ToolRpcErr),
}

impl From<anyhow::Error> for DispatchErr {
    fn from(err: anyhow::Error) -> Self {
        Self::Tool(ToolRpcErr::new(map_error_envelope(err)))
    }
}

impl From<MaintError> for DispatchErr {
    fn from(err: MaintError) -> Self {
        Self::Tool(ToolRpcErr::new(err.to_envelope()))
    }
}

fn parse_typed_args<A: FromJsonArgs>(args: &Value) -> std::result::Result<A, DispatchErr> {
    let ja = JsonArgs::parse(args)?;
    A::from_json_args(&ja)
}

#[inline]
fn serialize_tool_result<R: Serialize>(res: R) -> std::result::Result<Value, DispatchErr> {
    maint_core::to_json_value(res)
        .map_err(|e| DispatchErr::Tool(ToolRpcErr::new(map_error_envelope(e.into()))))
}

fn invoke_typed<A, R>(
    args: &Value,
    exec: fn(A) -> std::result::Result<R, DispatchErr>,
) -> std::result::Result<Value, DispatchErr>
where
    A: FromJsonArgs,
    R: Serialize,
{
    let typed: A = parse_typed_args(args)?;
    serialize_tool_result(exec(typed)?)
}

fn invoke_typed_ctx<A, R>(
    args: &Value,
    main_dir: &Path,
    out_dir: &Path,
    exec: fn(A, &Path, &Path) -> std::result::Result<R, DispatchErr>,
) -> std::result::Result<Value, DispatchErr>
where
    A: FromJsonArgs,
    R: Serialize,
{
    let typed: A = parse_typed_args(args)?;
    serialize_tool_result(exec(typed, main_dir, out_dir)?)
}

pub type CliSchemaFn = dyn Fn(Option<&str>) -> Value + Sync;

/// Mutable session context shared across stdio / contract-test MCP JSON-RPC calls.
pub struct McpRequestSession<'a> {
    pub main_dir: &'a Path,
    pub out_dir: &'a Path,
    pub profile_override: Option<McpExposureProfile>,
    pub cli_schema_fn: Option<&'a CliSchemaFn>,
    pub subscribed_uris: &'a mut BTreeSet<String>,
    pub last_push_seq: &'a mut u64,
}

/// Shared MCP server backend used by thin stdio transport in `maint-cli` and contract tests.
pub struct McpControlBackend<'a> {
    pub main_dir: &'a Path,
    pub out_dir: &'a Path,
    pub profile_override: Option<McpExposureProfile>,
    pub role_override: Option<maint_core::WorkspaceRoleScope>,
    pub cli_schema_fn: Option<&'a CliSchemaFn>,
    lazy_ctx: std::cell::OnceCell<McpExposureContext>,
}

impl<'a> McpControlBackend<'a> {
    #[must_use]
    pub fn new(
        main_dir: &'a Path,
        out_dir: &'a Path,
        profile_override: Option<McpExposureProfile>,
        cli_schema_fn: Option<&'a CliSchemaFn>,
    ) -> Self {
        Self::new_with_role(main_dir, out_dir, profile_override, None, cli_schema_fn)
    }

    #[must_use]
    pub fn new_with_role(
        main_dir: &'a Path,
        out_dir: &'a Path,
        profile_override: Option<McpExposureProfile>,
        role_override: Option<maint_core::WorkspaceRoleScope>,
        cli_schema_fn: Option<&'a CliSchemaFn>,
    ) -> Self {
        Self {
            main_dir,
            out_dir,
            profile_override,
            role_override,
            cli_schema_fn,
            lazy_ctx: std::cell::OnceCell::new(),
        }
    }

    fn get_ctx(&self) -> &McpExposureContext {
        self.lazy_ctx.get_or_init(|| {
            let mut ctx = compute_exposure_context(self.main_dir, self.profile_override);
            if let Some(role) = self.role_override {
                ctx.workspace_role = role;
            }
            ctx
        })
    }

    fn cached_defs_arc(&self, need_tools: bool) -> std::sync::Arc<Value> {
        use std::sync::Arc;
        struct CachedSurface {
            main_dir: PathBuf,
            profile_override: Option<McpExposureProfile>,
            ctx: McpExposureContext,
            tools: Option<Arc<Value>>,
            resources: Option<Arc<Value>>,
        }
        static SURFACE_CACHE: OnceLock<Mutex<Vec<CachedSurface>>> = OnceLock::new();

        let ctx = self.get_ctx();
        let cell = SURFACE_CACHE.get_or_init(|| Mutex::new(Vec::new()));
        if let Ok(mut guard) = cell.lock() {
            if let Some(hit) = guard.iter_mut().find(|c| {
                c.main_dir == self.main_dir
                    && c.profile_override == self.profile_override
                    && &c.ctx == ctx
            }) {
                let slot = if need_tools {
                    &mut hit.tools
                } else {
                    &mut hit.resources
                };
                if let Some(existing) = slot {
                    return Arc::clone(existing);
                }
                let built = Arc::new(if need_tools {
                    tool_defs(ctx)
                } else {
                    resource_defs(ctx)
                });
                *slot = Some(Arc::clone(&built));
                return built;
            }
            let built = Arc::new(if need_tools {
                tool_defs(ctx)
            } else {
                resource_defs(ctx)
            });
            guard.retain(|c| {
                !(c.main_dir == self.main_dir && c.profile_override == self.profile_override)
            });
            if guard.len() >= 8 {
                guard.remove(0);
            }
            guard.push(CachedSurface {
                main_dir: self.main_dir.to_path_buf(),
                profile_override: self.profile_override,
                ctx: *ctx,
                tools: if need_tools {
                    Some(Arc::clone(&built))
                } else {
                    None
                },
                resources: if need_tools {
                    None
                } else {
                    Some(Arc::clone(&built))
                },
            });
            return built;
        }
        Arc::new(if need_tools {
            tool_defs(ctx)
        } else {
            resource_defs(ctx)
        })
    }

    fn cached_defs(&self, need_tools: bool) -> Value {
        (*self.cached_defs_arc(need_tools)).clone()
    }
}

impl McpBackendEngine for McpControlBackend<'_> {
    fn initialize_result(&mut self, negotiated_version: &str) -> Value {
        record_startup_exe_sig();
        let stale = detect_running_binary_stale();
        json!({
            "protocolVersion": negotiated_version,
            "capabilities": {
                "tools": { "listChanged": true },
                "resources": { "subscribe": true, "listChanged": true },
                "prompts": { "listChanged": false },
                "completions": {},
                "tasks": {
                    "list": {},
                    "cancel": {},
                    "requests": { "tools": { "call": {} } }
                },
                "logging": {}
            },
            "serverInfo": {
                "name": "Maint",
                "title": "Maint Host Governance Kernel",
                "version": env!("CARGO_PKG_VERSION"),
                "_meta": {
                    "binaryStale": stale,
                    "runningVersion": env!("CARGO_PKG_VERSION")
                }
            },
            "instructions": "Maint exposes host telemetry, audits, remediation planning, and optional safe mutations. All mutating tools default to dryRun=true and require explicit dryRun=false + approve=true to modify host state."
        })
    }

    fn capture_client_capabilities(&mut self, caps: &Value) {
        let mut mask = 0u8;
        if caps.get("elicitation").is_some() {
            mask |= 0b001;
        }
        if caps.get("sampling").is_some() {
            mask |= 0b010;
        }
        if caps.get("roots").is_some() {
            mask |= 0b100;
        }
        MCP_CLIENT_CAPS.store(mask, std::sync::atomic::Ordering::Relaxed);
    }

    fn set_log_level(&mut self, level: &str) -> std::result::Result<(), (i64, String)> {
        if !SUPPORTED_MCP_LOG_LEVELS.contains(&level) {
            return Err((-32602, format!("unsupported logging level `{level}`")));
        }
        MCP_SESSION_LOG_RANK.store(
            mcp_log_level_rank(level),
            std::sync::atomic::Ordering::Relaxed,
        );
        Ok(())
    }

    fn list_tools(&mut self) -> Value {
        self.cached_defs(true)
    }

    fn list_tools_arc(&mut self) -> Option<std::sync::Arc<Value>> {
        Some(self.cached_defs_arc(true))
    }

    fn call_tool(&mut self, name: &str, args: &Value) -> McpToolCallResult {
        let mut exec_ctx = ExecutionContext::batch_readonly(None, None);
        self.call_tool_with_ctx(&mut exec_ctx, name, args)
    }

    fn call_tool_with_ctx(
        &mut self,
        exec_ctx: &mut ExecutionContext<'_>,
        name: &str,
        args: &Value,
    ) -> McpToolCallResult {
        match dispatch_tool_call(
            name,
            args,
            self.main_dir,
            self.out_dir,
            self.get_ctx(),
            exec_ctx,
        ) {
            Ok(raw_payload) => Ok((raw_payload, tool_resource_link(name, args))),
            Err(DispatchErr::Protocol(code, msg)) => Err(McpToolCallErr::Protocol(code, msg)),
            Err(DispatchErr::Tool(ToolRpcErr(env))) => Err(McpToolCallErr::Envelope(env)),
        }
    }

    fn call_tool_as_task(
        &mut self,
        name: &str,
        args: &Value,
        ttl_ms: Option<u64>,
    ) -> std::result::Result<Value, (i64, String)> {
        let ctx = *self.get_ctx();
        tasks::spawn_mcp_tool_task(name, args, self.main_dir, self.out_dir, ctx, ttl_ms)
    }

    fn task_get(&mut self, task_id: &str) -> std::result::Result<Value, (i64, String)> {
        tasks::get_mcp_task(task_id)
    }

    fn task_result(&mut self, task_id: &str) -> std::result::Result<Value, (i64, String)> {
        tasks::get_mcp_task_result(task_id)
    }

    fn task_list(&mut self, cursor: Option<&str>) -> std::result::Result<Value, (i64, String)> {
        tasks::list_mcp_tasks(cursor)
    }

    fn task_cancel(&mut self, task_id: &str) -> std::result::Result<Value, (i64, String)> {
        tasks::cancel_mcp_task(task_id)
    }

    fn complete(
        &mut self,
        ref_obj: &Value,
        arg_name: &str,
        arg_value: &str,
    ) -> std::result::Result<Value, (i64, String)> {
        let prefix = arg_value.trim().to_ascii_lowercase();
        let ref_type = ref_obj.get("type").and_then(Value::as_str).unwrap_or("");
        let ref_name = if ref_type == "ref/resource" {
            ref_obj.get("uri")
        } else {
            ref_obj.get("name")
        }
        .and_then(Value::as_str)
        .unwrap_or("");
        let mut candidates: Vec<String> = match (ref_type, arg_name.trim()) {
            ("ref/resource", "scope") => vec!["all", "core", "third_party"]
                .into_iter()
                .map(ToOwned::to_owned)
                .collect(),
            ("ref/resource", "window") | (_, "window") => vec![
                "rolling_24h",
                "rolling_7d",
                "rolling_14d",
                "rolling_30d",
                "calendar_week",
            ]
            .into_iter()
            .map(ToOwned::to_owned)
            .collect(),
            (_, "bucket") => vec!["auto", "hour", "day"]
                .into_iter()
                .map(ToOwned::to_owned)
                .collect(),
            (_, "preset") => if ref_name.contains("disk") || ref_name.contains("storage") {
                vec!["read_only", "silent_hygiene", "dev_aggressive"]
            } else {
                vec![
                    "neutral",
                    "auto_proxy",
                    "local_ports",
                    "relay_doh",
                    "read_only",
                    "silent_hygiene",
                    "dev_aggressive",
                    "balanced_hygiene",
                    "full_lifecycle_vault",
                ]
            }
            .into_iter()
            .map(ToOwned::to_owned)
            .collect(),
            (_, "stackId") => {
                let net = maint_core::config_plane::global_config_plane_pool()
                    .snapshot_for(self.main_dir)
                    .map(|s| std::sync::Arc::clone(&s.network))
                    .unwrap_or_else(|_| {
                        std::sync::Arc::new(maint_core::config::NetworkConfig::default())
                    });
                net.stacks.stacks.iter().map(|s| s.id.clone()).collect()
            }
            (_, "target") => vec![
                "policy",
                "network",
                "observability",
                "catalog-overrides",
                "third-party-extensions",
                "clean",
                "autogc",
                "dedup",
                "sessions",
                "all",
            ]
            .into_iter()
            .map(ToOwned::to_owned)
            .collect(),
            (_, "domain") => vec![
                "core_host",
                "storage_gc",
                "network",
                "observability_logs",
                "daemon_runtime",
                "sessions_memory",
                "governance_ssot",
                "user_extensions",
            ]
            .into_iter()
            .map(ToOwned::to_owned)
            .collect(),
            (_, "kind") => vec!["logs", "memcache", "gc", "sessions", "digest"]
                .into_iter()
                .map(ToOwned::to_owned)
                .collect(),
            (_, "section") => vec![
                "summary",
                "agent",
                "trace",
                "kpis",
                "curves",
                "openmetrics",
                "otlp",
                "schema",
                "health",
            ]
            .into_iter()
            .map(ToOwned::to_owned)
            .collect(),
            (_, "scope") => vec!["Quick", "Full", "Security", "Network", "Context"]
                .into_iter()
                .map(ToOwned::to_owned)
                .collect(),
            (_, "component") => vec![
                "audit",
                "governor",
                "autogc",
                "clean",
                "config",
                "maintd-user",
                "maintd-sys",
                "uac-worker",
            ]
            .into_iter()
            .map(ToOwned::to_owned)
            .collect(),
            (_, "id") => {
                let pol = cached_policy_or_default(self.main_dir);
                let mut ids: Vec<String> = pol
                    .companion_supervisors
                    .iter()
                    .map(|c| c.id.clone())
                    .collect();
                for ad in &pol.agent_adapters {
                    ids.push(ad.id.clone());
                }
                if let Ok(cat) = maint_core::cached_agent_catalog(self.main_dir) {
                    for ad in &cat.adapters {
                        ids.push(ad.id.clone());
                    }
                }
                ids.sort();
                ids.dedup();
                ids
            }
            _ => Vec::new(),
        };
        if !prefix.is_empty() {
            candidates.retain(|c| c.to_ascii_lowercase().starts_with(&prefix));
        }
        let total = candidates.len();
        let has_more = total > 100;
        candidates.truncate(100);
        Ok(json!({
            "completion": {
                "values": candidates,
                "total": total,
                "hasMore": has_more
            }
        }))
    }

    fn list_resources(&mut self) -> Value {
        self.cached_defs(false)
    }

    fn list_resource_templates(&mut self) -> Value {
        resource_template_defs(self.get_ctx())
    }

    fn read_resource(&mut self, uri: &str) -> std::result::Result<(String, String), (i64, String)> {
        read_mcp_resource(uri, self.main_dir, self.out_dir, self.cli_schema_fn)
    }

    fn list_prompts(&mut self) -> Value {
        prompt_defs()
    }

    fn get_prompt(
        &mut self,
        name: &str,
        args: &Value,
    ) -> std::result::Result<Value, (i64, String)> {
        get_mcp_prompt(name, args, self.get_ctx().expose_mutations)
    }

    fn subscribe_resource(&mut self, uri: &str) -> std::result::Result<(), (i64, String)> {
        if !is_known_resource_uri(uri, self.get_ctx()) {
            return Err((
                -32602,
                format!("unknown or unavailable resource URI `{uri}`"),
            ));
        }
        Ok(())
    }

    fn unsubscribe_resource(&mut self, _uri: &str) -> std::result::Result<(), (i64, String)> {
        Ok(())
    }
}

/// Handle a single decoded JSON-RPC 2.0 request/notification with explicit execution context and schema hook.
pub fn handle_jsonrpc_value_with_ctx(
    req: &Value,
    main_dir: &Path,
    out_dir: &Path,
    profile_override: Option<McpExposureProfile>,
    cli_schema_fn: Option<&CliSchemaFn>,
    exec_ctx: &mut ExecutionContext<'_>,
) -> Option<Value> {
    let mut backend = McpControlBackend::new(main_dir, out_dir, profile_override, cli_schema_fn);
    let mut ts_buf = [0u8; 20];
    dispatch_mcp_jsonrpc_with_ctx(
        req,
        &mut backend,
        exec_ctx,
        maint_core::now_iso_utc_stack(&mut ts_buf),
    )
}

#[must_use]
pub fn collect_updated_resource_notifications(
    req: &Value,
    resp: Option<&Value>,
    main_dir: &Path,
    out_dir: &Path,
    subscribed_uris: &BTreeSet<String>,
    last_push_seq: &mut u64,
) -> Vec<Value> {
    if subscribed_uris.is_empty() {
        #[cfg(feature = "telemetry-digest")]
        {
            *last_push_seq = read_latest_push_seq(out_dir);
        }
        #[cfg(not(feature = "telemetry-digest"))]
        let _ = (main_dir, out_dir);
        return Vec::new();
    }
    let obs = maint_core::config_plane::global_config_plane_pool()
        .snapshot_for(main_dir)
        .map(|s| (*s.observability).clone())
        .unwrap_or_default();
    let telemetry_notify_allowed =
        obs.telemetry_digest.enabled && obs.telemetry_digest.push.mcp_subscribe_enabled;
    let mut notify_uris: BTreeSet<String> = BTreeSet::new();
    let method = req.get("method").and_then(Value::as_str).unwrap_or("");
    if method == "tools/call" {
        let name = req
            .pointer("/params/name")
            .and_then(Value::as_str)
            .unwrap_or("");
        let tool_ok = resp.and_then(|r| r.get("result")).is_some()
            && resp
                .and_then(|r| r.pointer("/result/isError"))
                .and_then(Value::as_bool)
                != Some(true);
        let sc = resp.and_then(|r| r.pointer("/result/structuredContent"));
        let persisted = sc
            .and_then(|v| v.get("persisted"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let mutating_completed = tool_ok
            && (persisted
                || sc.and_then(|v| v.get("dryRun")).and_then(Value::as_bool) == Some(false)
                || sc.and_then(|v| v.get("mode")).and_then(Value::as_str) == Some("distill"));
        if persisted {
            match name {
                "maint_control_plane" => {
                    let act = req
                        .pointer("/params/arguments/action")
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    if act.starts_with("net.") {
                        for u in [
                            "maint://config/target/network",
                            "maint://config/target/policy",
                            "maint://config/domains",
                        ] {
                            if subscribed_uris.contains(u) {
                                notify_uris.insert(u.to_owned());
                            }
                        }
                    } else {
                        let tgt = resolve_target_and_domain(
                            req.pointer("/params/arguments/target")
                                .and_then(Value::as_str),
                            req.pointer("/params/arguments/domain")
                                .and_then(Value::as_str),
                            None,
                        )
                        .ok()
                        .map(|(t, _, _)| t);
                        for u in ["maint://config/catalog", "maint://config/domains"] {
                            if subscribed_uris.contains(u) {
                                notify_uris.insert(u.to_owned());
                            }
                        }
                        if let Some(t) = tgt {
                            let uri = format!("maint://config/target/{}", t.id());
                            if subscribed_uris.contains(&uri) {
                                notify_uris.insert(uri);
                            }
                            if t == ConfigTargetKind::Policy {
                                for u in [
                                    "maint://config/zones",
                                    "maint://config/rules",
                                    "maint://config/gateway-interop",
                                ] {
                                    if subscribed_uris.contains(u) {
                                        notify_uris.insert(u.to_owned());
                                    }
                                }
                            } else if t == ConfigTargetKind::Network
                                && subscribed_uris.contains("maint://runtime/daemons")
                            {
                                notify_uris.insert("maint://runtime/daemons".to_owned());
                            }
                        }
                    }
                    if subscribed_uris.contains("maint://config/extensions") {
                        notify_uris.insert("maint://config/extensions".to_owned());
                    }
                }
                "maint_extensions" => {
                    for u in [
                        "maint://config/extensions",
                        "maint://config/target/policy",
                        "maint://config/domains",
                        "maint://analytics/session-lifecycle",
                    ] {
                        if subscribed_uris.contains(u) {
                            notify_uris.insert(u.to_owned());
                        }
                    }
                }
                "maint_storage_policy" => {
                    for u in [
                        "maint://config/zones",
                        "maint://config/rules",
                        "maint://config/target/policy",
                        "maint://config/domains",
                    ] {
                        if subscribed_uris.contains(u) {
                            notify_uris.insert(u.to_owned());
                        }
                    }
                }
                _ => {}
            }
        }
        let call_action = req
            .pointer("/params/arguments/action")
            .and_then(Value::as_str)
            .unwrap_or("");
        if tool_ok
            && name == "maint_observe"
            && (call_action == "audit"
                || (call_action.is_empty() && req.pointer("/params/arguments/target").is_none()))
        {
            for u in [
                "maint://reports/audit-latest",
                "maint://reports/audit-history",
                "maint://reports/memcache",
                "maint://reports/gc-trend",
            ] {
                if subscribed_uris.contains(u) {
                    notify_uris.insert(u.to_owned());
                }
            }
        } else if tool_ok && name == "maint_control_plane" && call_action == "daemon.reload" {
            for u in [
                "maint://runtime/daemons",
                "maint://telemetry/endpoints",
                "maint://telemetry/discovery",
            ] {
                if subscribed_uris.contains(u) {
                    notify_uris.insert(u.to_owned());
                }
            }
        } else if mutating_completed && name == "maint_remediate" && call_action != "plan" {
            for u in subscribed_uris {
                if u.starts_with("maint://reports/") || u.starts_with("maint://analytics/") {
                    notify_uris.insert(u.clone());
                }
            }
        } else if tool_ok && name == "maint_telemetry" {
            let kind = req
                .pointer("/params/arguments/kind")
                .and_then(Value::as_str)
                .unwrap_or("");
            if kind == "digest"
                && telemetry_notify_allowed
                && req
                    .pointer("/params/arguments/refresh")
                    .and_then(Value::as_bool)
                    .unwrap_or(false)
            {
                for u in [
                    "maint://telemetry/snapshot",
                    "maint://telemetry/series",
                    "maint://telemetry/openmetrics",
                    "maint://telemetry/otlp-metrics",
                ] {
                    if subscribed_uris.contains(u) {
                        notify_uris.insert(u.to_owned());
                    }
                }
            } else if persisted {
                for u in subscribed_uris {
                    if u.starts_with("maint://reports/") || u.starts_with("maint://analytics/") {
                        notify_uris.insert(u.clone());
                    }
                }
            }
        }
    }
    #[cfg(feature = "telemetry-digest")]
    if !subscribed_uris.is_empty() {
        let cur_seq = read_latest_push_seq(out_dir);
        if cur_seq > *last_push_seq {
            *last_push_seq = cur_seq;
            if telemetry_notify_allowed {
                for u in subscribed_uris {
                    if u.starts_with("maint://telemetry/") {
                        notify_uris.insert(u.clone());
                    }
                }
            }
        }
    }
    #[cfg(not(feature = "telemetry-digest"))]
    {
        let _ = (out_dir, last_push_seq, telemetry_notify_allowed);
    }
    notify_uris
        .into_iter()
        .map(|uri| {
            json!({
                "jsonrpc": "2.0",
                "method": "notifications/resources/updated",
                "params": { "uri": uri }
            })
        })
        .collect()
}

/// Drain asynchronous push-stream updates while stdio MCP is idle, emitting `notifications/message`
/// and `notifications/resources/updated` for subscribed telemetry URIs.
#[must_use]
pub fn drain_async_push_notifications(
    out_dir: &Path,
    subscribed_uris: &BTreeSet<String>,
    last_push_seq: &mut u64,
) -> Vec<Value> {
    #[cfg(feature = "telemetry-digest")]
    {
        let cur_seq = crate::services::read_latest_push_seq(out_dir);
        if cur_seq <= *last_push_seq {
            return Vec::new();
        }
        let prev = *last_push_seq;
        *last_push_seq = cur_seq;
        let events = maint_observe::telemetry_digest::read_push_stream_since(out_dir, prev, 16);
        let mut out = Vec::new();
        for ev in events {
            out.push(json!({
                "jsonrpc": "2.0",
                "method": "notifications/message",
                "params": {
                    "level": "info",
                    "logger": "maint.async_wake",
                    "data": {
                        "eventType": ev.event_type,
                        "seq": ev.maintseq,
                        "subject": ev.subject,
                        "time": ev.time,
                        "highlights": ev.data.delta_highlights,
                    }
                }
            }));
        }
        for uri in subscribed_uris {
            if uri.starts_with("maint://telemetry/") {
                out.push(json!({
                    "jsonrpc": "2.0",
                    "method": "notifications/resources/updated",
                    "params": { "uri": uri }
                }));
            }
        }
        out
    }
    #[cfg(not(feature = "telemetry-digest"))]
    {
        let _ = (out_dir, subscribed_uris, last_push_seq);
        Vec::new()
    }
}

/// Derive conservative fail-closed [`maint_core::ExposurePolicy`] flags from JSON-RPC `tools/call` arguments.
#[must_use]
pub fn exposure_policy_from_rpc(
    req: &Value,
    tier: maint_core::ExposureTier,
) -> maint_core::ExposurePolicy {
    let is_call = req.get("method").and_then(Value::as_str) == Some("tools/call");
    let dry_run = if is_call {
        req.pointer("/params/arguments/dryRun")
            .and_then(Value::as_bool)
            .unwrap_or(true)
    } else {
        true
    };
    let approve = if is_call {
        req.pointer("/params/arguments/approve")
            .and_then(Value::as_bool)
            .unwrap_or(false)
    } else {
        false
    };
    maint_core::ExposurePolicy {
        tier,
        dry_run,
        approve,
        ..Default::default()
    }
}

/// Process one JSON-RPC request while updating resource subscriptions and generating change notifications.
pub fn process_mcp_request_with_subscriptions_and_ctx(
    req: &Value,
    sess: &mut McpRequestSession<'_>,
    exec_ctx: &mut ExecutionContext<'_>,
) -> (Option<Value>, Vec<Value>) {
    process_mcp_request_with_role_and_ctx(req, sess, None, exec_ctx)
}

/// Process one JSON-RPC request with optional per-server [`maint_core::WorkspaceRoleScope`] override.
pub fn process_mcp_request_with_role_and_ctx(
    req: &Value,
    sess: &mut McpRequestSession<'_>,
    role_override: Option<maint_core::WorkspaceRoleScope>,
    exec_ctx: &mut ExecutionContext<'_>,
) -> (Option<Value>, Vec<Value>) {
    let mut backend = McpControlBackend::new_with_role(
        sess.main_dir,
        sess.out_dir,
        sess.profile_override,
        role_override,
        sess.cli_schema_fn,
    );
    let mut ts_buf = [0u8; 20];
    let resp = dispatch_mcp_jsonrpc_with_ctx(
        req,
        &mut backend,
        exec_ctx,
        maint_core::now_iso_utc_stack(&mut ts_buf),
    );
    let rpc_succeeded = resp.as_ref().is_some_and(|r| r.get("result").is_some());
    if rpc_succeeded {
        let method = req.get("method").and_then(Value::as_str).unwrap_or("");
        if method == "resources/subscribe" {
            if let Some(uri) = req.pointer("/params/uri").and_then(Value::as_str) {
                sess.subscribed_uris.insert(uri.to_owned());
            }
        } else if method == "resources/unsubscribe"
            && let Some(uri) = req.pointer("/params/uri").and_then(Value::as_str)
        {
            sess.subscribed_uris.remove(uri);
        }
    }
    let notifs = collect_updated_resource_notifications(
        req,
        resp.as_ref(),
        sess.main_dir,
        sess.out_dir,
        sess.subscribed_uris,
        sess.last_push_seq,
    );
    (resp, notifs)
}

/// Shared CLI schema generator callback for decoupled HTTP `/mcp` bridge servers.
pub type SharedCliSchemaFn = std::sync::Arc<dyn Fn(Option<&str>) -> Value + Send + Sync>;

/// Full-featured `maint-ops` MCP handler bridged into `maint-bus` Streamable HTTP `/mcp`.
#[cfg(feature = "telemetry-digest")]
pub struct MaintOpsHttpBridge {
    pub profile_override: Option<McpExposureProfile>,
    pub role_override: Option<maint_core::WorkspaceRoleScope>,
    pub cli_schema_fn: Option<SharedCliSchemaFn>,
    sessions: Mutex<maint_core::FastHashMap<String, (BTreeSet<String>, u64)>>,
}

#[cfg(feature = "telemetry-digest")]
impl MaintOpsHttpBridge {
    #[must_use]
    pub fn new(
        profile_override: Option<McpExposureProfile>,
        role_override: Option<maint_core::WorkspaceRoleScope>,
        cli_schema_fn: Option<SharedCliSchemaFn>,
    ) -> Self {
        Self {
            profile_override,
            role_override,
            cli_schema_fn,
            sessions: Mutex::new(maint_core::FastHashMap::default()),
        }
    }
}

#[cfg(feature = "telemetry-digest")]
impl maint_bus::McpOpsBridge for MaintOpsHttpBridge {
    fn handle_mcp_request(
        &self,
        call: maint_bus::McpBridgeCall<'_>,
        sink: Option<&mut dyn maint_core::StreamSink>,
    ) -> maint_bus::McpBridgeReply {
        let mut exec_ctx = ExecutionContext::enter(
            call.trace_id,
            Some(call.op_id),
            Some(call.cancel),
            exposure_policy_from_rpc(call.req, maint_core::ExposureTier::T2Elevated),
            sink,
        );
        let (mut subs, mut last_seq) = self
            .sessions
            .lock()
            .ok()
            .and_then(|m| m.get(call.session_id).cloned())
            .unwrap_or_else(|| (BTreeSet::new(), 0));
        let mut sess = McpRequestSession {
            main_dir: call.main_dir,
            out_dir: call.out_dir,
            profile_override: self.profile_override,
            cli_schema_fn: self.cli_schema_fn.as_deref().map(|f| f as &CliSchemaFn),
            subscribed_uris: &mut subs,
            last_push_seq: &mut last_seq,
        };
        let (resp, _notifs) = process_mcp_request_with_role_and_ctx(
            call.req,
            &mut sess,
            self.role_override,
            &mut exec_ctx,
        );
        if let Ok(mut m) = self.sessions.lock() {
            if m.len() >= 64 && !m.contains_key(call.session_id) {
                m.clear();
            }
            m.insert(call.session_id.to_owned(), (subs, last_seq));
        }
        let negotiated_version = resp
            .as_ref()
            .and_then(|v| v.pointer("/result/protocolVersion"))
            .and_then(Value::as_str)
            .map_or(
                maint_protocol::SUPPORTED_MCP_VERSIONS[0],
                maint_protocol::negotiate_mcp_protocol_version,
            );
        maint_bus::McpBridgeReply {
            response: resp,
            negotiated_version,
        }
    }
}

/// Configuration for running an interactive Streamable HTTP `/mcp` server loop from `maint-cli`.
pub struct HttpMcpServeOpts {
    pub profile_override: Option<McpExposureProfile>,
    pub role_override: Option<maint_core::WorkspaceRoleScope>,
    pub bind_addr: String,
    pub port: u16,
    pub trusted_hosts: Vec<String>,
    pub audience: Option<String>,
    pub token_env: Option<String>,
    pub cli_schema_fn: Option<SharedCliSchemaFn>,
}

/// Launch a blocking Streamable HTTP `/mcp` server backed by [`MaintOpsHttpBridge`] until Ctrl-C/stop.
pub fn run_http_mcp_serve_loop(
    main_dir: &Path,
    out_dir: &Path,
    opts: HttpMcpServeOpts,
) -> maint_core::Result<i32> {
    #[cfg(feature = "telemetry-digest")]
    {
        let base_obs = maint_core::config_plane::global_config_plane_pool()
            .snapshot_for(main_dir)
            .map(|s| (*s.observability).clone())
            .unwrap_or_default();
        let mut cfg = base_obs.telemetry_digest;
        cfg.enabled = true;
        cfg.push.enabled = true;
        cfg.push.sse_enabled = true;
        cfg.push.sse_bind_addr = opts.bind_addr;
        cfg.push.sse_port = opts.port;
        cfg.push.sse_require_bearer = true;
        for h in opts.trusted_hosts {
            if !h.trim().is_empty() && !cfg.push.trusted_hosts.iter().any(|x| x == h.trim()) {
                cfg.push.trusted_hosts.push(h.trim().to_owned());
            }
        }
        if let Some(aud) = opts.audience
            && !aud.trim().is_empty()
        {
            cfg.push.require_audience = Some(aud.trim().to_owned());
        }
        cfg.validate()?;

        let custom_token = match opts.token_env {
            Some(ref var_name) if !var_name.trim().is_empty() => {
                let raw = std::env::var(var_name.trim()).map_err(|_| {
                    MaintError::InvalidConfig(format!(
                        "token env var `{}` is not set",
                        var_name.trim()
                    ))
                })?;
                let tok = raw.trim().to_owned();
                if tok.is_empty() {
                    return Err(MaintError::InvalidConfig(format!(
                        "token env var `{}` is empty",
                        var_name.trim()
                    )));
                }
                Some(tok)
            }
            _ => None,
        };

        let bridge = std::sync::Arc::new(MaintOpsHttpBridge::new(
            opts.profile_override,
            opts.role_override,
            opts.cli_schema_fn,
        ));
        let rt = maint_bus::PushBusRuntime::start_with_bridge_and_token(
            main_dir.to_path_buf(),
            out_dir.to_path_buf(),
            cfg.clone(),
            Some(bridge),
            custom_token,
        );
        let mut ep_opt = None;
        for _ in 0..40 {
            if let Some(ep) = rt.snapshot_meta().2 {
                ep_opt = Some(ep);
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        let endpoint = ep_opt.ok_or_else(|| {
            MaintError::InvalidConfig(format!(
                "failed to bind Streamable HTTP /mcp listener at {}:{}",
                cfg.push.resolved_bind_addr(),
                cfg.push.sse_port
            ))
        })?;
        let token_file = OutPaths::new(out_dir).telemetry_push_token_file();
        let role = opts
            .role_override
            .unwrap_or_else(|| cached_policy_or_default(main_dir).mcp.workspace_role);
        let ready = json!({
            "ok": true,
            "transport": "http",
            "endpoint": endpoint,
            "mcpEndpoint": format!("{endpoint}/mcp"),
            "tokenFile": token_file.display().to_string(),
            "trustedHosts": cfg.push.trusted_hosts,
            "audience": cfg.push.require_audience,
            "workspaceRole": role.as_str(),
        });
        println!("{ready}");
        while !crate::services::stop_requested() {
            std::thread::sleep(std::time::Duration::from_millis(250));
        }
        Ok(0)
    }
    #[cfg(not(feature = "telemetry-digest"))]
    {
        let _ = (main_dir, out_dir, opts);
        Err(MaintError::InvalidConfig(
            "HTTP /mcp transport requires `telemetry-digest` feature".to_owned(),
        ))
    }
}
