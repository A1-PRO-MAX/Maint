use super::McpToolCluster;
use super::schema::{canonical_tool_output_schema, canonical_tool_output_schema_ref};
use maint_core::json_val::mcp_ro_annotations;
use maint_core::math::percent_decode;
use serde::Serialize;
use serde_json::{Value, json};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct McpToolCatalogEntry {
    pub name: &'static str,
    pub cluster: McpToolCluster,
    pub tier: &'static str,
    pub min_profile: &'static str,
    pub http_open_bus: bool,
    pub title: &'static str,
    pub action_subgroups: &'static [&'static str],
}

/// Single Source of Truth registry for all 6 orthogonal `maint_*` MCP cluster tools.
pub const MCP_TOOL_CATALOG: [McpToolCatalogEntry; 6] = [
    McpToolCatalogEntry {
        name: "maint_observe",
        cluster: McpToolCluster::Observe,
        tier: "T0_RO",
        min_profile: "core",
        http_open_bus: true,
        title: "Host Governance Audit & Subsystem Inspector",
        action_subgroups: &["audit", "inspect"],
    },
    McpToolCatalogEntry {
        name: "maint_telemetry",
        cluster: McpToolCluster::Telemetry,
        tier: "T0_RO",
        min_profile: "core",
        http_open_bus: true,
        title: "Inspect Headless Telemetry & Analytics Reports",
        action_subgroups: &["logs", "memcache", "gc", "sessions", "digest"],
    },
    McpToolCatalogEntry {
        name: "maint_remediate",
        cluster: McpToolCluster::Remediate,
        tier: "T1_REVERSIBLE",
        min_profile: "core",
        http_open_bus: false,
        title: "Plan, Apply, Rollback & Execute Maintenance",
        action_subgroups: &[
            "plan",
            "apply_plan",
            "rollback_plan",
            "purge_quarantine",
            "autogc",
            "clean",
            "dedup",
            "governor",
            "distill",
        ],
    },
    McpToolCatalogEntry {
        name: "maint_storage_policy",
        cluster: McpToolCluster::StoragePolicy,
        tier: "T1_REVERSIBLE",
        min_profile: "core",
        http_open_bus: false,
        title: "Manage Recognition Zones & Disk Governance",
        action_subgroups: &[
            "list",
            "validate",
            "register_zone",
            "unregister_zone",
            "register_rule",
            "unregister_rule",
            "register_autogc_path",
            "unregister_autogc_path",
            "get_wsl_policy",
            "set_wsl_policy",
            "get_autogc_policy",
            "set_autogc_policy",
            "list_presets",
            "apply_disk_preset",
            "get_governance_policy",
            "set_governance_policy",
        ],
    },
    McpToolCatalogEntry {
        name: "maint_control_plane",
        cluster: McpToolCluster::ControlPlane,
        tier: "T2_ELEVATED",
        min_profile: "standard",
        http_open_bus: true,
        title: "Unified Config, Network, Daemon & Tasks Control Plane",
        action_subgroups: &[
            "config.inventory",
            "config.domains",
            "config.get",
            "config.validate",
            "config.diff",
            "config.schema",
            "config.doctor",
            "config.set",
            "config.patch",
            "config.reset_overlay",
            "net.get",
            "net.list_presets",
            "net.apply_preset",
            "net.set_config",
            "net.get_stacks",
            "net.sync_stacks",
            "net.register_stack",
            "net.remove_stack",
            "net.rollback_stacks",
            "net.compile_diagnostics",
            "net.lkg_history",
            "net.diff_stacks",
            "net.rollback_lkg_gen",
            "daemon.status",
            "daemon.reload",
            "tasks.status",
            "tasks.register",
            "tasks.unregister",
            "tasks.run",
            "tasks.stop",
            "tasks.enable",
            "tasks.disable",
            "tasks.install_all",
            "tasks.uninstall_all",
            "peer.status",
            "peer.dispatch",
            "peer.wake",
            "bus.wake",
            "scope.check",
            "gov.presets",
            "gov.inspect",
            "gov.plan_apply",
            "gov.apply",
            "gov.rollback",
        ],
    },
    McpToolCatalogEntry {
        name: "maint_extensions",
        cluster: McpToolCluster::Extensions,
        tier: "T1_REVERSIBLE",
        min_profile: "standard",
        http_open_bus: false,
        title: "Manage Agent Adapters & Optional Extensions",
        action_subgroups: &[
            "list",
            "show",
            "discover_optional",
            "apply_discovered",
            "upsert_adapter",
            "toggle_adapter",
            "remove_adapter",
            "upsert_custom_measure",
            "toggle_custom_measure",
            "remove_custom_measure",
            "probe_custom_markers",
            "upsert_custom_marker",
            "remove_custom_marker",
            "list_companions",
            "topology",
            "companion_logs",
            "upsert_companion",
            "remove_companion",
            "pause_companion",
            "resume_companion",
            "circuit_reset",
            "sync_companion",
            "stop_companion",
            "set_component_policy",
            "get_session_lifecycle",
            "set_session_lifecycle",
            "list_session_presets",
            "apply_session_preset",
            "upsert_adapter_rule",
            "remove_adapter_rule",
            "preview_session_lifecycle",
            "get_subagent_gc",
            "set_subagent_gc",
            "preview_subagent_gc",
        ],
    },
];

/// Look up SSOT catalog metadata by canonical tool name.
#[must_use]
pub fn mcp_catalog_entry(name: &str) -> Option<&'static McpToolCatalogEntry> {
    MCP_TOOL_CATALOG.iter().find(|e| e.name == name)
}

/// Look up canonical [`McpToolCluster`] by tool name.
#[must_use]
pub fn mcp_tool_cluster(name: &str) -> Option<McpToolCluster> {
    mcp_catalog_entry(name).map(|e| e.cluster)
}

/// Parsed `maint://...{?...}` resource URI splitting canonical base URI and decoded query parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedMaintResourceUri<'a> {
    pub raw: &'a str,
    pub base: &'a str,
    pub query: BTreeMap<String, String>,
}

/// Parse an exact or templated `maint://...` URI (supporting RFC 6570 `{?...}` runtime queries).
#[must_use]
pub fn parse_maint_resource_uri(uri: &str) -> ParsedMaintResourceUri<'_> {
    let mut query = BTreeMap::new();
    let base = match uri.split_once('?') {
        Some((b, q)) => {
            for pair in q.split('&') {
                if pair.trim().is_empty() {
                    continue;
                }
                let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
                let key = percent_decode(k);
                let val = percent_decode(v);
                if !key.trim().is_empty() {
                    query.insert(key, val);
                }
            }
            b
        }
        None => uri,
    };
    ParsedMaintResourceUri {
        raw: uri,
        base,
        query,
    }
}

/// Exposure mode controlling SSOT MCP tool projection for Stdio vs Open Bus HTTP `/mcp`.
#[derive(Debug, Clone, Copy)]
pub enum McpToolProjection<'a> {
    /// Strict T0 read-only projection for Open Bus `POST /mcp`.
    OpenBusReadOnly,
    /// Configurable Stdio MCP profile projection.
    Stdio {
        is_core_profile: bool,
        expose_mutations: bool,
        expose_extensions: bool,
        default_dry_run: bool,
        summary_only_plans: bool,
        inspect_targets: &'a [&'a str],
    },
}

const SSOT_TOOL_MAINT_OBSERVE: &str = r#"{"name":"maint_observe","title":"Host Governance Audit & Subsystem Inspector","description":"Consolidated T0 read-only host audit (`action='audit'`) and dynamic subsystem inspector (`action='inspect'`).","inputSchema":{"type":"object","properties":{"action":{"type":"string","enum":["audit"],"default":"audit"},"cachedOnly":{"type":"boolean","default":false},"scope":{"type":"string","enum":["Quick","Full","Security","Network","Context"],"default":"Quick"},"noWsl":{"type":"boolean","default":true},"includeContext":{"type":"boolean","default":false},"allZones":{"type":"boolean","default":false},"target":{"type":"string","enum":[]},"path":{"type":"string"},"mode":{"type":"string","enum":["audit","autogc"],"default":"audit"},"rule":{"type":"object"},"autogcRule":{"type":"object"},"matcher":{"type":"object"},"minKb":{"type":"integer","default":64},"limit":{"type":"integer","default":100},"maxGroups":{"type":"integer","default":20},"hours":{"type":"integer","default":168},"forceRefresh":{"type":"boolean","default":false},"inspectAction":{"type":"string","enum":["list","show","discover_optional"],"default":"list"},"version":{"type":"string"},"since":{"type":"string"},"to":{"type":"string"},"setupDir":{"type":"string"},"deep":{"type":"boolean","default":false},"expectDaemons":{"type":"boolean","default":false},"expectNetworkProxy":{"type":"boolean","default":false}}}}"#;
const SSOT_TOOL_MAINT_TELEMETRY: &str = r#"{"name":"maint_telemetry","title":"Inspect Headless Telemetry & Analytics Reports","description":"Inspect structured headless reports (`gc`, `memcache`, `logs`, `sessions`, `digest`) including FTS5 session search, normalized telemetry series, OpenMetrics 1.0, OTLP/HTTP JSON, and JSON Schema 2020-12 (zero UI/SVG rendering; T0 read-only unless refresh/push is requested).","inputSchema":{"type":"object","properties":{"kind":{"type":"string","enum":["logs","memcache","gc","sessions","digest"]},"section":{"type":"string","enum":["summary","agent","trace","categories","daily","recent","insights","kpis","curves","domains","openmetrics","otlp","schema","all","tiers","reclaim","subagents","search","archives","gateway","health"],"default":"summary"},"domain":{"type":"string"},"level":{"type":"string"},"component":{"type":"string"},"opId":{"type":"string"},"traceId":{"type":"string"},"scope":{"type":"string","enum":["all","core","third_party"],"default":"all"},"compact":{"type":"boolean","default":true},"includeExternal":{"type":"boolean","default":false},"includeLive":{"type":"boolean","default":false},"syncHistory":{"type":"boolean","default":false},"query":{"type":"string"},"agent":{"type":"string"},"limit":{"type":"integer","default":20},"hours":{"type":"integer","default":24},"window":{"type":"string","enum":["rolling_7d","calendar_week","rolling_24h","24h","rolling_14d","14d","rolling_30d","30d","custom","custom_days"]},"days":{"type":"number"},"fromUtc":{"type":"string"},"toUtc":{"type":"string"},"bucket":{"type":"string","enum":["auto","hour","day"]},"tzOffsetMinutes":{"type":"integer"},"refresh":{"type":"boolean","default":false},"push":{"type":"boolean","default":false}},"required":["kind"]}}"#;
const SSOT_TOOL_MAINT_REMEDIATE: &str = r#"{"name":"maint_remediate","title":"Plan, Apply, Rollback & Execute Maintenance","description":"Unified remediation cluster (`plan` T0 scan; `apply_plan`, `rollback_plan`, `purge_quarantine`, `autogc`, `clean`, `dedup`, `governor`, `distill` T1 reversible). Mutating actions default to dryRun=true and require dryRun=false + approve=true.","inputSchema":{"type":"object","properties":{"action":{"type":"string","enum":["plan"],"default":"plan"},"target":{"type":"string","enum":["clean","autogc","dedup","sessions","all"],"default":"clean"},"planPath":{"type":"string"},"olderThanDays":{"type":"integer","minimum":1},"dryRun":{"type":"boolean","default":true},"approve":{"type":"boolean","default":false},"summaryOnly":{"type":"boolean","default":false},"maxSteps":{"type":"integer","default":25},"includeColdSeal":{"type":"boolean"},"dedupRoot":{"type":"string"},"dedupMinKb":{"type":"integer","default":256},"dedupMode":{"type":"string","enum":["auto","refs_clone","ntfs_immutable_hardlink","dry_run"]},"categories":{"type":"array","items":{"type":"string"}},"onlyZones":{"type":"array","items":{"type":"string"}},"allZones":{"type":"boolean","default":false},"allSafe":{"type":"boolean","default":true},"autoCompactCold":{"type":"boolean","default":false},"includeDormantScan":{"type":"boolean","default":false},"includeGit":{"type":"boolean","default":false},"forceCargoSweep":{"type":"boolean","default":false},"compactOnly":{"type":"boolean","default":false},"ignoreBootQuiet":{"type":"boolean","default":false},"ignoreHwGuard":{"type":"boolean","default":false},"includeWsl":{"type":"boolean","default":false},"maxTempDays":{"type":"integer","default":7},"path":{"type":"string"},"minKb":{"type":"integer","default":64},"scanBackend":{"type":"string","enum":["auto","mft","worksteal"],"default":"auto"},"maxGroupsReported":{"type":"integer","default":50},"watermarkMode":{"type":"string","enum":["gb","pct"]},"yellowGb":{"type":"number"},"redGb":{"type":"number"},"yellowPct":{"type":"number"},"redPct":{"type":"number"},"forceMemcacheReport":{"type":"boolean","default":false},"forceLogDistill":{"type":"boolean","default":false},"skipWsl":{"type":"boolean","default":false},"wslOnly":{"type":"boolean","default":false},"inferenceOnly":{"type":"boolean","default":false},"immediateIfIdle":{"type":"boolean","default":false},"skipGateway":{"type":"boolean","default":false},"fullLedgerSync":{"type":"boolean","default":false},"mode":{"type":"string","enum":["audit","distill","clean","export-ir","seal","restore","auto_by_volume","auto","refs_clone","ntfs_immutable_hardlink","dry_run"],"default":"audit"},"agent":{"type":"string"},"sessionId":{"type":"string"},"archiveId":{"type":"string"},"query":{"type":"string"},"sources":{"type":"array","items":{"type":"string"}},"lifecycleAuto":{"type":"boolean","default":false},"forceInterval":{"type":"boolean","default":false},"agents":{"type":"array","items":{"type":"string"}},"reclaimCategories":{"type":"array","items":{"type":"string"}},"includeL1Compact":{"type":"boolean"},"includeL4Seal":{"type":"boolean"},"syncMemoryBridge":{"type":"boolean"},"subagentGcMode":{"type":"string","enum":["off","trim_artifacts","quarantine_after_distill","seal_cold_vault"]},"subagentMinAgeDays":{"type":"integer","minimum":1},"backfillFtsLimit":{"type":"integer","minimum":0},"reason":{"type":"string","default":"mcp"}},"required":["action"]}}"#;
const SSOT_TOOL_MAINT_STORAGE_POLICY: &str = r#"{"name":"maint_storage_policy","title":"Manage Recognition Zones & Disk Governance","description":"List, validate, register/unregister custom recognition zones, cleanup rules, AutoGC paths, disk presets, or customize wsl_clean / autogc / host governance settings in policy.local.json (probes live exclusively on maint_observe).","inputSchema":{"type":"object","properties":{"action":{"type":"string","enum":["list","validate","register_zone","unregister_zone","register_rule","unregister_rule","register_autogc_path","unregister_autogc_path","get_wsl_policy","set_wsl_policy","get_autogc_policy","set_autogc_policy","list_presets","apply_disk_preset","get_governance_policy","set_governance_policy"],"default":"list"},"dryRun":{"type":"boolean","default":true},"approve":{"type":"boolean","default":false},"zone":{"type":"object"},"rule":{"type":"object"},"autogcRule":{"type":"object"},"wslPolicy":{"type":"object"},"autogcPolicy":{"type":"object"},"preset":{"type":"string","enum":["read_only","silent_hygiene","dev_aggressive"]},"governancePolicy":{"type":"object"},"id":{"type":"string"},"name":{"type":"string"}}}}"#;
const SSOT_TOOL_MAINT_CONTROL_PLANE: &str = r#"{"name":"maint_control_plane","title":"Unified Config, Network, Daemon & Tasks Control Plane","description":"Unified host control plane spanning 8 config domains (`config.*`), network/ports/DoH/LKG stacks (`net.*`), dual-IL daemon status/reload (`daemon.*`), scheduled task COM lifecycle (`tasks.*`), declarative governance profile lifecycle (`gov.*`), role-scoped path verification (`scope.check`), bidirectional async wake (`bus.wake`/`peer.wake`), and zero-SSH OCap peer federation (`peer.*`). Mutating actions require dryRun=false + approve=true.","inputSchema":{"type":"object","properties":{"action":{"type":"string","enum":["config.inventory","config.domains","config.get","config.validate","config.diff","config.schema","config.doctor","net.get","net.list_presets","net.get_stacks","net.compile_diagnostics","net.lkg_history","net.diff_stacks","daemon.status","tasks.status","peer.status","scope.check","gov.presets","gov.inspect","gov.plan_apply"],"default":"config.inventory"},"target":{"type":"string"},"domain":{"type":"string","enum":["core_host","storage_gc","network","observability_logs","daemon_runtime","sessions_memory","governance_ssot","user_extensions"]},"pointer":{"type":"string"},"view":{"type":"string","enum":["effective","base","local_overlay"],"default":"effective"},"value":{},"fix":{"type":"boolean","default":false},"mergeObjects":{"type":"boolean","default":true},"preset":{"type":"string","enum":["neutral","auto_proxy","local_ports","relay_doh"]},"govPreset":{"type":"string","enum":["strict_noninteractive","agent_sandbox","headless_server","microkernel_minimal"]},"govProfile":{"type":"object"},"preconditionEtag":{"type":"string"},"lkgGeneration":{"type":"integer","minimum":1,"maximum":7},"networkProfile":{"type":"object"},"portsConfig":{"type":"object"},"dnsDohConfig":{"type":"object"},"processFamilies":{"type":"object"},"networkStack":{"type":"object"},"stackId":{"type":"string"},"generation":{"type":"integer","minimum":1},"task":{"type":"object"},"registerElevation":{"type":"boolean","default":false},"removeConfig":{"type":"boolean","default":true},"userScope":{"type":"boolean","default":false},"optional":{"type":"boolean","default":false},"owner":{"type":"string"},"logComponent":{"type":"string"},"includeElevated":{"type":"boolean","default":false},"includeDigestTask":{"type":"boolean","default":false},"peerId":{"type":"string"},"tool":{"type":"string"},"toolArgs":{"type":"object"},"path":{"type":"string"},"topic":{"type":"string"},"reason":{"type":"string"},"urgency":{"type":"string","enum":["normal","high"]},"idempotencyKey":{"type":"string"},"dryRun":{"type":"boolean","default":true},"approve":{"type":"boolean","default":false}}}}"#;
const SSOT_TOOL_MAINT_EXTENSIONS: &str = r#"{"name":"maint_extensions","title":"Manage Agent Adapters & Optional Extensions","description":"Dynamically discover, inspect, add/toggle agent_adapters, optional component policies, SubAgent GC customization, per-adapter rules, session lifecycle presets, companion supervision, and custom command measures.","inputSchema":{"type":"object","properties":{"action":{"type":"string","enum":["list","show","discover_optional","probe_custom_markers","list_companions","topology","companion_logs","get_session_lifecycle","list_session_presets","preview_session_lifecycle","get_subagent_gc","preview_subagent_gc"],"default":"list"},"id":{"type":"string"},"enabled":{"type":"boolean"},"force":{"type":"boolean","default":false},"mergeObjects":{"type":"boolean","default":true},"adapter":{"type":"object"},"measure":{"type":"object"},"customMarker":{"type":"object"},"companion":{"type":"object"},"userScope":{"type":"boolean","default":false},"waitSec":{"type":"integer","minimum":0},"stopIfDepDown":{"type":"boolean","default":false},"ttlSec":{"type":"integer","minimum":0},"reason":{"type":"string"},"includeAppLogs":{"type":"boolean","default":false},"clusterErrors":{"type":"boolean","default":false},"lines":{"type":"integer","minimum":1,"maximum":500},"component":{"type":"string","enum":["memory_bridge","context_governance","inference_governance","session_governance","session_auto_lifecycle","subagent_gc","agent_storage_governance","telemetry_digest","extras"]},"config":{"type":"object"},"sessionPolicy":{"type":"object"},"subagentGcPolicy":{"type":"object"},"subagentGcMode":{"type":"string","enum":["off","trim_artifacts","quarantine_after_distill","seal_cold_vault"]},"subagentMinAgeDays":{"type":"integer","minimum":1},"preset":{"type":"string","enum":["disabled_readonly","distill_and_lzx","balanced_hygiene","full_lifecycle_vault"]},"adapterId":{"type":"string"},"ruleId":{"type":"string"},"adapterOverride":{"type":"object"},"ruleOverride":{"type":"object"},"extraRule":{"type":"object"},"agents":{"type":"array","items":{"type":"string"}},"reclaimCategories":{"type":"array","items":{"type":"string"}},"includeL1Compact":{"type":"boolean"},"includeL4Seal":{"type":"boolean"},"syncMemoryBridge":{"type":"boolean"},"dryRun":{"type":"boolean","default":true},"approve":{"type":"boolean","default":false}}}}"#;

fn mcp_mut_annotations(destructive: bool, idempotent: bool) -> Value {
    json!({
        "readOnlyHint": false,
        "destructiveHint": destructive,
        "idempotentHint": idempotent,
        "openWorldHint": false
    })
}

fn patch_schema_prop(tool: &mut Value, prop: &str, key: &str, val: Value) {
    if let Some(obj) = tool
        .get_mut("inputSchema")
        .and_then(|s| s.get_mut("properties"))
        .and_then(|p| p.get_mut(prop))
        .and_then(Value::as_object_mut)
    {
        obj.insert(key.to_owned(), val);
    }
}

fn cached_base_tool_schema(raw: &str) -> Value {
    use std::sync::OnceLock;
    static OBSERVE: OnceLock<Value> = OnceLock::new();
    static TELEMETRY: OnceLock<Value> = OnceLock::new();
    static REMEDIATE: OnceLock<Value> = OnceLock::new();
    static STORAGE_POLICY: OnceLock<Value> = OnceLock::new();
    static CONTROL_PLANE: OnceLock<Value> = OnceLock::new();
    static EXTENSIONS: OnceLock<Value> = OnceLock::new();
    let parse = || {
        let mut tool: Value = serde_json::from_str(raw).unwrap_or(Value::Null);
        if let Some(obj) = tool.as_object_mut() {
            obj.insert("annotations".to_owned(), mcp_ro_annotations());
            let tname = obj
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            if let Some(entry) = mcp_catalog_entry(&tname) {
                let default_transports: &[&str] = if entry.http_open_bus {
                    &["stdio", "http"]
                } else {
                    &["stdio"]
                };
                obj.insert(
                    "_meta".to_owned(),
                    json!({
                        "cluster": entry.cluster.as_str(),
                        "tier": entry.tier,
                        "minProfile": entry.min_profile,
                        "actionSubgroups": entry.action_subgroups,
                        "transports": default_transports,
                    }),
                );
            }
            if let Some(cached_out) = canonical_tool_output_schema_ref(&tname) {
                obj.insert("outputSchema".to_owned(), cached_out.clone());
            } else {
                obj.insert(
                    "outputSchema".to_owned(),
                    canonical_tool_output_schema(&tname),
                );
            }
            if matches!(
                tname.as_str(),
                "maint_observe"
                    | "maint_remediate"
                    | "maint_storage_policy"
                    | "maint_control_plane"
            ) {
                obj.insert("execution".to_owned(), json!({ "taskSupport": "optional" }));
            }
        }
        tool
    };
    if std::ptr::eq(raw, SSOT_TOOL_MAINT_OBSERVE) {
        OBSERVE.get_or_init(parse).clone()
    } else if std::ptr::eq(raw, SSOT_TOOL_MAINT_TELEMETRY) {
        TELEMETRY.get_or_init(parse).clone()
    } else if std::ptr::eq(raw, SSOT_TOOL_MAINT_REMEDIATE) {
        REMEDIATE.get_or_init(parse).clone()
    } else if std::ptr::eq(raw, SSOT_TOOL_MAINT_STORAGE_POLICY) {
        STORAGE_POLICY.get_or_init(parse).clone()
    } else if std::ptr::eq(raw, SSOT_TOOL_MAINT_CONTROL_PLANE) {
        CONTROL_PLANE.get_or_init(parse).clone()
    } else if std::ptr::eq(raw, SSOT_TOOL_MAINT_EXTENSIONS) {
        EXTENSIONS.get_or_init(parse).clone()
    } else {
        parse()
    }
}

fn build_projected_tool(
    raw: &str,
    mut_ann: Option<(bool, bool)>,
    tier_override: Option<&str>,
    action_subgroups_override: Option<&[&str]>,
    transports_override: Option<&[&str]>,
) -> Value {
    let mut tool: Value = cached_base_tool_schema(raw);
    if mut_ann.is_none()
        && tier_override.is_none()
        && action_subgroups_override.is_none()
        && transports_override.is_none()
    {
        return tool;
    }
    if let Some(obj) = tool.as_object_mut() {
        if let Some((destructive, idempotent)) = mut_ann {
            obj.insert(
                "annotations".to_owned(),
                mcp_mut_annotations(destructive, idempotent),
            );
        }
        if (tier_override.is_some()
            || action_subgroups_override.is_some()
            || transports_override.is_some())
            && let Some(meta) = obj.get_mut("_meta").and_then(Value::as_object_mut)
        {
            if let Some(tier) = tier_override {
                meta.insert("tier".to_owned(), Value::String(tier.to_owned()));
            }
            if let Some(sub) = action_subgroups_override {
                meta.insert("actionSubgroups".to_owned(), json!(sub));
            }
            if let Some(tr) = transports_override {
                meta.insert("transports".to_owned(), json!(tr));
            }
        }
    }
    tool
}

/// Cached `OnceLock<Arc<Value>>` projection for Open Bus T0 Read-Only `/mcp` tool list (zero per-call rebuild).
#[must_use]
pub fn project_open_bus_tools_arc() -> &'static std::sync::Arc<Value> {
    static OPEN_BUS_TOOLS: std::sync::OnceLock<std::sync::Arc<Value>> = std::sync::OnceLock::new();
    OPEN_BUS_TOOLS.get_or_init(|| {
        let mut obs = build_projected_tool(
            SSOT_TOOL_MAINT_OBSERVE,
            None,
            Some("T0_RO"),
            Some(&["audit", "inspect"]),
            Some(&["http"]),
        );
        if let Some(obj) = obs.as_object_mut() {
            obj.remove("execution");
        }
        patch_schema_prop(&mut obs, "action", "enum", json!(["audit", "inspect"]));
        patch_schema_prop(
            &mut obs,
            "target",
            "enum",
            json!([
                "telemetry_discovery",
                "daemons",
                "capabilities",
                "logs_health",
                "token_ledger"
            ]),
        );
        patch_schema_prop(&mut obs, "cachedOnly", "default", Value::Bool(true));

        let mut tel = build_projected_tool(
            SSOT_TOOL_MAINT_TELEMETRY,
            None,
            Some("T0_RO"),
            Some(&["digest", "gc", "memcache", "logs", "sessions"]),
            Some(&["stdio", "http"]),
        );
        patch_schema_prop(&mut tel, "refresh", "enum", json!([false]));
        patch_schema_prop(&mut tel, "push", "enum", json!([false]));

        let mut cp = build_projected_tool(
            SSOT_TOOL_MAINT_CONTROL_PLANE,
            None,
            Some("T0_RO"),
            Some(&["config.domains", "config.get"]),
            Some(&["stdio", "http"]),
        );
        patch_schema_prop(
            &mut cp,
            "action",
            "enum",
            json!(["config.domains", "config.get"]),
        );
        patch_schema_prop(&mut cp, "action", "default", json!("config.domains"));
        if let Some(obj) = cp.as_object_mut() {
            obj.remove("execution");
        }
        if let Some(obj) = cp.get_mut("inputSchema").and_then(Value::as_object_mut) {
            obj.insert("required".to_owned(), json!(["action"]));
        }

        std::sync::Arc::new(Value::Array(vec![tel, obs, cp]))
    })
}

/// Cached `OnceLock<Value>` reference for Open Bus T0 Read-Only `/mcp` tool list (zero per-call rebuild).
#[must_use]
pub fn project_open_bus_tools_cached() -> &'static Value {
    project_open_bus_tools_arc().as_ref()
}

/// Project canonical MCP tool definitions cleanly for either Stdio or Open Bus T0 Read-Only `/mcp`.
/// Guarantees Open Bus `_meta.tier`, `_meta.actionSubgroups`, and `inputSchema` stay 100% consistent.
#[must_use]
pub fn project_mcp_tools(projection: McpToolProjection<'_>) -> Value {
    match projection {
        McpToolProjection::OpenBusReadOnly => project_open_bus_tools_cached().clone(),
        McpToolProjection::Stdio {
            is_core_profile,
            expose_mutations,
            expose_extensions,
            default_dry_run,
            summary_only_plans,
            inspect_targets,
        } => {
            let mut observe = build_projected_tool(SSOT_TOOL_MAINT_OBSERVE, None, None, None, None);
            patch_schema_prop(&mut observe, "target", "enum", json!(inspect_targets));
            if !is_core_profile {
                patch_schema_prop(&mut observe, "action", "enum", json!(["audit", "inspect"]));
            } else {
                patch_schema_prop(&mut observe, "action", "enum", json!(["audit"]));
            }

            let telemetry = build_projected_tool(SSOT_TOOL_MAINT_TELEMETRY, None, None, None, None);

            let mut remediate = build_projected_tool(
                SSOT_TOOL_MAINT_REMEDIATE,
                if expose_mutations {
                    Some((true, false))
                } else {
                    None
                },
                if expose_mutations {
                    None
                } else {
                    Some("T0_RO")
                },
                if expose_mutations {
                    None
                } else {
                    Some(&["plan"])
                },
                None,
            );
            if expose_mutations {
                patch_schema_prop(
                    &mut remediate,
                    "dryRun",
                    "default",
                    Value::Bool(default_dry_run),
                );
                patch_schema_prop(
                    &mut remediate,
                    "action",
                    "enum",
                    json!(MCP_TOOL_CATALOG[2].action_subgroups),
                );
            } else {
                patch_schema_prop(
                    &mut remediate,
                    "summaryOnly",
                    "default",
                    Value::Bool(summary_only_plans),
                );
            }

            let mut tools = vec![observe, telemetry, remediate];
            if expose_mutations {
                let mut sp = build_projected_tool(
                    SSOT_TOOL_MAINT_STORAGE_POLICY,
                    Some((false, true)),
                    None,
                    None,
                    None,
                );
                patch_schema_prop(&mut sp, "dryRun", "default", Value::Bool(default_dry_run));
                tools.push(sp);
            }

            if !is_core_profile {
                let cp_ann = if expose_mutations {
                    Some((true, false))
                } else {
                    None
                };
                let cp_actions: &[&str] = if expose_mutations {
                    MCP_TOOL_CATALOG[4].action_subgroups
                } else {
                    &[
                        "config.inventory",
                        "config.domains",
                        "config.get",
                        "config.validate",
                        "config.diff",
                        "config.schema",
                        "config.doctor",
                        "net.get",
                        "net.list_presets",
                        "net.get_stacks",
                        "net.compile_diagnostics",
                        "net.lkg_history",
                        "net.diff_stacks",
                        "daemon.status",
                        "tasks.status",
                        "peer.status",
                        "scope.check",
                        "gov.presets",
                        "gov.inspect",
                        "gov.plan_apply",
                    ]
                };
                let mut cp = build_projected_tool(
                    SSOT_TOOL_MAINT_CONTROL_PLANE,
                    cp_ann,
                    if expose_mutations {
                        None
                    } else {
                        Some("T0_RO")
                    },
                    Some(cp_actions),
                    None,
                );
                patch_schema_prop(&mut cp, "dryRun", "default", Value::Bool(default_dry_run));
                if expose_mutations {
                    patch_schema_prop(&mut cp, "action", "enum", json!(cp_actions));
                }
                tools.push(cp);

                if expose_extensions {
                    let ext_ann = if expose_mutations {
                        Some((true, false))
                    } else {
                        None
                    };
                    let ext_actions: &[&str] = if expose_mutations {
                        MCP_TOOL_CATALOG[5].action_subgroups
                    } else {
                        &[
                            "list",
                            "show",
                            "discover_optional",
                            "probe_custom_markers",
                            "list_companions",
                            "topology",
                            "companion_logs",
                            "get_session_lifecycle",
                            "list_session_presets",
                            "preview_session_lifecycle",
                            "get_subagent_gc",
                            "preview_subagent_gc",
                        ]
                    };
                    let mut ext_tool = build_projected_tool(
                        SSOT_TOOL_MAINT_EXTENSIONS,
                        ext_ann,
                        if expose_mutations {
                            None
                        } else {
                            Some("T0_RO")
                        },
                        Some(ext_actions),
                        None,
                    );
                    patch_schema_prop(
                        &mut ext_tool,
                        "dryRun",
                        "default",
                        Value::Bool(default_dry_run),
                    );
                    if expose_mutations {
                        patch_schema_prop(&mut ext_tool, "action", "enum", json!(ext_actions));
                    }
                    tools.push(ext_tool);
                }
            }

            Value::Array(tools)
        }
    }
}

/// Canonical list of all 15 Open Bus T0 MCP resource URIs (SSOT shared with `maint_core::open_bus`).
pub use maint_core::open_bus::canonical_open_bus_resource_uris;

/// Canonical Open Bus T0 telemetry resources list shared across HTTP `/mcp` and stdio discovery alignment.
#[must_use]
pub fn canonical_open_bus_resources(
    telemetry_enabled: bool,
    schema_discovery_enabled: bool,
) -> Value {
    static RES_OFF: std::sync::OnceLock<Value> = std::sync::OnceLock::new();
    static RES_TEL: std::sync::OnceLock<Value> = std::sync::OnceLock::new();
    static RES_ALL: std::sync::OnceLock<Value> = std::sync::OnceLock::new();
    let slot = match (telemetry_enabled, schema_discovery_enabled) {
        (false, _) => &RES_OFF,
        (true, false) => &RES_TEL,
        (true, true) => &RES_ALL,
    };
    slot.get_or_init(|| {
        let mut out = vec![
            json!({ "uri": "maint://protocol/catalog", "name": "protocol_catalog", "title": "MCP 6-Cluster Protocol & Tool Governance Matrix", "mimeType": "application/json" }),
            json!({ "uri": "maint://runtime/daemons", "name": "runtime_daemons", "title": "Dual-IL Daemon Live Status & Queue", "mimeType": "application/json" }),
            json!({ "uri": "maint://config/capabilities", "name": "capabilities", "title": "Host Capabilities & Tool Cache Paths", "mimeType": "application/json" }),
            json!({ "uri": "maint://config/domains", "name": "config_domains", "title": "8-Domain Configuration Plane & Generations", "mimeType": "application/json" }),
            json!({ "uri": "maint://logs/health", "name": "logs_health", "title": "Logging Storage Budget, Rotation & Self-Telemetry Health", "mimeType": "application/json" }),
            json!({ "uri": "maint://reports/audit-latest", "name": "audit_latest", "title": "Latest Host Audit Report", "mimeType": "application/json" }),
        ];
        if telemetry_enabled {
            out.extend([
                json!({ "uri": "maint://telemetry/discovery", "name": "telemetry_discovery", "title": "Open Bus Endpoint & Discovery Manifest", "mimeType": "application/json" }),
                json!({ "uri": "maint://telemetry/endpoints", "name": "telemetry_endpoints", "title": "Open Bus HTTP/SSE & Named Pipe Endpoints", "mimeType": "application/json" }),
                json!({ "uri": "maint://telemetry/snapshot", "name": "telemetry_snapshot", "title": "Headless Telemetry Snapshot V1 (JSON)", "mimeType": "application/json" }),
                json!({ "uri": "maint://telemetry/series", "name": "telemetry_series", "title": "Normalized Quantitative Series V1 (JSON)", "mimeType": "application/json" }),
                json!({ "uri": "maint://telemetry/openmetrics", "name": "telemetry_openmetrics", "title": "CNCF OpenMetrics 1.0 Exposition Text", "mimeType": "application/openmetrics-text; version=1.0.0; charset=utf-8" }),
                json!({ "uri": "maint://telemetry/otlp-metrics", "name": "telemetry_otlp", "title": "OpenTelemetry OTLP/HTTP JSON Metrics V1", "mimeType": "application/json" }),
                json!({ "uri": "maint://telemetry/otlp-logs", "name": "telemetry_otlp_logs", "title": "OpenTelemetry OTLP/HTTP JSON Logs V1", "mimeType": "application/json" }),
            ]);
            if schema_discovery_enabled {
                out.extend([
                    json!({ "uri": "maint://telemetry/schema", "name": "telemetry_schema", "title": "Telemetry JSON Schema Draft 2020-12 Contract", "mimeType": "application/schema+json" }),
                    json!({ "uri": "maint://telemetry/asyncapi", "name": "telemetry_asyncapi", "title": "Maint Open Telemetry Bus AsyncAPI 3.0 Spec", "mimeType": "application/yaml" }),
                ]);
            }
        }
        Value::Array(out)
    })
    .clone()
}

/// Canonical Open Bus MCP Resource Templates list shared across HTTP `/mcp` and stdio.
#[must_use]
pub fn canonical_open_bus_resource_templates(telemetry_enabled: bool) -> Value {
    static TPL_OFF: std::sync::OnceLock<Value> = std::sync::OnceLock::new();
    static TPL_ON: std::sync::OnceLock<Value> = std::sync::OnceLock::new();
    let slot = if telemetry_enabled { &TPL_ON } else { &TPL_OFF };
    slot.get_or_init(|| {
        let mut out = vec![json!({
            "uriTemplate": "maint://reports/logs{?hours,domain,level,component,opId,traceId}",
            "name": "reports_logs_filtered",
            "title": "Filtered Maint Log Analytics",
            "mimeType": "application/json"
        })];
        if telemetry_enabled {
            out.extend([
                json!({
                    "uriTemplate": "maint://telemetry/snapshot{?window,bucket,hours}",
                    "name": "telemetry_snapshot_window",
                    "title": "Windowed Telemetry Snapshot",
                    "mimeType": "application/json"
                }),
                json!({
                    "uriTemplate": "maint://telemetry/series{?window,bucket,domain}",
                    "name": "filtered_telemetry_series",
                    "title": "Domain-Filtered Telemetry Quantitative Series",
                    "mimeType": "application/json"
                }),
            ]);
        }
        Value::Array(out)
    })
    .clone()
}
