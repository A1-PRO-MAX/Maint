//! Pure read-only Open Bus discovery payload builder and curve domain filter (zero sockets/transport).

use super::{QuantitativeCurve, read_latest_push_seq};
use maint_core::OutPaths;
use maint_core::config::TelemetryDigestCfg;
use maint_core::open_bus::{
    OPEN_BUS_CLOUD_EVENT_TYPES, OPEN_BUS_DISCOVERY_MCP_RESOURCES,
    OPEN_BUS_DISCOVERY_SCHEMA_VERSION, OPEN_BUS_PROTOCOLS, OPEN_BUS_ROUTES,
};
use serde_json::Value;
use std::path::Path;

/// Filter [`QuantitativeCurve`] items by domain identifier (`storage_reclaim`, `memory_file_cache`, `audit_health`, `ai_sessions`).
#[must_use]
pub fn filter_curves_by_domain(
    curves: &[QuantitativeCurve],
    domain: Option<&str>,
) -> Vec<QuantitativeCurve> {
    let Some(dom) = domain.map(str::trim).filter(|s| !s.is_empty()) else {
        return curves.to_vec();
    };
    curves
        .iter()
        .filter(|c| c.domain.eq_ignore_ascii_case(dom))
        .cloned()
        .collect()
}

fn push_json_str(out: &mut String, s: &str) {
    if let Ok(q) = serde_json::to_string(s) {
        out.push_str(&q);
    } else {
        out.push_str("\"\"");
    }
}

fn push_json_opt_str(out: &mut String, opt: Option<&str>) {
    match opt {
        Some(s) => push_json_str(out, s),
        None => out.push_str("null"),
    }
}

/// Build the canonical Open Bus discovery JSON directly without allocating intermediate `serde_json::Map`s.
#[must_use]
pub fn build_open_bus_discovery_json(
    main_dir: &Path,
    out_dir: &Path,
    cfg: &TelemetryDigestCfg,
    live_endpoint: Option<&str>,
    live_pipe: Option<&str>,
) -> String {
    use std::fmt::Write as _;

    let outp = OutPaths::new(out_dir);
    let configured_ep = format!(
        "http://{}:{}",
        cfg.push.resolved_bind_addr(),
        cfg.push.sse_port
    );
    let seq = read_latest_push_seq(out_dir);
    let token_p = outp.telemetry_push_token_file();
    let base_url = live_endpoint.unwrap_or(&configured_ep);
    let sse_on = cfg.enabled && cfg.push.enabled && cfg.push.sse_enabled;
    let pipe_on = cfg.enabled && cfg.push.enabled && cfg.push.named_pipe_enabled;

    let mut out = String::with_capacity(3200);
    out.push_str(r#"{"ok":true,"schemaVersion":"#);
    push_json_str(&mut out, OPEN_BUS_DISCOVERY_SCHEMA_VERSION);
    out.push_str(r#","protocols":["#);
    for (idx, proto) in OPEN_BUS_PROTOCOLS.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        push_json_str(&mut out, proto);
    }
    out.push_str(r#"],"mcpResources":["#);
    for (idx, uri) in OPEN_BUS_DISCOVERY_MCP_RESOURCES.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        push_json_str(&mut out, uri);
    }
    out.push_str(r#"],"cloudEventTypes":["#);
    for (idx, ev) in OPEN_BUS_CLOUD_EVENT_TYPES.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        push_json_str(&mut out, ev);
    }
    out.push_str(r#"],"enableHint":"maint config patch --target logging_policy --pointer /telemetryDigest/push/sse_enabled --json-value true --approve","#);
    out.push_str("\"maintHome\":");
    push_json_str(&mut out, &main_dir.display().to_string());
    out.push_str(",\"outDir\":");
    push_json_str(&mut out, &out_dir.display().to_string());
    let _ = write!(
        out,
        ",\"enabled\":{},\"sseEnabled\":{},\"namedPipeEnabled\":{},\"endpoint\":",
        cfg.enabled, sse_on, pipe_on
    );
    push_json_opt_str(&mut out, live_endpoint);
    out.push_str(",\"configuredEndpoint\":");
    push_json_str(&mut out, &configured_ep);
    out.push_str(",\"pipeName\":");
    push_json_opt_str(&mut out, live_pipe);
    out.push_str(",\"configuredPipeName\":");
    push_json_str(&mut out, cfg.push.resolved_pipe_name());
    let _ = write!(
        out,
        ",\"latestSeq\":{seq},\"auth\":{{\"bearerRequired\":{},\"tokenFile\":",
        cfg.push.sse_require_bearer
    );
    push_json_str(&mut out, &token_p.display().to_string());
    let _ = write!(
        out,
        ",\"tokenFileExists\":{},\"loopbackCorsOnly\":true,\"methods\":[\"GET\",\"POST\",\"DELETE\",\"OPTIONS\"]}},\"routes\":{{",
        token_p.is_file()
    );
    for (idx, spec) in OPEN_BUS_ROUTES.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        push_json_str(&mut out, spec.key);
        out.push(':');
        let mut full = String::with_capacity(base_url.len() + spec.template.len());
        full.push_str(base_url);
        full.push_str(spec.template);
        push_json_str(&mut out, &full);
    }
    out.push_str("}}");
    out
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct OpenBusAuthPayload {
    bearer_required: bool,
    token_file: String,
    token_file_exists: bool,
    loopback_cors_only: bool,
    methods: [&'static str; 4],
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct OpenBusDiscoveryPayload<'a> {
    ok: bool,
    schema_version: &'static str,
    protocols: &'static [&'static str],
    mcp_resources: &'static [&'static str],
    cloud_event_types: &'static [&'static str],
    enable_hint: &'static str,
    maint_home: String,
    out_dir: String,
    enabled: bool,
    sse_enabled: bool,
    named_pipe_enabled: bool,
    endpoint: Option<&'a str>,
    configured_endpoint: String,
    pipe_name: Option<&'a str>,
    configured_pipe_name: &'a str,
    latest_seq: u64,
    auth: OpenBusAuthPayload,
    routes: serde_json::Map<String, Value>,
}

/// Build the canonical headless Open Bus discovery payload (`OpenBusDiscoveryV1`) without exposing raw Bearer secrets.
#[must_use]
pub fn build_open_bus_discovery_payload(
    main_dir: &Path,
    out_dir: &Path,
    cfg: &TelemetryDigestCfg,
    live_endpoint: Option<&str>,
    live_pipe: Option<&str>,
) -> Value {
    let outp = OutPaths::new(out_dir);
    let configured_ep = format!(
        "http://{}:{}",
        cfg.push.resolved_bind_addr(),
        cfg.push.sse_port
    );
    let seq = read_latest_push_seq(out_dir);
    let token_p = outp.telemetry_push_token_file();
    let base_url = live_endpoint.unwrap_or(&configured_ep);
    let sse_on = cfg.enabled && cfg.push.enabled && cfg.push.sse_enabled;
    let pipe_on = cfg.enabled && cfg.push.enabled && cfg.push.named_pipe_enabled;
    let mut routes = serde_json::Map::with_capacity(OPEN_BUS_ROUTES.len());
    for spec in OPEN_BUS_ROUTES {
        let mut full = String::with_capacity(base_url.len() + spec.template.len());
        full.push_str(base_url);
        full.push_str(spec.template);
        routes.insert(spec.key.to_owned(), Value::String(full));
    }
    let payload = OpenBusDiscoveryPayload {
        ok: true,
        schema_version: OPEN_BUS_DISCOVERY_SCHEMA_VERSION,
        protocols: &OPEN_BUS_PROTOCOLS,
        mcp_resources: &OPEN_BUS_DISCOVERY_MCP_RESOURCES,
        cloud_event_types: &OPEN_BUS_CLOUD_EVENT_TYPES,
        enable_hint: "maint config patch --target logging_policy --pointer /telemetryDigest/push/sse_enabled --json-value true --approve",
        maint_home: main_dir.display().to_string(),
        out_dir: out_dir.display().to_string(),
        enabled: cfg.enabled,
        sse_enabled: sse_on,
        named_pipe_enabled: pipe_on,
        endpoint: live_endpoint,
        configured_endpoint: configured_ep,
        pipe_name: live_pipe,
        configured_pipe_name: cfg.push.resolved_pipe_name(),
        latest_seq: seq,
        auth: OpenBusAuthPayload {
            bearer_required: cfg.push.sse_require_bearer,
            token_file: token_p.display().to_string(),
            token_file_exists: token_p.is_file(),
            loopback_cors_only: true,
            methods: ["GET", "POST", "DELETE", "OPTIONS"],
        },
        routes,
    };
    maint_core::to_json_value(payload).unwrap_or(Value::Null)
}
