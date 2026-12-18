//! MCP 2026-07-28 Streamable HTTP (`POST /mcp`) handler for the Open Telemetry Bus.
//! Modularized into `sse_sink`, `prompts`, `tool_dispatch`, and `resources` (`<= 270` lines each).

mod prompts;
mod resources;
mod sse_sink;
mod tool_dispatch;

use std::net::TcpStream;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use maint_core::config::TelemetryDigestCfg;
use maint_core::{
    ExecutionContext, ExposurePolicy, ExposureTier, current_trace_context, now_iso_utc_stack,
    rpc_err,
};
use maint_protocol::{
    McpBackendEngine, McpToolCallResult, canonical_open_bus_resource_templates,
    canonical_open_bus_resources, dispatch_mcp_jsonrpc_with_ctx, project_open_bus_tools_arc,
    project_open_bus_tools_cached,
};
use serde_json::{Value, json};

use self::prompts::{open_bus_get_prompt, open_bus_prompts_list};
use self::resources::read_resource;
use self::sse_sink::ChunkedSseStreamSink;
use self::tool_dispatch::call_tool;
use super::PushRuntimeState;

pub(super) struct McpHttpOutcome {
    pub status: &'static str,
    pub body: Vec<u8>,
    pub session_id: String,
    pub negotiated_version: &'static str,
    pub is_initialize: bool,
    pub is_notification: bool,
    pub streamed_sse: bool,
    pub progress_events: Vec<String>,
}

struct OpenBusMcpBackend<'a> {
    shared: &'a PushRuntimeState,
    cfg: &'a TelemetryDigestCfg,
    live_ep: Option<&'a str>,
    live_pipe: Option<&'a str>,
    negotiated_version: &'static str,
}

impl McpBackendEngine for OpenBusMcpBackend<'_> {
    fn initialize_result(&mut self, negotiated_version: &str) -> Value {
        self.negotiated_version =
            maint_protocol::negotiate_mcp_protocol_version(negotiated_version);
        json!({
            "protocolVersion": self.negotiated_version,
            "capabilities": {
                "tools": { "listChanged": false },
                "resources": { "subscribe": false, "listChanged": false },
                "prompts": { "listChanged": false },
                "logging": {}
            },
            "serverInfo": {
                "name": maint_core::config::catalog::OPEN_BUS_SERVER_NAME,
                "title": "Maint Open Telemetry Bus (Streamable HTTP MCP)",
                "version": env!("CARGO_PKG_VERSION")
            },
            "instructions": "Loopback T0 read-only MCP endpoint over Open Telemetry Bus."
        })
    }

    fn list_tools(&mut self) -> Value {
        project_open_bus_tools_cached().clone()
    }

    fn list_tools_arc(&mut self) -> Option<Arc<Value>> {
        Some(Arc::clone(project_open_bus_tools_arc()))
    }

    fn call_tool(&mut self, name: &str, args: &Value) -> McpToolCallResult {
        let mut ctx = ExecutionContext::batch_readonly(None, None);
        self.call_tool_with_ctx(&mut ctx, name, args)
    }

    fn call_tool_with_ctx(
        &mut self,
        ctx: &mut ExecutionContext<'_>,
        name: &str,
        args: &Value,
    ) -> McpToolCallResult {
        call_tool(
            name,
            args,
            self.shared,
            self.cfg,
            self.live_ep,
            self.live_pipe,
            ctx,
        )
    }

    fn list_resources(&mut self) -> Value {
        canonical_open_bus_resources(self.cfg.enabled, self.cfg.schema_discovery_enabled)
    }

    fn list_resource_templates(&mut self) -> Value {
        canonical_open_bus_resource_templates(self.cfg.enabled)
    }

    fn read_resource(&mut self, uri: &str) -> Result<(String, String), (i64, String)> {
        read_resource(uri, self.shared, self.cfg, self.live_ep, self.live_pipe)
            .map(|(mime, text)| (mime.to_owned(), text))
    }

    fn list_prompts(&mut self) -> Value {
        open_bus_prompts_list()
    }

    fn get_prompt(&mut self, name: &str, args: &Value) -> Result<Value, (i64, String)> {
        open_bus_get_prompt(name, args)
    }
}

pub(super) struct McpHttpPostCtx<'a> {
    pub session_id: String,
    pub negotiated_version: &'static str,
    pub shared: &'a PushRuntimeState,
    pub cfg: &'a TelemetryDigestCfg,
    pub live_ep: Option<&'a str>,
    pub live_pipe: Option<&'a str>,
    pub cancel_flag: Arc<AtomicBool>,
    pub sse_writer: Option<(&'a mut TcpStream, String)>,
    pub force_sse: bool,
}

pub(super) fn handle_mcp_http_post(
    body_bytes: &[u8],
    post_ctx: McpHttpPostCtx<'_>,
) -> McpHttpOutcome {
    let McpHttpPostCtx {
        session_id,
        negotiated_version,
        shared,
        cfg,
        live_ep,
        live_pipe,
        cancel_flag,
        sse_writer,
        force_sse,
    } = post_ctx;
    let Ok(req) = maint_core::from_json_bytes::<Value>(body_bytes) else {
        let body = serde_json::to_string(&rpc_err(Value::Null, -32700, "invalid JSON-RPC payload"))
            .unwrap_or_default()
            .into_bytes();
        return McpHttpOutcome {
            status: "400 Bad Request",
            body,
            session_id,
            negotiated_version,
            is_initialize: false,
            is_notification: false,
            streamed_sse: false,
            progress_events: Vec::new(),
        };
    };

    let method_name = req.get("method").and_then(Value::as_str).unwrap_or("");
    let is_initialize = method_name == "initialize";
    if method_name == "notifications/cancelled" {
        if let Some(req_id) = req.pointer("/params/requestId") {
            let key = req_id
                .as_str()
                .map_or_else(|| req_id.to_string(), ToOwned::to_owned);
            if let Ok(map) = shared.mcp_inflight_cancels.lock()
                && let Some(flag) = map.get(&key)
            {
                flag.store(true, Ordering::Release);
            }
        }
        return McpHttpOutcome {
            status: "202 Accepted",
            body: Vec::new(),
            session_id,
            negotiated_version,
            is_initialize: false,
            is_notification: true,
            streamed_sse: false,
            progress_events: Vec::new(),
        };
    }

    let req_cancel = Arc::new(AtomicBool::new(cancel_flag.load(Ordering::Acquire)));
    let req_id_key = req.get("id").map(|id| {
        id.as_str()
            .map_or_else(|| id.to_string(), ToOwned::to_owned)
    });
    if let Some(ref k) = req_id_key
        && let Ok(mut map) = shared.mcp_inflight_cancels.lock()
    {
        map.insert(k.clone(), Arc::clone(&req_cancel));
    }

    let req_trace = req
        .pointer("/params/_meta/traceId")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned)
        .or_else(|| current_trace_context().trace_id);
    let progress_token = req.pointer("/params/_meta/progressToken").cloned();
    let mut progress_sink = ChunkedSseStreamSink {
        op_id: session_id.clone(),
        seq: 0,
        shared,
        cancel: Arc::clone(&req_cancel),
        progress_token,
        sse_writer,
        headers_written: false,
        io_failed: false,
        collected_events: Vec::new(),
    };
    let (resp_opt, final_version) = if let Some(ref bridge) = shared.ops_bridge {
        let reply = bridge.handle_mcp_request(
            super::McpBridgeCall {
                req: &req,
                main_dir: &shared.main_dir,
                out_dir: &shared.out_dir,
                session_id: &session_id,
                trace_id: req_trace.as_deref(),
                op_id: &session_id,
                cancel: Arc::clone(&req_cancel),
            },
            Some(&mut progress_sink),
        );
        (reply.response, reply.negotiated_version)
    } else {
        let policy = ExposurePolicy {
            tier: ExposureTier::T0ReadOnly,
            dry_run: true,
            approve: false,
            telemetry_enabled: cfg.enabled,
            schema_discovery_enabled: cfg.schema_discovery_enabled,
        };
        let mut ctx = ExecutionContext::enter(
            req_trace.as_deref(),
            Some(&session_id),
            Some(Arc::clone(&req_cancel)),
            policy,
            Some(&mut progress_sink),
        );
        let mut backend = OpenBusMcpBackend {
            shared,
            cfg,
            live_ep,
            live_pipe,
            negotiated_version,
        };
        let mut ts_buf = [0u8; 20];
        let resp_opt = dispatch_mcp_jsonrpc_with_ctx(
            &req,
            &mut backend,
            &mut ctx,
            now_iso_utc_stack(&mut ts_buf),
        );
        let ver = backend.negotiated_version;
        drop(ctx);
        (resp_opt, ver)
    };
    if let Some(ref k) = req_id_key
        && let Ok(mut map) = shared.mcp_inflight_cancels.lock()
    {
        map.remove(k);
    }

    let Some(resp) = resp_opt else {
        return McpHttpOutcome {
            status: "202 Accepted",
            body: Vec::new(),
            session_id,
            negotiated_version: final_version,
            is_initialize,
            is_notification: true,
            streamed_sse: false,
            progress_events: Vec::new(),
        };
    };

    let resp_str = serde_json::to_string(&resp).unwrap_or_default();
    let streamed_sse = progress_sink.finish_with_response(&resp_str, force_sse);
    McpHttpOutcome {
        status: "200 OK",
        body: if streamed_sse {
            Vec::new()
        } else {
            resp_str.into_bytes()
        },
        session_id,
        negotiated_version: final_version,
        is_initialize,
        is_notification: false,
        streamed_sse,
        progress_events: progress_sink.collected_events,
    }
}
