use super::envelope::{
    McpToolCallErr, McpToolCallResult, build_rpc_protocol_err, filter_mcp_tools,
    filter_mcp_tools_ref, format_mcp_resource_read_ok, format_mcp_tool_call_err,
    format_mcp_tool_call_ok, negotiate_mcp_protocol_version, paginate_mcp_array,
};
use super::{
    MCP_CATALOG_TTL_MS, MCP_TASKS_EXTENSION_ID, SUPPORTED_MCP_LOG_LEVELS, SUPPORTED_MCP_VERSIONS,
};
use maint_core::exec_ctx::ExecutionContext;
use maint_core::json_val::rpc_ok;
use serde_json::{Value, json};

/// Transport-neutral MCP server backend implemented by stdio `maint mcp-serve`, Open Bus `POST /mcp`,
/// and custom OS [`crate::transport::AgentMessageChannel`] hosts.
pub trait McpBackendEngine {
    fn initialize_result(&mut self, negotiated_version: &str) -> Value;
    /// MCP `2026-07-28` stateless server discovery response (`server/discover`).
    fn discover_result(&mut self) -> Value {
        let init = self.initialize_result(SUPPORTED_MCP_VERSIONS[0]);
        let caps = init
            .get("capabilities")
            .cloned()
            .unwrap_or_else(|| json!({}));
        let server_info = init.get("serverInfo").cloned().unwrap_or_else(|| json!({}));
        let has_tasks = caps.get("tasks").is_some();
        let mut extensions = Vec::new();
        if has_tasks {
            extensions.push(MCP_TASKS_EXTENSION_ID);
        }
        json!({
            "protocolVersions": SUPPORTED_MCP_VERSIONS,
            "defaultProtocolVersion": SUPPORTED_MCP_VERSIONS[0],
            "serverInfo": server_info,
            "capabilities": caps,
            "extensions": extensions,
            "platform": maint_core::platform_ports().capability_summary(),
            "stateless": true,
            "cache": {
                "ttlMs": MCP_CATALOG_TTL_MS,
                "cacheScope": "session"
            }
        })
    }
    fn capture_client_capabilities(&mut self, _caps: &Value) {}
    fn set_log_level(&mut self, _level: &str) -> std::result::Result<(), (i64, String)> {
        Ok(())
    }
    fn list_tools(&mut self) -> Value;
    fn list_tools_arc(&mut self) -> Option<std::sync::Arc<Value>> {
        None
    }
    fn call_tool(&mut self, name: &str, args: &Value) -> McpToolCallResult;
    fn call_tool_with_ctx(
        &mut self,
        _ctx: &mut ExecutionContext<'_>,
        name: &str,
        args: &Value,
    ) -> McpToolCallResult {
        self.call_tool(name, args)
    }
    fn call_tool_as_task(
        &mut self,
        _name: &str,
        _args: &Value,
        _ttl_ms: Option<u64>,
    ) -> std::result::Result<Value, (i64, String)> {
        Err((
            -32601,
            "tasks augmentation not supported on this transport".to_owned(),
        ))
    }
    fn task_get(&mut self, _task_id: &str) -> std::result::Result<Value, (i64, String)> {
        Err((
            -32601,
            "tasks/get not supported on this transport".to_owned(),
        ))
    }
    fn task_result(&mut self, _task_id: &str) -> std::result::Result<Value, (i64, String)> {
        Err((
            -32601,
            "tasks/result not supported on this transport".to_owned(),
        ))
    }
    fn task_list(&mut self, _cursor: Option<&str>) -> std::result::Result<Value, (i64, String)> {
        Err((
            -32601,
            "tasks/list not supported on this transport".to_owned(),
        ))
    }
    fn task_cancel(&mut self, _task_id: &str) -> std::result::Result<Value, (i64, String)> {
        Err((
            -32601,
            "tasks/cancel not supported on this transport".to_owned(),
        ))
    }
    fn complete(
        &mut self,
        _ref_obj: &Value,
        _arg_name: &str,
        _arg_value: &str,
    ) -> std::result::Result<Value, (i64, String)> {
        Ok(json!({ "completion": { "values": [], "total": 0, "hasMore": false } }))
    }
    fn list_resources(&mut self) -> Value;
    fn list_resource_templates(&mut self) -> Value;
    fn read_resource(&mut self, uri: &str) -> std::result::Result<(String, String), (i64, String)>;
    fn list_prompts(&mut self) -> Value;
    fn get_prompt(&mut self, name: &str, args: &Value)
    -> std::result::Result<Value, (i64, String)>;
    fn subscribe_resource(&mut self, _uri: &str) -> std::result::Result<(), (i64, String)> {
        Err((
            -32601,
            "resources/subscribe not supported on this transport".to_owned(),
        ))
    }
    fn unsubscribe_resource(&mut self, _uri: &str) -> std::result::Result<(), (i64, String)> {
        Err((
            -32601,
            "resources/unsubscribe not supported on this transport".to_owned(),
        ))
    }
}

/// Transport-neutral JSON-RPC 2.0 frame dispatcher bound to an explicit [`ExecutionContext`].
/// Carries cooperative cancellation, causal `traceId`/`opId`, and real-time `StreamSink` progress.
pub fn dispatch_mcp_jsonrpc_with_ctx(
    req: &Value,
    backend: &mut dyn McpBackendEngine,
    ctx: &mut ExecutionContext<'_>,
    timestamp_iso: &str,
) -> Option<Value> {
    let Some(obj) = req.as_object() else {
        return Some(build_rpc_protocol_err(
            Value::Null,
            -32600,
            "invalid JSON-RPC request",
            ctx,
        ));
    };
    let method = obj.get("method").and_then(Value::as_str).unwrap_or("");
    let Some(id) = obj.get("id").cloned() else {
        // JSON-RPC 2.0 notification (no `id`): never emit a response frame.
        return None;
    };
    if obj.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return Some(build_rpc_protocol_err(
            id,
            -32600,
            "invalid JSON-RPC version (expected 2.0)",
            ctx,
        ));
    }
    let resp = match method {
        "ping" => rpc_ok(id, json!({})),
        "server/discover" => rpc_ok(id, backend.discover_result()),
        "initialize" => {
            let requested = req
                .pointer("/params/protocolVersion")
                .and_then(Value::as_str)
                .unwrap_or("");
            if let Some(caps) = req.pointer("/params/capabilities") {
                backend.capture_client_capabilities(caps);
            }
            let negotiated = negotiate_mcp_protocol_version(requested);
            rpc_ok(id, backend.initialize_result(negotiated))
        }
        "logging/setLevel" => {
            let Some(level) = req.pointer("/params/level").and_then(Value::as_str) else {
                return Some(build_rpc_protocol_err(
                    id,
                    -32602,
                    "missing params.level",
                    ctx,
                ));
            };
            if !SUPPORTED_MCP_LOG_LEVELS.contains(&level) {
                return Some(build_rpc_protocol_err(
                    id,
                    -32602,
                    &format!("unsupported logging level `{level}`"),
                    ctx,
                ));
            }
            match backend.set_log_level(level) {
                Ok(()) => rpc_ok(id, json!({})),
                Err((code, msg)) => build_rpc_protocol_err(id, code, &msg, ctx),
            }
        }
        "tools/list" => {
            let params = req.get("params").unwrap_or(&Value::Null);
            let cluster = params
                .get("cluster")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let compact = params
                .get("compact")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let cursor = params.get("cursor").and_then(Value::as_str);
            let page_size = params
                .get("pageSize")
                .and_then(Value::as_u64)
                .map_or(64usize, |n| (n as usize).clamp(1, 64));
            let filtered_res = if let Some(arc_tools) = backend.list_tools_arc() {
                filter_mcp_tools_ref(&arc_tools, cluster, compact)
            } else {
                filter_mcp_tools(backend.list_tools(), cluster, compact)
            };
            match filtered_res.and_then(|v| paginate_mcp_array(v, cursor, page_size)) {
                Ok((page, next_cursor)) => {
                    let mut out = json!({
                        "tools": page,
                        "_meta": {
                            "ttlMs": MCP_CATALOG_TTL_MS,
                            "cacheScope": "session"
                        }
                    });
                    if let Some(nc) = next_cursor
                        && let Some(m) = out.as_object_mut()
                    {
                        m.insert("nextCursor".to_owned(), Value::String(nc));
                    }
                    rpc_ok(id, out)
                }
                Err(msg) => build_rpc_protocol_err(id, -32602, &msg, ctx),
            }
        }
        "tools/call" => {
            let params = req.get("params").unwrap_or(&Value::Null);
            let Some(tname) = params.get("name").and_then(Value::as_str) else {
                return Some(build_rpc_protocol_err(
                    id,
                    -32602,
                    "missing params.name",
                    ctx,
                ));
            };
            let targs = params.get("arguments").unwrap_or(&Value::Null);
            if let Some(task_spec) = params.get("task").and_then(Value::as_object) {
                let ttl_ms = task_spec.get("ttl").and_then(Value::as_u64);
                match backend.call_tool_as_task(tname, targs, ttl_ms) {
                    Ok(created) => rpc_ok(id, created),
                    Err((code, msg)) => build_rpc_protocol_err(id, code, &msg, ctx),
                }
            } else {
                match backend.call_tool_with_ctx(ctx, tname, targs) {
                    Ok((raw_payload, link_info)) => rpc_ok(
                        id,
                        format_mcp_tool_call_ok(raw_payload, link_info, timestamp_iso),
                    ),
                    Err(McpToolCallErr::Protocol(code, msg)) => {
                        build_rpc_protocol_err(id, code, &msg, ctx)
                    }
                    Err(McpToolCallErr::Envelope(env)) => {
                        rpc_ok(id, format_mcp_tool_call_err(*env))
                    }
                }
            }
        }
        "tasks/get" => {
            let Some(tid) = req.pointer("/params/taskId").and_then(Value::as_str) else {
                return Some(build_rpc_protocol_err(
                    id,
                    -32602,
                    "missing params.taskId",
                    ctx,
                ));
            };
            match backend.task_get(tid) {
                Ok(val) => rpc_ok(id, val),
                Err((code, msg)) => build_rpc_protocol_err(id, code, &msg, ctx),
            }
        }
        "tasks/result" => {
            let Some(tid) = req.pointer("/params/taskId").and_then(Value::as_str) else {
                return Some(build_rpc_protocol_err(
                    id,
                    -32602,
                    "missing params.taskId",
                    ctx,
                ));
            };
            match backend.task_result(tid) {
                Ok(val) => rpc_ok(id, val),
                Err((code, msg)) => build_rpc_protocol_err(id, code, &msg, ctx),
            }
        }
        "tasks/list" => {
            let cursor = req.pointer("/params/cursor").and_then(Value::as_str);
            match backend.task_list(cursor) {
                Ok(val) => rpc_ok(id, val),
                Err((code, msg)) => build_rpc_protocol_err(id, code, &msg, ctx),
            }
        }
        "tasks/cancel" => {
            let Some(tid) = req.pointer("/params/taskId").and_then(Value::as_str) else {
                return Some(build_rpc_protocol_err(
                    id,
                    -32602,
                    "missing params.taskId",
                    ctx,
                ));
            };
            match backend.task_cancel(tid) {
                Ok(val) => rpc_ok(id, val),
                Err((code, msg)) => build_rpc_protocol_err(id, code, &msg, ctx),
            }
        }
        "completion/complete" => {
            let params = req.get("params").unwrap_or(&Value::Null);
            let ref_obj = params.get("ref").unwrap_or(&Value::Null);
            let Some(arg_name) = params.pointer("/argument/name").and_then(Value::as_str) else {
                return Some(build_rpc_protocol_err(
                    id,
                    -32602,
                    "missing params.argument.name",
                    ctx,
                ));
            };
            let arg_value = params
                .pointer("/argument/value")
                .and_then(Value::as_str)
                .unwrap_or("");
            match backend.complete(ref_obj, arg_name, arg_value) {
                Ok(val) => rpc_ok(id, val),
                Err((code, msg)) => build_rpc_protocol_err(id, code, &msg, ctx),
            }
        }
        "resources/list" => {
            let cursor = req.pointer("/params/cursor").and_then(Value::as_str);
            let page_size = req
                .pointer("/params/pageSize")
                .and_then(Value::as_u64)
                .map_or(64usize, |n| (n as usize).clamp(1, 64));
            match paginate_mcp_array(backend.list_resources(), cursor, page_size) {
                Ok((page, next_cursor)) => {
                    let mut out = json!({
                        "resources": page,
                        "_meta": {
                            "ttlMs": MCP_CATALOG_TTL_MS,
                            "cacheScope": "session"
                        }
                    });
                    if let Some(nc) = next_cursor
                        && let Some(m) = out.as_object_mut()
                    {
                        m.insert("nextCursor".to_owned(), Value::String(nc));
                    }
                    rpc_ok(id, out)
                }
                Err(msg) => build_rpc_protocol_err(id, -32602, &msg, ctx),
            }
        }
        "resources/templates/list" => {
            let cursor = req.pointer("/params/cursor").and_then(Value::as_str);
            let page_size = req
                .pointer("/params/pageSize")
                .and_then(Value::as_u64)
                .map_or(64usize, |n| (n as usize).clamp(1, 64));
            match paginate_mcp_array(backend.list_resource_templates(), cursor, page_size) {
                Ok((page, next_cursor)) => {
                    let mut out = json!({
                        "resourceTemplates": page,
                        "_meta": {
                            "ttlMs": MCP_CATALOG_TTL_MS,
                            "cacheScope": "session"
                        }
                    });
                    if let Some(nc) = next_cursor
                        && let Some(m) = out.as_object_mut()
                    {
                        m.insert("nextCursor".to_owned(), Value::String(nc));
                    }
                    rpc_ok(id, out)
                }
                Err(msg) => build_rpc_protocol_err(id, -32602, &msg, ctx),
            }
        }
        "resources/read" => {
            let Some(uri) = req.pointer("/params/uri").and_then(Value::as_str) else {
                return Some(build_rpc_protocol_err(
                    id,
                    -32602,
                    "missing params.uri",
                    ctx,
                ));
            };
            match backend.read_resource(uri) {
                Ok((mime, text)) => rpc_ok(id, format_mcp_resource_read_ok(uri, &mime, text)),
                Err((code, msg)) => build_rpc_protocol_err(id, code, &msg, ctx),
            }
        }
        "resources/subscribe" => {
            let Some(uri) = req.pointer("/params/uri").and_then(Value::as_str) else {
                return Some(build_rpc_protocol_err(
                    id,
                    -32602,
                    "missing params.uri",
                    ctx,
                ));
            };
            match backend.subscribe_resource(uri) {
                Ok(()) => rpc_ok(id, json!({})),
                Err((code, msg)) => build_rpc_protocol_err(id, code, &msg, ctx),
            }
        }
        "resources/unsubscribe" => {
            let Some(uri) = req.pointer("/params/uri").and_then(Value::as_str) else {
                return Some(build_rpc_protocol_err(
                    id,
                    -32602,
                    "missing params.uri",
                    ctx,
                ));
            };
            match backend.unsubscribe_resource(uri) {
                Ok(()) => rpc_ok(id, json!({})),
                Err((code, msg)) => build_rpc_protocol_err(id, code, &msg, ctx),
            }
        }
        "prompts/list" => {
            let cursor = req.pointer("/params/cursor").and_then(Value::as_str);
            let page_size = req
                .pointer("/params/pageSize")
                .and_then(Value::as_u64)
                .map_or(64usize, |n| (n as usize).clamp(1, 64));
            match paginate_mcp_array(backend.list_prompts(), cursor, page_size) {
                Ok((page, next_cursor)) => {
                    let mut out = json!({
                        "prompts": page,
                        "_meta": {
                            "ttlMs": MCP_CATALOG_TTL_MS,
                            "cacheScope": "session"
                        }
                    });
                    if let Some(nc) = next_cursor
                        && let Some(m) = out.as_object_mut()
                    {
                        m.insert("nextCursor".to_owned(), Value::String(nc));
                    }
                    rpc_ok(id, out)
                }
                Err(msg) => build_rpc_protocol_err(id, -32602, &msg, ctx),
            }
        }
        "prompts/get" => {
            let params = req.get("params").unwrap_or(&Value::Null);
            let Some(pname) = params.get("name").and_then(Value::as_str) else {
                return Some(build_rpc_protocol_err(
                    id,
                    -32602,
                    "missing params.name",
                    ctx,
                ));
            };
            let pargs = params.get("arguments").unwrap_or(&Value::Null);
            match backend.get_prompt(pname, pargs) {
                Ok(val) => rpc_ok(id, val),
                Err((code, msg)) => build_rpc_protocol_err(id, code, &msg, ctx),
            }
        }
        "" => build_rpc_protocol_err(id, -32600, "missing JSON-RPC method", ctx),
        _ => build_rpc_protocol_err(id, -32601, &format!("method not found: {method}"), ctx),
    };
    Some(resp)
}

#[cfg(test)]
mod tests {
    use super::super::*;
    use serde_json::{Value, json};

    #[test]
    fn mcp_catalog_covers_all_6_cluster_tools() {
        assert_eq!(MCP_TOOL_CATALOG.len(), 6);
        let mut seen = std::collections::BTreeSet::new();
        for c in ALL_MCP_CLUSTERS {
            assert_eq!(
                MCP_TOOL_CATALOG.iter().filter(|e| e.cluster == c).count(),
                1,
                "cluster `{}` must map to 1 canonical tool",
                c.as_str()
            );
        }
        for e in MCP_TOOL_CATALOG {
            assert!(seen.insert(e.name), "duplicate tool in SSOT: {}", e.name);
            let schema = canonical_tool_output_schema(e.name);
            assert!(
                schema
                    .get("properties")
                    .and_then(Value::as_object)
                    .is_some_and(|p| p.contains_key("ok")),
                "tool `{}` outputSchema missing ok",
                e.name
            );
        }
    }

    #[test]
    fn reports_validation_accepts_known_and_rejects_bad_sections() {
        assert!(validate_reports_kind_section("digest", "openmetrics").is_ok());
        assert!(validate_reports_kind_section("logs", "trace").is_ok());
        assert!(validate_reports_kind_section("logs", "openmetrics").is_err());
        assert!(validate_reports_kind_section("bogus", "summary").is_err());
    }

    #[test]
    fn action_validation_guards_missing_required_fields() {
        assert!(
            validate_clustered_action_args("maint_control_plane", "config.set", &json!({}))
                .is_err()
        );
        assert!(
            validate_clustered_action_args(
                "maint_control_plane",
                "config.set",
                &json!({"target":"policy","pointer":"/a","value":1})
            )
            .is_ok()
        );
        assert!(validate_clustered_action_args("maint_storage_policy", "list", &json!({})).is_ok());
        assert!(
            validate_clustered_action_args("maint_storage_policy", "unregister_rule", &json!({}))
                .is_err()
        );
        assert!(validate_clustered_action_args("maint_observe", "inspect", &json!({})).is_err());
    }

    #[test]
    fn payload_bounding_truncates_oversized_arrays_gracefully() {
        let big: Vec<String> = (0..2000).map(|i| format!("entry-{i:04}-padding")).collect();
        let val = json!({ "ok": true, "rows": big });
        let (bounded, was_trunc) =
            bound_mcp_response_payload(val, 4096, Some("maint://reports/logs"));
        assert!(was_trunc);
        assert_eq!(
            bounded.get("truncated").and_then(Value::as_bool),
            Some(true)
        );
        let serialized = serde_json::to_string(&bounded).unwrap_or_default();
        assert!(serialized.len() <= 4096);
    }

    #[test]
    fn filter_mcp_tools_supports_cluster_and_compact_disclosure() {
        let tools = json!([
            {
                "name": "maint_observe",
                "_meta": { "cluster": "observe" },
                "inputSchema": { "type": "object" },
                "outputSchema": { "type": "object" }
            },
            {
                "name": "maint_telemetry",
                "_meta": { "cluster": "telemetry" },
                "inputSchema": { "type": "object" },
                "outputSchema": { "type": "object" }
            }
        ]);
        let obs = filter_mcp_tools(tools.clone(), Some("observe"), true).unwrap_or(Value::Null);
        let arr = obs.as_array().map_or(&[][..], Vec::as_slice);
        assert_eq!(arr.len(), 1);
        assert_eq!(
            arr[0].get("name").and_then(Value::as_str),
            Some("maint_observe")
        );
        assert_eq!(
            arr[0].get("inputSchema"),
            Some(&json!({ "type": "object" }))
        );
        assert_eq!(
            arr[0]
                .pointer("/_meta/compactSchema")
                .and_then(Value::as_bool),
            Some(true)
        );
        assert!(arr[0].get("outputSchema").is_none());
        assert!(filter_mcp_tools(tools, Some("nonexistent"), false).is_err());
    }
}
