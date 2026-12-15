use super::catalog::{MCP_TOOL_CATALOG, McpToolCatalogEntry};
use super::{
    ALL_MCP_CLUSTERS, MAX_MCP_RESPONSE_BYTES, MAX_MCP_STDIO_LINE_BYTES, SUPPORTED_MCP_VERSIONS,
};
use maint_core::error::MaintErrorEnvelope;
use maint_core::exec_ctx::ExecutionContext;
use maint_core::json_val::rpc_err_with_data;
use maint_core::redaction::redact_text_cow;
use serde::Serialize;
use serde_json::{Value, json};

/// Redact secret/credential fragments inside a typed [`MaintErrorEnvelope`].
#[must_use]
pub fn redact_error_envelope(mut env: MaintErrorEnvelope) -> MaintErrorEnvelope {
    env.message = redact_text_cow(&env.message).into_owned();
    env.hint = redact_text_cow(&env.hint).into_owned();
    env
}

/// Build and redact a [`MaintErrorEnvelope`] from an optional downcast [`maint_core::error::MaintError`],
/// falling back cleanly for untyped errors without duplicating boilerplate across frontends.
#[must_use]
pub fn build_redacted_error_envelope(
    me_opt: Option<&maint_core::error::MaintError>,
    fallback_msg: impl FnOnce() -> String,
    fallback_hint: &str,
) -> MaintErrorEnvelope {
    let mut slot = Some(fallback_msg);
    build_redacted_error_envelope_dyn(
        me_opt,
        &mut || slot.take().map_or_else(String::new, |f| f()),
        fallback_hint,
    )
}

#[inline(never)]
fn build_redacted_error_envelope_dyn(
    me_opt: Option<&maint_core::error::MaintError>,
    fallback_msg: &mut dyn FnMut() -> String,
    fallback_hint: &str,
) -> MaintErrorEnvelope {
    let raw = match me_opt {
        Some(me) => me.to_envelope(),
        None => {
            let tc = maint_core::current_trace_context();
            MaintErrorEnvelope {
                ok: false,
                exit_code: 1,
                error_code: "E_RUNTIME".to_owned(),
                message: fallback_msg(),
                retryable: false,
                hint: fallback_hint.to_owned(),
                trace_id: tc.trace_id,
                op_id: tc.parent_op_id,
            }
        }
    };
    redact_error_envelope(raw)
}

/// Construct the canonical `maint://protocol/catalog` payload describing the 6 MCP clusters & profile matrix.
#[must_use]
pub fn build_mcp_protocol_catalog_payload(exposure_profile: &str, expose_mutations: bool) -> Value {
    let clusters: Vec<Value> = ALL_MCP_CLUSTERS
        .iter()
        .map(|c| {
            let tools: Vec<&'static McpToolCatalogEntry> = MCP_TOOL_CATALOG
                .iter()
                .filter(|t| t.cluster == *c)
                .collect();
            json!({
                "id": c.as_str(),
                "description": c.description(),
                "toolCount": tools.len(),
                "tools": tools,
            })
        })
        .collect();
    json!({
        "ok": true,
        "schemaVersion": "1.0",
        "protocolVersions": SUPPORTED_MCP_VERSIONS,
        "activeProfile": exposure_profile,
        "exposeMutations": expose_mutations,
        "limits": {
            "maxStdioLineBytes": MAX_MCP_STDIO_LINE_BYTES,
            "maxResponseBytes": MAX_MCP_RESPONSE_BYTES
        },
        "clusters": clusters
    })
}

struct CountingWriter(usize);

impl std::io::Write for CountingWriter {
    #[inline]
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0 = self.0.saturating_add(buf.len());
        Ok(buf.len())
    }

    #[inline]
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Compute the exact compact JSON byte length of `val` with zero heap allocation.
#[inline]
pub fn serialized_json_len<T: Serialize + ?Sized>(val: &T) -> Option<usize> {
    let mut cw = CountingWriter(0);
    serde_json::to_writer(&mut cw, val).ok().map(|()| cw.0)
}

/// Bound oversized MCP `structuredContent` responses cleanly without blowing stdout/HTTP buffers.
/// When serialized length exceeds `max_bytes`, shrinks large array properties inside the top-level object
/// (or nested `"report"`/`"analytics"`/`"plan"` maps) and stamps `truncated = true` + `truncateReason`.
#[must_use]
pub fn bound_mcp_response_payload(
    payload: Value,
    max_bytes: usize,
    overflow_resource_uri: Option<&str>,
) -> (Value, bool) {
    let (bounded, _text, truncated) =
        bound_mcp_response_payload_with_text(payload, max_bytes, overflow_resource_uri);
    (bounded, truncated)
}

/// Bound oversized MCP payloads while returning the serialized JSON text in a single pass on the
/// common non-truncated path (eliminating duplicate serialization and throwaway `Vec<u8>` buffers).
#[must_use]
pub fn bound_mcp_response_payload_with_text(
    mut payload: Value,
    max_bytes: usize,
    overflow_resource_uri: Option<&str>,
) -> (Value, String, bool) {
    if let Ok(compact) = serde_json::to_string(&payload)
        && compact.len() <= max_bytes
    {
        return (payload, compact, false);
    }

    let mut truncated = false;
    fn shrink_arrays(obj: &mut serde_json::Map<String, Value>, cap: usize, changed: &mut bool) {
        for val in obj.values_mut() {
            if let Value::Array(arr) = val {
                if arr.len() > cap {
                    arr.truncate(cap);
                    *changed = true;
                }
            } else if let Value::Object(inner) = val {
                for iv in inner.values_mut() {
                    if let Value::Array(arr) = iv
                        && arr.len() > cap
                    {
                        arr.truncate(cap);
                        *changed = true;
                    }
                }
            }
        }
    }

    if let Some(obj) = payload.as_object_mut() {
        for cap in [200usize, 50, 15, 3] {
            shrink_arrays(obj, cap, &mut truncated);
            if serialized_json_len(&obj).unwrap_or(0) <= max_bytes {
                break;
            }
        }
        obj.insert("truncated".to_owned(), Value::Bool(true));
        obj.insert(
            "truncateReason".to_owned(),
            Value::String("payload_ceiling".to_owned()),
        );
        obj.insert("maxResponseBytes".to_owned(), Value::from(max_bytes as u64));
        if let Some(uri) = overflow_resource_uri {
            obj.insert(
                "overflowResourceUri".to_owned(),
                Value::String(uri.to_owned()),
            );
        }
        truncated = true;
    }

    if let Ok(compact) = serde_json::to_string(&payload)
        && compact.len() <= max_bytes
    {
        return (payload, compact, truncated);
    }

    let fallback = json!({
        "ok": payload.get("ok").and_then(Value::as_bool).unwrap_or(true),
        "truncated": true,
        "truncateReason": "payload_ceiling_summary",
        "maxResponseBytes": max_bytes,
        "overflowResourceUri": overflow_resource_uri,
    });
    let fallback_text = serde_json::to_string(&fallback).unwrap_or_else(|_| "{}".to_owned());
    (fallback, fallback_text, true)
}

/// Negotiate the highest mutually supported MCP protocol version.
#[must_use]
pub fn negotiate_mcp_protocol_version(requested: &str) -> &'static str {
    SUPPORTED_MCP_VERSIONS
        .iter()
        .copied()
        .find(|&v| v == requested)
        .unwrap_or(SUPPORTED_MCP_VERSIONS[0])
}

/// Paginate a JSON array using opaque MCP `cursor` (`off:<usize>`) and `page_size`.
/// When `cursor` is `None` and the array fits within `page_size`, returns the full array with `nextCursor: None`.
pub fn paginate_mcp_array(
    items: Value,
    cursor: Option<&str>,
    page_size: usize,
) -> std::result::Result<(Value, Option<String>), String> {
    let Value::Array(vec) = items else {
        return Ok((items, None));
    };
    let eff_page = page_size.max(1);
    let offset = match cursor.map(str::trim).filter(|s| !s.is_empty()) {
        None => 0usize,
        Some(raw) => raw
            .strip_prefix("off:")
            .and_then(|n| n.parse::<usize>().ok())
            .ok_or_else(|| format!("invalid pagination cursor `{raw}`"))?,
    };
    if offset == 0 && vec.len() <= eff_page {
        return Ok((Value::Array(vec), None));
    }
    if offset >= vec.len() {
        return Ok((Value::Array(Vec::new()), None));
    }
    let end = offset.saturating_add(eff_page).min(vec.len());
    let next = (end < vec.len()).then(|| format!("off:{end}"));
    Ok((Value::Array(vec[offset..end].to_vec()), next))
}

/// Filter and optionally compact a borrowed MCP `tools/list` array without cloning excluded tools or stripped schemas.
pub fn filter_mcp_tools_ref(
    tools: &Value,
    cluster: Option<&str>,
    compact: bool,
) -> std::result::Result<Value, String> {
    if let Some(c) = cluster
        && !ALL_MCP_CLUSTERS.iter().any(|k| k.as_str() == c)
    {
        return Err(format!(
            "unknown MCP cluster `{c}` (expected: observe, telemetry, remediate, storage_policy, control_plane, extensions)"
        ));
    }
    if cluster.is_none() && !compact {
        return Ok(tools.clone());
    }
    let Value::Array(items) = tools else {
        return Ok(tools.clone());
    };
    let mut out = Vec::with_capacity(if cluster.is_some() { 1 } else { items.len() });
    for item in items {
        if let Some(target_cluster) = cluster {
            let item_cluster = item.pointer("/_meta/cluster").and_then(Value::as_str);
            if item_cluster != Some(target_cluster) {
                continue;
            }
        }
        if compact && let Some(obj) = item.as_object() {
            let mut compact_obj = serde_json::Map::with_capacity(obj.len());
            for (k, v) in obj {
                if k == "inputSchema" {
                    compact_obj.insert(k.clone(), json!({ "type": "object" }));
                } else if k != "outputSchema" {
                    compact_obj.insert(k.clone(), v.clone());
                }
            }
            if let Some(meta) = compact_obj
                .entry("_meta".to_owned())
                .or_insert_with(|| json!({}))
                .as_object_mut()
            {
                meta.insert("compactSchema".to_owned(), Value::Bool(true));
                meta.insert(
                    "schemaUri".to_owned(),
                    Value::String("maint://protocol/catalog".to_owned()),
                );
            }
            out.push(Value::Object(compact_obj));
            continue;
        }
        out.push(item.clone());
    }
    Ok(Value::Array(out))
}

/// Filter and optionally compact an MCP `tools/list` array for progressive token-light discovery.
pub fn filter_mcp_tools(
    tools: Value,
    cluster: Option<&str>,
    compact: bool,
) -> std::result::Result<Value, String> {
    if let Some(c) = cluster
        && !ALL_MCP_CLUSTERS.iter().any(|k| k.as_str() == c)
    {
        return Err(format!(
            "unknown MCP cluster `{c}` (expected: observe, telemetry, remediate, storage_policy, control_plane, extensions)"
        ));
    }
    if cluster.is_none() && !compact {
        return Ok(tools);
    }
    let Value::Array(items) = tools else {
        return Ok(tools);
    };
    let mut out = Vec::with_capacity(items.len());
    for mut item in items {
        if let Some(target_cluster) = cluster {
            let item_cluster = item.pointer("/_meta/cluster").and_then(Value::as_str);
            if item_cluster != Some(target_cluster) {
                continue;
            }
        }
        if compact && let Some(obj) = item.as_object_mut() {
            obj.insert("inputSchema".to_owned(), json!({ "type": "object" }));
            obj.remove("outputSchema");
            if let Some(meta) = obj
                .entry("_meta".to_owned())
                .or_insert_with(|| json!({}))
                .as_object_mut()
            {
                meta.insert("compactSchema".to_owned(), Value::Bool(true));
                meta.insert(
                    "schemaUri".to_owned(),
                    Value::String("maint://protocol/catalog".to_owned()),
                );
            }
        }
        out.push(item);
    }
    Ok(Value::Array(out))
}

/// Build a JSON-RPC 2.0 protocol error carrying structured machine-readable `error.data`
/// (`errorCode`, `exitCode`, `retryable`, `hint`, `traceId`, `opId`) for agent recovery.
#[must_use]
pub fn build_rpc_protocol_err(
    id: Value,
    code: i64,
    message: &str,
    ctx: &ExecutionContext<'_>,
) -> Value {
    let clean_msg = redact_text_cow(message);
    let (error_code, exit_code, retryable, hint) = match code {
        -32700 => (
            "E_RPC_PARSE",
            30,
            false,
            "Verify valid UTF-8 JSON-RPC 2.0 syntax.",
        ),
        -32600 => (
            "E_RPC_INVALID_REQUEST",
            30,
            false,
            "Include jsonrpc='2.0' and a non-empty method field.",
        ),
        -32601 => (
            "E_RPC_METHOD_NOT_FOUND",
            30,
            false,
            "Call `server/discover` or `initialize` to inspect supported methods and extensions.",
        ),
        -32602 => (
            "E_INVALID_ARGS",
            30,
            false,
            "Inspect the tool or method schema via `tools/list` or `maint://protocol/catalog`.",
        ),
        -32002 => (
            "E_RESOURCE_NOT_FOUND",
            30,
            false,
            "List available URIs via `resources/list` or `resources/templates/list`.",
        ),
        -32003 => (
            "E_CANCELLED",
            130,
            true,
            "Operation was cooperatively cancelled; retry when ready.",
        ),
        _ => (
            "E_RPC_INTERNAL",
            1,
            false,
            "Inspect runtime logs via `maint_telemetry(kind='logs')`.",
        ),
    };
    rpc_err_with_data(
        id,
        code,
        clean_msg.as_ref(),
        json!({
            "errorCode": error_code,
            "exitCode": exit_code,
            "retryable": retryable,
            "hint": hint,
            "traceId": ctx.trace_id,
            "opId": ctx.op_id,
        }),
    )
}

/// Format a successful MCP `tools/call` result with payload bounding, optional `resource_link`, and `structuredContent`.
#[must_use]
pub fn format_mcp_tool_call_ok(
    mut raw_payload: Value,
    link_info: Option<(&str, &str)>,
    timestamp_iso: &str,
) -> Value {
    if let Some(obj) = raw_payload.as_object_mut() {
        obj.entry("ok".to_owned()).or_insert(Value::Bool(true));
    } else {
        raw_payload = json!({ "ok": true, "value": raw_payload });
    }
    let (payload, text, _trunc) = bound_mcp_response_payload_with_text(
        raw_payload,
        MAX_MCP_RESPONSE_BYTES,
        link_info.map(|(u, _)| u),
    );
    let mut content = vec![json!({ "type": "text", "text": text })];
    if let Some((uri, title)) = link_info {
        content.push(json!({
            "type": "resource_link",
            "uri": uri,
            "name": title,
            "mimeType": "application/json",
            "annotations": {
                "audience": ["assistant"],
                "priority": 0.7,
                "lastModified": timestamp_iso
            }
        }));
    }
    json!({
        "content": content,
        "structuredContent": payload,
        "isError": false
    })
}

/// Format a secret-redacted MCP `tools/call` application error envelope (`isError: true`).
#[must_use]
pub fn format_mcp_tool_call_err(env: MaintErrorEnvelope) -> Value {
    let clean_env = redact_error_envelope(env);
    let err_text = serde_json::to_string(&clean_env).unwrap_or_else(|_| "{}".to_owned());
    json!({
        "content": [{ "type": "text", "text": err_text }],
        "structuredContent": clean_env,
        "isError": true
    })
}

/// Format a canonical MCP `resources/read` result object.
#[must_use]
pub fn format_mcp_resource_read_ok(uri: &str, mime: &str, text: String) -> Value {
    json!({
        "contents": [{
            "uri": uri,
            "mimeType": mime,
            "text": text
        }]
    })
}

/// Shared transport-neutral error for [`super::dispatch::McpBackendEngine::call_tool`].
pub enum McpToolCallErr {
    Protocol(i64, String),
    Envelope(Box<MaintErrorEnvelope>),
}

impl McpToolCallErr {
    /// Wrap a [`MaintErrorEnvelope`] on the heap to keep `Result` stack frames compact.
    #[must_use]
    pub fn envelope(env: MaintErrorEnvelope) -> Self {
        Self::Envelope(Box::new(env))
    }
}

/// Shared transport-neutral return type for [`super::dispatch::McpBackendEngine::call_tool`].
pub type McpToolCallResult =
    std::result::Result<(Value, Option<(&'static str, &'static str)>), McpToolCallErr>;
