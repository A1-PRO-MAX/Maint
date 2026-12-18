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
                exit_code: crate::strings::EXIT_CODE_RUNTIME_ERROR,
                error_code: crate::strings::ERROR_CODE_RUNTIME.to_owned(),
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

/// Hard-bounded UTF-8 `String` writer that aborts serialization the instant `max_bytes` would be
/// exceeded and never splits a multi-byte UTF-8 scalar boundary during bounded string appends.
#[derive(Debug, Clone)]
pub struct LimitedStringWriter {
    buf: String,
    max_bytes: usize,
    overflowed: bool,
}

impl LimitedStringWriter {
    /// Create a bounded string writer enforcing `len() <= max_bytes`.
    #[must_use]
    pub fn new(max_bytes: usize) -> Self {
        Self::with_initial_capacity(max_bytes, max_bytes.min(4096))
    }

    /// Create a bounded string writer with an explicit initial reservation capped to `max_bytes`.
    #[must_use]
    pub fn with_initial_capacity(max_bytes: usize, initial_cap: usize) -> Self {
        Self {
            buf: String::with_capacity(initial_cap.min(max_bytes)),
            max_bytes,
            overflowed: false,
        }
    }

    /// Append as many complete UTF-8 scalar values from `s` as fit within `max_bytes`.
    /// Returns `true` if the entire slice fit without truncation, `false` if truncated/overflowed.
    pub fn push_str_bounded(&mut self, s: &str) -> bool {
        if self.overflowed {
            return false;
        }
        let rem = self.max_bytes.saturating_sub(self.buf.len());
        if s.len() <= rem {
            self.buf.push_str(s);
            return true;
        }
        let mut cut = rem;
        while cut > 0 && !s.is_char_boundary(cut) {
            cut -= 1;
        }
        self.buf.push_str(&s[..cut]);
        self.overflowed = true;
        false
    }

    /// Whether a write or append hit `max_bytes`.
    #[inline]
    #[must_use]
    pub const fn is_overflowed(&self) -> bool {
        self.overflowed
    }

    /// Configured maximum byte budget.
    #[inline]
    #[must_use]
    pub const fn max_bytes(&self) -> usize {
        self.max_bytes
    }

    /// Borrow the accumulated valid UTF-8 text.
    #[inline]
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.buf
    }

    /// Consume the writer and return the accumulated valid UTF-8 `String`.
    #[inline]
    #[must_use]
    pub fn into_string(self) -> String {
        self.buf
    }
}

impl std::io::Write for LimitedStringWriter {
    #[inline]
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        if self.overflowed || self.buf.len().saturating_add(data.len()) > self.max_bytes {
            self.overflowed = true;
            return Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                crate::strings::TRUNCATE_REASON_CEILING,
            ));
        }
        let s = std::str::from_utf8(data).map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                crate::strings::NON_UTF8_JSON_CHUNK_ERR,
            )
        })?;
        self.buf.push_str(s);
        Ok(data.len())
    }

    #[inline]
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Serialize `val` to compact JSON, aborting immediately with `None` if output would exceed `max_bytes`.
#[inline]
pub fn try_to_json_string_bounded<T: Serialize + ?Sized>(
    val: &T,
    max_bytes: usize,
) -> Option<String> {
    let mut writer = LimitedStringWriter::with_initial_capacity(max_bytes, max_bytes.min(8192));
    if serde_json::to_writer(&mut writer, val).is_ok() && !writer.is_overflowed() {
        Some(writer.into_string())
    } else {
        None
    }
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
/// common non-truncated path and short-circuiting immediately on overflow via [`LimitedStringWriter`].
#[must_use]
pub fn bound_mcp_response_payload_with_text(
    mut payload: Value,
    max_bytes: usize,
    overflow_resource_uri: Option<&str>,
) -> (Value, String, bool) {
    if let Some(compact) = try_to_json_string_bounded(&payload, max_bytes) {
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

    let meta_reserve = 112 + overflow_resource_uri.map_or(0, |u| u.len() + 28);
    if let Some(obj) = payload.as_object_mut() {
        for cap in [200usize, 50, 15, 3] {
            shrink_arrays(obj, cap, &mut truncated);
            if serialized_json_len(&obj).unwrap_or(usize::MAX)
                <= max_bytes.saturating_sub(meta_reserve)
            {
                break;
            }
        }
        obj.insert("truncated".to_owned(), Value::Bool(true));
        obj.insert(
            "truncateReason".to_owned(),
            Value::String(crate::strings::TRUNCATE_REASON_CEILING.to_owned()),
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

    if let Some(compact) = try_to_json_string_bounded(&payload, max_bytes) {
        return (payload, compact, truncated);
    }

    let fallback = json!({
        "ok": payload.get("ok").and_then(Value::as_bool).unwrap_or(true),
        "truncated": true,
        "truncateReason": crate::strings::TRUNCATE_REASON_SUMMARY,
        "maxResponseBytes": max_bytes,
        "overflowResourceUri": overflow_resource_uri,
    });
    let fallback_text = serde_json::to_string(&fallback)
        .unwrap_or_else(|_| crate::strings::EMPTY_JSON_OBJECT.to_owned());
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
            .strip_prefix(crate::strings::MCP_CURSOR_OFFSET_PREFIX)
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
    let next =
        (end < vec.len()).then(|| format!("{}{end}", crate::strings::MCP_CURSOR_OFFSET_PREFIX));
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
                    Value::String(crate::strings::URI_MCP_PROTOCOL_CATALOG.to_owned()),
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
                    Value::String(crate::strings::URI_MCP_PROTOCOL_CATALOG.to_owned()),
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
            crate::strings::ERROR_CODE_RPC_PARSE,
            crate::strings::EXIT_CODE_INVALID_ARGS,
            false,
            crate::strings::HINT_RPC_PARSE,
        ),
        -32600 => (
            crate::strings::ERROR_CODE_RPC_INVALID_REQUEST,
            crate::strings::EXIT_CODE_INVALID_ARGS,
            false,
            crate::strings::HINT_RPC_INVALID_REQUEST,
        ),
        -32601 => (
            crate::strings::ERROR_CODE_RPC_METHOD_NOT_FOUND,
            crate::strings::EXIT_CODE_INVALID_ARGS,
            false,
            crate::strings::HINT_RPC_METHOD_NOT_FOUND,
        ),
        -32602 => (
            crate::strings::ERROR_CODE_INVALID_ARGS,
            crate::strings::EXIT_CODE_INVALID_ARGS,
            false,
            crate::strings::HINT_RPC_INVALID_ARGS,
        ),
        -32002 => (
            crate::strings::ERROR_CODE_RESOURCE_NOT_FOUND,
            crate::strings::EXIT_CODE_INVALID_ARGS,
            false,
            crate::strings::HINT_RPC_RESOURCE_NOT_FOUND,
        ),
        -32003 => (
            crate::strings::ERROR_CODE_CANCELLED,
            crate::strings::EXIT_CODE_CANCELLED,
            true,
            crate::strings::HINT_RPC_CANCELLED,
        ),
        _ => (
            crate::strings::ERROR_CODE_RPC_INTERNAL,
            crate::strings::EXIT_CODE_RUNTIME_ERROR,
            false,
            crate::strings::HINT_RPC_INTERNAL,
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
        if !obj.contains_key("ok") {
            obj.insert("ok".to_owned(), Value::Bool(true));
        }
    } else {
        let mut wrap = serde_json::Map::with_capacity(2);
        wrap.insert("ok".to_owned(), Value::Bool(true));
        wrap.insert("value".to_owned(), raw_payload);
        raw_payload = Value::Object(wrap);
    }
    let (payload, text, _trunc) = bound_mcp_response_payload_with_text(
        raw_payload,
        MAX_MCP_RESPONSE_BYTES,
        link_info.map(|(u, _)| u),
    );
    let mut content = Vec::with_capacity(if link_info.is_some() { 2 } else { 1 });
    let mut text_item = serde_json::Map::with_capacity(2);
    text_item.insert(
        "type".to_owned(),
        Value::String(crate::strings::CONTENT_TYPE_TEXT.to_owned()),
    );
    text_item.insert("text".to_owned(), Value::String(text));
    content.push(Value::Object(text_item));
    if let Some((uri, title)) = link_info {
        let mut ann = serde_json::Map::with_capacity(3);
        ann.insert(
            "audience".to_owned(),
            Value::Array(vec![Value::String(
                crate::strings::AUDIENCE_ASSISTANT.to_owned(),
            )]),
        );
        ann.insert("priority".to_owned(), Value::from(0.7));
        ann.insert(
            "lastModified".to_owned(),
            Value::String(timestamp_iso.to_owned()),
        );
        let mut link = serde_json::Map::with_capacity(5);
        link.insert(
            "type".to_owned(),
            Value::String(crate::strings::RESOURCE_LINK_TYPE.to_owned()),
        );
        link.insert("uri".to_owned(), Value::String(uri.to_owned()));
        link.insert("name".to_owned(), Value::String(title.to_owned()));
        link.insert(
            "mimeType".to_owned(),
            Value::String(crate::strings::MIME_APPLICATION_JSON.to_owned()),
        );
        link.insert("annotations".to_owned(), Value::Object(ann));
        content.push(Value::Object(link));
    }
    let mut root = serde_json::Map::with_capacity(3);
    root.insert("content".to_owned(), Value::Array(content));
    root.insert("structuredContent".to_owned(), payload);
    root.insert("isError".to_owned(), Value::Bool(false));
    Value::Object(root)
}

/// Format a secret-redacted MCP `tools/call` application error envelope (`isError: true`).
#[must_use]
pub fn format_mcp_tool_call_err(env: MaintErrorEnvelope) -> Value {
    let clean_env = redact_error_envelope(env);
    let err_text = serde_json::to_string(&clean_env)
        .unwrap_or_else(|_| crate::strings::EMPTY_JSON_OBJECT.to_owned());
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
