use super::ct_eq_bytes;
use super::sse::{serve_mcp_sse_stream, serve_sse_stream};
use super::{
    CachedOpenBusDigest, IDEMPOTENCY_CACHE_CAP, IDEMPOTENCY_TTL_SECS, IdempotencyEntry,
    McpSessionEntry, PushRuntimeState,
};
use maint_core::config::DigestPushCfg;
use maint_core::store::RollingStore;
use maint_core::sync::read_json_no_bom;
use maint_core::{
    OutPaths, StreamFrameKind, TraceScope, current_trace_context, format_ndjson_frame_redacted,
    new_op_id, redact_text_cow,
};
use maint_observe::telemetry_digest::{
    DigestWindowQuery, MaintTelemetryDigestV1, build_open_bus_discovery_json,
    build_otlp_metrics_json, build_telemetry_asyncapi_3_0_with, build_telemetry_digest_report,
    filter_curves_by_domain, render_openmetrics_1_0, wire_standards,
};
use maint_protocol::{
    OPEN_BUS_PROTOCOLS, OPEN_BUS_ROUTES, SUPPORTED_MCP_VERSIONS, WELL_KNOWN_AGENT_CARD_PATH,
    WELL_KNOWN_MCP_PATH,
};
use serde_json::{Value, json};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

const MAX_HTTP_HDR_BYTES: usize = maint_core::config::catalog::BUS_MAX_HTTP_HDR_BYTES;

fn parse_query_param(target: &str, key: &str) -> Option<String> {
    let (_, qs) = target.split_once('?')?;
    for pair in qs.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && k == key
        {
            return Some(maint_core::percent_decode(v));
        }
    }
    None
}

fn parse_query_bool(target: &str, key: &str) -> Option<bool> {
    parse_query_param(target, key).map(|v| {
        let low = v.trim().to_ascii_lowercase();
        !matches!(low.as_str(), "" | "0" | "false" | "no" | "off")
    })
}

fn parse_sse_type_filters(target: &str) -> Vec<String> {
    let Some(raw) = parse_query_param(target, "types") else {
        return Vec::new();
    };
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_lowercase())
        .collect()
}

#[must_use]
pub fn parse_digest_window_query(target: &str) -> DigestWindowQuery {
    DigestWindowQuery {
        preset: parse_query_param(target, "window"),
        days: parse_query_param(target, "days").and_then(|s| s.parse::<f64>().ok()),
        hours: parse_query_param(target, "hours").and_then(|s| s.parse::<i64>().ok()),
        from_utc: parse_query_param(target, "fromUtc"),
        to_utc: parse_query_param(target, "toUtc"),
        bucket: parse_query_param(target, "bucket"),
        tz_offset_minutes: parse_query_param(target, "tzOffsetMinutes")
            .and_then(|s| s.parse::<i32>().ok()),
        week_start_day: parse_query_param(target, "weekStartDay"),
    }
}

fn read_http_request(stream: &mut TcpStream) -> Option<(String, Vec<u8>, bool)> {
    let mut acc = Vec::with_capacity(2048);
    let mut chunk = [0u8; 4096];
    let mut header_end = None;
    loop {
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                let take = n.min(MAX_HTTP_HDR_BYTES.saturating_sub(acc.len()));
                acc.extend_from_slice(&chunk[..take]);
                if let Some(pos) = acc.windows(4).position(|w| w == b"\r\n\r\n") {
                    header_end = Some(pos + 4);
                    break;
                }
                if let Some(pos) = acc.windows(2).position(|w| w == b"\n\n") {
                    header_end = Some(pos + 2);
                    break;
                }
                if acc.len() >= MAX_HTTP_HDR_BYTES {
                    break;
                }
            }
        }
    }
    if acc.is_empty() {
        return None;
    }
    let split_at = header_end.unwrap_or(acc.len());
    let head_txt = String::from_utf8_lossy(&acc[..split_at]).into_owned();
    let mut content_len: usize = 0;
    let mut is_chunked = false;
    for ln in head_txt.lines().skip(1) {
        if ln.trim().is_empty() {
            break;
        }
        if let Some((k, v)) = ln.split_once(':') {
            if k.eq_ignore_ascii_case("content-length") {
                content_len = v.trim().parse::<usize>().unwrap_or(0);
            } else if k.eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            }
        }
    }
    const MAX_MCP_BODY_BYTES: usize = maint_core::config::catalog::BUS_MAX_MCP_BODY_BYTES;
    if is_chunked {
        let mut raw = Vec::new();
        if split_at < acc.len() {
            raw.extend_from_slice(&acc[split_at..]);
        }
        while !raw.windows(5).any(|w| w == b"0\r\n\r\n") && raw.len() <= MAX_MCP_BODY_BYTES + 1024 {
            match stream.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(n) => raw.extend_from_slice(&chunk[..n]),
            }
        }
        let mut decoded = Vec::new();
        let mut pos = 0usize;
        while pos < raw.len() {
            let Some(crlf) = raw[pos..].windows(2).position(|w| w == b"\r\n") else {
                break;
            };
            let size_line = String::from_utf8_lossy(&raw[pos..pos + crlf]);
            let hex_part = size_line.split(';').next().unwrap_or("").trim();
            let Ok(chunk_sz) = usize::from_str_radix(hex_part, 16) else {
                break;
            };
            pos += crlf + 2;
            if chunk_sz == 0 {
                break;
            }
            if decoded.len().saturating_add(chunk_sz) > MAX_MCP_BODY_BYTES {
                return Some((head_txt, Vec::new(), true));
            }
            let end = pos.saturating_add(chunk_sz).min(raw.len());
            decoded.extend_from_slice(&raw[pos..end]);
            pos = end.saturating_add(2);
        }
        return Some((head_txt, decoded, false));
    }
    if content_len > MAX_MCP_BODY_BYTES {
        return Some((head_txt, Vec::new(), true));
    }
    let mut body = Vec::with_capacity(content_len);
    if split_at < acc.len() {
        let take = (acc.len() - split_at).min(content_len);
        body.extend_from_slice(&acc[split_at..split_at + take]);
    }
    while body.len() < content_len {
        let want = (content_len - body.len()).min(chunk.len());
        match stream.read(&mut chunk[..want]) {
            Ok(0) | Err(_) => break,
            Ok(n) => body.extend_from_slice(&chunk[..n]),
        }
    }
    Some((head_txt, body, false))
}

fn is_loopback_origin(origin: &str) -> bool {
    let low = origin.trim().to_ascii_lowercase();
    let Some(authority) = low
        .strip_prefix("http://")
        .or_else(|| low.strip_prefix("https://"))
    else {
        return false;
    };
    if authority.contains('/') || authority.contains('@') {
        return false;
    }
    is_loopback_host_header(authority)
}

fn is_loopback_host_header(host: &str) -> bool {
    let low = host.trim().to_ascii_lowercase();
    low == "127.0.0.1"
        || low.starts_with("127.0.0.1:")
        || low == "localhost"
        || low.starts_with("localhost:")
        || low == "[::1]"
        || low.starts_with("[::1]:")
}

fn host_matches_trusted(host: &str, trusted: &str) -> bool {
    let host_low = host.trim().to_ascii_lowercase();
    let t_low = trusted.trim().to_ascii_lowercase();
    if t_low.is_empty() {
        return false;
    }
    if t_low.contains(':') {
        return host_low == t_low;
    }
    if host_low == t_low {
        return true;
    }
    let Some(rest) = host_low.strip_prefix(&t_low) else {
        return false;
    };
    rest.starts_with(':') && !rest[1..].is_empty() && rest[1..].bytes().all(|b| b.is_ascii_digit())
}

fn is_allowed_host_header(host: &str, push: &DigestPushCfg) -> bool {
    if is_loopback_host_header(host) {
        return true;
    }
    push.sse_require_bearer
        && push
            .trusted_hosts
            .iter()
            .any(|t| host_matches_trusted(host, t))
}

fn is_allowed_origin(origin: &str, push: &DigestPushCfg) -> bool {
    if is_loopback_origin(origin) {
        return true;
    }
    if !push.sse_require_bearer || push.trusted_hosts.is_empty() {
        return false;
    }
    let low = origin.trim().to_ascii_lowercase();
    let Some(authority) = low.strip_prefix("https://") else {
        return false;
    };
    if authority.contains('/') || authority.contains('@') {
        return false;
    }
    push.trusted_hosts
        .iter()
        .any(|t| host_matches_trusted(authority, t))
}

fn write_http_err_json_with_headers(
    stream: &mut TcpStream,
    status: &str,
    error_code: &str,
    message: &str,
    cors_origin: Option<&str>,
    extra_headers: &[(&str, &str)],
) {
    let clean = redact_text_cow(message);
    let exit_code =
        if status.starts_with("400") || status.starts_with("404") || status.starts_with("422") {
            30
        } else if status.starts_with("401") || status.starts_with("403") {
            20
        } else {
            1
        };
    let retryable =
        status.starts_with("503") || status.starts_with("429") || error_code == "E_CANCELLED";
    let hint =
        "Inspect Open Bus status via `/v1/telemetry/health` or `maint report logs --hours 24`";
    let payload = json!({
        "ok": false,
        "exitCode": exit_code,
        "errorCode": error_code,
        "error": clean.as_ref(),
        "message": clean.as_ref(),
        "retryable": retryable,
        "hint": hint,
    });
    let body = serde_json::to_string(&payload).unwrap_or_default();
    write_http_response_with_extra(
        stream,
        status,
        "application/json; charset=utf-8",
        body.as_bytes(),
        cors_origin,
        extra_headers,
    );
}

pub(super) fn write_http_err_json(
    stream: &mut TcpStream,
    status: &str,
    error_code: &str,
    message: &str,
    cors_origin: Option<&str>,
) {
    write_http_err_json_with_headers(stream, status, error_code, message, cors_origin, &[]);
}

pub(super) fn get_or_build_cached_digest(
    shared: &PushRuntimeState,
    q: &DigestWindowQuery,
    query_key: &str,
) -> maint_core::error::Result<Arc<MaintTelemetryDigestV1>> {
    let seq = shared.latest_seq.load(Ordering::Relaxed);
    if let Ok(guard) = shared.snapshot_cache.lock()
        && let Some(ref c) = *guard
        && c.seq == seq
        && c.query_key == query_key
        && c.built_at.elapsed() < Duration::from_secs(2)
    {
        return Ok(Arc::clone(&c.digest));
    }
    let built = build_telemetry_digest_report(&shared.out_dir, &shared.main_dir, q, None, false)?;
    let arc = Arc::new(built.digest);
    if let Ok(mut guard) = shared.snapshot_cache.lock() {
        *guard = Some(CachedOpenBusDigest {
            seq,
            query_key: query_key.to_owned(),
            built_at: Instant::now(),
            digest: Arc::clone(&arc),
        });
    }
    Ok(arc)
}

fn build_open_bus_openapi_3_1_json(base_ep: &str) -> String {
    let mut paths = serde_json::Map::new();
    for spec in &OPEN_BUS_ROUTES {
        if spec.path == "/mcp" {
            let entry = paths
                .entry(spec.path.to_owned())
                .or_insert_with(|| json!({}));
            if let Some(obj) = entry.as_object_mut() {
                if spec.method == "POST" {
                    obj.insert(
                        "post".to_owned(),
                        json!({
                            "operationId": "mcpPost",
                            "summary": spec.summary,
                            "parameters": [
                                { "name": "Mcp-Session-Id", "in": "header", "required": false, "schema": { "type": "string" } },
                                { "name": "Mcp-Protocol-Version", "in": "header", "required": false, "schema": { "type": "string", "enum": SUPPORTED_MCP_VERSIONS } },
                                { "name": "Mcp-Method", "in": "header", "required": false, "schema": { "type": "string" } },
                                { "name": "Mcp-Name", "in": "header", "required": false, "schema": { "type": "string" } }
                            ],
                            "requestBody": {
                                "required": true,
                                "content": {
                                    "application/json": {
                                        "schema": { "$ref": "#/components/schemas/McpJsonRpcRequest" }
                                    }
                                }
                            },
                            "responses": {
                                "200": { "description": "JSON-RPC response or Streamable HTTP SSE stream" },
                                "202": { "description": "JSON-RPC notification accepted" },
                                "400": { "description": "Invalid JSON-RPC or unsupported protocol version", "content": { "application/json": { "schema": { "$ref": "#/components/schemas/MaintErrorEnvelope" } } } },
                                "403": { "description": "Forbidden Host or Origin (DNS rebinding guard)" },
                                "404": { "description": "Unknown or terminated Mcp-Session-Id" }
                            }
                        }),
                    );
                    obj.insert(
                        "delete".to_owned(),
                        json!({
                            "operationId": "mcpSessionDelete",
                            "summary": "Terminate active Mcp-Session-Id",
                            "parameters": [
                                { "name": "Mcp-Session-Id", "in": "header", "required": true, "schema": { "type": "string" } }
                            ],
                            "responses": {
                                "204": { "description": "Session terminated" },
                                "404": { "description": "Unknown session id" }
                            }
                        }),
                    );
                } else if spec.method == "GET" {
                    obj.insert(
                        "get".to_owned(),
                        json!({
                            "operationId": "mcpStream",
                            "summary": spec.summary,
                            "parameters": [
                                { "name": "Mcp-Session-Id", "in": "header", "required": false, "schema": { "type": "string" } },
                                { "name": "Last-Event-ID", "in": "header", "required": false, "schema": { "type": "integer" } }
                            ],
                            "responses": {
                                "200": { "description": "MCP JSON-RPC 2.0 Server-Sent Events stream (event: message)" },
                                "406": { "description": "Accept: text/event-stream required" }
                            }
                        }),
                    );
                }
            }
            continue;
        }
        let mut params = Vec::new();
        if let Some(q_part) = spec
            .template
            .split_once("{?")
            .and_then(|(_, rest)| rest.strip_suffix('}'))
        {
            for name in q_part.split(',').filter(|s| !s.is_empty()) {
                params.push(json!({
                    "name": name,
                    "in": "query",
                    "required": false,
                    "schema": { "type": "string" }
                }));
            }
        }
        let mut op = json!({
            "operationId": spec.key,
            "summary": spec.summary,
            "responses": {
                "200": {
                    "description": "OK",
                    "content": {
                        spec.content_type: { "schema": { "type": "object" } }
                    }
                },
                "401": { "description": "Unauthorized", "content": { "application/json": { "schema": { "$ref": "#/components/schemas/MaintErrorEnvelope" } } } }
            }
        });
        if !params.is_empty()
            && let Some(m) = op.as_object_mut()
        {
            m.insert("parameters".to_owned(), Value::Array(params));
        }
        paths.insert(spec.path.to_owned(), json!({ "get": op }));
    }
    let doc = json!({
        "openapi": "3.1.0",
        "info": {
            "title": "Maint Open Telemetry Bus",
            "version": env!("CARGO_PKG_VERSION"),
            "description": "Headless loopback HTTP/1.1 + SSE + Streamable MCP (2026-07-28 / 2025-11-25) observability and AI Agent interaction API."
        },
        "servers": [{ "url": base_ep }],
        "security": [{ "bearerAuth": [] }],
        "paths": Value::Object(paths),
        "components": {
            "securitySchemes": {
                "bearerAuth": {
                    "type": "http",
                    "scheme": "bearer",
                    "description": "Per-boot loopback bearer token stored in telemetry-push-token.txt"
                }
            },
            "schemas": {
                "MaintErrorEnvelope": {
                    "type": "object",
                    "required": ["ok", "exitCode", "errorCode", "message", "retryable", "hint"],
                    "properties": {
                        "ok": { "type": "boolean", "const": false },
                        "exitCode": { "type": "integer" },
                        "errorCode": { "type": "string" },
                        "message": { "type": "string" },
                        "retryable": { "type": "boolean" },
                        "hint": { "type": "string" },
                        "traceId": { "type": "string" },
                        "opId": { "type": "string" }
                    }
                },
                "McpJsonRpcRequest": {
                    "type": "object",
                    "required": ["jsonrpc", "method"],
                    "properties": {
                        "jsonrpc": { "type": "string", "const": "2.0" },
                        "id": {},
                        "method": { "type": "string" },
                        "params": { "type": "object" }
                    }
                },
                "McpJsonRpcResponse": {
                    "type": "object",
                    "required": ["jsonrpc", "id"],
                    "properties": {
                        "jsonrpc": { "type": "string", "const": "2.0" },
                        "id": {},
                        "result": { "type": "object" },
                        "error": { "type": "object" }
                    }
                }
            }
        }
    });
    serde_json::to_string(&doc).unwrap_or_else(|_| "{}".to_owned())
}

fn write_chunked_ndjson_head(stream: &mut TcpStream, cors_origin: Option<&str>) -> bool {
    let mut hdr = String::from(
        "HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson; charset=utf-8\r\nTransfer-Encoding: chunked\r\nCache-Control: no-cache\r\nConnection: close\r\n",
    );
    if let Some(org) = cors_origin {
        hdr.push_str(&format!(
            "Access-Control-Allow-Origin: {org}\r\nVary: Origin\r\n"
        ));
    }
    hdr.push_str("\r\n");
    stream.write_all(hdr.as_bytes()).is_ok()
}

fn write_http_chunk(stream: &mut TcpStream, data: &[u8]) -> bool {
    if data.is_empty() {
        return true;
    }
    let prefix = format!("{:x}\r\n", data.len());
    stream.write_all(prefix.as_bytes()).is_ok()
        && stream.write_all(data).is_ok()
        && stream.write_all(b"\r\n").is_ok()
}

fn write_ndjson_frame_chunk<T: serde::Serialize>(
    stream: &mut TcpStream,
    op_id: &str,
    seq: &mut u64,
    kind: StreamFrameKind,
    payload: &T,
) -> bool {
    *seq = seq.saturating_add(1);
    let Ok(val) = maint_core::to_json_value(payload) else {
        return false;
    };
    let Ok(line) = format_ndjson_frame_redacted(kind, *seq, op_id, &val, true) else {
        return false;
    };
    write_http_chunk(stream, line.as_bytes())
}

pub(super) fn handle_http_conn(
    mut stream: TcpStream,
    shared: Arc<PushRuntimeState>,
    stop: Arc<AtomicBool>,
) {
    struct HttpConnGuard(Arc<PushRuntimeState>);
    impl Drop for HttpConnGuard {
        fn drop(&mut self) {
            self.0.active_http_conns.fetch_sub(1, Ordering::AcqRel);
        }
    }
    let _conn_guard = HttpConnGuard(Arc::clone(&shared));
    // Windows Winsock accepted sockets inherit listener non-blocking mode; restore blocking before setting timeouts to avoid a 100% CPU WouldBlock spin.
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let Some((req_txt, req_body, payload_too_large)) = read_http_request(&mut stream) else {
        return;
    };
    let mut lines = req_txt.lines();
    let first = lines.next().unwrap_or("");
    let mut parts = first.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("/");

    shared.http_requests_total.fetch_add(1, Ordering::Relaxed);
    let mut auth_header: Option<String> = None;
    let mut last_event_id: Option<u64> = None;
    let mut origin_header: Option<String> = None;
    let mut host_header: Option<String> = None;
    let mut accept_header: Option<String> = None;
    let mut mcp_session_header: Option<String> = None;
    let mut mcp_proto_ver_header: Option<String> = None;
    let mut trace_header: Option<String> = None;
    let mut op_header: Option<String> = None;
    let mut audience_header: Option<String> = None;
    let mut idempotency_key_header: Option<String> = None;
    for ln in lines {
        if ln.trim().is_empty() {
            break;
        }
        if let Some((k, v)) = ln.split_once(':') {
            if k.eq_ignore_ascii_case("authorization") {
                auth_header = Some(v.trim().to_owned());
            } else if k.eq_ignore_ascii_case("last-event-id") {
                last_event_id = v.trim().parse::<u64>().ok();
            } else if k.eq_ignore_ascii_case("origin") {
                origin_header = Some(v.trim().to_owned());
            } else if k.eq_ignore_ascii_case("host") {
                host_header = Some(v.trim().to_owned());
            } else if k.eq_ignore_ascii_case("accept") {
                accept_header = Some(v.trim().to_owned());
            } else if k.eq_ignore_ascii_case("mcp-session-id") {
                mcp_session_header = Some(v.trim().to_owned());
            } else if k.eq_ignore_ascii_case("mcp-protocol-version") {
                mcp_proto_ver_header = Some(v.trim().to_owned());
            } else if k.eq_ignore_ascii_case("x-maint-audience") {
                audience_header = Some(v.trim().to_owned());
            } else if k.eq_ignore_ascii_case("idempotency-key") {
                idempotency_key_header = Some(v.trim().to_owned());
            } else if k.eq_ignore_ascii_case("x-trace-id") {
                let s = v.trim();
                if !s.is_empty() {
                    trace_header = Some(s.to_owned());
                }
            } else if k.eq_ignore_ascii_case("traceparent") && trace_header.is_none() {
                if let Some(tid) = v.trim().split('-').nth(1)
                    && !tid.is_empty()
                {
                    trace_header = Some(tid.to_owned());
                }
            } else if k.eq_ignore_ascii_case("x-request-id") || k.eq_ignore_ascii_case("x-op-id") {
                let s = v.trim();
                if !s.is_empty() {
                    op_header = Some(s.to_owned());
                }
            }
        }
    }
    let http_op_id = op_header.unwrap_or_else(|| new_op_id("http"));
    let http_trace_id = trace_header.unwrap_or_else(|| http_op_id.clone());
    let _trace_guard = TraceScope::enter(&http_trace_id, Some(&http_op_id));
    let cfg_snap = shared.cfg.read().map(|c| c.clone()).unwrap_or_default();
    if let Some(ref host) = host_header
        && !host.is_empty()
        && !is_allowed_host_header(host, &cfg_snap.push)
    {
        shared.http_rejected_total.fetch_add(1, Ordering::Relaxed);
        write_http_err_json(
            &mut stream,
            "403 Forbidden",
            "E_FORBIDDEN_HOST",
            "forbidden_host_dns_rebinding",
            None,
        );
        return;
    }
    if let Some(ref org) = origin_header
        && !org.is_empty()
        && !is_allowed_origin(org, &cfg_snap.push)
    {
        shared.http_rejected_total.fetch_add(1, Ordering::Relaxed);
        write_http_err_json(
            &mut stream,
            "403 Forbidden",
            "E_FORBIDDEN_ORIGIN",
            "forbidden_origin",
            None,
        );
        return;
    }
    let cors_origin = origin_header
        .as_deref()
        .filter(|o| is_allowed_origin(o, &cfg_snap.push));

    if method == "OPTIONS" {
        write_http_response(
            &mut stream,
            "204 No Content",
            "text/plain",
            b"",
            cors_origin,
        );
        return;
    }
    let path = target.split('?').next().unwrap_or("/");
    if payload_too_large {
        shared.http_rejected_total.fetch_add(1, Ordering::Relaxed);
        write_http_err_json(
            &mut stream,
            "413 Payload Too Large",
            "E_PAYLOAD_TOO_LARGE",
            "payload_too_large",
            cors_origin,
        );
        return;
    }
    let method_allowed = match path {
        "/mcp" => matches!(method, "GET" | "POST" | "DELETE"),
        _ => method == "GET",
    };
    if !method_allowed {
        shared.http_rejected_total.fetch_add(1, Ordering::Relaxed);
        write_http_err_json(
            &mut stream,
            "405 Method Not Allowed",
            "E_METHOD_NOT_ALLOWED",
            "method_not_allowed",
            cors_origin,
        );
        return;
    }
    if last_event_id.is_none() {
        last_event_id =
            parse_query_param(target, "lastEventId").and_then(|s| s.trim().parse::<u64>().ok());
    }

    if cfg_snap.push.sse_require_bearer {
        let expected = format!("Bearer {}", shared.bearer_token);
        let authorized = auth_header
            .as_deref()
            .is_some_and(|hdr| ct_eq_bytes(hdr.as_bytes(), expected.as_bytes()));
        if !authorized {
            shared.http_rejected_total.fetch_add(1, Ordering::Relaxed);
            let www_auth = if let Some(ref aud) = cfg_snap.push.require_audience {
                format!("Bearer realm=\"maint-mcp\", resource=\"{}\"", aud.trim())
            } else {
                "Bearer realm=\"maint-mcp\"".to_owned()
            };
            write_http_err_json_with_headers(
                &mut stream,
                "401 Unauthorized",
                "E_UNAUTHORIZED",
                "unauthorized",
                cors_origin,
                &[("WWW-Authenticate", &www_auth)],
            );
            return;
        }
    }
    if let Some(ref expected_aud) = cfg_snap.push.require_audience {
        let expected_trimmed = expected_aud.trim();
        let aud_ok = audience_header
            .as_deref()
            .is_some_and(|hdr| ct_eq_bytes(hdr.as_bytes(), expected_trimmed.as_bytes()));
        if !aud_ok {
            shared.http_rejected_total.fetch_add(1, Ordering::Relaxed);
            write_http_err_json(
                &mut stream,
                "403 Forbidden",
                "E_INVALID_AUDIENCE",
                "invalid_or_missing_audience",
                cors_origin,
            );
            return;
        }
    }

    if !cfg_snap.enabled && path != "/v1/telemetry/health" {
        write_http_err_json(
            &mut stream,
            "503 Service Unavailable",
            "E_SERVICE_DISABLED",
            "telemetry_digest_disabled",
            cors_origin,
        );
        return;
    }

    if path == "/mcp" {
        if let Some(ref proto_v) = mcp_proto_ver_header
            && !proto_v.is_empty()
            && !SUPPORTED_MCP_VERSIONS.contains(&proto_v.as_str())
        {
            shared.http_rejected_total.fetch_add(1, Ordering::Relaxed);
            write_http_err_json(
                &mut stream,
                "400 Bad Request",
                "E_UNSUPPORTED_MCP_VERSION",
                "unsupported_mcp_protocol_version",
                cors_origin,
            );
            return;
        }
        let req_session_id = mcp_session_header
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        if method == "GET" {
            let wants_sse = accept_header
                .as_deref()
                .is_some_and(|a| a.to_ascii_lowercase().contains("text/event-stream"));
            if !wants_sse {
                shared.http_rejected_total.fetch_add(1, Ordering::Relaxed);
                write_http_err_json(
                    &mut stream,
                    "406 Not Acceptable",
                    "E_ACCEPT_SSE_REQUIRED",
                    "get_mcp_requires_accept_text_event_stream",
                    cors_origin,
                );
                return;
            }
            let negotiated = if let Some(sid) = req_session_id {
                let found = shared
                    .mcp_sessions
                    .lock()
                    .ok()
                    .and_then(|m| m.get(sid).map(|e| e.negotiated_version));
                let Some(ver) = found else {
                    shared.http_rejected_total.fetch_add(1, Ordering::Relaxed);
                    write_http_err_json(
                        &mut stream,
                        "404 Not Found",
                        "E_MCP_SESSION_NOT_FOUND",
                        "unknown_or_terminated_mcp_session",
                        cors_origin,
                    );
                    return;
                };
                ver
            } else {
                mcp_proto_ver_header.as_deref().map_or(
                    SUPPORTED_MCP_VERSIONS[0],
                    maint_protocol::negotiate_mcp_protocol_version,
                )
            };
            serve_mcp_sse_stream(
                stream,
                shared,
                stop,
                last_event_id,
                req_session_id,
                negotiated,
                cors_origin,
            );
            return;
        }
        if method == "DELETE" {
            let removed = req_session_id
                .and_then(|sid| {
                    shared
                        .mcp_sessions
                        .lock()
                        .ok()
                        .and_then(|mut m| m.remove(sid))
                })
                .is_some();
            if req_session_id.is_some() && !removed {
                shared.http_rejected_total.fetch_add(1, Ordering::Relaxed);
                write_http_err_json(
                    &mut stream,
                    "404 Not Found",
                    "E_MCP_SESSION_NOT_FOUND",
                    "unknown_or_terminated_mcp_session",
                    cors_origin,
                );
                return;
            }
            write_http_response(
                &mut stream,
                "204 No Content",
                "text/plain",
                b"",
                cors_origin,
            );
            return;
        }
        let existing_session_ver = if let Some(sid) = req_session_id {
            let found = shared.mcp_sessions.lock().ok().and_then(|mut m| {
                m.get_mut(sid).map(|entry| {
                    entry.last_seen = Instant::now();
                    entry.negotiated_version
                })
            });
            if found.is_none() {
                shared.http_rejected_total.fetch_add(1, Ordering::Relaxed);
                write_http_err_json(
                    &mut stream,
                    "404 Not Found",
                    "E_MCP_SESSION_NOT_FOUND",
                    "unknown_or_terminated_mcp_session",
                    cors_origin,
                );
                return;
            }
            found
        } else {
            None
        };
        let allowed_rate = shared.rate_limiter.lock().map_or(true, |mut rl| {
            rl.try_consume(cfg_snap.push.rate_limit_rps, Instant::now())
        });
        if !allowed_rate {
            shared.http_rejected_total.fetch_add(1, Ordering::Relaxed);
            write_http_err_json_with_headers(
                &mut stream,
                "429 Too Many Requests",
                "E_RATE_LIMITED",
                "mcp_rate_limit_exceeded",
                cors_origin,
                &[("Retry-After", "1")],
            );
            return;
        }
        let max_mcp = cfg_snap.push.max_concurrent_mcp_requests.clamp(1, 64);
        if !super::try_acquire_slot(&shared.active_mcp_requests, max_mcp) {
            shared.http_rejected_total.fetch_add(1, Ordering::Relaxed);
            write_http_err_json_with_headers(
                &mut stream,
                "503 Service Unavailable",
                "E_OVERLOADED",
                "mcp_concurrency_limit_reached",
                cors_origin,
                &[("Retry-After", "1")],
            );
            return;
        }
        struct McpSlotGuard(Arc<PushRuntimeState>);
        impl Drop for McpSlotGuard {
            fn drop(&mut self) {
                self.0.active_mcp_requests.fetch_sub(1, Ordering::AcqRel);
            }
        }
        let _mcp_slot_guard = McpSlotGuard(Arc::clone(&shared));

        let idem_hash_opt = if let Some(ref key) = idempotency_key_header {
            if key.is_empty() || key.len() > 128 || !key.bytes().all(|b| (0x21..=0x7E).contains(&b))
            {
                shared.http_rejected_total.fetch_add(1, Ordering::Relaxed);
                write_http_err_json(
                    &mut stream,
                    "400 Bad Request",
                    "E_INVALID_IDEMPOTENCY_KEY",
                    "idempotency_key_invalid",
                    cors_origin,
                );
                return;
            }
            let req_hash = maint_core::sha256_hex_bytes(&req_body);
            let hit = shared.idempotency_cache.lock().ok().and_then(|mut g| {
                let now = Instant::now();
                let ttl = Duration::from_secs(IDEMPOTENCY_TTL_SECS);
                let (order, map) = &mut *g;
                map.retain(|_, v| now.saturating_duration_since(v.created_at) < ttl);
                order.retain(|k| map.contains_key(k));
                map.get(key).cloned()
            });
            if let Some(cached) = hit {
                if cached.req_hash != req_hash {
                    shared.http_rejected_total.fetch_add(1, Ordering::Relaxed);
                    write_http_err_json(
                        &mut stream,
                        "422 Unprocessable Entity",
                        "E_IDEMPOTENCY_CONFLICT",
                        "idempotency_key_reused_with_different_payload",
                        cors_origin,
                    );
                    return;
                }
                let ver_hdr = existing_session_ver.unwrap_or(SUPPORTED_MCP_VERSIONS[0]);
                let mut hdr = format!(
                    "HTTP/1.1 {}\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nMcp-Protocol-Version: {}\r\nX-Idempotent-Replay: true\r\nX-Trace-Id: {http_trace_id}\r\nX-Op-Id: {http_op_id}\r\nConnection: close\r\n",
                    cached.status,
                    cached.body.len(),
                    ver_hdr
                );
                if let Some(sid) = req_session_id {
                    hdr.push_str(&format!("Mcp-Session-Id: {sid}\r\n"));
                }
                if let Some(org) = cors_origin {
                    hdr.push_str(&format!(
                        "Access-Control-Allow-Origin: {org}\r\nAccess-Control-Allow-Methods: GET, POST, DELETE, OPTIONS\r\nAccess-Control-Allow-Headers: Authorization, Content-Type, Accept, Mcp-Session-Id, Mcp-Protocol-Version, Mcp-Method, Mcp-Name, Last-Event-ID, Idempotency-Key, X-Maint-Audience, X-Trace-Id, Traceparent\r\nVary: Origin\r\n"
                    ));
                }
                hdr.push_str("\r\n");
                let _ = stream.write_all(hdr.as_bytes());
                let _ = stream.write_all(&cached.body);
                let _ = stream.flush();
                return;
            }
            Some((key.clone(), req_hash))
        } else {
            None
        };
        let ep = shared.live_endpoint.read().ok().and_then(|g| g.clone());
        let pipe = shared.live_pipe.read().ok().and_then(|g| g.clone());
        let accept_low = accept_header
            .as_deref()
            .map(str::to_ascii_lowercase)
            .unwrap_or_default();
        let wants_sse = accept_low.contains("text/event-stream");
        let force_sse = wants_sse && !accept_low.contains("application/json");
        let session_id = req_session_id
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| maint_core::new_op_id("mcp"));
        let negotiated_ver = existing_session_ver
            .or_else(|| {
                mcp_proto_ver_header
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .map(maint_protocol::negotiate_mcp_protocol_version)
            })
            .unwrap_or(SUPPORTED_MCP_VERSIONS[0]);
        let sse_writer = if wants_sse {
            let mut hdr = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream; charset=utf-8\r\nCache-Control: no-cache\r\nTransfer-Encoding: chunked\r\nMcp-Session-Id: {session_id}\r\nMcp-Protocol-Version: {negotiated_ver}\r\nX-Trace-Id: {http_trace_id}\r\nX-Op-Id: {http_op_id}\r\nConnection: close\r\n"
            );
            if let Some(org) = cors_origin {
                hdr.push_str(&format!(
                    "Access-Control-Allow-Origin: {org}\r\nAccess-Control-Allow-Methods: GET, POST, DELETE, OPTIONS\r\nAccess-Control-Allow-Headers: Authorization, Content-Type, Accept, Mcp-Session-Id, Mcp-Protocol-Version, Mcp-Method, Mcp-Name, Last-Event-ID, X-Trace-Id, Traceparent\r\nVary: Origin\r\n"
                ));
            }
            hdr.push_str("\r\n");
            Some((&mut stream, hdr))
        } else {
            None
        };
        let before_stream_sig = super::read_stream_file_sig(&shared.out_dir);
        let out = super::mcp_http::handle_mcp_http_post(
            &req_body,
            super::mcp_http::McpHttpPostCtx {
                session_id,
                negotiated_version: negotiated_ver,
                shared: &shared,
                cfg: &cfg_snap,
                live_ep: ep.as_deref(),
                live_pipe: pipe.as_deref(),
                cancel_flag: Arc::clone(&stop),
                sse_writer,
                force_sse,
            },
        );
        if super::read_stream_file_sig(&shared.out_dir) != before_stream_sig {
            shared.latest_seq.store(
                super::read_latest_push_seq(&shared.out_dir),
                Ordering::Release,
            );
            if let Ok(mut g) = shared.push_wake.0.lock() {
                *g = g.wrapping_add(1);
            }
            shared.push_wake.1.notify_all();
        }
        if out.is_initialize
            && let Ok(mut map) = shared.mcp_sessions.lock()
        {
            let now = Instant::now();
            if map.len() >= 64 {
                map.retain(|_, e| now.duration_since(e.last_seen) < Duration::from_secs(1800));
                if map.len() >= 64
                    && let Some(oldest_k) = map
                        .iter()
                        .min_by_key(|(_, e)| e.last_seen)
                        .map(|(k, _)| k.clone())
                {
                    map.remove(&oldest_k);
                }
            }
            map.insert(
                out.session_id.clone(),
                McpSessionEntry {
                    negotiated_version: out.negotiated_version,
                    last_seen: now,
                },
            );
        }
        if out.streamed_sse {
            return;
        }
        if let Some((ref idem_key, ref req_hash)) = idem_hash_opt
            && !out.is_notification
            && out.status == "200 OK"
            && let Ok(mut g) = shared.idempotency_cache.lock()
        {
            while g.0.len() >= IDEMPOTENCY_CACHE_CAP {
                if let Some(old_k) = g.0.pop_front() {
                    g.1.remove(&old_k);
                }
            }
            if !g.1.contains_key(idem_key) {
                g.0.push_back(idem_key.clone());
            }
            g.1.insert(
                idem_key.clone(),
                IdempotencyEntry {
                    req_hash: req_hash.clone(),
                    status: out.status,
                    body: out.body.clone(),
                    created_at: Instant::now(),
                },
            );
        }
        let mut hdr = format!(
            "HTTP/1.1 {}\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nMcp-Protocol-Version: {}\r\nX-Trace-Id: {http_trace_id}\r\nX-Op-Id: {http_op_id}\r\nConnection: close\r\n",
            out.status,
            out.body.len(),
            out.negotiated_version
        );
        if out.is_initialize || req_session_id.is_some() {
            hdr.push_str(&format!("Mcp-Session-Id: {}\r\n", out.session_id));
        }
        if let Some(org) = cors_origin {
            hdr.push_str(&format!(
                "Access-Control-Allow-Origin: {org}\r\nAccess-Control-Allow-Methods: GET, POST, DELETE, OPTIONS\r\nAccess-Control-Allow-Headers: Authorization, Content-Type, Accept, Mcp-Session-Id, Mcp-Protocol-Version, Mcp-Method, Mcp-Name, Last-Event-ID, X-Trace-Id, Traceparent\r\nVary: Origin\r\n"
            ));
        }
        hdr.push_str("\r\n");
        let _ = stream.write_all(hdr.as_bytes());
        if !out.is_notification && !out.body.is_empty() {
            let _ = stream.write_all(&out.body);
        }
        let _ = stream.flush();
        return;
    }

    match path {
        WELL_KNOWN_MCP_PATH => {
            let ep = shared.live_endpoint.read().ok().and_then(|g| g.clone());
            let base = ep.unwrap_or_else(|| {
                format!(
                    "http://{}:{}",
                    cfg_snap.push.resolved_bind_addr(),
                    cfg_snap.push.sse_port
                )
            });
            let payload = json!({
                "schema": "maint.well_known.mcp.v1",
                "serverInfo": {
                    "name": maint_core::config::catalog::OPEN_BUS_SERVER_NAME,
                    "version": env!("CARGO_PKG_VERSION")
                },
                "protocolVersions": SUPPORTED_MCP_VERSIONS,
                "defaultProtocolVersion": SUPPORTED_MCP_VERSIONS[0],
                "stateless": true,
                "endpoints": {
                    "mcp": format!("{base}/mcp"),
                    "discovery": format!("{base}/v1/telemetry/discovery"),
                    "openapi": format!("{base}/v1/telemetry/openapi.json"),
                    "asyncapi": format!("{base}/v1/telemetry/asyncapi"),
                    "agentCard": format!("{base}{WELL_KNOWN_AGENT_CARD_PATH}")
                },
                "auth": {
                    "type": if cfg_snap.push.sse_require_bearer { "bearer" } else { "none" },
                    "loopbackOnly": true
                },
                "exposureTier": "T0_RO"
            });
            write_json_response(&mut stream, "200 OK", &payload, cors_origin);
        }
        WELL_KNOWN_AGENT_CARD_PATH => {
            let ep = shared.live_endpoint.read().ok().and_then(|g| g.clone());
            let base = ep.unwrap_or_else(|| {
                format!(
                    "http://{}:{}",
                    cfg_snap.push.resolved_bind_addr(),
                    cfg_snap.push.sse_port
                )
            });
            let payload = json!({
                "schema": "maint.well_known.agent_card.v1",
                "name": "Maint Host Governance & Telemetry Bus",
                "version": env!("CARGO_PKG_VERSION"),
                "protocols": OPEN_BUS_PROTOCOLS,
                "mcp": {
                    "endpoint": format!("{base}/mcp"),
                    "wellKnown": format!("{base}{WELL_KNOWN_MCP_PATH}"),
                    "supportedVersions": SUPPORTED_MCP_VERSIONS,
                    "tools": ["maint_observe", "maint_telemetry", "maint_control_plane"],
                    "readOnly": true
                },
                "contracts": {
                    "openapi": format!("{base}/v1/telemetry/openapi.json"),
                    "asyncapi": format!("{base}/v1/telemetry/asyncapi"),
                    "jsonSchema": format!("{base}/v1/telemetry/schema"),
                    "openmetrics": format!("{base}/metrics")
                }
            });
            write_json_response(&mut stream, "200 OK", &payload, cors_origin);
        }
        "/v1/telemetry/health" => {
            let ep = shared.live_endpoint.read().ok().and_then(|g| g.clone());
            let pipe = shared.live_pipe.read().ok().and_then(|g| g.clone());
            let outp = OutPaths::new(&shared.out_dir);
            let payload = json!({
                "ok": true,
                "enabled": cfg_snap.enabled,
                "schema": "maint.telemetry.open_bus.v1",
                "protocols": OPEN_BUS_PROTOCOLS,
                "seq": shared.latest_seq.load(Ordering::Relaxed),
                "endpoint": ep,
                "pipeName": pipe,
                "sseRequireBearer": cfg_snap.push.sse_require_bearer,
                "tokenFile": outp.telemetry_push_token_file().display().to_string(),
                "discoveryPath": "/v1/telemetry/discovery",
                "openapiPath": "/v1/telemetry/openapi.json",
                "runtimeStatusPath": "/v1/runtime/daemons",
                "metrics": {
                    "httpRequestsTotal": shared.http_requests_total.load(Ordering::Relaxed),
                    "httpRejectedTotal": shared.http_rejected_total.load(Ordering::Relaxed),
                    "activeSseClients": shared.active_sse_clients.load(Ordering::Relaxed),
                    "activeHttpConns": shared.active_http_conns.load(Ordering::Relaxed),
                }
            });
            write_json_response(&mut stream, "200 OK", &payload, cors_origin);
        }
        "/v1/telemetry/discovery" => {
            let ep = shared.live_endpoint.read().ok().and_then(|g| g.clone());
            let pipe = shared.live_pipe.read().ok().and_then(|g| g.clone());
            let body = build_open_bus_discovery_json(
                &shared.main_dir,
                &shared.out_dir,
                &cfg_snap,
                ep.as_deref(),
                pipe.as_deref(),
            );
            write_http_response(
                &mut stream,
                "200 OK",
                "application/json; charset=utf-8",
                body.as_bytes(),
                cors_origin,
            );
        }
        "/metrics" => {
            if !cfg_snap.openmetrics_enabled {
                write_http_err_json(
                    &mut stream,
                    "404 Not Found",
                    "E_FEATURE_DISABLED",
                    "openmetrics_disabled",
                    cors_origin,
                );
                return;
            }
            let q = parse_digest_window_query(target);
            match get_or_build_cached_digest(&shared, &q, target) {
                Ok(digest) => {
                    let mut body = render_openmetrics_1_0(&digest);
                    let extra = format!(
                        "# TYPE maint_openbus_http_requests_total counter\nmaint_openbus_http_requests_total {}\n# TYPE maint_openbus_http_rejected_total counter\nmaint_openbus_http_rejected_total {}\n# TYPE maint_openbus_active_sse_clients gauge\nmaint_openbus_active_sse_clients {}\n",
                        shared.http_requests_total.load(Ordering::Relaxed),
                        shared.http_rejected_total.load(Ordering::Relaxed),
                        shared.active_sse_clients.load(Ordering::Relaxed),
                    );
                    body.push_str(&extra);
                    write_http_response(
                        &mut stream,
                        "200 OK",
                        "application/openmetrics-text; version=1.0.0; charset=utf-8",
                        body.as_bytes(),
                        cors_origin,
                    );
                }
                Err(e) => write_http_err_json(
                    &mut stream,
                    "400 Bad Request",
                    "E_DIGEST_QUERY",
                    &e.to_string(),
                    cors_origin,
                ),
            }
        }
        "/v1/otlp/metrics" => {
            if !cfg_snap.otlp_http_json_enabled {
                write_http_err_json(
                    &mut stream,
                    "404 Not Found",
                    "E_FEATURE_DISABLED",
                    "otlp_disabled",
                    cors_origin,
                );
                return;
            }
            let q = parse_digest_window_query(target);
            match get_or_build_cached_digest(&shared, &q, target) {
                Ok(digest) => write_json_response(
                    &mut stream,
                    "200 OK",
                    &build_otlp_metrics_json(&digest),
                    cors_origin,
                ),
                Err(e) => write_http_err_json(
                    &mut stream,
                    "400 Bad Request",
                    "E_DIGEST_QUERY",
                    &e.to_string(),
                    cors_origin,
                ),
            }
        }
        "/v1/telemetry/openapi.json" => {
            let ep = shared.live_endpoint.read().ok().and_then(|g| g.clone());
            let fallback_ep = format!(
                "http://{}:{}",
                cfg_snap.push.resolved_bind_addr(),
                cfg_snap.push.sse_port
            );
            let spec = build_open_bus_openapi_3_1_json(ep.as_deref().unwrap_or(&fallback_ep));
            write_http_response(
                &mut stream,
                "200 OK",
                "application/openapi+json; charset=utf-8",
                spec.as_bytes(),
                cors_origin,
            );
        }
        "/v1/telemetry/schema" => {
            if !cfg_snap.schema_discovery_enabled {
                write_http_err_json(
                    &mut stream,
                    "404 Not Found",
                    "E_SCHEMA_DISCOVERY_DISABLED",
                    "schema_discovery_disabled",
                    cors_origin,
                );
                return;
            }
            write_http_response(
                &mut stream,
                "200 OK",
                "application/schema+json; charset=utf-8",
                wire_standards::TELEMETRY_JSON_SCHEMA_2020_12_STR.as_bytes(),
                cors_origin,
            );
        }
        "/v1/telemetry/asyncapi" => {
            if !cfg_snap.schema_discovery_enabled {
                write_http_err_json(
                    &mut stream,
                    "404 Not Found",
                    "E_SCHEMA_DISCOVERY_DISABLED",
                    "schema_discovery_disabled",
                    cors_origin,
                );
                return;
            }
            let live_ep = shared.live_endpoint.read().ok().and_then(|g| g.clone());
            let fallback_ep = format!(
                "{}:{}",
                cfg_snap.push.resolved_bind_addr(),
                cfg_snap.push.sse_port
            );
            let live_pipe = shared.live_pipe.read().ok().and_then(|g| g.clone());
            let pipe = live_pipe
                .as_deref()
                .unwrap_or_else(|| cfg_snap.push.resolved_pipe_name());
            let body =
                build_telemetry_asyncapi_3_0_with(live_ep.as_deref().unwrap_or(&fallback_ep), pipe)
                    .into_bytes();
            write_http_response(
                &mut stream,
                "200 OK",
                "application/yaml; charset=utf-8",
                &body,
                cors_origin,
            );
        }
        "/v1/telemetry/snapshot" | "/v1/telemetry/series" => {
            let q = parse_digest_window_query(target);
            let domain_filter = parse_query_param(target, "domain");
            match get_or_build_cached_digest(&shared, &q, target) {
                Ok(digest) => {
                    if path == "/v1/telemetry/series" {
                        let filtered =
                            filter_curves_by_domain(&digest.curves, domain_filter.as_deref());
                        write_json_response(
                            &mut stream,
                            "200 OK",
                            &json!({
                                "ok": true,
                                "schemaVersion": digest.schema_version,
                                "generatedAtUtc": digest.generated_at_utc,
                                "domainFilter": domain_filter,
                                "window": digest.window,
                                "kpis": digest.kpis,
                                "series": filtered,
                            }),
                            cors_origin,
                        );
                    } else {
                        write_json_response(&mut stream, "200 OK", digest.as_ref(), cors_origin);
                    }
                }
                Err(e) => write_http_err_json(
                    &mut stream,
                    "400 Bad Request",
                    "E_DIGEST_QUERY",
                    &e.to_string(),
                    cors_origin,
                ),
            }
        }
        "/v1/config/domains" => {
            let payload = maint_observe::facade::build_config_domains_payload(
                &shared.main_dir,
                &shared.out_dir,
            );
            write_json_response(&mut stream, "200 OK", &payload, cors_origin);
        }
        "/v1/runtime/daemons" => {
            let payload = maint_core::platform_ports()
                .daemon_control
                .build_daemon_status_payload(&shared.main_dir, &shared.out_dir);
            write_json_response(&mut stream, "200 OK", &payload, cors_origin);
        }
        "/v1/extensions/topology" => {
            let payload = maint_observe::facade::build_extensions_topology_payload(
                &shared.main_dir,
                &shared.out_dir,
            );
            write_json_response(&mut stream, "200 OK", &payload, cors_origin);
        }
        "/v1/network/compiled" => {
            let payload = maint_observe::facade::build_network_compiled_payload(
                &shared.main_dir,
                &shared.out_dir,
            );
            write_json_response(&mut stream, "200 OK", &payload, cors_origin);
        }
        "/v1/runtime/capabilities" => {
            let payload = maint_observe::facade::build_capabilities_payload(
                &maint_observe::facade::CapabilitiesInput {
                    main_dir: &shared.main_dir,
                    out_dir: &shared.out_dir,
                    home_source: "open_bus",
                    initialized: true,
                    include_open_bus: false,
                    include_mcp_snippet: false,
                },
            );
            write_json_response(&mut stream, "200 OK", &payload, cors_origin);
        }
        "/v1/reports/audit-latest" => {
            let audit_p = OutPaths::new(&shared.out_dir).audit_latest_json();
            match read_json_no_bom::<Value>(&audit_p) {
                Ok(v) => write_json_response(&mut stream, "200 OK", &v, cors_origin),
                Err(_) => write_http_err_json(
                    &mut stream,
                    "404 Not Found",
                    "E_NOT_FOUND",
                    "audit_latest_not_found",
                    cors_origin,
                ),
            }
        }
        "/v1/reports/memcache" => {
            let hours = parse_query_param(target, "hours")
                .and_then(|s| s.trim().parse::<i64>().ok())
                .unwrap_or(24)
                .clamp(1, 24 * 30);
            let include_live = parse_query_param(target, "includeLive")
                .is_some_and(|v| matches!(v.trim(), "1" | "true" | "TRUE"));
            #[cfg(feature = "memcache-report")]
            {
                let live_val = if include_live {
                    maint_observe::memcache::sample_live_memcache_value(
                        &shared.main_dir,
                        "open_bus_live",
                    )
                    .ok()
                } else {
                    None
                };
                #[derive(serde::Serialize)]
                struct MemCacheHttpEnvelope<'a, T: serde::Serialize> {
                    ok: bool,
                    hours: i64,
                    analytics: &'a T,
                }
                match maint_observe::memcache::build_maint_mem_cache_report(
                    &shared.out_dir,
                    &shared.main_dir,
                    hours,
                    live_val.as_ref(),
                ) {
                    Ok(built) => write_json_response(
                        &mut stream,
                        "200 OK",
                        &MemCacheHttpEnvelope {
                            ok: true,
                            hours,
                            analytics: &built.analytics,
                        },
                        cors_origin,
                    ),
                    Err(e) => write_http_err_json(
                        &mut stream,
                        "500 Internal Server Error",
                        e.error_code(),
                        &e.to_string(),
                        cors_origin,
                    ),
                }
            }
            #[cfg(not(feature = "memcache-report"))]
            {
                let _ = include_live;
                match maint_core::sync::read_json_no_bom::<Value>(
                    &maint_core::OutPaths::new(&shared.out_dir).memcache_trend_latest(),
                ) {
                    Ok(analytics) => write_json_response(
                        &mut stream,
                        "200 OK",
                        &json!({
                            "ok": true,
                            "hours": hours,
                            "analytics": analytics,
                        }),
                        cors_origin,
                    ),
                    Err(e) => write_http_err_json(
                        &mut stream,
                        "500 Internal Server Error",
                        e.error_code(),
                        &e.to_string(),
                        cors_origin,
                    ),
                }
            }
        }
        "/v1/reports/gc-trend" => {
            match maint_observe::gc::build_maint_gc_trend_report(
                &shared.out_dir,
                &shared.main_dir,
                false,
            ) {
                Ok(built) => write_json_response(
                    &mut stream,
                    "200 OK",
                    &json!({
                        "ok": true,
                        "analytics": built.analytics,
                    }),
                    cors_origin,
                ),
                Err(e) => write_http_err_json(
                    &mut stream,
                    "500 Internal Server Error",
                    e.error_code(),
                    &e.to_string(),
                    cors_origin,
                ),
            }
        }
        "/v1/reports/audit-history" => {
            let limit = parse_query_param(target, "limit")
                .and_then(|s| s.trim().parse::<usize>().ok())
                .unwrap_or(50)
                .clamp(1, 500);
            let hist_p = OutPaths::new(&shared.out_dir).history_metrics();
            let rows = if hist_p.is_file() {
                RollingStore::<maint_core::store::AuditHistoryRecord>::new(&hist_p, 0)
                    .read_tail(limit)
            } else {
                Vec::new()
            };
            write_json_response(
                &mut stream,
                "200 OK",
                &json!({
                    "ok": true,
                    "count": rows.len(),
                    "limit": limit,
                    "rows": rows,
                }),
                cors_origin,
            );
        }
        "/v1/reports/logs" => {
            let hours = parse_query_param(target, "hours")
                .and_then(|s| s.trim().parse::<i64>().ok())
                .unwrap_or(24)
                .clamp(1, 24 * 30);
            let compact = parse_query_bool(target, "compact").unwrap_or(true);
            let op_id = parse_query_param(target, "opId").unwrap_or_default();
            let trace_id = parse_query_param(target, "traceId").unwrap_or_default();
            let opts = maint_observe::logs::LogFilterOpts {
                hours,
                levels: parse_query_param(target, "level").into_iter().collect(),
                components: parse_query_param(target, "component").into_iter().collect(),
                domains: parse_query_param(target, "domain").into_iter().collect(),
                op_id: op_id.clone(),
                trace_id,
                include_external: parse_query_bool(target, "includeExternal").unwrap_or(false),
                source_scope: parse_query_param(target, "scope"),
            };
            match maint_observe::logs::get_maint_log_analytics(
                Some(&shared.out_dir),
                &shared.main_dir,
                &opts,
            ) {
                Ok(an) => {
                    let cfg_gens = maint_core::global_config_plane_pool()
                        .snapshot_for(&shared.main_dir)
                        .ok()
                        .map(|s| s.generations);
                    let payload = if compact {
                        let mut v =
                            maint_observe::logs::format_logs_agent_summary_value(&an, &op_id);
                        if let Some(m) = v.as_object_mut() {
                            m.insert("ok".to_owned(), json!(true));
                            m.insert("configGenerations".to_owned(), json!(cfg_gens));
                        }
                        v
                    } else {
                        json!({
                            "ok": true,
                            "configGenerations": cfg_gens,
                            "analytics": an,
                        })
                    };
                    write_json_response(&mut stream, "200 OK", &payload, cors_origin);
                }
                Err(e) => write_http_err_json(
                    &mut stream,
                    "500 Internal Server Error",
                    e.error_code(),
                    &e.to_string(),
                    cors_origin,
                ),
            }
        }
        "/v1/logs/health" => {
            let health = maint_observe::logs::build_log_health_snapshot(
                Some(&shared.out_dir),
                &shared.main_dir,
            );
            write_json_response(
                &mut stream,
                "200 OK",
                &json!({
                    "ok": true,
                    "schemaVersion": "1.0",
                    "logHealth": health,
                }),
                cors_origin,
            );
        }
        "/v1/otlp/logs" => {
            let hours = parse_query_param(target, "hours")
                .and_then(|s| s.trim().parse::<i64>().ok())
                .unwrap_or(24)
                .clamp(1, 24 * 30);
            let limit = parse_query_param(target, "limit")
                .and_then(|s| s.trim().parse::<usize>().ok())
                .unwrap_or(200)
                .clamp(1, 500);
            let payload = wire_standards::build_otlp_logs_json(
                &shared.out_dir,
                &shared.main_dir,
                hours,
                limit,
            );
            write_json_response(&mut stream, "200 OK", &payload, cors_origin);
        }
        "/v1/otlp/traces" => {
            let hours = parse_query_param(target, "hours")
                .and_then(|s| s.trim().parse::<i64>().ok())
                .unwrap_or(24)
                .clamp(1, 24 * 30);
            let limit = parse_query_param(target, "limit")
                .and_then(|s| s.trim().parse::<usize>().ok())
                .unwrap_or(100)
                .clamp(1, 256);
            let payload = wire_standards::build_otlp_traces_json(
                &shared.out_dir,
                &shared.main_dir,
                hours,
                limit,
            );
            write_json_response(&mut stream, "200 OK", &payload, cors_origin);
        }
        "/v1/streams/logs" => {
            let hours = parse_query_param(target, "hours")
                .and_then(|s| s.trim().parse::<i64>().ok())
                .unwrap_or(24)
                .clamp(1, 24 * 30);
            let limit = parse_query_param(target, "limit")
                .and_then(|s| s.trim().parse::<usize>().ok())
                .unwrap_or(100)
                .clamp(1, 500);
            let cursor_idx = parse_query_param(target, "cursor")
                .and_then(|s| s.trim().parse::<usize>().ok())
                .unwrap_or(0);
            let wants_json = accept_header.as_deref().is_some_and(|a| {
                let l = a.to_ascii_lowercase();
                l.contains("application/json") && !l.contains("ndjson")
            }) && parse_query_param(target, "format").as_deref() != Some("ndjson");
            let opts = maint_observe::logs::LogFilterOpts {
                hours,
                levels: parse_query_param(target, "level").into_iter().collect(),
                components: parse_query_param(target, "component").into_iter().collect(),
                domains: parse_query_param(target, "domain").into_iter().collect(),
                include_external: parse_query_bool(target, "includeExternal").unwrap_or(false),
                source_scope: parse_query_param(target, "scope"),
                ..Default::default()
            };
            match maint_observe::logs::get_maint_log_analytics(
                Some(&shared.out_dir),
                &shared.main_dir,
                &opts,
            ) {
                Ok(an) => {
                    let total = an.recent_warn_errors.len();
                    let start = cursor_idx.min(total);
                    let end = start.saturating_add(limit).min(total);
                    let slice = &an.recent_warn_errors[start..end];
                    let next_cursor = (end < total).then(|| end.to_string());
                    if wants_json {
                        write_json_response(
                            &mut stream,
                            "200 OK",
                            &json!({
                                "ok": true,
                                "verdict": an.triage_verdict,
                                "count": slice.len(),
                                "total": total,
                                "limit": limit,
                                "hasMore": next_cursor.is_some(),
                                "nextCursor": next_cursor,
                                "items": slice,
                            }),
                            cors_origin,
                        );
                    } else if write_chunked_ndjson_head(&mut stream, cors_origin) {
                        let op_id = new_op_id("buslog");
                        let mut seq = 0u64;
                        let _ = write_ndjson_frame_chunk(
                            &mut stream,
                            &op_id,
                            &mut seq,
                            StreamFrameKind::Meta,
                            &json!({
                                "route": "/v1/streams/logs",
                                "verdict": an.triage_verdict,
                                "total": total,
                                "cursor": start,
                                "limit": limit,
                            }),
                        );
                        for item in slice {
                            if !write_ndjson_frame_chunk(
                                &mut stream,
                                &op_id,
                                &mut seq,
                                StreamFrameKind::Item,
                                item,
                            ) {
                                return;
                            }
                        }
                        let _ = write_ndjson_frame_chunk(
                            &mut stream,
                            &op_id,
                            &mut seq,
                            StreamFrameKind::Summary,
                            &json!({
                                "ok": true,
                                "emitted": slice.len(),
                                "hasMore": next_cursor.is_some(),
                                "nextCursor": next_cursor,
                            }),
                        );
                        let _ = stream.write_all(b"0\r\n\r\n");
                        let _ = stream.flush();
                    }
                }
                Err(e) => write_http_err_json(
                    &mut stream,
                    "500 Internal Server Error",
                    "E_LOGS_STREAM",
                    &e.to_string(),
                    cors_origin,
                ),
            }
        }
        "/v1/streams/audit-history" => {
            let limit = parse_query_param(target, "limit")
                .and_then(|s| s.trim().parse::<usize>().ok())
                .unwrap_or(100)
                .clamp(1, 500);
            let after_seq = parse_query_param(target, "afterSeq")
                .and_then(|s| s.trim().parse::<usize>().ok())
                .unwrap_or(0);
            let wants_json = accept_header.as_deref().is_some_and(|a| {
                let l = a.to_ascii_lowercase();
                l.contains("application/json") && !l.contains("ndjson")
            }) && parse_query_param(target, "format").as_deref() != Some("ndjson");
            let hist_p = OutPaths::new(&shared.out_dir).history_metrics();
            let all_rows = if hist_p.is_file() {
                RollingStore::<maint_core::store::AuditHistoryRecord>::new(&hist_p, 0)
                    .read_tail(500)
            } else {
                Vec::new()
            };
            let total = all_rows.len();
            let start = after_seq.min(total);
            let end = start.saturating_add(limit).min(total);
            let slice = &all_rows[start..end];
            let next_cursor = (end < total).then(|| end.to_string());
            if wants_json {
                write_json_response(
                    &mut stream,
                    "200 OK",
                    &json!({
                        "ok": true,
                        "count": slice.len(),
                        "total": total,
                        "limit": limit,
                        "hasMore": next_cursor.is_some(),
                        "nextCursor": next_cursor,
                        "items": slice,
                    }),
                    cors_origin,
                );
            } else if write_chunked_ndjson_head(&mut stream, cors_origin) {
                let op_id = new_op_id("bushist");
                let mut seq = 0u64;
                let _ = write_ndjson_frame_chunk(
                    &mut stream,
                    &op_id,
                    &mut seq,
                    StreamFrameKind::Meta,
                    &json!({ "route": "/v1/streams/audit-history", "total": total, "afterSeq": start }),
                );
                for item in slice {
                    if !write_ndjson_frame_chunk(
                        &mut stream,
                        &op_id,
                        &mut seq,
                        StreamFrameKind::Item,
                        item,
                    ) {
                        return;
                    }
                }
                let _ = write_ndjson_frame_chunk(
                    &mut stream,
                    &op_id,
                    &mut seq,
                    StreamFrameKind::Summary,
                    &json!({
                        "ok": true,
                        "emitted": slice.len(),
                        "hasMore": next_cursor.is_some(),
                        "nextCursor": next_cursor,
                    }),
                );
                let _ = stream.write_all(b"0\r\n\r\n");
                let _ = stream.flush();
            }
        }
        "/v1/telemetry/stream" => {
            let type_filters = parse_sse_type_filters(target);
            let include_snapshot = parse_query_bool(target, "includeSnapshot").unwrap_or(true);
            serve_sse_stream(
                stream,
                shared,
                stop,
                last_event_id,
                cors_origin,
                &type_filters,
                include_snapshot,
            );
        }
        _ => write_http_err_json(
            &mut stream,
            "404 Not Found",
            "E_NOT_FOUND",
            "not_found",
            cors_origin,
        ),
    }
}
fn write_json_response<T: serde::Serialize>(
    stream: &mut TcpStream,
    status: &str,
    payload: &T,
    cors_origin: Option<&str>,
) {
    let body = serde_json::to_string(payload).unwrap_or_default();
    write_http_response(
        stream,
        status,
        "application/json; charset=utf-8",
        body.as_bytes(),
        cors_origin,
    );
}

pub(super) fn write_http_response(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    body: &[u8],
    cors_origin: Option<&str>,
) {
    write_http_response_with_extra(stream, status, content_type, body, cors_origin, &[]);
}

fn write_http_response_with_extra(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    body: &[u8],
    cors_origin: Option<&str>,
    extra_headers: &[(&str, &str)],
) {
    let tc = current_trace_context();
    let mut hdr = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    if let Some(ref tid) = tc.trace_id {
        hdr.push_str(&format!("X-Trace-Id: {tid}\r\n"));
    }
    if let Some(ref oid) = tc.parent_op_id {
        hdr.push_str(&format!("X-Op-Id: {oid}\r\n"));
    }
    for &(k, v) in extra_headers {
        hdr.push_str(&format!("{k}: {v}\r\n"));
    }
    if let Some(org) = cors_origin {
        hdr.push_str(&format!(
            "Access-Control-Allow-Origin: {org}\r\nAccess-Control-Allow-Methods: GET, POST, DELETE, OPTIONS\r\nAccess-Control-Allow-Headers: Authorization, Content-Type, Accept, Mcp-Session-Id, Mcp-Protocol-Version, Last-Event-ID, Idempotency-Key, X-Maint-Audience, X-Trace-Id, Traceparent\r\nVary: Origin\r\n"
        ));
    }
    hdr.push_str("\r\n");
    let _ = stream.write_all(hdr.as_bytes());
    if !body.is_empty() {
        let _ = stream.write_all(body);
    }
    let _ = stream.flush();
}
