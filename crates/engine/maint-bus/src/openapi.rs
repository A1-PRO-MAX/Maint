//! OpenAPI 3.1.0 specification builder and `OnceLock<Arc<str>>` cache for Open Telemetry Bus routes.

use crate::PushRuntimeState;
use maint_protocol::strings::{MCP_HEADER_METHOD, MCP_HEADER_NAME, MCP_HEADER_PROTOCOL_VERSION};
use maint_protocol::{OPEN_BUS_ROUTES, SUPPORTED_MCP_VERSIONS};
use serde_json::{Value, json};
use std::sync::Arc;

fn openapi_schema_for_content_type(content_type: &str) -> Value {
    let ct = content_type.trim().to_ascii_lowercase();
    if ct.starts_with("application/openmetrics-text")
        || ct.starts_with("application/yaml")
        || ct.starts_with("text/event-stream")
        || ct.starts_with("application/x-ndjson")
        || ct.starts_with("text/plain")
    {
        json!({ "type": "string" })
    } else {
        json!({ "type": "object" })
    }
}

/// Build the OpenAPI 3.1.0 specification JSON string for the given server base URL.
#[must_use]
pub fn build_open_bus_openapi_3_1_json(base_ep: &str) -> String {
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
                                { "name": MCP_HEADER_PROTOCOL_VERSION, "in": "header", "required": true, "schema": { "type": "string", "enum": SUPPORTED_MCP_VERSIONS } },
                                { "name": MCP_HEADER_METHOD, "in": "header", "required": true, "schema": { "type": "string" } },
                                { "name": MCP_HEADER_NAME, "in": "header", "required": false, "schema": { "type": "string" } },
                                { "name": "Idempotency-Key", "in": "header", "required": false, "schema": { "type": "string" } },
                                { "name": "X-Maint-Audience", "in": "header", "required": false, "schema": { "type": "string" } }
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
                                "400": { "description": "Invalid JSON-RPC, header mismatch (-32020), or unsupported protocol version (-32022)", "content": { "application/json": { "schema": { "$ref": "#/components/schemas/MaintErrorEnvelope" } } } },
                                "401": { "description": "Unauthorized", "content": { "application/json": { "schema": { "$ref": "#/components/schemas/MaintErrorEnvelope" } } } },
                                "403": { "description": "Forbidden Host, Origin, or Audience" }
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
                                { "name": MCP_HEADER_PROTOCOL_VERSION, "in": "header", "required": false, "schema": { "type": "string", "enum": SUPPORTED_MCP_VERSIONS } },
                                { "name": "Last-Event-ID", "in": "header", "required": false, "schema": { "type": "integer" } },
                                { "name": "X-Maint-Audience", "in": "header", "required": false, "schema": { "type": "string" } }
                            ],
                            "responses": {
                                "200": {
                                    "description": "MCP JSON-RPC 2.0 Server-Sent Events stream (event: message)",
                                    "content": {
                                        "text/event-stream": { "schema": { "type": "string" } }
                                    }
                                },
                                "406": { "description": "Accept: text/event-stream required" }
                            }
                        }),
                    );
                }
            }
            continue;
        }
        if spec.path.starts_with("/v1/reports/")
            && !matches!(
                spec.path,
                "/v1/reports/audit-latest"
                    | "/v1/reports/audit-history"
                    | "/v1/reports/memory-file-cache"
                    | "/v1/reports/storage-reclaim"
                    | "/v1/reports/logs"
                    | "/v1/reports/digest"
            )
        {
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
        let body_schema = openapi_schema_for_content_type(spec.content_type);
        let mut op = json!({
            "operationId": spec.key,
            "summary": spec.summary,
            "responses": {
                "200": {
                    "description": "OK",
                    "content": {
                        spec.content_type: { "schema": body_schema }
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
    for (canon_path, op_id, summary, q_params) in [
        (
            "/v1/reports/memory-file-cache",
            "reportsMemoryFileCache",
            "Memory file-cache and standby footprint analytics",
            &["hours"][..],
        ),
        (
            "/v1/reports/storage-reclaim",
            "reportsStorageReclaim",
            "Storage reclaim history and category analytics",
            &[][..],
        ),
        (
            "/v1/reports/digest",
            "reportsDigest",
            "Headless telemetry digest summary",
            &["window", "hours"][..],
        ),
    ] {
        paths.entry(canon_path.to_owned()).or_insert_with(|| {
            let params: Vec<Value> = q_params
                .iter()
                .map(|name| {
                    json!({
                        "name": name,
                        "in": "query",
                        "required": false,
                        "schema": { "type": "string" }
                    })
                })
                .collect();
            let mut op = json!({
                "operationId": op_id,
                "summary": summary,
                "responses": {
                    "200": {
                        "description": "OK",
                        "content": { "application/json": { "schema": { "type": "object" } } }
                    },
                    "401": { "description": "Unauthorized", "content": { "application/json": { "schema": { "$ref": "#/components/schemas/MaintErrorEnvelope" } } } }
                }
            });
            if !params.is_empty()
                && let Some(m) = op.as_object_mut()
            {
                m.insert("parameters".to_owned(), Value::Array(params));
            }
            json!({ "get": op })
        });
    }
    let doc = json!({
        "openapi": "3.1.0",
        "info": {
            "title": "Maint Open Telemetry Bus",
            "version": env!("CARGO_PKG_VERSION"),
            "description": "Headless loopback HTTP/1.1 + SSE + stateless Streamable MCP (2026-07-28) observability and AI Agent interaction API."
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

/// Return the cached OpenAPI 3.1.0 JSON document (`OnceLock<Arc<str>>`) for this runtime instance.
pub(crate) fn cached_openapi_3_1_json(shared: &PushRuntimeState, base_ep: &str) -> Arc<str> {
    Arc::clone(
        shared
            .openapi_cache
            .get_or_init(|| Arc::from(build_open_bus_openapi_3_1_json(base_ep))),
    )
}
