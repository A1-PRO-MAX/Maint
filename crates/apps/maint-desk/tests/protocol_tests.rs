//! Pure protocol-framing and parsing tests for Maint Desk (no worker process needed).

use maint_desk::backend::{
    Discovery, MCP_CLIENT_NAME, MCP_PROTOCOL_VERSION, parse_tool_list_page, request_frame,
    request_meta,
};
use serde_json::{Map, Value, json};

fn base_discover_result() -> Value {
    json!({
        "protocolVersions": ["2026-07-28"],
        "defaultProtocolVersion": "2026-07-28",
        "serverInfo": { "name": "Maint", "version": "5.0.0" },
        "capabilities": { "tools": { "listChanged": true } },
        "extensions": ["io.modelcontextprotocol/tasks"],
        "stateless": true
    })
}

#[test]
fn request_meta_is_self_describing_and_matches_the_v5_baseline() {
    let meta = request_meta();

    assert_eq!(
        meta.get("protocolVersion").and_then(Value::as_str),
        Some("2026-07-28")
    );
    assert_eq!(MCP_PROTOCOL_VERSION, "2026-07-28");
    assert!(maint_protocol::SUPPORTED_MCP_VERSIONS.contains(&MCP_PROTOCOL_VERSION));

    let client = meta.get("clientInfo").unwrap_or(&Value::Null);
    assert_eq!(
        client.get("name").and_then(Value::as_str),
        Some(MCP_CLIENT_NAME)
    );
    assert_eq!(
        client.get("version").and_then(Value::as_str),
        Some(env!("CARGO_PKG_VERSION"))
    );
    assert_eq!(meta.get("capabilities"), Some(&json!({})));
    assert_eq!(meta.get("extensions"), Some(&json!([])));
    assert_eq!(meta.get("logLevel").and_then(Value::as_str), Some("info"));
    assert!(!meta.contains_key("sessionId"));
    assert!(!meta.contains_key("requestState"));
}

#[test]
fn discover_and_tools_list_frames_each_carry_their_own_meta() {
    let discover = request_frame(1, "server/discover", Map::new());
    assert_eq!(discover.get("jsonrpc").and_then(Value::as_str), Some("2.0"));
    assert_eq!(discover.get("id").and_then(Value::as_u64), Some(1));
    assert_eq!(
        discover.get("method").and_then(Value::as_str),
        Some("server/discover")
    );
    assert_eq!(
        discover.pointer("/params/_meta/protocolVersion"),
        Some(&json!("2026-07-28"))
    );
    assert_eq!(
        discover.pointer("/params/_meta/clientInfo/name"),
        Some(&json!(MCP_CLIENT_NAME))
    );
    assert_eq!(
        discover.pointer("/params/_meta/capabilities"),
        Some(&json!({}))
    );
    assert_eq!(
        discover.pointer("/params/_meta/extensions"),
        Some(&json!([]))
    );
    assert_eq!(
        discover.pointer("/params/_meta/logLevel"),
        Some(&json!("info"))
    );

    let mut list_params = Map::new();
    list_params.insert("cursor".to_owned(), json!("page-2"));
    let tools = request_frame(2, "tools/list", list_params);
    assert_eq!(tools.get("id").and_then(Value::as_u64), Some(2));
    assert_eq!(
        tools.get("method").and_then(Value::as_str),
        Some("tools/list")
    );
    assert_eq!(
        tools.pointer("/params/cursor").and_then(Value::as_str),
        Some("page-2")
    );
    assert_eq!(
        tools.pointer("/params/_meta/protocolVersion"),
        Some(&json!("2026-07-28"))
    );
    assert!(tools.pointer("/params/_meta/clientInfo").is_some());
    assert!(tools.pointer("/params/_meta/capabilities").is_some());
    assert!(tools.pointer("/params/_meta/extensions").is_some());
    assert!(tools.pointer("/params/_meta/logLevel").is_some());

    // A caller-supplied _meta can never replace the stateless metadata we stamp.
    let mut spoofed = Map::new();
    spoofed.insert(
        "_meta".to_owned(),
        json!({ "protocolVersion": "2025-11-25", "sessionId": "legacy" }),
    );
    let frame = request_frame(3, "tools/list", spoofed);
    assert_eq!(
        frame.pointer("/params/_meta/protocolVersion"),
        Some(&json!("2026-07-28"))
    );
    assert!(frame.pointer("/params/_meta/sessionId").is_none());

    for frame in [&discover, &tools] {
        let method = frame
            .get("method")
            .and_then(Value::as_str)
            .unwrap_or_default();
        assert!(method != "initialize", "stateful initialize frame emitted");
        assert!(
            method != "notifications/initialized",
            "stateful initialized notification emitted"
        );
        assert!(frame.pointer("/params/sessionId").is_none());
        assert!(frame.pointer("/params/_meta/sessionId").is_none());
    }
}

#[test]
fn discovery_validation_accepts_the_v5_stateless_result() {
    let parsed = Discovery::parse(&base_discover_result());
    assert!(parsed.is_ok(), "expected valid result: {parsed:?}");
    let Ok(discovery) = parsed else {
        return;
    };

    assert_eq!(discovery.server.name, "Maint");
    assert_eq!(discovery.server.version, "5.0.0");
    assert_eq!(discovery.default_protocol_version, "2026-07-28");
    assert_eq!(discovery.protocol_versions, vec!["2026-07-28".to_owned()]);
    assert!(discovery.stateless);
    assert!(discovery.capabilities.get("tools").is_some());
    assert_eq!(
        discovery.extensions,
        vec!["io.modelcontextprotocol/tasks".to_owned()]
    );
}

#[test]
fn discovery_validation_rejects_legacy_handshake_and_version_mismatches() {
    let mut not_stateless = base_discover_result();
    if let Some(root) = not_stateless.as_object_mut() {
        root.insert("stateless".to_owned(), json!(false));
    }
    assert!(Discovery::parse(&not_stateless).is_err());

    let mut legacy_protocol = base_discover_result();
    if let Some(root) = legacy_protocol.as_object_mut() {
        root.insert("defaultProtocolVersion".to_owned(), json!("2025-11-25"));
    }
    assert!(Discovery::parse(&legacy_protocol).is_err());

    let mut wrong_maint = base_discover_result();
    if let Some(root) = wrong_maint.as_object_mut() {
        root.insert(
            "serverInfo".to_owned(),
            json!({ "name": "Maint", "version": "4.0.0" }),
        );
    }
    assert!(Discovery::parse(&wrong_maint).is_err());

    let mut missing_capabilities = base_discover_result();
    if let Some(root) = missing_capabilities.as_object_mut() {
        root.remove("capabilities");
    }
    assert!(Discovery::parse(&missing_capabilities).is_err());

    let mut unlisted_default = base_discover_result();
    if let Some(root) = unlisted_default.as_object_mut() {
        root.insert("protocolVersions".to_owned(), json!([]));
    }
    assert!(Discovery::parse(&unlisted_default).is_err());
}

#[test]
fn tool_list_pages_parse_names_descriptions_and_cursor() {
    let page = json!({
        "tools": [
            { "name": "maint_observe", "description": "Observe the host" },
            { "name": "maint_telemetry" }
        ],
        "nextCursor": "next-page",
        "_meta": { "ttlMs": 60000, "cacheScope": "private" }
    });
    let parsed = parse_tool_list_page(&page);
    assert!(parsed.is_ok(), "expected valid tool page: {parsed:?}");
    let Ok((tools, cursor)) = parsed else {
        return;
    };
    assert_eq!(tools.len(), 2);
    assert_eq!(tools[0].name, "maint_observe");
    assert_eq!(tools[0].description, "Observe the host");
    assert_eq!(tools[1].name, "maint_telemetry");
    assert_eq!(tools[1].description, "");
    assert_eq!(cursor.as_deref(), Some("next-page"));

    assert!(parse_tool_list_page(&json!({ "tools": "not-an-array" })).is_err());
    assert!(parse_tool_list_page(&json!({ "tools": [{ "name": "" }] })).is_err());
    assert!(parse_tool_list_page(&json!({ "tools": [], "nextCursor": 7 })).is_err());
}
