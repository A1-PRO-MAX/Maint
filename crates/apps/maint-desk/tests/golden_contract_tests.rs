//! Golden MCP v5.0 contract snapshots captured from a real Maint v5.0.0 worker.

use maint_desk::backend::{
    CompatibilityReport, Discovery, contract_fingerprint, parse_tool_contract_page,
};
use serde_json::Value;

const DISCOVER_JSON: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../../contracts/mcp/v5.0/server_discover.json"
));
const TOOLS_JSON: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../../contracts/mcp/v5.0/tools_list.json"
));
const MANIFEST_JSON: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../../contracts/mcp/v5.0/manifest.json"
));

fn parse_json(text: &str) -> Option<Value> {
    let parsed: Result<Value, _> = serde_json::from_str(text);
    assert!(parsed.is_ok(), "golden snapshot is not valid JSON");
    parsed.ok()
}

#[test]
fn golden_v50_discovery_and_tool_catalog_match_the_pinned_fingerprint() {
    let Some(discover_value) = parse_json(DISCOVER_JSON) else {
        return;
    };
    let Some(tools_value) = parse_json(TOOLS_JSON) else {
        return;
    };
    let Some(manifest) = parse_json(MANIFEST_JSON) else {
        return;
    };

    let discovery = Discovery::parse(&discover_value);
    assert!(
        discovery.is_ok(),
        "golden discovery rejected: {discovery:?}"
    );
    let Ok(discovery) = discovery else {
        return;
    };
    assert_eq!(discovery.server.name, "Maint");
    assert_eq!(discovery.server.version, "5.0.0");
    assert_eq!(discovery.default_protocol_version, "2026-07-28");
    assert_eq!(discovery.protocol_versions, vec!["2026-07-28".to_owned()]);
    assert!(discovery.stateless);
    assert_eq!(discovery.cache_hints.scope.as_deref(), Some("public"));
    assert_eq!(discovery.server_meta.binary_stale, Some(false));
    assert_eq!(
        discovery.server_meta.running_version.as_deref(),
        Some("5.0.0")
    );
    let report = CompatibilityReport::assess(&discovery);
    assert!(
        report.is_compatible(),
        "golden discovery is incompatible: {report}"
    );
    assert_eq!(
        report.selected_protocol_version.as_deref(),
        Some("2026-07-28")
    );

    let parsed_tools = parse_tool_contract_page(&tools_value);
    assert!(
        parsed_tools.is_ok(),
        "golden tools page rejected: {parsed_tools:?}"
    );
    let Ok((contracts, next_cursor)) = parsed_tools else {
        return;
    };
    assert!(next_cursor.is_none());
    let names: Vec<&str> = contracts.iter().map(|tool| tool.name.as_str()).collect();
    assert_eq!(
        names,
        vec![
            "maint_observe",
            "maint_telemetry",
            "maint_remediate",
            "maint_storage_policy",
            "maint_control_plane",
            "maint_extensions",
        ]
    );
    for contract in &contracts {
        assert!(
            contract
                .definition
                .get("inputSchema")
                .is_some_and(Value::is_object),
            "{} is missing inputSchema",
            contract.name
        );
        assert!(
            contract
                .definition
                .get("outputSchema")
                .is_some_and(Value::is_object),
            "{} is missing outputSchema",
            contract.name
        );
    }
    assert_eq!(
        manifest.pointer("/maintVersion").and_then(Value::as_str),
        Some("5.0.0")
    );
    assert_eq!(
        manifest
            .pointer("/mcpProtocolVersion")
            .and_then(Value::as_str),
        Some("2026-07-28")
    );
    let manifest_names: Vec<&str> = manifest
        .get("toolNames")
        .and_then(Value::as_array)
        .map(|names| names.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    assert_eq!(manifest_names, names);
    assert_eq!(
        manifest
            .pointer("/contractFingerprint")
            .and_then(Value::as_str),
        Some(contract_fingerprint(&discovery, &contracts).as_str())
    );
}
