//! Full tool-contract and discovery-diff tests.

use maint_desk::backend::{
    CatalogDiff, Discovery, DiscoveryDiff, ToolContract, VersionChange, contract_fingerprint,
};
use serde_json::{Value, json};

fn discovery(value: &Value) -> Option<Discovery> {
    let parsed = Discovery::from_result(value);
    assert!(parsed.is_ok(), "discovery parse failed: {parsed:?}");
    parsed.ok()
}

fn base_discovery() -> Value {
    json!({
        "protocolVersions": ["2026-07-28"],
        "defaultProtocolVersion": "2026-07-28",
        "serverInfo": {
            "name": "Maint",
            "version": "5.0.0",
            "_meta": { "binaryStale": false, "runningVersion": "5.0.0" }
        },
        "capabilities": { "tools": { "listChanged": true } },
        "extensions": ["io.modelcontextprotocol/tasks"],
        "stateless": true,
        "_meta": { "ttlMs": 60000, "cacheScope": "public" }
    })
}

fn contract(name: &str, description: &str, schema_version: u64) -> Option<ToolContract> {
    ToolContract::from_definition(&json!({
        "name": name,
        "description": description,
        "inputSchema": {
            "type": "object",
            "properties": { "schemaVersion": { "const": schema_version } }
        },
        "annotations": { "readOnlyHint": true }
    }))
    .ok()
}

#[test]
fn catalog_diff_classifies_added_removed_description_and_schema_changes() {
    let previous: Vec<ToolContract> = [
        contract("maint_observe", "old description", 1),
        contract("maint_telemetry", "same description", 1),
        contract("maint_removed", "removed", 1),
    ]
    .into_iter()
    .flatten()
    .collect();
    let current: Vec<ToolContract> = [
        contract("maint_observe", "new description", 1),
        contract("maint_telemetry", "same description", 5),
        contract("maint_added", "new tool", 1),
    ]
    .into_iter()
    .flatten()
    .collect();

    let diff = CatalogDiff::between(&previous, &current);
    assert_eq!(diff.added, vec!["maint_added".to_owned()]);
    assert_eq!(diff.removed, vec!["maint_removed".to_owned()]);
    assert_eq!(diff.changed.len(), 2);
    assert_eq!(diff.changed[0].name, "maint_observe");
    assert!(diff.changed[0].description_changed);
    assert!(!diff.changed[0].schema_changed);
    assert_eq!(diff.changed[1].name, "maint_telemetry");
    assert!(!diff.changed[1].description_changed);
    assert!(diff.changed[1].schema_changed);
    assert!(!diff.is_empty());
    assert!(CatalogDiff::between(&previous, &previous).is_empty());
}

#[test]
fn discovery_diff_detects_version_capability_and_extension_changes() {
    let Some(previous) = discovery(&base_discovery()) else {
        return;
    };
    let mut current_value = base_discovery();
    if let Some(root) = current_value.as_object_mut() {
        if let Some(server_info) = root.get_mut("serverInfo").and_then(Value::as_object_mut) {
            server_info.insert("version".to_owned(), json!("5.1.0"));
        }
        root.insert(
            "capabilities".to_owned(),
            json!({ "tools": { "listChanged": true }, "resources": { "subscribe": true } }),
        );
        root.insert(
            "extensions".to_owned(),
            json!([
                "io.modelcontextprotocol/tasks",
                "io.modelcontextprotocol/new-extension"
            ]),
        );
        root.insert(
            "protocolVersions".to_owned(),
            json!(["2026-07-28", "2027-01-01"]),
        );
    }
    let Some(current) = discovery(&current_value) else {
        return;
    };

    let diff = DiscoveryDiff::between(&previous, &current);
    assert!(!diff.is_empty());
    assert_eq!(
        diff.server_version_changed,
        Some(VersionChange {
            from: "5.0.0".to_owned(),
            to: "5.1.0".to_owned()
        })
    );
    assert!(diff.capabilities_changed);
    assert!(diff.protocol_versions_changed);
    assert_eq!(
        diff.extensions_added,
        vec!["io.modelcontextprotocol/new-extension".to_owned()]
    );
    assert!(diff.extensions_removed.is_empty());
    assert!(diff.default_protocol_changed.is_none());
    assert!(!diff.server_name_changed);
    assert!(DiscoveryDiff::between(&previous, &previous).is_empty());
}

#[test]
fn contract_fingerprint_is_canonical_and_tracks_schema_but_not_volatile_metadata() {
    let Some(base) = discovery(&base_discovery()) else {
        return;
    };
    let tools: Vec<ToolContract> = [
        contract("maint_observe", "observe", 1),
        contract("maint_telemetry", "telemetry", 1),
    ]
    .into_iter()
    .flatten()
    .collect();
    let fingerprint = contract_fingerprint(&base, &tools);
    assert_eq!(fingerprint.len(), 64);
    assert!(fingerprint.chars().all(|c| c.is_ascii_hexdigit()));

    let mut volatile = base.clone();
    volatile.server.version = "5.1.0".to_owned();
    volatile.server_meta.binary_stale = Some(true);
    volatile.server_meta.running_version = Some("5.1.0".to_owned());
    if let Some(hints) = Some(&mut volatile.cache_hints) {
        hints.ttl_ms = Some(120_000);
    }
    assert_eq!(contract_fingerprint(&volatile, &tools), fingerprint);

    let mut changed_schema = tools.clone();
    if let Some(first) = changed_schema.first_mut()
        && let Some(schema) = first.definition.get_mut("inputSchema")
        && let Some(properties) = schema.get_mut("properties")
        && let Some(schema_version) = properties.get_mut("schemaVersion")
        && let Some(object) = schema_version.as_object_mut()
    {
        object.insert("const".to_owned(), json!(9));
    }
    assert_ne!(contract_fingerprint(&base, &changed_schema), fingerprint);

    let mut changed_capabilities = base.clone();
    changed_capabilities.capabilities = json!({ "tools": { "listChanged": false } });
    assert_ne!(
        contract_fingerprint(&changed_capabilities, &tools),
        fingerprint
    );

    // Re-ordered JSON object keys must canonicalize to the same digest.
    let left = serde_json::from_str::<Value>(
        r#"{"name":"maint_observe","description":"observe","inputSchema":{"type":"object","properties":{"schemaVersion":{"const":1}}}}"#,
    );
    let right = serde_json::from_str::<Value>(
        r#"{"inputSchema":{"properties":{"schemaVersion":{"const":1}},"type":"object"},"description":"observe","name":"maint_observe"}"#,
    );
    assert!(left.is_ok() && right.is_ok());
    if let (Ok(left), Ok(right)) = (left, right) {
        let left_contract = ToolContract::from_definition(&left);
        let right_contract = ToolContract::from_definition(&right);
        assert!(left_contract.is_ok() && right_contract.is_ok());
        if let (Ok(left_contract), Ok(right_contract)) = (left_contract, right_contract) {
            assert_eq!(
                contract_fingerprint(&base, &[left_contract]),
                contract_fingerprint(&base, &[right_contract])
            );
        }
    }
}
