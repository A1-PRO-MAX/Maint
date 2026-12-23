//! Tests for the dedicated last-operation discovery and tool-contract cache file.

use maint_desk::backend::{
    Discovery, LAST_OPERATION_FILE_NAME, LAST_OPERATION_SCHEMA_VERSION, LastOperationCache,
    MAX_LAST_OPERATION_BYTES, OPERATION_DISCOVERY, ToolContract, default_last_operation_path,
    load_last_operation, save_last_operation, save_last_operation_if_changed,
};
use serde_json::{Value, json};
use std::fs;

fn sample_discovery() -> Option<Discovery> {
    let result = json!({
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
    });
    let parsed = Discovery::parse(&result);
    assert!(parsed.is_ok(), "sample discovery is invalid: {parsed:?}");
    parsed.ok()
}

fn sample_tools() -> Vec<ToolContract> {
    [
        ("maint_observe", "Read-only host audits"),
        ("maint_telemetry", "Read-only telemetry"),
    ]
    .into_iter()
    .filter_map(|(name, description)| {
        ToolContract::from_definition(&json!({
            "name": name,
            "title": name,
            "description": description,
            "inputSchema": {
                "type": "object",
                "properties": { "action": { "type": "string" } }
            },
            "outputSchema": { "type": "object" },
            "annotations": { "readOnlyHint": true },
            "_meta": { "cluster": name }
        }))
        .ok()
    })
    .collect()
}

#[test]
fn last_operation_cache_round_trips_full_contracts_through_dedicated_file() {
    let Some(discovery) = sample_discovery() else {
        return;
    };
    let tools = sample_tools();
    let cache = LastOperationCache::record_at(&discovery, &tools, 1_797_000_000);
    let dir = tempfile::tempdir();
    assert!(dir.is_ok(), "tempdir failed: {dir:?}");
    let Ok(dir) = dir else {
        return;
    };
    let path = dir.path().join("MaintDesk").join(LAST_OPERATION_FILE_NAME);

    let saved = save_last_operation(&path, &cache);
    assert!(saved.is_ok(), "cache save failed: {saved:?}");
    assert!(path.is_file());

    let raw = fs::read_to_string(&path);
    assert!(raw.is_ok(), "cache file unreadable: {raw:?}");
    let Ok(raw) = raw else {
        return;
    };
    let json: Result<Value, _> = serde_json::from_str(&raw);
    assert!(json.is_ok(), "cache file is not JSON: {json:?}");
    let Ok(json) = json else {
        return;
    };

    assert_eq!(
        json.pointer("/schemaVersion").and_then(Value::as_u64),
        Some(u64::from(LAST_OPERATION_SCHEMA_VERSION))
    );
    assert_eq!(
        json.pointer("/operation").and_then(Value::as_str),
        Some(OPERATION_DISCOVERY)
    );
    assert_eq!(
        json.pointer("/recordedAtUnixSecs").and_then(Value::as_u64),
        Some(1_797_000_000)
    );
    assert_eq!(
        json.pointer("/discovery/server/name")
            .and_then(Value::as_str),
        Some("Maint")
    );
    assert_eq!(
        json.pointer("/discovery/server/version")
            .and_then(Value::as_str),
        Some("5.0.0")
    );
    assert_eq!(
        json.pointer("/discovery/defaultProtocolVersion")
            .and_then(Value::as_str),
        Some("2026-07-28")
    );
    assert_eq!(
        json.pointer("/discovery/cacheHints/scope")
            .and_then(Value::as_str),
        Some("public")
    );
    assert_eq!(
        json.pointer("/tools/0/name").and_then(Value::as_str),
        Some("maint_observe")
    );
    assert!(
        json.pointer("/tools/0/definition/inputSchema/properties")
            .is_some_and(Value::is_object)
    );
    assert!(
        json.pointer("/contractFingerprint")
            .and_then(Value::as_str)
            .is_some_and(|fingerprint| fingerprint.len() == 64)
    );

    assert_eq!(load_last_operation(&path), Some(cache));
}

#[test]
fn saving_a_new_snapshot_replaces_the_previous_cache_without_temp_leftovers() {
    let Some(discovery) = sample_discovery() else {
        return;
    };
    let tools = sample_tools();
    let dir = tempfile::tempdir();
    assert!(dir.is_ok(), "tempdir failed: {dir:?}");
    let Ok(dir) = dir else {
        return;
    };
    let path = dir.path().join(LAST_OPERATION_FILE_NAME);

    let first = LastOperationCache::record_at(&discovery, &tools, 100);
    assert!(save_last_operation(&path, &first).is_ok());

    let mut updated_discovery = discovery;
    updated_discovery.server.version = "5.0.1".to_owned();
    let updated = LastOperationCache::record_at(&updated_discovery, &tools, 200);
    assert!(save_last_operation(&path, &updated).is_ok());

    let loaded = load_last_operation(&path);
    assert_eq!(loaded, Some(updated));
    let entries = fs::read_dir(dir.path());
    assert!(entries.is_ok(), "read_dir failed: {entries:?}");
    if let Ok(entries) = entries {
        let names: Vec<_> = entries
            .filter_map(Result::ok)
            .filter_map(|entry| entry.file_name().into_string().ok())
            .collect();
        assert_eq!(names, vec![LAST_OPERATION_FILE_NAME.to_owned()]);
    }
}

#[test]
fn missing_corrupt_oversized_or_incompatible_cache_is_ignored() {
    let Some(discovery) = sample_discovery() else {
        return;
    };
    let tools = sample_tools();
    let dir = tempfile::tempdir();
    assert!(dir.is_ok(), "tempdir failed: {dir:?}");
    let Ok(dir) = dir else {
        return;
    };
    let path = dir.path().join(LAST_OPERATION_FILE_NAME);

    assert_eq!(load_last_operation(&path), None);

    assert!(fs::write(&path, b"not-json").is_ok());
    assert_eq!(load_last_operation(&path), None);

    let oversized = vec![b' '; usize::try_from(MAX_LAST_OPERATION_BYTES).unwrap_or(0) + 1];
    assert!(fs::write(&path, oversized).is_ok());
    assert_eq!(load_last_operation(&path), None);

    let base = LastOperationCache::record_at(&discovery, &tools, 100);

    let mut wrong_schema = base.clone();
    wrong_schema.schema_version = LAST_OPERATION_SCHEMA_VERSION + 1;
    assert!(save_last_operation(&path, &wrong_schema).is_ok());
    assert_eq!(load_last_operation(&path), None);

    let mut wrong_operation = base.clone();
    wrong_operation.operation = "some-other-operation".to_owned();
    assert!(save_last_operation(&path, &wrong_operation).is_ok());
    assert_eq!(load_last_operation(&path), None);

    let mut wrong_maint = base.clone();
    wrong_maint.discovery.server.version = "4.0.0".to_owned();
    wrong_maint.contract_fingerprint =
        maint_desk::backend::contract_fingerprint(&wrong_maint.discovery, &wrong_maint.tools);
    assert!(save_last_operation(&path, &wrong_maint).is_ok());
    assert_eq!(load_last_operation(&path), None);

    let mut wrong_protocol = base.clone();
    wrong_protocol.discovery.default_protocol_version = "2025-11-25".to_owned();
    wrong_protocol.contract_fingerprint =
        maint_desk::backend::contract_fingerprint(&wrong_protocol.discovery, &wrong_protocol.tools);
    assert!(save_last_operation(&path, &wrong_protocol).is_ok());
    assert_eq!(load_last_operation(&path), None);

    let mut tampered_fingerprint = base.clone();
    tampered_fingerprint.contract_fingerprint = "0".repeat(64);
    assert!(save_last_operation(&path, &tampered_fingerprint).is_ok());
    assert_eq!(load_last_operation(&path), None);

    let mut empty_tool_name = base;
    if let Some(tool) = empty_tool_name.tools.first_mut() {
        tool.name = "   ".to_owned();
    }
    assert!(save_last_operation(&path, &empty_tool_name).is_ok());
    assert_eq!(load_last_operation(&path), None);
}

#[test]
fn previous_schema_v1_summary_cache_is_treated_as_a_miss() {
    let Some(discovery) = sample_discovery() else {
        return;
    };
    let dir = tempfile::tempdir();
    assert!(dir.is_ok(), "tempdir failed: {dir:?}");
    let Ok(dir) = dir else {
        return;
    };
    let path = dir.path().join(LAST_OPERATION_FILE_NAME);
    let Some(discovery_json) = serde_json::to_value(&discovery).ok() else {
        return;
    };
    let legacy = json!({
        "schemaVersion": 1,
        "operation": OPERATION_DISCOVERY,
        "recordedAtUnixSecs": 100,
        "discovery": discovery_json,
        "tools": [{ "name": "maint_observe", "description": "Read-only host audits" }]
    });
    let bytes = serde_json::to_vec(&legacy);
    assert!(bytes.is_ok());
    if let Ok(bytes) = bytes {
        assert!(fs::write(&path, bytes).is_ok());
    }
    assert_eq!(load_last_operation(&path), None);
}

#[test]
fn default_path_and_record_now_identify_the_dedicated_cache_and_operation() {
    let path = default_last_operation_path();
    assert_eq!(
        path.file_name().and_then(|value| value.to_str()),
        Some(LAST_OPERATION_FILE_NAME)
    );
    assert_eq!(
        path.parent()
            .and_then(|value| value.file_name())
            .and_then(|value| value.to_str()),
        Some("MaintDesk")
    );

    let Some(discovery) = sample_discovery() else {
        return;
    };
    let cache = LastOperationCache::record_now(&discovery, &sample_tools());
    assert_eq!(cache.schema_version, LAST_OPERATION_SCHEMA_VERSION);
    assert_eq!(cache.operation, OPERATION_DISCOVERY);
    assert!(cache.recorded_at_unix_secs > 0);
    assert_eq!(cache.contract_fingerprint.len(), 64);
    assert!(cache.validate().is_ok());
}

#[test]
fn unchanged_snapshot_skips_cache_rewrite_until_contract_or_file_changes() {
    let Some(discovery) = sample_discovery() else {
        return;
    };
    let tools = sample_tools();
    let dir = tempfile::tempdir();
    assert!(dir.is_ok(), "tempdir failed: {dir:?}");
    let Ok(dir) = dir else {
        return;
    };
    let path = dir.path().join(LAST_OPERATION_FILE_NAME);

    let first = LastOperationCache::record_at(&discovery, &tools, 100);
    let wrote = save_last_operation_if_changed(&path, None, &first);
    assert!(wrote.is_ok(), "first cache write failed: {wrote:?}");
    assert_eq!(wrote.ok(), Some(true));

    let same_content_new_timestamp = LastOperationCache::record_at(&discovery, &tools, 200);
    let wrote = save_last_operation_if_changed(&path, Some(&first), &same_content_new_timestamp);
    assert!(wrote.is_ok(), "unchanged cache check failed: {wrote:?}");
    assert_eq!(wrote.ok(), Some(false));
    let loaded = load_last_operation(&path);
    assert!(loaded.is_some(), "cache disappeared after skipped write");
    let Some(loaded) = loaded else {
        return;
    };
    assert_eq!(loaded.recorded_at_unix_secs, 100);

    let mut changed_discovery = discovery;
    changed_discovery.server.version = "5.1.0".to_owned();
    let changed = LastOperationCache::record_at(&changed_discovery, &tools, 300);
    let wrote = save_last_operation_if_changed(&path, Some(&first), &changed);
    assert!(wrote.is_ok(), "changed cache write failed: {wrote:?}");
    assert_eq!(wrote.ok(), Some(true));
    let loaded = load_last_operation(&path);
    assert!(loaded.is_some(), "changed cache did not load");
    if let Some(loaded) = loaded {
        assert_eq!(loaded.recorded_at_unix_secs, 300);
    }

    let removed = fs::remove_file(&path);
    assert!(removed.is_ok(), "remove cache file failed: {removed:?}");
    let wrote = save_last_operation_if_changed(&path, Some(&first), &first);
    assert!(wrote.is_ok(), "missing cache rewrite failed: {wrote:?}");
    assert_eq!(wrote.ok(), Some(true));
    assert!(path.is_file());
}
