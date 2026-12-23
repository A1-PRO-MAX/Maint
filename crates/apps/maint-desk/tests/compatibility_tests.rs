//! Compatibility classification tests covering the historical Maint/MCP version patterns.

use maint_desk::backend::{
    CompatibilityIssue, CompatibilityReport, Discovery, client_protocol_versions,
    report_for_discovery_rpc_error, select_protocol_version,
};
use serde_json::{Value, json};

fn base_result() -> Value {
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

fn assess(result: &Value) -> Option<CompatibilityReport> {
    let parsed = Discovery::from_result(result);
    assert!(parsed.is_ok(), "discovery parse failed: {parsed:?}");
    parsed
        .ok()
        .map(|discovery| CompatibilityReport::assess(&discovery))
}

#[test]
fn v5_discovery_with_public_cache_scope_is_compatible() {
    let report = assess(&base_result());
    assert!(report.is_some());
    let Some(report) = report else {
        return;
    };
    assert!(report.is_compatible(), "unexpected issues: {report}");
    assert_eq!(
        report.selected_protocol_version.as_deref(),
        Some("2026-07-28")
    );
    assert!(report.issues.is_empty());
    assert!(report.to_string().contains("compatible"));
}

#[test]
fn protocol_intersection_accepts_an_older_client_version_when_the_server_offers_it() {
    let mut result = base_result();
    if let Some(root) = result.as_object_mut() {
        root.insert(
            "protocolVersions".to_owned(),
            json!(["2027-01-01", "2026-07-28"]),
        );
        root.insert("defaultProtocolVersion".to_owned(), json!("2027-01-01"));
    }
    let report = assess(&result);
    assert!(report.is_some());
    if let Some(report) = report {
        assert!(report.is_compatible(), "unexpected issues: {report}");
        assert_eq!(
            report.selected_protocol_version.as_deref(),
            Some("2026-07-28")
        );
    }

    assert_eq!(
        select_protocol_version(&["2027-01-01".to_owned(), "2026-07-28".to_owned()]).as_deref(),
        Some("2026-07-28")
    );
    assert_eq!(
        client_protocol_versions(),
        maint_protocol::SUPPORTED_MCP_VERSIONS
            .iter()
            .map(|version| (*version).to_owned())
            .collect::<Vec<_>>()
    );
}

#[test]
fn protocol_without_an_intersection_is_blocking() {
    let mut result = base_result();
    if let Some(root) = result.as_object_mut() {
        root.insert("protocolVersions".to_owned(), json!(["2027-01-01"]));
        root.insert("defaultProtocolVersion".to_owned(), json!("2027-01-01"));
    }
    let report = assess(&result);
    assert!(report.is_some());
    if let Some(report) = report {
        assert!(!report.is_compatible());
        assert!(report.selected_protocol_version.is_none());
        assert!(
            report
                .issues
                .iter()
                .any(|issue| matches!(issue, CompatibilityIssue::ProtocolUnsupported { .. }))
        );
        assert!(report.to_string().contains("protocol"));
    }
}

#[test]
fn major_version_change_is_blocking() {
    let mut result = base_result();
    if let Some(server_info) = result.get_mut("serverInfo").and_then(Value::as_object_mut) {
        server_info.insert("version".to_owned(), json!("6.0.0"));
    }
    let report = assess(&result);
    assert!(report.is_some());
    if let Some(report) = report {
        assert!(!report.is_compatible());
        assert!(
            report
                .issues
                .iter()
                .any(|issue| matches!(issue, CompatibilityIssue::MajorVersionChange { .. }))
        );
        let text = report.to_string();
        assert!(text.contains("6.0.0"), "report text: {text}");
        assert!(text.contains("v5.x"), "report text: {text}");
    }
}

#[test]
fn v4_style_discovery_shape_is_flagged_as_contract_drift() {
    let mut result = base_result();
    if let Some(root) = result.as_object_mut() {
        root.remove("_meta");
        root.insert(
            "cache".to_owned(),
            json!({ "ttlMs": 60000, "cacheScope": "session" }),
        );
    }
    let discovery = Discovery::from_result(&result);
    assert!(discovery.is_ok());
    if let Ok(discovery) = &discovery {
        assert_eq!(discovery.cache_hints.scope.as_deref(), Some("session"));
        assert!(discovery.cache_hints.legacy_location);
    }

    let report = assess(&result);
    assert!(report.is_some());
    if let Some(report) = report {
        assert!(!report.is_compatible());
        let drift = report.issues.iter().find_map(|issue| match issue {
            CompatibilityIssue::ContractDrift { details } => Some(details),
            _ => None,
        });
        assert!(drift.is_some());
        if let Some(details) = drift {
            let joined = details.join(" | ");
            assert!(joined.contains("cacheScope `session`"), "{joined}");
            assert!(joined.contains("legacy top-level `cache`"), "{joined}");
        }
    }
}

#[test]
fn stateless_capabilities_and_cache_metadata_drift_are_reported() {
    let mut result = base_result();
    if let Some(root) = result.as_object_mut() {
        root.insert("stateless".to_owned(), json!(false));
        root.remove("_meta");
        root.insert("capabilities".to_owned(), json!({}));
    }
    let report = assess(&result);
    assert!(report.is_some());
    if let Some(report) = report {
        assert!(!report.is_compatible());
        let details = report.issues.iter().find_map(|issue| match issue {
            CompatibilityIssue::ContractDrift { details } => Some(details.join(" | ")),
            _ => None,
        });
        assert!(details.is_some());
        if let Some(details) = details {
            assert!(details.contains("stateless: true"), "{details}");
            assert!(details.contains("`tools` object"), "{details}");
            assert!(details.contains("_meta.cacheScope"), "{details}");
        }
    }
}

#[test]
fn default_protocol_missing_from_the_version_list_is_reported_as_drift() {
    let mut result = base_result();
    if let Some(root) = result.as_object_mut() {
        root.insert("protocolVersions".to_owned(), json!([]));
    }
    let report = assess(&result);
    assert!(report.is_some());
    if let Some(report) = report {
        assert!(!report.is_compatible());
        assert!(
            report
                .issues
                .iter()
                .any(|issue| matches!(issue, CompatibilityIssue::ProtocolUnsupported { .. }))
        );
        assert!(report.issues.iter().any(|issue| matches!(
            issue,
            CompatibilityIssue::ContractDrift { details }
                if details.iter().any(|detail| detail.contains("not listed in protocolVersions"))
        )));
    }
}

#[test]
fn rpc_protocol_rejection_is_a_structured_protocol_issue() {
    let report = report_for_discovery_rpc_error(
        "2026-07-28",
        -32022,
        Some("E_MCP_UNSUPPORTED_VERSION"),
        "unsupported MCP protocol version (supported: 2027-01-01)",
        &["2027-01-01".to_owned()],
    );
    assert!(!report.is_compatible());
    assert!(report.selected_protocol_version.is_none());
    let issue = report.issues.first();
    assert!(matches!(
        issue,
        Some(CompatibilityIssue::ProtocolUnsupported {
            server_versions,
            attempted_version,
            detail,
            ..
        }) if server_versions == &vec!["2027-01-01".to_owned()]
            && attempted_version.as_deref() == Some("2026-07-28")
            && detail.is_some()
    ));
    let text = report.to_string();
    assert!(text.contains("2027-01-01"), "report text: {text}");
    assert!(text.contains("attempted 2026-07-28"), "report text: {text}");
}

#[test]
fn rpc_protocol_rejection_with_an_intersection_carries_the_selected_version() {
    let report = report_for_discovery_rpc_error(
        "2026-07-28",
        -32022,
        Some("E_MCP_UNSUPPORTED_VERSION"),
        "unsupported",
        &["2027-01-01".to_owned(), "2026-07-28".to_owned()],
    );
    assert_eq!(
        report.selected_protocol_version.as_deref(),
        Some("2026-07-28")
    );
    assert!(
        report
            .issues
            .iter()
            .any(|issue| matches!(issue, CompatibilityIssue::ProtocolUnsupported { .. }))
    );
}

#[test]
fn rpc_discovery_unavailable_and_other_rejections_are_structured() {
    let unavailable = report_for_discovery_rpc_error(
        "2026-07-28",
        -32601,
        None,
        "method not found: server/discover",
        &[],
    );
    assert!(!unavailable.is_compatible());
    assert!(unavailable.issues.iter().any(|issue| matches!(
        issue,
        CompatibilityIssue::DiscoveryUnavailable { code: -32601, .. }
    )));
    let text = unavailable.to_string();
    assert!(text.contains("server/discover"), "report text: {text}");

    let rejected = report_for_discovery_rpc_error(
        "2026-07-28",
        -32020,
        Some("E_MCP_HEADER_MISMATCH"),
        "protocol mismatch",
        &[],
    );
    assert!(rejected.issues.iter().any(|issue| matches!(
        issue,
        CompatibilityIssue::ProtocolRejected { code: -32020, error_code: Some(error_code), .. }
            if error_code == "E_MCP_HEADER_MISMATCH"
    )));
}
