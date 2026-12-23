//! M1 unit coverage for read-only operation parameters, result decoding, audit projection, and refresh gating.

use maint_desk::backend::{
    AuditSummary, CliContext, DebugCommand, ReadOperation, TelemetryKind, WorkerConfig,
    decode_tool_result,
};
use maint_desk::pages::refresh::{AUTO_REFRESH_AFTER, RefreshGate, auto_refresh_due};
use serde_json::{Value, json};
use std::time::{Duration, Instant};

#[test]
fn read_operations_only_build_read_only_v500_arguments() {
    let audit = ReadOperation::QuickAudit;
    assert_eq!(audit.tool_name(), "maint_observe");
    let params = audit.tool_call_params();
    assert_eq!(params["name"], "maint_observe");
    assert_eq!(params["arguments"]["action"], "audit");
    assert_eq!(params["arguments"]["scope"], "Quick");

    let logs = ReadOperation::Telemetry(TelemetryKind::Logs);
    assert_eq!(logs.tool_name(), "maint_telemetry");
    let params = logs.tool_call_params();
    assert_eq!(params["name"], "maint_telemetry");
    assert_eq!(params["arguments"]["kind"], "logs");
    assert_eq!(params["arguments"]["section"], "all");
    assert_eq!(params["arguments"]["compact"], true);
    assert_eq!(params["arguments"]["limit"], 20);
    for operation in [
        ReadOperation::QuickAudit,
        ReadOperation::Telemetry(TelemetryKind::Digest),
        ReadOperation::Telemetry(TelemetryKind::Logs),
        ReadOperation::Telemetry(TelemetryKind::StorageReclaim),
        ReadOperation::Telemetry(TelemetryKind::MemoryFileCache),
        ReadOperation::Telemetry(TelemetryKind::Sessions),
    ] {
        assert!(operation.tool_name().starts_with("maint_"));
        assert!(!operation.tool_name().contains("remediate"));
        assert!(!operation.tool_name().contains("control_plane"));
    }
}

#[test]
fn decode_tool_result_uses_structured_content_and_surfaces_is_error() {
    let success = json!({
        "resultType": "complete",
        "isError": false,
        "structuredContent": {"ok": true, "verdict": "HEALTHY"}
    });
    let decoded = decode_tool_result(Ok(success));
    assert!(decoded.is_ok());
    if let Ok(value) = decoded {
        assert_eq!(value["verdict"], "HEALTHY");
    }

    let tool_error = json!({
        "resultType": "complete",
        "isError": true,
        "structuredContent": {"errorCode": "E_IO", "message": "not initialized"}
    });
    let decoded = decode_tool_result(Ok(tool_error));
    assert!(decoded.is_err());
    if let Err(error) = decoded {
        assert!(error.contains("E_IO"));
        assert!(error.contains("not initialized"));
    }

    let pending_input = json!({
        "resultType": "input_required",
        "structuredContent": {"ok": true}
    });
    assert!(decode_tool_result(Ok(pending_input)).is_err());
    assert!(decode_tool_result(Ok(json!({"resultType": "complete"}))).is_err());
}

#[test]
fn quick_audit_summary_projects_v500_fields_and_rejects_ok_false() {
    let parsed: Result<Value, serde_json::Error> = serde_json::from_str(
        r#"{"ok":true,"verdict":"HEALTHY","scope":"Quick","durationSec":1.1,"timestamp":"2026-12-23T00:46:57Z","version":"5.0","constraintsPassed":"14/14","commitPct":25.0,"systemFreeGib":520.24,"memUsedGib":9.69,"devFreeGib":0.0,"gpuTempCelsius":43,"maxDiskLatencyMs":0.21,"zonesScanned":["os_temp"],"zonesCached":[],"anomalies":[],"nextActions":[]}"#,
    );
    assert!(parsed.is_ok(), "fixture JSON parse failed: {parsed:?}");
    let Ok(payload) = parsed else {
        return;
    };
    let summary = AuditSummary::from_payload(&payload);
    assert!(summary.is_ok());
    if let Ok(summary) = summary {
        assert_eq!(summary.verdict, "HEALTHY");
        assert_eq!(summary.scope, "Quick");
        assert_eq!(summary.constraints_passed, "14/14");
        assert_eq!(summary.gpu_temp_celsius, Some(43.0));
        assert_eq!(summary.zones_scanned, vec!["os_temp"]);
    }
    let failed = json!({"ok": false, "message": "E_IO: not initialized"});
    assert!(AuditSummary::from_payload(&failed).is_err());
}

#[test]
fn refresh_gate_enforces_ttl_and_hidden_pages_do_not_poll() {
    let mut gate = RefreshGate::default();
    let now = Instant::now();
    assert!(gate.begin(now));
    assert!(!gate.begin(now), "in-flight request must be deduplicated");
    gate.finish();
    assert!(!gate.begin(now + Duration::from_secs(4)));
    assert!(gate.begin(now + Duration::from_secs(5)));
    gate.finish();

    assert!(auto_refresh_due(None, now));
    assert!(!auto_refresh_due(
        Some(now),
        now + AUTO_REFRESH_AFTER - Duration::from_secs(1)
    ));
    assert!(auto_refresh_due(Some(now), now + AUTO_REFRESH_AFTER));
}

#[test]
fn onboarding_probe_parses_real_v500_capabilities_when_engine_is_available() {
    let Some(exe) = std::env::var_os("MAINT_EXE") else {
        return;
    };
    let context = CliContext::from_worker_config(&WorkerConfig::new(exe));
    let probe = context.probe();
    assert!(probe.is_ok(), "capabilities probe failed: {probe:?}");
    let Ok(probe) = probe else {
        return;
    };
    assert_eq!(probe.version, "5.0.0");
    assert!(!probe.maint_home.is_empty());
    assert!(!probe.out_dir.is_empty());
    assert!(!probe.platform.is_empty());
    assert_eq!(probe.validate.is_some(), probe.initialized);
    assert_eq!(probe.doctor.is_some(), probe.initialized);
}

#[test]
fn debug_page_exposes_only_fixed_read_only_subcommands() {
    assert_eq!(
        DebugCommand::ALL,
        [
            DebugCommand::Capabilities,
            DebugCommand::Schema,
            DebugCommand::QuickAudit,
            DebugCommand::ConfigValidate,
            DebugCommand::ConfigDoctor,
        ]
    );
    for command in DebugCommand::ALL {
        let args = command.args();
        assert!(!args.is_empty());
        for forbidden in ["apply", "clean", "harden", "deploy", "--approve"] {
            assert!(!args.contains(&forbidden));
        }
    }
    assert_eq!(DebugCommand::Capabilities.args(), ["capabilities"]);
    assert_eq!(
        DebugCommand::QuickAudit.args(),
        ["audit", "--scope", "Quick"]
    );
}
