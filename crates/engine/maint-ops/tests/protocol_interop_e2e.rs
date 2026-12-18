#![cfg(windows)]

use maint_bus::{build_open_bus_discovery_payload, dispatch_open_bus_mcp_in_dirs};
use maint_core::capabilities::{ProbeSnapshot, build_capability_registry, init_maint_home};
use maint_core::config::TelemetryDigestCfg;
use maint_core::{
    ExecutionContext, ExposurePolicy, ExposureTier, MaintError, Policy, StreamFrameKind,
    current_trace_context, format_ndjson_frame_redacted,
};
use maint_observe::audit::{AuditOpts, AuditScope, run_audit_with_sink};
use maint_observe::telemetry_digest::build_telemetry_asyncapi_3_0_with;
use maint_ops::mcp::{McpControlBackend, handle_jsonrpc_value_with_ctx};
use maint_protocol::{
    MCP_TOOL_CATALOG, McpBackendEngine, McpToolProjection, OPEN_BUS_CLOUD_EVENT_TYPES,
    OPEN_BUS_ROUTES, project_mcp_tools,
};
use maint_remediate::autogc::{AutoGcOpts, run_auto_gc_with_sink};
use maint_remediate::dedup::{DedupOpts, run_dedup_with_sink};
use maint_testkit::VecStreamSink;
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

fn handle_jsonrpc_value(req: &Value, main_dir: &Path, out_dir: &Path) -> Option<Value> {
    let mut exec_ctx = ExecutionContext::batch_readonly(
        req.pointer("/params/_meta/traceId").and_then(Value::as_str),
        None,
    );
    handle_jsonrpc_value_with_ctx(req, main_dir, out_dir, None, None, &mut exec_ctx)
}

#[test]
fn protocol_ssot_parity() {
    let Ok(td) = tempfile::tempdir() else {
        return;
    };
    let home = td.path().join("home");
    let out_dir = td.path().join("out");
    let cfg = TelemetryDigestCfg::default();
    let disc = build_open_bus_discovery_payload(
        &home,
        &out_dir,
        &cfg,
        Some("127.0.0.1:43118"),
        Some(r"\\.\pipe\maint-telemetry-v1"),
    );

    let ssot_routes: BTreeSet<&str> = OPEN_BUS_ROUTES.iter().map(|r| r.path).collect();
    assert!(ssot_routes.contains("/mcp"));
    assert!(ssot_routes.contains("/v1/telemetry/stream"));
    assert!(ssot_routes.contains("/v1/telemetry/discovery"));
    assert!(ssot_routes.contains("/v1/network/compiled"));
    assert!(ssot_routes.contains("/v1/extensions/topology"));
    assert!(ssot_routes.contains("/v1/config/domains"));
    assert!(ssot_routes.contains("/v1/streams/logs"));

    let disc_routes_opt = disc.pointer("/routes").and_then(Value::as_object);
    assert!(
        disc_routes_opt.is_some(),
        "discovery payload must expose /routes object"
    );
    if let Some(disc_routes) = disc_routes_opt {
        for spec in &OPEN_BUS_ROUTES {
            assert!(
                disc_routes.contains_key(spec.key),
                "discovery /routes missing SSOT key `{}`",
                spec.key
            );
        }
    }
    let disc_res_opt = disc.pointer("/mcpResources").and_then(Value::as_array);
    assert!(
        disc_res_opt.is_some(),
        "discovery payload must expose /mcpResources array"
    );
    if let Some(disc_res) = disc_res_opt {
        let disc_uris: BTreeSet<&str> = disc_res.iter().filter_map(Value::as_str).collect();
        let canonical_val = maint_protocol::canonical_open_bus_resources(true, true);
        let canonical_uris: BTreeSet<&str> = canonical_val
            .as_array()
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.get("uri").and_then(Value::as_str))
                    .collect()
            })
            .unwrap_or_default();
        assert_eq!(
            disc_uris, canonical_uris,
            "OPEN_BUS_DISCOVERY_MCP_RESOURCES must match canonical_open_bus_resources(true, true) 1:1"
        );
    }

    let asyncapi =
        build_telemetry_asyncapi_3_0_with("127.0.0.1:43118", r"\\.\pipe\maint-telemetry-v1");
    for r in &ssot_routes {
        assert!(asyncapi.contains(r), "AsyncAPI missing SSOT route `{r}`");
    }
    for ev in OPEN_BUS_CLOUD_EVENT_TYPES {
        assert!(asyncapi.contains(ev), "AsyncAPI missing CloudEvent `{ev}`");
    }

    let ob_tools = project_mcp_tools(McpToolProjection::OpenBusReadOnly);
    let arr = ob_tools.as_array();
    assert!(arr.is_some());
    for tool in arr.into_iter().flatten() {
        assert_eq!(
            tool.pointer("/_meta/tier").and_then(Value::as_str),
            Some("T0_RO")
        );
    }
    assert_eq!(MCP_TOOL_CATALOG.len(), 6);
}

#[test]
fn mcp_stdio_vs_http_parity() {
    let Ok(td) = tempfile::tempdir() else {
        return;
    };
    let home = td.path().join("home");
    let out_dir = td.path().join("out");
    let reg = build_capability_registry(ProbeSnapshot {
        maint_home: home.clone(),
        home_source: "test".to_owned(),
        out_dir: out_dir.clone(),
        system_drive: "C:".to_owned(),
        ..Default::default()
    });
    assert!(init_maint_home(&home, &reg, true).is_ok());

    let cfg = TelemetryDigestCfg {
        enabled: true,
        ..Default::default()
    };

    // 1. tools/list parity check (Open Bus has strict T0 subset of Stdio tools)
    let stdio_list = handle_jsonrpc_value(
        &json!({"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}),
        &home,
        &out_dir,
    );
    let (_, http_list, _) = dispatch_open_bus_mcp_in_dirs(
        home.clone(),
        out_dir.clone(),
        &cfg,
        &json!({"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}),
        Arc::new(AtomicBool::new(false)),
    );
    assert!(stdio_list.is_some());
    assert!(http_list.pointer("/result/tools").is_some());

    // 2. Template resource URI query reads succeed cleanly on both Stdio and Open Bus HTTP
    let res_req = json!({
        "jsonrpc":"2.0",
        "id":2,
        "method":"resources/read",
        "params":{"uri":"maint://reports/logs?hours=24"}
    });
    let stdio_res = handle_jsonrpc_value(&res_req, &home, &out_dir);
    let (_, http_res, _) = dispatch_open_bus_mcp_in_dirs(
        home.clone(),
        out_dir.clone(),
        &cfg,
        &res_req,
        Arc::new(AtomicBool::new(false)),
    );
    assert!(
        stdio_res
            .as_ref()
            .and_then(|v| v.pointer("/result/contents/0/text"))
            .is_some()
    );
    assert!(http_res.pointer("/result/contents/0/text").is_some());

    // 3. T0 tool parity (`maint_control_plane(action="config.domains")`)
    let call_req = json!({
        "jsonrpc":"2.0",
        "id":3,
        "method":"tools/call",
        "params":{
            "name":"maint_control_plane",
            "arguments":{"action":"config.domains"}
        }
    });
    let stdio_call = handle_jsonrpc_value(&call_req, &home, &out_dir);
    let (_, http_call, _) = dispatch_open_bus_mcp_in_dirs(
        home.clone(),
        out_dir.clone(),
        &cfg,
        &call_req,
        Arc::new(AtomicBool::new(false)),
    );
    assert_eq!(
        stdio_call
            .as_ref()
            .and_then(|v| v.pointer("/result/structuredContent/ok")),
        Some(&json!(true))
    );
    assert_eq!(
        http_call.pointer("/result/structuredContent/ok"),
        Some(&json!(true))
    );

    // 4. Open Bus HTTP `/mcp` blocks T1/disabled mutations with -32601
    let blocked_req = json!({
        "jsonrpc":"2.0",
        "id":4,
        "method":"tools/call",
        "params":{
            "name":"maint_remediate",
            "arguments":{"action":"plan"}
        }
    });
    let (_, http_blocked, _) = dispatch_open_bus_mcp_in_dirs(
        home,
        out_dir,
        &cfg,
        &blocked_req,
        Arc::new(AtomicBool::new(false)),
    );
    assert_eq!(http_blocked.pointer("/error/code"), Some(&json!(-32601)));
}

#[test]
fn stream_cancel_trace_e2e() {
    let Ok(td) = tempfile::tempdir() else {
        return;
    };
    let home = td.path().join("home");
    let out_dir = td.path().join("out");
    let reg = build_capability_registry(ProbeSnapshot {
        maint_home: home.clone(),
        home_source: "test".to_owned(),
        out_dir: out_dir.clone(),
        system_drive: "C:".to_owned(),
        ..Default::default()
    });
    assert!(init_maint_home(&home, &reg, true).is_ok());

    let cancel = Arc::new(AtomicBool::new(true));
    let mut sink = VecStreamSink::new("op-cancel-e2e").with_cancel_flag(Arc::clone(&cancel));
    let mut exec_ctx = ExecutionContext::enter(
        Some("tr-cancel-e2e"),
        Some("op-cancel-e2e"),
        Some(Arc::clone(&cancel)),
        ExposurePolicy {
            tier: ExposureTier::T2Elevated,
            ..Default::default()
        },
        Some(&mut sink),
    );
    assert_eq!(
        current_trace_context().trace_id.as_deref(),
        Some("tr-cancel-e2e")
    );

    let audit_err = run_audit_with_sink(
        &AuditOpts {
            main_dir: &home,
            out_dir_override: Some(&out_dir),
            scope: AuditScope::Quick,
            no_wsl: true,
            quiet: true,
            agent_summary: true,
            include_context: false,
            all_zones: false,
        },
        exec_ctx.sink_mut(),
    );
    assert!(matches!(audit_err, Err(MaintError::Cancelled { .. })));

    let mut ag_opts = AutoGcOpts::new(&home);
    ag_opts.out_dir_override = Some(&out_dir);
    let ag_err = run_auto_gc_with_sink(&ag_opts, exec_ctx.sink_mut());
    assert!(matches!(ag_err, Err(MaintError::Cancelled { .. })));

    let dedup_err = run_dedup_with_sink(
        &Policy::default(),
        &DedupOpts {
            root: home.clone(),
            dry_run: true,
            ..Default::default()
        },
        exec_ctx.sink_mut(),
    );
    assert!(matches!(dedup_err, Err(MaintError::Cancelled { .. })));

    let mut backend = McpControlBackend::new(&home, &out_dir, None, None);
    let mcp_res = backend.call_tool_with_ctx(
        &mut exec_ctx,
        "maint_observe",
        &json!({ "action": "audit", "scope": "Quick" }),
    );
    match mcp_res {
        Err(maint_protocol::McpToolCallErr::Envelope(env)) => {
            assert_eq!(env.error_code, "E_CANCELLED");
            assert_eq!(env.exit_code, 130);
            assert!(env.retryable);
        }
        other => {
            assert!(
                other.is_err(),
                "expected Cancelled envelope, got unexpected result"
            );
        }
    }

    let leaked_line = format_ndjson_frame_redacted(
        StreamFrameKind::Item,
        1,
        "op-1",
        &json!({ "msg": "Bearer secret-token-xyz leaked" }),
        true,
    );
    assert!(leaked_line.is_ok());
    if let Ok(line) = leaked_line {
        assert!(!line.contains("secret-token-xyz"));
    }
}

#[test]
fn operation_ir_registry_and_error_envelopes_stay_in_cross_protocol_parity() {
    let mut ids = BTreeSet::new();
    let mcp_names: BTreeSet<&str> = MCP_TOOL_CATALOG.iter().map(|c| c.name).collect();
    let http_paths: BTreeSet<&str> = OPEN_BUS_ROUTES.iter().map(|r| r.path).collect();

    for op in maint_protocol::OPERATION_REGISTRY {
        assert!(
            ids.insert(op.id),
            "duplicate OperationDescriptor id `{}`",
            op.id
        );
        let expected_suffix = if op.id.starts_with("control.gov.") {
            ".v4"
        } else {
            ".v1"
        };
        assert!(
            op.schema_id.starts_with("maint.") && op.schema_id.ends_with(expected_suffix),
            "invalid schema_id `{}` on `{}`",
            op.schema_id,
            op.id
        );
        if let Some(tool) = op.mcp_tool {
            assert!(
                mcp_names.contains(tool),
                "OperationDescriptor `{}` references unknown MCP tool `{tool}`",
                op.id
            );
        }
        if let Some(route) = op.http_route {
            assert!(
                http_paths.contains(route),
                "OperationDescriptor `{}` references unknown Open Bus route `{route}`",
                op.id
            );
        }
    }

    let _ctx = ExecutionContext::enter(
        Some("trace-ir-parity-1"),
        Some("op-ir-parity-1"),
        None,
        ExposurePolicy::default(),
        None,
    );
    let env = MaintError::ApprovalRequired {
        op: "remediate.clean".to_owned(),
    }
    .to_envelope();
    assert_eq!(env.exit_code, 20);
    assert_eq!(env.error_code, "E_APPROVAL_REQUIRED");
    assert_eq!(env.trace_id.as_deref(), Some("trace-ir-parity-1"));
    assert_eq!(env.op_id.as_deref(), Some("op-ir-parity-1"));

    let ok_env = maint_protocol::ServiceEnvelope::ok(
        "maint.observe.capabilities.v1",
        "op-ir-parity-1".to_owned(),
        "trace-ir-parity-1".to_owned(),
        json!({ "ready": true }),
    );
    assert!(ok_env.ok);
    assert_eq!(ok_env.schema, "maint.observe.capabilities.v1");
}

#[test]
fn staged_prod_docs_pass_docs_verify_in_clean_sandbox() {
    let root_buf = maint_core::find_repo_root_near(Path::new(env!("CARGO_MANIFEST_DIR")));
    let repo_root = root_buf.as_deref().unwrap_or_else(|| Path::new("."));
    let Ok(sb) = tempfile::tempdir() else { return };
    let root = sb.path();
    let docs_dir = root.join("docs");
    assert!(std::fs::create_dir_all(&docs_dir).is_ok());

    let contract_src = repo_root.join(maint_core::config::catalog::REL_CONTRACT_DOC);
    let readme_src = repo_root.join(maint_core::config::catalog::FILE_README_MD);
    let agents_src = repo_root.join(maint_core::config::catalog::FILE_AGENTS_MD);
    if !contract_src.is_file() || !readme_src.is_file() || !agents_src.is_file() {
        return;
    }

    let Ok(raw_contract) = maint_core::sync::read_utf8_no_bom(&contract_src) else {
        return;
    };
    let clean_contract = maint_core::rewrite_unresolvable_doc_links_for_doc(
        &raw_contract,
        &[&docs_dir, root],
        &[
            maint_core::config::catalog::FILE_CONTRACT_DOC,
            maint_core::config::catalog::FILE_README_MD,
            maint_core::config::catalog::FILE_AGENTS_MD,
        ],
    );
    assert!(
        maint_core::sync::write_atomic_utf8(
            &docs_dir.join(maint_core::config::catalog::FILE_CONTRACT_DOC),
            &clean_contract,
        )
        .is_ok()
    );

    let Ok(raw_readme) = maint_core::sync::read_utf8_no_bom(&readme_src) else {
        return;
    };
    let clean_readme = maint_core::rewrite_unresolvable_doc_links_for_doc(
        &raw_readme,
        &[root],
        &[
            "docs/agent-telemetry-contract.md",
            maint_core::config::catalog::FILE_AGENTS_MD,
        ],
    );
    assert!(
        maint_core::sync::write_atomic_utf8(
            &root.join(maint_core::config::catalog::FILE_README_MD),
            &clean_readme,
        )
        .is_ok()
    );

    let Ok(raw_agents) = maint_core::sync::read_utf8_no_bom(&agents_src) else {
        return;
    };
    let clean_agents = maint_core::rewrite_unresolvable_doc_links_for_doc(
        &raw_agents,
        &[root],
        &["docs/agent-telemetry-contract.md", "README.md"],
    );
    assert!(
        maint_core::sync::write_atomic_utf8(
            &root.join(maint_core::config::catalog::FILE_AGENTS_MD),
            &clean_agents,
        )
        .is_ok()
    );

    let rep = maint_observe::audit::verify_docs_contract(root, None);
    assert!(rep.is_ok());
    if let Ok(r) = rep {
        let failed: Vec<String> = r
            .checks
            .iter()
            .filter(|c| !c.ok)
            .map(|c| format!("{}:{}={}", c.file, c.check, c.detail))
            .collect();
        assert_eq!(
            r.failed_count, 0,
            "clean sandbox prod docs failed verify_docs_contract: {failed:?}"
        );
        assert_eq!(r.status, "PASS");
    }
}

#[test]
fn mcp_2025_11_25_tasks_completions_pagination_and_otlp_traces_work() {
    let Ok(td) = tempfile::tempdir() else {
        return;
    };
    let home = td.path().join("home");
    let out_dir = td.path().join("out");
    assert!(std::fs::create_dir_all(home.join("config")).is_ok());
    assert!(std::fs::create_dir_all(&out_dir).is_ok());

    let mut ctx = ExecutionContext::batch_readonly(None, None);
    let init_resp = handle_jsonrpc_value_with_ctx(
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2026-07-28",
                "capabilities": { "tasks": {}, "elicitation": { "form": {} } }
            }
        }),
        &home,
        &out_dir,
        None,
        None,
        &mut ctx,
    );
    assert!(init_resp.is_some(), "missing initialize response");
    let Some(init) = init_resp else {
        return;
    };
    assert_eq!(
        init.pointer("/result/protocolVersion")
            .and_then(Value::as_str),
        Some("2026-07-28")
    );
    assert!(init.pointer("/result/capabilities/completions").is_some());
    assert!(
        init.pointer("/result/capabilities/tasks/requests/tools/call")
            .is_some()
    );

    // Verify full tools/list schema stays within token budget (<= 32 KiB) & supports pagination.
    let list_all = handle_jsonrpc_value_with_ctx(
        &json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {} }),
        &home,
        &out_dir,
        Some(maint_ops::mcp::McpExposureProfile::Full),
        None,
        &mut ctx,
    );
    assert!(list_all.is_some(), "missing tools/list response");
    let Some(all_val) = list_all else {
        return;
    };
    let serialized_len = serde_json::to_string(&all_val).map_or(usize::MAX, |s| s.len());
    assert!(
        serialized_len <= 32 * 1024,
        "tools/list schema exceeded 32 KiB budget: {serialized_len} bytes"
    );

    let page1 = handle_jsonrpc_value_with_ctx(
        &json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/list", "params": { "pageSize": 2 } }),
        &home,
        &out_dir,
        Some(maint_ops::mcp::McpExposureProfile::Full),
        None,
        &mut ctx,
    );
    assert_eq!(
        page1
            .as_ref()
            .and_then(|v| v.pointer("/result/tools"))
            .and_then(Value::as_array)
            .map(Vec::len),
        Some(2)
    );
    let next_cur = page1
        .as_ref()
        .and_then(|v| v.pointer("/result/nextCursor"))
        .and_then(Value::as_str)
        .unwrap_or("");
    assert_eq!(next_cur, "off:2");

    // Verify completion/complete for config domain prefix.
    let comp = handle_jsonrpc_value_with_ctx(
        &json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "completion/complete",
            "params": {
                "ref": { "type": "ref/resource", "uri": "maint://config/domain/{domain}" },
                "argument": { "name": "domain", "value": "net" }
            }
        }),
        &home,
        &out_dir,
        None,
        None,
        &mut ctx,
    );
    let vals = comp
        .as_ref()
        .and_then(|v| v.pointer("/result/completion/values"))
        .and_then(Value::as_array);
    assert!(vals.is_some_and(|a| a.iter().any(|x| x.as_str() == Some("network"))));

    // Verify MCP 2026-07-28 async task lifecycle (tools/call with params.task -> tasks/get -> tasks/result).
    let created = handle_jsonrpc_value_with_ctx(
        &json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "maint_control_plane",
                "arguments": { "action": "config.inventory" },
                "task": { "ttl": 30000 }
            }
        }),
        &home,
        &out_dir,
        Some(maint_ops::mcp::McpExposureProfile::Standard),
        None,
        &mut ctx,
    );
    let tid = created
        .as_ref()
        .and_then(|v| v.pointer("/result/task/taskId"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    assert!(
        tid.starts_with("mcptask-"),
        "unexpected taskId: {created:?}"
    );

    let mut finished = false;
    for _ in 0..40 {
        let st = handle_jsonrpc_value_with_ctx(
            &json!({ "jsonrpc": "2.0", "id": 6, "method": "tasks/get", "params": { "taskId": tid } }),
            &home,
            &out_dir,
            None,
            None,
            &mut ctx,
        );
        if st
            .as_ref()
            .and_then(|v| v.pointer("/result/status"))
            .and_then(Value::as_str)
            == Some("completed")
        {
            finished = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
    assert!(finished, "async MCP task did not complete within 1s");

    let tres = handle_jsonrpc_value_with_ctx(
        &json!({ "jsonrpc": "2.0", "id": 7, "method": "tasks/result", "params": { "taskId": tid } }),
        &home,
        &out_dir,
        None,
        None,
        &mut ctx,
    );
    assert_eq!(
        tres.as_ref()
            .and_then(|v| v.pointer("/result/structuredContent/ok"))
            .and_then(Value::as_bool),
        Some(true)
    );

    // Verify OTLP latency histogram & traces JSON contract.
    let hist = maint_observe::telemetry_digest::build_otlp_latency_histogram(
        "maint.audit.duration",
        "Audit latency",
        &[
            (
                12.5,
                Some("0123456789abcdef0123456789abcdef"),
                Some("0123456789abcdef"),
            ),
            (120.0, None, None),
        ],
        "1000",
        "2000",
    );
    assert_eq!(
        hist.pointer("/histogram/dataPoints/0/count")
            .and_then(Value::as_str),
        Some("2")
    );
    assert!(
        hist.pointer("/histogram/dataPoints/0/exemplars/0/traceId")
            .is_some()
    );

    let traces = maint_observe::telemetry_digest::build_otlp_traces_json(&out_dir, &home, 24, 20);
    assert!(
        traces
            .pointer("/resourceSpans/0/scopeSpans/0/spans")
            .is_some()
    );

    // Verify ControlPlaneService + MCP gov.* both emit unified ServiceEnvelope<T>
    // and perform exactly one governance-decisions audit receipt on gov.apply.
    use maint_ops::services::{ControlPlaneService, HostOpsRuntime};
    let mut svc_ctx = ExecutionContext::enter(
        Some("trace-gov-env"),
        Some("op-gov-env"),
        None,
        ExposurePolicy::default(),
        None,
    );
    let presets_env = HostOpsRuntime
        .gov_presets(&mut svc_ctx)
        .unwrap_or(Value::Null);
    assert_eq!(
        presets_env.get("schema").and_then(Value::as_str),
        Some("maint.control.gov.presets.v4")
    );
    assert_eq!(
        presets_env.pointer("/data/ok").and_then(Value::as_bool),
        Some(true)
    );
    let inspect_mcp = handle_jsonrpc_value_with_ctx(
        &json!({
            "jsonrpc": "2.0",
            "id": 9,
            "method": "tools/call",
            "params": {
                "name": "maint_control_plane",
                "arguments": { "action": "gov.inspect" }
            }
        }),
        &home,
        &out_dir,
        None,
        None,
        &mut ctx,
    )
    .unwrap_or(Value::Null);
    assert_eq!(
        inspect_mcp
            .pointer("/result/structuredContent/schema")
            .and_then(Value::as_str),
        Some("maint.control.gov.inspect.v4")
    );
    let etag = inspect_mcp
        .pointer("/result/structuredContent/data/preconditionEtag")
        .and_then(Value::as_str)
        .map(str::to_owned);
    assert!(etag.is_some());
    let before_count = maint_governance::audit_governance_ledger_and_merkle(&out_dir)
        .chain
        .total_records;
    let apply_mcp = handle_jsonrpc_value_with_ctx(
        &json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {
                "name": "maint_control_plane",
                "arguments": {
                    "action": "gov.apply",
                    "govPreset": "strict_noninteractive",
                    "preconditionEtag": etag.unwrap_or_default(),
                    "dryRun": false,
                    "approve": true
                }
            }
        }),
        &home,
        &out_dir,
        None,
        None,
        &mut ctx,
    )
    .unwrap_or(Value::Null);
    assert_eq!(
        apply_mcp
            .pointer("/result/structuredContent/schema")
            .and_then(Value::as_str),
        Some("maint.control.gov.apply.v4")
    );
    assert_eq!(
        apply_mcp
            .pointer("/result/structuredContent/data/mutated")
            .and_then(Value::as_bool),
        Some(true)
    );
    let after_summary = maint_governance::audit_governance_ledger_and_merkle(&out_dir);
    assert!(after_summary.chain.ok);
    assert_eq!(after_summary.chain.total_records, before_count + 1);
}
