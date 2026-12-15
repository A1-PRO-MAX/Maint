#[allow(dead_code)]
#[path = "../../../../benches/support/bench_harness.rs"]
mod common;

use common::BenchRunner;

fn main() {
    let mut runner = BenchRunner::new("maint-protocol");

    runner.run("mcp_contract_project_tools", 5, 30, || {
        let std_tools =
            maint_protocol::project_mcp_tools(maint_protocol::McpToolProjection::Stdio {
                is_core_profile: false,
                expose_mutations: true,
                expose_extensions: true,
                default_dry_run: false,
                summary_only_plans: false,
                inspect_targets: &["capabilities", "telemetry_discovery", "daemons"],
            });
        let ro_tools =
            maint_protocol::project_mcp_tools(maint_protocol::McpToolProjection::OpenBusReadOnly);
        std_tools.as_array().map_or(0, Vec::len) + ro_tools.as_array().map_or(0, Vec::len)
    });

    let items: Vec<serde_json::Value> = (0..640usize)
        .map(|i| {
            serde_json::json!({
                "id": format!("item-{i:04}"),
                "path": format!("R:/CODE/workspace/module_{}/cache/entry_{i}.bin", i % 16),
                "bytes": (i as u64 + 1) * 8192,
                "status": "ok",
                "note": "bounded telemetry finding record for mcp_bound_and_format_128kb benchmark",
            })
        })
        .collect();
    let payload_128kb = serde_json::json!({
        "ok": true,
        "summary": { "count": items.len(), "schema": "1.0" },
        "items": items,
    });
    runner.run("mcp_bound_and_format_128kb", 3, 25, || {
        let out = maint_protocol::format_mcp_tool_call_ok(
            payload_128kb.clone(),
            Some(("maint://telemetry/snapshot", "snapshot")),
            "2026-12-15T00:00:00Z",
        );
        out.get("content")
            .and_then(|c| c.as_array())
            .map_or(0, Vec::len)
    });
}
