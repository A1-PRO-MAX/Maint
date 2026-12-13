#[allow(dead_code)]
#[path = "../../maint-core/benches/support/common.rs"]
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
}
