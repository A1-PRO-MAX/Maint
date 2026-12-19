use super::{append_kv_table, md_cell};
use maint_ops::services::observe_api::context_telemetry::BuiltContextAudit;
use std::fmt::Write;

#[must_use]
pub(crate) fn format_context_telemetry_markdown(built: &BuiltContextAudit) -> String {
    let r = &built.report;
    let mut out = String::from("# Context Governance Audit\n\n");
    append_kv_table(
        &mut out,
        &[
            ("Verdict", built.verdict.clone()),
            ("Generated At", r.generated_at.clone()),
            ("Rules Healthy", r.rules_healthy.to_string()),
            (
                "Always-On Rules",
                format!("{:.1} KiB", r.totals.always_on_rules_kb),
            ),
            (
                "Duplicate Runtime Plugins",
                r.totals.duplicate_runtime_plugins_count.to_string(),
            ),
            ("Skills Count", r.workspace.skills_count.to_string()),
            (
                "Subagent Presets",
                r.workspace.subagent_presets_count.to_string(),
            ),
            ("30d Sessions", r.telemetry.sessions_30d.to_string()),
            (
                "30d Cache Hit Ratio",
                format!("{:.1}%", r.telemetry.cache_hit_ratio_pct_30d),
            ),
        ],
    );

    out.push_str("## Context Constraints\n\n");
    out.push_str(
        "| ID | Status | Severity | Tier | Detail |\n| :--- | :--- | :--- | :--- | :--- |\n",
    );
    for c in &built.constraints {
        let _ = writeln!(
            out,
            "| {} | {} | {} | {} | {} |",
            md_cell(&c.id),
            if c.pass { "PASS" } else { "FAIL" },
            md_cell(&c.severity),
            md_cell(&c.tier),
            md_cell(&c.detail)
        );
    }
    out.push('\n');

    if !r.recommendations.is_empty() {
        out.push_str("## Recommendations\n\n");
        for rec in &r.recommendations {
            let _ = writeln!(out, "- {}", md_cell(rec));
        }
        out.push('\n');
    }

    out
}
