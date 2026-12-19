use super::{append_kv_table, md_cell};
use maint_ops::services::observe_api::logs::LogAnalyticsReport;
use std::fmt::Write;

#[must_use]
pub fn format_logs_markdown(report: &LogAnalyticsReport, op_filter: &str) -> String {
    let mut out = String::from("# Maintenance Log Analytics\n\n");
    append_kv_table(
        &mut out,
        &[
            ("Triage Verdict", report.triage_verdict.clone()),
            ("Window", format!("{} hours", report.window_hours)),
            ("Matched Events", report.total_matched_events.to_string()),
            ("Warn/Error Events", report.warn_error_count.to_string()),
            (
                "Unique Error Clusters",
                report.unique_clusters_count.to_string(),
            ),
            (
                "Total Log Storage",
                format!(
                    "{:.2} / {:.2} MiB ({:.1}%)",
                    report.log_health.total_storage_mb,
                    report.log_health.budget_mb,
                    report.log_health.budget_used_pct
                ),
            ),
            ("Recommended Next Command", report.top_next_cmd.clone()),
        ],
    );

    if !op_filter.trim().is_empty() && !report.op_trace.is_empty() {
        out.push_str("## Operation Trace\n\n");
        out.push_str("| Timestamp | Level | Component | Domain | Event | Message |\n");
        out.push_str("| :--- | :--- | :--- | :--- | :--- | :--- |\n");
        for row in report.op_trace.iter().take(25) {
            let _ = writeln!(
                out,
                "| {} | {} | {} | {} | {} | {} |",
                md_cell(&row.ts),
                md_cell(&row.level),
                md_cell(&row.component),
                md_cell(&row.domain),
                md_cell(&row.event),
                md_cell(&row.message)
            );
        }
        out.push('\n');
    }

    if !report.warn_error_clusters.is_empty() {
        out.push_str("## Warning and Error Clusters\n\n");
        out.push_str("| Level | Domain | Component | Event | Count | Last Seen | Sample |\n");
        out.push_str("| :--- | :--- | :--- | :--- | ---: | :--- | :--- |\n");
        for cl in report.warn_error_clusters.iter().take(15) {
            let _ = writeln!(
                out,
                "| {} | {} | {} | {} | {} | {} | {} |",
                md_cell(&cl.level),
                md_cell(&cl.domain),
                md_cell(&cl.component),
                md_cell(&cl.event),
                cl.count,
                md_cell(&cl.last_ts),
                md_cell(&cl.sample_msg)
            );
        }
        out.push('\n');
    }

    out
}
