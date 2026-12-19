use super::{append_kv_table, fmt_opt_f64, md_cell};
use maint_ops::services::observe_api::memory_file_cache::BuiltMemoryFileCacheReport;
use std::fmt::Write;

#[must_use]
pub(crate) fn format_memory_file_cache_markdown(built: &BuiltMemoryFileCacheReport) -> String {
    let an = &built.analytics;
    let s = &an.summary;
    let mut out = String::from("# Memory & File-Cache Diagnostics\n\n");
    append_kv_table(
        &mut out,
        &[
            ("Verdict", an.verdict.clone()),
            ("Healthy", an.healthy.to_string()),
            ("Window", format!("{} hours", an.window_hours)),
            ("Generated At", an.generated_at.clone()),
            ("Latest Regime", s.latest_regime.clone()),
            ("Window Samples", s.window_samples.to_string()),
            (
                "Avg Active Copy Hit",
                fmt_opt_f64(s.avg_active_copy_hit_pct, 1, "%"),
            ),
            (
                "P10 Active Copy Hit",
                fmt_opt_f64(s.p10_active_copy_hit_pct, 1, "%"),
            ),
            (
                "Avg Soft Fault Hit",
                fmt_opt_f64(s.avg_soft_fault_hit_pct, 1, "%"),
            ),
            ("Latest Used RAM", fmt_opt_f64(s.latest_used_gib, 2, " GiB")),
            ("Latest Commit", fmt_opt_f64(s.latest_commit_pct, 1, "%")),
            ("Min Standby", fmt_opt_f64(s.min_standby_gib, 2, " GiB")),
            ("Hard Fault Count", s.hard_fault_count.to_string()),
            ("24h Cache Miss Spikes", s.cache_miss_spikes_24h.to_string()),
        ],
    );

    if !an.top_drivers.is_empty() {
        out.push_str("## Top Memory Drivers\n\n");
        out.push_str("| Family | Trend Hits | Spike Hits | Low-Hit Hits | Avg Private (MiB) | Max Private (MiB) |\n");
        out.push_str("| :--- | ---: | ---: | ---: | ---: | ---: |\n");
        for d in an.top_drivers.iter().take(10) {
            let _ = writeln!(
                out,
                "| {} | {} | {} | {} | {:.1} | {:.1} |",
                md_cell(&d.family),
                d.trend_hits,
                d.spike_hits,
                d.low_hit_hits,
                d.avg_priv_mib,
                d.max_priv_mib
            );
        }
        out.push('\n');
    }

    if !an.insights.is_empty() {
        out.push_str("## Insights\n\n");
        out.push_str("| Severity | Code | Message | Command |\n| :--- | :--- | :--- | :--- |\n");
        for ins in &an.insights {
            let _ = writeln!(
                out,
                "| {} | {} | {} | `{}` |",
                md_cell(&ins.severity),
                md_cell(&ins.code),
                md_cell(&ins.message),
                md_cell(&ins.command)
            );
        }
        out.push('\n');
    }

    out
}
