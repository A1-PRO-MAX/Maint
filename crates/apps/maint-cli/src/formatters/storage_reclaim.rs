use super::{append_kv_table, fmt_opt_f64, md_cell};
use maint_ops::services::observe_api::storage_reclaim::BuiltStorageReclaimReport;
use std::fmt::Write;

#[must_use]
pub(crate) fn format_storage_reclaim_markdown(built: &BuiltStorageReclaimReport) -> String {
    let an = &built.analytics;
    let s = &an.summary;
    let mut out = String::from("# Storage Reclaim Analytics\n\n");
    append_kv_table(
        &mut out,
        &[
            ("Generated At", an.generated_at.clone()),
            ("Schema Version", an.schema_version.clone()),
            ("Watermark", s.watermark.clone()),
            ("Days Observed", s.days_observed.to_string()),
            ("Total Events", s.total_events.to_string()),
            (
                "Cumulative Disk Reclaimed",
                format!("{:.2} GiB", s.cum_disk_gib),
            ),
            ("Cumulative LZX Saved", format!("{:.2} GiB", s.cum_lzx_gib)),
            (
                "Last 24h Disk Reclaimed",
                format!("{:.2} GiB", s.last_24h_disk_gib),
            ),
            (
                "Last 7d Disk Reclaimed",
                format!("{:.2} GiB", s.last_7d_disk_gib),
            ),
            (
                "Live System Free",
                fmt_opt_f64(s.live_system_free_gib, 2, " GiB"),
            ),
            ("Live Dev Free", fmt_opt_f64(s.live_dev_free_gib, 2, " GiB")),
            (
                "Pending Safe Reclaim",
                fmt_opt_f64(s.pending_safe_gib, 2, " GiB"),
            ),
        ],
    );

    if !s.volume_forecasts.is_empty() {
        out.push_str("## Volume Runway Forecasts\n\n");
        out.push_str("| Volume | Role | Free (GiB) | Yellow (GiB) | Red (GiB) | Burn (GiB/day) | Days to Yellow | Watermark |\n");
        out.push_str("| :--- | :--- | ---: | ---: | ---: | ---: | ---: | :--- |\n");
        for vf in &s.volume_forecasts {
            let _ = writeln!(
                out,
                "| {} | {} | {:.2} | {:.2} | {:.2} | {} | {} | {} |",
                md_cell(&vf.volume_id),
                md_cell(vf.role),
                vf.free_gib,
                vf.yellow_gib,
                vf.red_gib,
                fmt_opt_f64(vf.burn_gib_per_day, 2, ""),
                fmt_opt_f64(vf.days_to_yellow, 1, ""),
                md_cell(vf.watermark)
            );
        }
        out.push('\n');
    }

    if !an.by_category.is_empty() {
        out.push_str("## Top Reclaim Categories\n\n");
        out.push_str("| Category | Realm | Count | Reclaimed (GiB) | Share (%) |\n");
        out.push_str("| :--- | :--- | ---: | ---: | ---: |\n");
        for cat in an.by_category.iter().take(12) {
            let _ = writeln!(
                out,
                "| {} | {} | {} | {:.2} | {:.1}% |",
                md_cell(&cat.category),
                md_cell(&cat.realm),
                cat.count,
                cat.gib,
                cat.share_pct
            );
        }
        out.push('\n');
    }

    if !an.recent_runs.is_empty() {
        out.push_str("## Recent Reclaim Runs\n\n");
        out.push_str("| Timestamp | Source | Mode | Volumes | Disk (MiB) | Operation ID |\n");
        out.push_str("| :--- | :--- | :--- | :--- | ---: | :--- |\n");
        for run in an.recent_runs.iter().take(10) {
            let _ = writeln!(
                out,
                "| {} | {} | {} | {} | {:.1} | {} |",
                md_cell(&run.ts),
                md_cell(&run.source),
                md_cell(&run.mode),
                md_cell(&run.volumes),
                run.disk_mib,
                md_cell(&run.op_id)
            );
        }
        out.push('\n');
    }

    out
}
