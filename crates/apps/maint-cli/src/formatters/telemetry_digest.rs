use super::{append_kv_table, fmt_opt_f64, md_cell};
use maint_ops::services::observe_api::telemetry_digest::BuiltTelemetryDigest;
use std::fmt::Write;

#[must_use]
pub(crate) fn format_telemetry_digest_markdown(built: &BuiltTelemetryDigest) -> String {
    let d = &built.digest;
    let k = &d.kpis;
    let mut out = String::from("# Telemetry Digest Summary\n\n");
    append_kv_table(
        &mut out,
        &[
            ("Generated At (UTC)", d.generated_at_utc.clone()),
            (
                "Window",
                format!(
                    "{} ({} -> {})",
                    d.window.label, d.window.from_utc, d.window.to_utc
                ),
            ),
            ("Bucket Granularity", d.window.bucket_kind.clone()),
            (
                "Storage Reclaimed",
                format!("{:.2} GiB", k.storage_reclaimed_gib),
            ),
            ("LZX Saved", format!("{:.2} GiB", k.lzx_saved_gib)),
            (
                "Memory/VRAM Reclaimed",
                format!("{:.2} GiB", k.mem_vram_reclaimed_gib),
            ),
            (
                "Avg Copy Cache Hit",
                fmt_opt_f64(k.avg_copy_hit_pct, 1, "%"),
            ),
            (
                "Audit Healthy Rate",
                fmt_opt_f64(k.audit_healthy_pct, 1, "%"),
            ),
            ("AI Requests", k.ai_requests.to_string()),
            ("AI Cache Hit Rate", format!("{:.1}%", k.ai_cache_hit_pct)),
            ("AI Spend", format!("${:.2}", k.ai_cost_usd)),
        ],
    );

    if !d.domains.storage_reclaim.volume_forecasts.is_empty() {
        out.push_str("## Volume Forecasts\n\n");
        out.push_str(
            "| Volume | Role | Free (GiB) | Burn (GiB/day) | Days to Yellow | Watermark |\n",
        );
        out.push_str("| :--- | :--- | ---: | ---: | ---: | :--- |\n");
        for vf in &d.domains.storage_reclaim.volume_forecasts {
            let _ = writeln!(
                out,
                "| {} | {} | {:.2} | {} | {} | {} |",
                md_cell(&vf.volume_id),
                md_cell(&vf.role),
                vf.free_gib,
                fmt_opt_f64(vf.burn_gib_per_day, 2, ""),
                fmt_opt_f64(vf.days_to_yellow, 1, ""),
                md_cell(&vf.watermark)
            );
        }
        out.push('\n');
    }

    if !d.insights.is_empty() {
        out.push_str("## Digest Insights\n\n");
        out.push_str("| Severity | Code | Message |\n| :--- | :--- | :--- |\n");
        for ins in &d.insights {
            let _ = writeln!(
                out,
                "| {} | {} | {} |",
                md_cell(&ins.severity),
                md_cell(&ins.code),
                md_cell(&ins.message)
            );
        }
        out.push('\n');
    }

    out
}
