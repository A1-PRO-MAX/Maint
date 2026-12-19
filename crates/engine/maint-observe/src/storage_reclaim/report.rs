//! Pure read-only storage reclaim report builder & compact summary formatter (zero disk writes, zero Markdown).

use super::analytics::get_maint_storage_reclaim_analytics;
use super::ledger_io::reclaim_ledger_path;
use super::types::BuiltStorageReclaimReport;
use maint_core::error::Result;
use serde_json::{Value, json};
use std::path::Path;

/// Build an in-memory [`BuiltStorageReclaimReport`] DTO (pure read-only; artifact persistence lives in `maint-ops`).
pub fn build_maint_storage_reclaim_report(
    out_dir: &Path,
    main_dir: &Path,
) -> Result<BuiltStorageReclaimReport> {
    let analytics = get_maint_storage_reclaim_analytics(out_dir, main_dir, 15)?;
    Ok(BuiltStorageReclaimReport {
        analytics,
        ledger_path: reclaim_ledger_path(out_dir),
    })
}

/// Compact token-efficient JSON summary with full unambiguous keys (zero Markdown).
#[must_use]
pub fn format_storage_reclaim_agent_summary(built: &BuiltStorageReclaimReport) -> Value {
    let an = &built.analytics;
    let d14_skip = an.daily_series.len().saturating_sub(14);
    let daily: Vec<Value> = an.daily_series[d14_skip..]
        .iter()
        .map(|d| {
            json!({
                "day": d.day,
                "diskGib": d.disk_gib,
                "byVolumeGib": d.by_volume_gib,
                "lzxMib": d.lzx_mib,
                "cumDiskGib": d.cum_disk_gib,
                "cumMemVramGib": d.cum_mem_vram_gib,
                "systemFreeEndGib": d.system_free_end_gib,
                "devFreeEndGib": d.dev_free_end_gib,
            })
        })
        .collect();
    let top_categories: Vec<Value> = an
        .by_category
        .iter()
        .take(8)
        .map(|c| {
            json!({
                "category": c.category,
                "realm": c.realm,
                "gib": c.gib,
                "sharePct": c.share_pct,
                "count": c.count,
            })
        })
        .collect();
    json!({
        "ok": true,
        "schemaVersion": an.schema_version,
        "generatedAt": an.generated_at,
        "contract": an.contract,
        "summary": an.summary,
        "byVolumeGib": an.by_volume_gib,
        "bySource": an.by_source,
        "topCategories": top_categories,
        "daily": daily,
        "insights": an.insights,
        "ledgerPath": built.ledger_path.display().to_string(),
    })
}
