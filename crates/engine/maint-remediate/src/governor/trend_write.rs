use maint_core::error::Result;
use maint_core::logging::parse_utc_datetime as parse_utc_flex;
use maint_core::sync::path_mutex_name;
use serde::Serialize;
use serde_json::Value;
use std::path::Path;

#[derive(Debug, Clone, Serialize)]
pub(super) struct TrendSaveResult {
    pub saved: bool,
    pub deduped: bool,
    pub rows: usize,
}

/// Append or dedup-replace latest scheduled entry into `runtime-trend.jsonl`, keeping at most `max_rows` lines.
pub(super) fn save_maint_runtime_trend_entry(
    trend_path: &Path,
    entry: &Value,
    max_rows: usize,
    min_scheduled_interval_sec: f64,
) -> Result<TrendSaveResult> {
    let slack = if max_rows >= 8 {
        (max_rows / 4).min(64)
    } else {
        0
    };
    let entry_row =
        maint_core::store::AuditHistoryRecord(entry.as_object().cloned().unwrap_or_default());
    let store = maint_core::RollingStore::<maint_core::store::AuditHistoryRecord>::new(
        trend_path, max_rows,
    )
    .with_compaction_slack(slack);
    let mtx = path_mutex_name(&trend_path.to_string_lossy());
    maint_core::with_named_lock(&mtx, 2500, || {
        let new_reason = entry_row
            .0
            .get("reason")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let new_dt = entry_row
            .0
            .get("ts")
            .and_then(Value::as_str)
            .and_then(parse_utc_flex);
        let (rows, deduped) = store.append_or_replace_last_capped(&entry_row, |last_obj| {
            if min_scheduled_interval_sec <= 0.0 || new_reason != "scheduled" {
                return false;
            }
            let l_reason = last_obj
                .0
                .get("reason")
                .and_then(Value::as_str)
                .unwrap_or_default();
            if !l_reason.is_empty() && l_reason != "scheduled" {
                return false;
            }
            if let (Some(ndt), Some(ldt)) = (
                new_dt,
                last_obj
                    .0
                    .get("ts")
                    .and_then(Value::as_str)
                    .and_then(parse_utc_flex),
            ) {
                let delta_s = (ndt - ldt).num_milliseconds() as f64 / 1000.0;
                delta_s >= 0.0 && delta_s < min_scheduled_interval_sec
            } else {
                false
            }
        })?;
        Ok(TrendSaveResult {
            saved: true,
            deduped,
            rows,
        })
    })
}
