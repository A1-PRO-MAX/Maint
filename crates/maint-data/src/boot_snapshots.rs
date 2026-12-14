//! OS-agnostic deduplicated boot snapshot store (`boot-snapshots.jsonl`) synchronized via PAL [`maint_core::LockPort`].

use maint_core::error::Result;
use maint_core::logging::{for_each_any_log_line, parse_utc_datetime as parse_utc_flex};
use maint_core::sync::named_mutex_key;
use maint_core::{TimeDelta, UtcTimestamp};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::Path;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BootSnapshotSaveResult {
    pub changed: bool,
    pub rows: usize,
    pub before: usize,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(default, rename_all = "camelCase")]
struct BootSnapshotRow {
    boot_time_utc: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    captured_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    uptime_hours: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    core_boot_priv_gb: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    early_app_priv_gb: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    used_gb: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    available_gb: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    free_zero_gb: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    standby_gb: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    compressed_mb: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    commit_pct: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    non_paged_gb: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    paged_gb: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pagefile_peak_mb: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    hiberboot_enabled: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sys_main_state: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    core_top_families: Option<Vec<Value>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    early_top_families: Option<Vec<Value>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    peak_used_gb: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    peak_commit_pct: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    peak_compressed_mb: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    peak_boot_cpu_pct: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    peak_handle_count: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    handle_count: Option<u64>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    startup_offenders: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    boot_samples_count: Option<u64>,
    #[serde(flatten)]
    extra: BTreeMap<String, Value>,
}

fn parse_boot_dt_iso(raw: &str) -> Option<(UtcTimestamp, String)> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    let dt = parse_utc_flex(s)?;
    Some((dt, dt.to_iso_z()))
}

fn format_boot_iso(raw: &str) -> String {
    parse_boot_dt_iso(raw).map(|(_, s)| s).unwrap_or_default()
}

fn max_opt_f64(a: Option<f64>, b: Option<f64>) -> Option<f64> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.max(y)),
        (Some(x), None) | (None, Some(x)) => Some(x),
        (None, None) => None,
    }
}

fn merge_boot_snapshot_rows(
    existing: BootSnapshotRow,
    incoming: BootSnapshotRow,
) -> BootSnapshotRow {
    let cur_up = existing.uptime_hours.unwrap_or(f64::MAX);
    let new_up = incoming.uptime_hours.unwrap_or(f64::MAX);

    let peak_used = max_opt_f64(
        max_opt_f64(existing.peak_used_gb, existing.used_gb),
        max_opt_f64(incoming.peak_used_gb, incoming.used_gb),
    );
    let peak_commit = max_opt_f64(
        max_opt_f64(existing.peak_commit_pct, existing.commit_pct),
        max_opt_f64(incoming.peak_commit_pct, incoming.commit_pct),
    );
    let peak_comp = max_opt_f64(
        max_opt_f64(existing.peak_compressed_mb, existing.compressed_mb),
        max_opt_f64(incoming.peak_compressed_mb, incoming.compressed_mb),
    );
    let peak_cpu = max_opt_f64(existing.peak_boot_cpu_pct, incoming.peak_boot_cpu_pct);
    let peak_handles = max_opt_f64(
        max_opt_f64(
            existing.peak_handle_count.map(|v| v as f64),
            existing.handle_count.map(|v| v as f64),
        ),
        max_opt_f64(
            incoming.peak_handle_count.map(|v| v as f64),
            incoming.handle_count.map(|v| v as f64),
        ),
    );
    let early_app = if cur_up <= 0.25 && new_up <= 0.25 {
        max_opt_f64(existing.early_app_priv_gb, incoming.early_app_priv_gb)
    } else {
        None
    };

    let mut offenders: Vec<String> = Vec::new();
    for item in existing
        .startup_offenders
        .iter()
        .chain(incoming.startup_offenders.iter())
    {
        if !offenders.iter().any(|x| x == item) {
            offenders.push(item.clone());
        }
    }
    let c1 = existing.boot_samples_count.unwrap_or(1);
    let c2 = incoming.boot_samples_count.unwrap_or(1);

    let (mut base, other) = if new_up < cur_up {
        (incoming, existing)
    } else {
        (existing, incoming)
    };

    if base.used_gb.is_none_or(|x| x <= 0.0) && other.used_gb.is_some() {
        base.used_gb = other.used_gb;
    }
    macro_rules! backfill_opt {
        ($field:ident) => {
            if base.$field.is_none() && other.$field.is_some() {
                base.$field = other.$field;
            }
        };
    }
    backfill_opt!(available_gb);
    backfill_opt!(free_zero_gb);
    backfill_opt!(standby_gb);
    backfill_opt!(compressed_mb);
    backfill_opt!(commit_pct);
    backfill_opt!(non_paged_gb);
    backfill_opt!(paged_gb);
    backfill_opt!(pagefile_peak_mb);
    backfill_opt!(hiberboot_enabled);
    if base.sys_main_state.as_deref().is_none_or(str::is_empty)
        && let Some(s) = other.sys_main_state.filter(|s| !s.is_empty())
    {
        base.sys_main_state = Some(s);
    }
    if base.core_top_families.as_ref().is_none_or(Vec::is_empty)
        && let Some(v) = other.core_top_families.filter(|v| !v.is_empty())
    {
        base.core_top_families = Some(v);
    }
    if base.early_top_families.as_ref().is_none_or(Vec::is_empty)
        && let Some(v) = other.early_top_families.filter(|v| !v.is_empty())
    {
        base.early_top_families = Some(v);
    }
    for (k, v) in other.extra {
        base.extra.entry(k).or_insert(v);
    }

    if let Some(v) = peak_used {
        base.peak_used_gb = Some(v);
    }
    if let Some(v) = peak_commit {
        base.peak_commit_pct = Some(v);
    }
    if let Some(v) = peak_comp {
        base.peak_compressed_mb = Some(v);
    }
    if let Some(v) = peak_cpu {
        base.peak_boot_cpu_pct = Some(v);
    }
    if let Some(v) = peak_handles {
        base.peak_handle_count = Some(v as u64);
    }
    if let Some(e) = early_app {
        base.early_app_priv_gb = Some(e);
    }
    if !offenders.is_empty() {
        offenders.truncate(8);
        base.startup_offenders = offenders;
    }
    base.boot_samples_count = Some(c1.saturating_add(c2).min(30));
    base
}

/// Deduplicate & bound `boot-snapshots.jsonl` keyed by `bootTimeUtc` keeping earliest baseline + running peak envelopes.
pub fn save_boot_snapshot_entry(
    boot_snap_path: &Path,
    new_entry: Option<&Value>,
    max_rows: usize,
    keep_days: i64,
) -> Result<BootSnapshotSaveResult> {
    let mtx_name = named_mutex_key(maint_core::config::catalog::IPC_MUTEX_BOOT_SNAPSHOTS);
    let mut out = BootSnapshotSaveResult {
        changed: false,
        rows: 0,
        before: 0,
    };
    maint_core::platform_ports()
        .lock
        .with_lock(&mtx_name, 1500, &mut || {
            let mut raw_lines: Vec<String> = Vec::new();
            let mut by_boot: BTreeMap<i64, (String, BootSnapshotRow)> = BTreeMap::new();

            let mut insert_row = |mut row: BootSnapshotRow| {
                let Some((b_dt, b_iso)) = parse_boot_dt_iso(&row.boot_time_utc) else {
                    return;
                };
                let ts = b_dt.timestamp();
                let existing_ts = by_boot.range((ts - 60)..=(ts + 60)).next().map(|(&k, _)| k);
                let cluster_ts = existing_ts.unwrap_or(ts);
                let target_iso = existing_ts
                    .and_then(|k| by_boot.get(&k).map(|(iso, _)| iso.clone()))
                    .unwrap_or(b_iso);
                row.boot_time_utc = target_iso.clone();
                if let Some(ref mut cap) = row.captured_at {
                    let cap_iso = format_boot_iso(cap);
                    if !cap_iso.is_empty() {
                        *cap = cap_iso;
                    }
                }
                match by_boot.remove(&cluster_ts) {
                    Some((iso, cur)) => {
                        by_boot.insert(cluster_ts, (iso, merge_boot_snapshot_rows(cur, row)));
                    }
                    None => {
                        by_boot.insert(cluster_ts, (target_iso, row));
                    }
                }
            };

            let _ = for_each_any_log_line(boot_snap_path, |bl| {
                if bl.trim().is_empty() {
                    return;
                }
                if let Ok(bo) = serde_json::from_str::<BootSnapshotRow>(bl) {
                    raw_lines.push(bl.to_owned());
                    insert_row(bo);
                } else {
                    raw_lines.push(bl.to_owned());
                }
            });
            if let Some(ent) = new_entry
                && let Ok(parsed) = maint_core::config::parse_json_value::<BootSnapshotRow>(ent)
            {
                insert_row(parsed);
            }

            let mut ordered: Vec<(String, BootSnapshotRow)> = by_boot.into_values().collect();
            if keep_days > 0 && ordered.len() > max_rows {
                let cut_iso = (UtcTimestamp::now() - TimeDelta::days(keep_days)).to_iso_z();
                ordered.retain(|(b, _)| b.as_str() >= cut_iso.as_str());
            }
            if max_rows > 0 && ordered.len() > max_rows {
                ordered = ordered.split_off(ordered.len() - max_rows);
            }
            let out_lines: Vec<String> = ordered
                .iter()
                .filter_map(|(_, v)| serde_json::to_string(v).ok())
                .collect();
            let changed = new_entry.is_some() || out_lines != raw_lines;
            let written_rows = if changed {
                maint_core::write_capped_lines(boot_snap_path, &out_lines, max_rows)?
            } else {
                ordered.len()
            };
            out = BootSnapshotSaveResult {
                changed,
                rows: written_rows,
                before: raw_lines.len(),
            };
            Ok(())
        })?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn boot_snapshots_merge_backfills_fields_and_preserves_peak_envelopes() {
        let Ok(td) = tempfile::tempdir() else { return };
        let p = td.path().join("boot-snapshots.jsonl");
        let early_sparse = json!({
            "bootTimeUtc": "2026-12-01T01:02:46Z",
            "capturedAt": "2026-12-01T01:04:00Z",
            "uptimeHours": 0.02,
            "coreBootPrivGb": 1.05,
            "earlyAppPrivGb": 0.04,
            "usedGb": 0.0
        });
        let spike_frame = json!({
            "bootTimeUtc": "2026-12-01T01:02:45Z",
            "capturedAt": "2026-12-01T01:08:00Z",
            "uptimeHours": 0.09,
            "usedGb": 11.8,
            "commitPct": 34.5,
            "standbyGb": 7.2,
            "earlyAppPrivGb": 2.4,
            "peakUsedGb": 11.8,
            "peakCommitPct": 34.5,
            "startupOffenders": ["MsMpEng#120(25s):850M"],
            "hiberbootEnabled": 0,
            "sysMainState": "Running/Automatic"
        });
        assert!(save_boot_snapshot_entry(&p, Some(&early_sparse), 10, 30).is_ok());
        let r2 = save_boot_snapshot_entry(&p, Some(&spike_frame), 10, 30);
        assert!(r2.is_ok_and(|res| res.rows == 1));
    }
}
