pub mod forecasts;
mod raw_ledger;
mod raw_types;

use super::ledger_io::reclaim_ledger_path;
use super::types::{
    StorageReclaimAnalytics, StorageReclaimCategorySummary, StorageReclaimDailyPoint,
    StorageReclaimInsight, StorageReclaimSourceSummary, StorageReclaimSummary,
};
use crate::json_extract::{val_f64, val_str};
use forecasts::{build_volume_forecasts_and_runways, pal_drive_free_gib, pal_fixed_volumes};
use maint_core::config::{AutoGcCfg, DEFAULT_WATERMARK_YELLOW_GB, Policy};
use maint_core::discovery::maint_exe_display;
use maint_core::error::Result;
use maint_core::logging::parse_utc_datetime as parse_utc_flex;
use maint_core::math::round_n;
use maint_core::{Severity, UtcTimestamp};
use raw_ledger::ingest_ledger_and_vol_snapshots;
use raw_types::{DayAcc, TraceSlots4};
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::Path;

/// Compute pure read-only multi-day storage reclaim analytics across volumes, LZX, RAM & VRAM.
pub fn get_maint_storage_reclaim_analytics(
    out_dir: &Path,
    main_dir: &Path,
    recent_limit: usize,
) -> Result<StorageReclaimAnalytics> {
    let pol_opt = maint_core::pool::global_policy_pool()
        .snapshot_for(main_dir)
        .ok()
        .map(|s| s.policy);
    let sys_drv = pol_opt.as_deref().map_or_else(
        || {
            maint_core::platform_ports()
                .host_paths
                .default_system_root()
        },
        Policy::resolved_system_drive,
    );
    let dev_drv_opt = pol_opt
        .as_deref()
        .and_then(Policy::resolved_dev_drive_prefix);
    let outp = maint_core::OutPaths::new(out_dir);
    let now_utc = UtcTimestamp::now();
    let dev_key = dev_drv_opt
        .as_deref()
        .map(|d| d.trim_end_matches(':').to_owned())
        .unwrap_or_default();

    let mut st = ingest_ledger_and_vol_snapshots(
        &reclaim_ledger_path(out_dir),
        &outp.history_metrics(),
        &outp.runtime_trend(),
        &dev_key,
        now_utc,
        recent_limit,
    );

    let live_sys = pal_drive_free_gib(&sys_drv);
    let live_dev = dev_drv_opt.as_deref().and_then(pal_drive_free_gib);
    if live_sys.is_some() || live_dev.is_some() {
        st.add_vol_snap(&now_utc.to_iso_z(), live_sys, live_dev);
    }
    for vd in st.vol_by_day.keys() {
        st.day_map.entry(vd.clone()).or_insert_with(|| {
            let mut tr = TraceSlots4::default();
            tr.insert("audit/trend");
            DayAcc {
                traces: tr,
                ..Default::default()
            }
        });
    }

    let (mut cum_disk, mut cum_lzx, mut cum_mem, mut cum_vram) = (0.0, 0.0, 0.0, 0.0);
    let mut cum_by_vol_mib: BTreeMap<String, f64> = BTreeMap::new();
    let mut daily_series = Vec::new();
    for (day, dm) in &st.day_map {
        cum_disk += dm.disk_mib;
        cum_lzx += dm.lzx_mib;
        cum_mem += dm.mem_mib;
        cum_vram += dm.vram_mib;
        let mut day_vol_gib = BTreeMap::new();
        for (vk, &vmib) in &dm.by_volume_mib {
            day_vol_gib.insert(vk.clone(), round_n(vmib / 1024.0, 2));
            *cum_by_vol_mib.entry(vk.clone()).or_insert(0.0) += vmib;
        }
        let cum_vol_gib: BTreeMap<String, f64> = cum_by_vol_mib
            .iter()
            .map(|(k, &v)| (k.clone(), round_n(v / 1024.0, 2)))
            .collect();
        let vs = st.vol_by_day.get(day);
        daily_series.push(StorageReclaimDailyPoint {
            day: day.clone(),
            disk_runs: dm.disk_runs,
            mem_runs: dm.mem_runs,
            disk_gib: round_n(dm.disk_mib / 1024.0, 2),
            disk_mib: round_n(dm.disk_mib, 1),
            by_volume_gib: day_vol_gib,
            lzx_mib: round_n(dm.lzx_mib, 1),
            cum_disk_gib: round_n(cum_disk / 1024.0, 2),
            cum_by_volume_gib: cum_vol_gib,
            cum_lzx_gib: round_n(cum_lzx / 1024.0, 2),
            mem_mib: round_n(dm.mem_mib, 1),
            vram_mib: round_n(dm.vram_mib, 1),
            cum_mem_vram_gib: round_n((cum_mem + cum_vram) / 1024.0, 2),
            orphans: dm.orphans,
            system_free_end_gib: vs.and_then(|s| s.sys_gib),
            dev_free_end_gib: vs.and_then(|s| s.dev_gib),
            traces: dm.traces.to_vec(),
        });
    }

    let live_dev_size = if pol_opt
        .as_ref()
        .is_some_and(|p| p.autogc.normalized_watermark_mode() == "pct")
    {
        dev_drv_opt.as_deref().and_then(|dd| {
            let want = dd.trim_end_matches(['\\', '/']);
            pal_fixed_volumes()
                .into_iter()
                .find(|v| {
                    v.drive
                        .trim_end_matches(['\\', '/'])
                        .eq_ignore_ascii_case(want)
                })
                .map(|v| v.size_gb)
        })
    } else {
        None
    };

    let yellow_thresh = pol_opt.as_ref().map_or(DEFAULT_WATERMARK_YELLOW_GB, |p| {
        if p.autogc.normalized_watermark_mode() == "pct"
            && let Some(sz) = live_dev_size.filter(|&s| s > 0.0)
        {
            return round_n(sz * (p.autogc.resolved_watermark_yellow_pct() / 100.0), 2);
        }
        p.autogc.resolved_watermark_yellow_gb()
    });
    let (dev_burn_per_day, dev_days_to_yellow, volume_forecasts) =
        build_volume_forecasts_and_runways(
            out_dir,
            &sys_drv,
            dev_drv_opt.as_deref(),
            pol_opt.as_deref(),
            now_utc,
            &st.vol_series,
            st.last_dev_reclaim_ts,
            live_sys,
            live_dev,
            yellow_thresh,
        );

    let (mut pending_safe_gib, mut pending_total_gib, mut watermark, mut ag_gen) =
        (None, None, "UNKNOWN".to_owned(), None);
    if let Ok(ag) = maint_core::sync::read_json_no_bom::<Value>(&outp.autogc_latest_json()) {
        if let Some(sum) = ag.get("summary") {
            pending_safe_gib = val_f64(sum, "safeImmediateGib");
            pending_total_gib = val_f64(sum, "reclaimableGib");
        }
        if let Some(w) = val_str(&ag, "watermark") {
            watermark = w;
        }
        ag_gen = val_str(&ag, "generatedAt")
            .and_then(|s| parse_utc_flex(&s))
            .map(|d| d.to_iso_z());
    }
    watermark = forecasts::resolve_live_watermark_with_size(
        live_dev,
        live_dev_size,
        &watermark,
        pol_opt.as_ref().map(|p| &p.autogc),
    );

    let mut cats: Vec<raw_types::CatAcc> = st.cat_acc.into_values().collect();
    maint_core::sort_by_f64_key(&mut cats, true, |c| c.mib);
    let by_category: Vec<StorageReclaimCategorySummary> = cats
        .into_iter()
        .map(|c| {
            let denom = if c.realm == "DISK" {
                st.tot_disk_mib
            } else {
                (st.tot_mem_mib + st.tot_vram_mib).max(1.0)
            };
            StorageReclaimCategorySummary {
                category: c.category,
                realm: c.realm,
                volumes: c.volumes.into_iter().collect(),
                mib: round_n(c.mib, 1),
                gib: round_n(c.mib / 1024.0, 2),
                share_pct: if denom > 0.0 {
                    round_n(c.mib / denom * 100.0, 1)
                } else {
                    0.0
                },
                count: c.count,
                max_mib: round_n(c.max_mib, 1),
                last_ts: c.last_ts,
                samples: c.samples,
            }
        })
        .collect();

    let mut srcs: Vec<raw_types::SrcAcc> = st.src_acc.into_values().collect();
    srcs.sort_unstable_by(|a, b| {
        b.disk_mib
            .total_cmp(&a.disk_mib)
            .then_with(|| b.mem_mib.total_cmp(&a.mem_mib))
    });
    let by_source: Vec<StorageReclaimSourceSummary> = srcs
        .into_iter()
        .map(|s| StorageReclaimSourceSummary {
            source: s.source,
            runs: s.runs,
            disk_gib: round_n(s.disk_mib / 1024.0, 2),
            by_volume_gib: s
                .by_volume_mib
                .into_iter()
                .map(|(k, v)| (k, round_n(v / 1024.0, 2)))
                .collect(),
            mem_gib: round_n(s.mem_mib / 1024.0, 2),
            vram_gib: round_n(s.vram_mib / 1024.0, 2),
        })
        .collect();

    st.recent_runs.sort_by(|a, b| b.ts.cmp(&a.ts));

    let mut insights = Vec::new();
    if let Some(days) = dev_days_to_yellow
        && days <= 2.0
    {
        let dev_label = dev_drv_opt.as_deref().unwrap_or("workspace");
        insights.push(StorageReclaimInsight {
            code: "RECLAIM-VOLUME-RUNWAY".to_owned(),
            severity: Severity::Medium.as_str().to_owned(),
            message: format!(
                "Volume {dev_label} has {:.2} GiB free (burn {:.2} GiB/day), projected {days} days to YELLOW threshold ({yellow_thresh:.1} GiB)",
                live_dev.unwrap_or(0.0),
                dev_burn_per_day.unwrap_or(0.0)
            ),
            command: format!("{} storage-reclaim --agent-summary", maint_exe_display()),
        });
    }
    if let Some(safe) = pending_safe_gib
        && safe > 0.5
    {
        insights.push(StorageReclaimInsight {
            code: "RECLAIM-SAFE-PENDING".to_owned(),
            severity: Severity::Low.as_str().to_owned(),
            message: format!(
                "Safe reclaimable cache available: {safe:.2} GiB (total reclaimable {:.2} GiB)",
                pending_total_gib.unwrap_or(safe)
            ),
            command: format!(
                "{} storage-reclaim --all-safe --approve --agent-summary",
                maint_exe_display()
            ),
        });
    }
    if st.tot_lzx_mib >= 500.0 {
        insights.push(StorageReclaimInsight {
            code: "RECLAIM-LZX-EFFICIENCY".to_owned(),
            severity: Severity::Info.as_str().to_owned(),
            message: format!(
                "Lossless transparent LZX compression saved {:.2} GiB on volume {sys_drv}",
                round_n(st.tot_lzx_mib / 1024.0, 2)
            ),
            command: String::new(),
        });
    }

    let by_volume_gib: BTreeMap<String, f64> = st
        .vol_acc
        .into_iter()
        .map(|(k, v)| (k, round_n(v / 1024.0, 2)))
        .collect();

    Ok(StorageReclaimAnalytics {
        schema_version: "2.0".to_owned(),
        generated_at: now_utc.to_iso_z(),
        contract: "tz=UTC-ISO8601; units=GiB/MiB; dedup=eventId+opId+logRef; realms=DISK+MEM; traceableTo=gc-ledger.jsonl+rawLogs".to_owned(),
        summary: StorageReclaimSummary {
            days_observed: daily_series.len(),
            first_day: daily_series.first().map(|d| d.day.clone()),
            last_day: daily_series.last().map(|d| d.day.clone()),
            total_events: st.total_events,
            disk_runs: st.disk_runs,
            mem_runs: st.mem_runs,
            cum_disk_gib: round_n(st.tot_disk_mib / 1024.0, 2),
            cum_disk_mib: round_n(st.tot_disk_mib, 1),
            by_volume_gib: by_volume_gib.clone(),
            cum_lzx_gib: round_n(st.tot_lzx_mib / 1024.0, 2),
            cum_mem_gib: round_n(st.tot_mem_mib / 1024.0, 2),
            cum_vram_gib: round_n(st.tot_vram_mib / 1024.0, 2),
            orphans_pruned: st.tot_orphans,
            last_24h_disk_gib: round_n(st.last24_disk_mib / 1024.0, 2),
            last_7d_disk_gib: round_n(st.last7d_disk_mib / 1024.0, 2),
            avg_daily_7d_gib: round_n((st.last7d_disk_mib / 1024.0) / 7.0, 2),
            last_24h_mem_gib: round_n(st.last24_mem_mib / 1024.0, 2),
            last_7d_mem_gib: round_n(st.last7d_mem_mib / 1024.0, 2),
            live_system_free_gib: live_sys,
            live_dev_free_gib: live_dev,
            watermark,
            pending_safe_gib,
            pending_total_gib,
            auto_reclaim_updated_at: ag_gen,
            volume_forecasts,
        },
        by_volume_gib,
        by_source,
        by_category,
        daily_series,
        recent_runs: st.recent_runs,
        insights,
    })
}

/// Match canonical `*NtfsCompact` categories.
#[must_use]
#[doc(hidden)]
pub fn is_lzx_category(cat: &str) -> bool {
    cat.contains("NtfsCompact")
}

#[must_use]
#[doc(hidden)]
pub fn resolve_live_watermark_with_size(
    live_dev: Option<f64>,
    live_dev_size: Option<f64>,
    cached_watermark: &str,
    autogc_cfg: Option<&AutoGcCfg>,
) -> String {
    forecasts::resolve_live_watermark_with_size(
        live_dev,
        live_dev_size,
        cached_watermark,
        autogc_cfg,
    )
}
