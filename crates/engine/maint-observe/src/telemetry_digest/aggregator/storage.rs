use super::super::types::{
    CurvePoint, DigestCategorySummary, DigestStorageReclaimDomain, DigestVolumeForecast,
    QuantitativeCurve,
};
use super::super::window::ComputedWindowBounds;
use super::{DenseBucketIndex, delta_pct, short_bucket_label, summarize_series};
use maint_core::config::Policy;
use maint_core::error::Result;
use maint_core::logging::parse_utc_datetime as parse_utc_flex;
use maint_core::math::round_n;
use std::collections::BTreeMap;
use std::path::Path;

#[derive(Default, Clone, Copy)]
struct ReclaimBucketAcc {
    disk_mib: f64,
    dev_mib: f64,
    lzx_mib: f64,
    non_empty: bool,
}

pub(super) fn aggregate_storage_and_reclaim(
    out_dir: &Path,
    main_dir: &Path,
    pol: &Policy,
    compare_prev: bool,
    win: &ComputedWindowBounds,
) -> Result<(DigestStorageReclaimDomain, Vec<QuantitativeCurve>, f64)> {
    let ledger_exists = crate::storage_reclaim::ledger_io::reclaim_ledger_path(out_dir).is_file();
    let ledger_rows = if ledger_exists {
        crate::storage_reclaim::ledger_io::read_storage_reclaim_ledger(out_dir)
    } else {
        Vec::new()
    };
    let reclaim_baseline = if ledger_exists {
        crate::storage_reclaim::analytics::get_maint_storage_reclaim_analytics(
            out_dir, main_dir, 10,
        )
        .ok()
    } else {
        None
    };

    let dev_idx: Option<usize> = pol
        .resolved_dev_drive_prefix()
        .and_then(|s| s.trim_end_matches(':').as_bytes().first().copied())
        .filter(|b| b.is_ascii_alphabetic())
        .map(|b| (b.to_ascii_uppercase() - b'A') as usize);

    let bucket_index = DenseBucketIndex::from_window(win);
    let mut cur_buckets = vec![ReclaimBucketAcc::default(); win.resolved.bucket_keys.len()];
    let mut prev_by_idx = vec![0.0_f64; win.resolved.bucket_keys.len()];
    let mut prev_has_val = vec![false; win.resolved.bucket_keys.len()];
    let mut runs = 0usize;
    let mut tot_disk_mib = 0.0_f64;
    let mut drive_mib_arr = [0.0_f64; 26];
    let mut extra_volumes_mib: BTreeMap<String, f64> = BTreeMap::new();
    let mut tot_lzx_mib = 0.0_f64;
    let mut tot_mem_vram_mib = 0.0_f64;
    let mut prev_disk_mib = 0.0_f64;

    struct CatAcc {
        mib: f64,
        count: usize,
        max_mib: f64,
        last_ts: String,
    }
    let mut cats: BTreeMap<String, CatAcc> = BTreeMap::new();
    let prev_span_secs = (win.prev_to_utc - win.prev_from_utc).num_seconds().max(1) as f64;
    let n_buckets = win.resolved.bucket_keys.len().max(1);

    for ev in &ledger_rows {
        let Some(dt) = parse_utc_flex(&ev.ts) else {
            continue;
        };
        if compare_prev
            && dt >= win.prev_from_utc
            && dt < win.prev_to_utc
            && ev.disk_reclaimed_mib > 0.0
        {
            prev_disk_mib += ev.disk_reclaimed_mib;
            let frac = ((dt - win.prev_from_utc).num_seconds().max(0) as f64) / prev_span_secs;
            let idx = ((frac * n_buckets as f64).floor() as usize).min(n_buckets - 1);
            if idx < prev_by_idx.len() {
                prev_by_idx[idx] += ev.disk_reclaimed_mib;
                prev_has_val[idx] = true;
            }
            continue;
        }
        if dt < win.from_utc || dt > win.to_utc {
            continue;
        }
        let Some(b_idx) = bucket_index.index_of(dt) else {
            continue;
        };
        let acc = &mut cur_buckets[b_idx];
        acc.non_empty = true;
        if ev.mem_reclaimed_mib > 0.0 || ev.vram_reclaimed_mib > 0.0 {
            tot_mem_vram_mib += ev.mem_reclaimed_mib + ev.vram_reclaimed_mib;
        }
        if ev.disk_reclaimed_mib > 0.0 {
            runs += 1;
            tot_disk_mib += ev.disk_reclaimed_mib;
            acc.disk_mib += ev.disk_reclaimed_mib;
        }
        for (drv_raw, &mib) in &ev.by_volume_mib {
            let trimmed = drv_raw.trim();
            if trimmed.eq_ignore_ascii_case("LZX") {
                tot_lzx_mib += mib;
                acc.lzx_mib += mib;
            } else {
                let b = trimmed.as_bytes();
                let single_idx = if b.first().is_some_and(u8::is_ascii_alphabetic)
                    && (b.len() == 1 || b.get(1) == Some(&b':'))
                {
                    Some((b[0].to_ascii_uppercase() - b'A') as usize)
                } else {
                    None
                };
                if let Some(d_i) = single_idx {
                    drive_mib_arr[d_i] += mib;
                    if dev_idx == Some(d_i) {
                        acc.dev_mib += mib;
                    }
                } else {
                    let dk = crate::storage_reclaim::ledger_io::volume_key(trimmed, trimmed);
                    if dk == "LZX" {
                        tot_lzx_mib += mib;
                        acc.lzx_mib += mib;
                    } else if !dk.is_empty() {
                        *extra_volumes_mib.entry(dk).or_insert(0.0) += mib;
                    }
                }
            }
        }
        for (cat, &mib) in &ev.by_category_mib {
            let entry = cats.entry(cat.clone()).or_insert(CatAcc {
                mib: 0.0,
                count: 0,
                max_mib: 0.0,
                last_ts: String::new(),
            });
            entry.mib += mib;
            entry.count += 1;
            if mib > entry.max_mib {
                entry.max_mib = mib;
            }
            if ev.ts > entry.last_ts {
                entry.last_ts = ev.ts.clone();
            }
        }
    }

    let top_categories: Vec<DigestCategorySummary> = maint_core::select_top_k_unstable_by(
        cats.into_iter().map(|(cat, a)| DigestCategorySummary {
            category: cat,
            mib: round_n(a.mib, 1),
            gib: round_n(a.mib / 1024.0, 2),
            share_pct: if tot_disk_mib > 0.0 {
                round_n(a.mib * 100.0 / tot_disk_mib, 1)
            } else {
                0.0
            },
            count: a.count,
            max_mib: round_n(a.max_mib, 1),
            last_ts: a.last_ts,
        }),
        10,
        |a, b| b.mib.total_cmp(&a.mib),
    );

    let mut daily_pts = Vec::with_capacity(win.resolved.bucket_keys.len());
    let mut cum_pts = Vec::with_capacity(win.resolved.bucket_keys.len());
    let mut lzx_pts = Vec::with_capacity(win.resolved.bucket_keys.len());
    let mut running_gib = 0.0_f64;

    for (i, bk) in win.resolved.bucket_keys.iter().enumerate() {
        let lbl = short_bucket_label(bk, &win.bucket_kind);
        let acc = cur_buckets[i];
        let gib = round_n(if acc.non_empty { acc.disk_mib } else { 0.0 } / 1024.0, 3);
        let lzx_gib = round_n(if acc.non_empty { acc.lzx_mib } else { 0.0 } / 1024.0, 4);
        let prev_gib = prev_has_val[i].then(|| round_n(prev_by_idx[i] / 1024.0, 3));
        running_gib = round_n(running_gib + gib, 3);
        daily_pts.push(CurvePoint {
            bucket: bk.clone(),
            label: lbl.clone(),
            value: Some(gib),
            prev_value: prev_gib,
            secondary: acc.non_empty.then(|| round_n(acc.dev_mib / 1024.0, 3)),
            min: None,
            max: None,
        });
        cum_pts.push(CurvePoint {
            bucket: bk.clone(),
            label: lbl.clone(),
            value: Some(running_gib),
            prev_value: None,
            secondary: None,
            min: None,
            max: None,
        });
        lzx_pts.push(CurvePoint {
            bucket: bk.clone(),
            label: lbl,
            value: Some(lzx_gib),
            prev_value: None,
            secondary: None,
            min: None,
            max: None,
        });
    }

    let reclaimed_gib = round_n(tot_disk_mib / 1024.0, 2);
    let reclaimed_prev_gib = if compare_prev {
        round_n(prev_disk_mib / 1024.0, 2)
    } else {
        0.0
    };
    let delta = compare_prev
        .then(|| delta_pct(reclaimed_gib, reclaimed_prev_gib))
        .flatten();
    let days_span = (win.resolved.duration_hours / 24.0).max(0.25);

    let mut by_volume_gib: BTreeMap<String, f64> = BTreeMap::new();
    for (idx, &mib) in drive_mib_arr.iter().enumerate() {
        if mib != 0.0 {
            let ch = (b'A' + idx as u8) as char;
            by_volume_gib.insert(ch.to_string(), round_n(mib / 1024.0, 2));
        }
    }
    for (k, mib) in extra_volumes_mib {
        by_volume_gib.insert(k, round_n(mib / 1024.0, 2));
    }

    let storage_domain = DigestStorageReclaimDomain {
        runs,
        reclaimed_gib,
        reclaimed_prev_gib,
        delta_pct: delta,
        by_volume_gib,
        lzx_saved_gib: round_n(tot_lzx_mib / 1024.0, 2),
        avg_daily_gib: round_n(reclaimed_gib / days_span, 2),
        pending_safe_gib: reclaim_baseline
            .as_ref()
            .and_then(|g| g.summary.pending_safe_gib),
        volume_forecasts: reclaim_baseline
            .map(|g| {
                g.summary
                    .volume_forecasts
                    .into_iter()
                    .map(|v| DigestVolumeForecast {
                        volume_id: v.volume_id,
                        role: v.role.to_owned(),
                        free_gib: v.free_gib,
                        yellow_gib: v.yellow_gib,
                        red_gib: v.red_gib,
                        burn_gib_per_day: v.burn_gib_per_day,
                        days_to_yellow: v.days_to_yellow,
                        watermark: v.watermark.to_owned(),
                    })
                    .collect()
            })
            .unwrap_or_default(),
        top_categories,
    };

    let daily_stats = summarize_series(
        &daily_pts,
        true,
        compare_prev.then_some(reclaimed_prev_gib),
        None,
    );
    let cum_stats = summarize_series(&cum_pts, false, None, None);
    let lzx_stats = summarize_series(&lzx_pts, true, None, None);

    let curves = vec![
        QuantitativeCurve {
            id: "storage_reclaimed_gib".to_owned(),
            title: "Storage Space Reclaimed per Bucket".to_owned(),
            domain: "storage_reclaim".to_owned(),
            metric_kind: "rate".to_owned(),
            aggregation: "sum".to_owned(),
            unit: "GiB".to_owned(),
            secondary_unit: Some("DevGiB".to_owned()),
            thresholds: Vec::new(),
            points: daily_pts,
            stats: daily_stats,
        },
        QuantitativeCurve {
            id: "storage_cumulative_gib".to_owned(),
            title: "Cumulative Storage Space Reclaimed".to_owned(),
            domain: "storage_reclaim".to_owned(),
            metric_kind: "cumulative".to_owned(),
            aggregation: "last".to_owned(),
            unit: "GiB".to_owned(),
            secondary_unit: None,
            thresholds: Vec::new(),
            points: cum_pts,
            stats: cum_stats,
        },
        QuantitativeCurve {
            id: "lzx_saved_gib".to_owned(),
            title: "Lossless Transparent Compression Space Saved".to_owned(),
            domain: "storage_reclaim".to_owned(),
            metric_kind: "rate".to_owned(),
            aggregation: "sum".to_owned(),
            unit: "GiB".to_owned(),
            secondary_unit: None,
            thresholds: Vec::new(),
            points: lzx_pts,
            stats: lzx_stats,
        },
    ];

    Ok((
        storage_domain,
        curves,
        round_n(tot_mem_vram_mib / 1024.0, 2),
    ))
}
