use super::super::types::{
    CurvePoint, CurveThreshold, DigestMemoryFileCacheDomain, QuantitativeCurve,
};
use super::super::window::ComputedWindowBounds;
use super::{DenseBucketIndex, short_bucket_label, summarize_series};
use crate::memory_file_cache::trend_io::for_each_trend_pt_windowed;
use crate::memory_file_cache::trend_types::McThresholds;
use maint_core::OutPaths;
use maint_core::config::Policy;
use maint_core::logging::parse_utc_datetime as parse_utc_flex;
use maint_core::math::{quantile, round_n};
use maint_core::store::RollingStore;
use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Default)]
struct McBucketsSoA {
    samples: Vec<usize>,
    used_sum: Vec<f64>,
    used_max: Vec<f64>,
    commit_sum: Vec<f64>,
    standby_min: Vec<Option<f64>>,
    copy_sum: Vec<f64>,
    copy_cnt: Vec<u32>,
    soft_sum: Vec<f64>,
    soft_cnt: Vec<u32>,
}

impl McBucketsSoA {
    fn with_len(n: usize) -> Self {
        Self {
            samples: vec![0; n],
            used_sum: vec![0.0; n],
            used_max: vec![0.0; n],
            commit_sum: vec![0.0; n],
            standby_min: vec![None; n],
            copy_sum: vec![0.0; n],
            copy_cnt: vec![0; n],
            soft_sum: vec![0.0; n],
            soft_cnt: vec![0; n],
        }
    }
}

pub(super) fn aggregate_memory_and_cache(
    out_dir: &Path,
    pol: &Policy,
    compare_prev: bool,
    win: &ComputedWindowBounds,
) -> (DigestMemoryFileCacheDomain, Vec<QuantitativeCurve>) {
    let trend_path = OutPaths::new(out_dir).runtime_trend();
    let cfg = McThresholds::from_policy(pol);
    let cutoff = if compare_prev {
        win.prev_from_utc
    } else {
        win.from_utc
    };
    let bucket_index = DenseBucketIndex::from_window(win);
    let mut cur_buckets = McBucketsSoA::with_len(win.resolved.bucket_keys.len());
    let (mut prev_copy_sum, mut prev_copy_cnt) = (0.0_f64, 0usize);
    let (mut prev_used_sum, mut prev_used_cnt) = (0.0_f64, 0usize);
    let (mut cur_used_sum, mut cur_used_cnt) = (0.0_f64, 0usize);
    let (mut cur_commit_sum, mut cur_commit_cnt) = (0.0_f64, 0usize);
    let mut cur_copy_hits = Vec::new();
    let (mut cur_soft_sum, mut cur_soft_cnt) = (0.0_f64, 0usize);
    let mut min_sb = f64::INFINITY;
    let mut max_used = 0.0_f64;
    let mut max_pin = 0.0_f64;
    let mut total_samples = 0usize;

    for_each_trend_pt_windowed(&trend_path, &cfg, Some(cutoff), false, |p| {
        let p_used = f64::from(p.used_gib);
        let p_commit = f64::from(p.commit_pct);
        let p_pin = f64::from(p.pages_in_sec);
        let p_sb = p.standby_gib.get();
        let p_copy = p.copy_hit_pct.get();
        let p_soft = p.soft_hit_pct.get();
        let likely_copy = p.flags.likely_active_copy();
        if compare_prev && p.dt >= win.prev_from_utc && p.dt < win.prev_to_utc {
            prev_used_sum += p_used;
            prev_used_cnt += 1;
            if likely_copy && let Some(ch) = p_copy {
                prev_copy_sum += ch;
                prev_copy_cnt += 1;
            }
            return;
        }
        if p.dt < win.from_utc || p.dt > win.to_utc {
            return;
        }
        total_samples += 1;
        cur_used_sum += p_used;
        cur_used_cnt += 1;
        cur_commit_sum += p_commit;
        cur_commit_cnt += 1;
        max_used = max_used.max(p_used);
        max_pin = max_pin.max(p_pin);
        if let Some(sb) = p_sb {
            min_sb = min_sb.min(sb);
        }
        if likely_copy && let Some(ch) = p_copy {
            cur_copy_hits.push(ch);
        }
        if let Some(sh) = p_soft {
            cur_soft_sum += sh;
            cur_soft_cnt += 1;
        }

        if let Some(bi) = bucket_index.index_of(p.dt) {
            cur_buckets.samples[bi] += 1;
            cur_buckets.used_sum[bi] += p_used;
            cur_buckets.used_max[bi] = cur_buckets.used_max[bi].max(p_used);
            cur_buckets.commit_sum[bi] += p_commit;
            if let Some(sb) = p_sb {
                cur_buckets.standby_min[bi] =
                    Some(cur_buckets.standby_min[bi].map_or(sb, |m| m.min(sb)));
            }
            if likely_copy && let Some(ch) = p_copy {
                cur_buckets.copy_sum[bi] += ch;
                cur_buckets.copy_cnt[bi] += 1;
            }
            if let Some(sh) = p_soft {
                cur_buckets.soft_sum[bi] += sh;
                cur_buckets.soft_cnt[bi] += 1;
            }
        }
    });

    #[derive(Deserialize, Serialize)]
    struct SpikeTsRow {
        #[serde(default)]
        ts: String,
    }
    let spikes_p = OutPaths::new(out_dir).resource_spikes();
    let mut spike_events = 0usize;
    RollingStore::<SpikeTsRow>::new(&spikes_p, 0).for_each_tail_until(10_000, |r| {
        if let Some(dt) = parse_utc_flex(&r.ts) {
            if dt < win.from_utc {
                return true;
            }
            if dt <= win.to_utc {
                spike_events += 1;
            }
        }
        false
    });

    let mut used_pts = Vec::with_capacity(win.resolved.bucket_keys.len());
    let mut sb_pts = Vec::with_capacity(win.resolved.bucket_keys.len());
    let mut hit_pts = Vec::with_capacity(win.resolved.bucket_keys.len());
    for (i, bk) in win.resolved.bucket_keys.iter().enumerate() {
        let lbl = short_bucket_label(bk, &win.bucket_kind);
        let samples = cur_buckets.samples[i];
        used_pts.push(CurvePoint {
            bucket: bk.clone(),
            label: lbl.clone(),
            value: (samples > 0).then(|| round_n(cur_buckets.used_sum[i] / samples as f64, 2)),
            prev_value: None,
            secondary: (samples > 0)
                .then(|| round_n(cur_buckets.commit_sum[i] / samples as f64, 1)),
            min: None,
            max: (samples > 0).then(|| round_n(cur_buckets.used_max[i], 2)),
        });
        sb_pts.push(CurvePoint {
            bucket: bk.clone(),
            label: lbl.clone(),
            value: cur_buckets.standby_min[i].map(|v| round_n(v, 2)),
            prev_value: None,
            secondary: None,
            min: None,
            max: None,
        });
        let cc = cur_buckets.copy_cnt[i];
        let avg_c = (cc > 0).then(|| round_n(cur_buckets.copy_sum[i] / f64::from(cc), 1));
        let sc = cur_buckets.soft_cnt[i];
        let avg_s = (sc > 0).then(|| round_n(cur_buckets.soft_sum[i] / f64::from(sc), 1));
        hit_pts.push(CurvePoint {
            bucket: bk.clone(),
            label: lbl,
            value: avg_c,
            prev_value: None,
            secondary: avg_s,
            min: None,
            max: None,
        });
    }

    let prev_copy_mean =
        (prev_copy_cnt > 0).then(|| round_n(prev_copy_sum / prev_copy_cnt as f64, 1));
    let prev_used_mean =
        (prev_used_cnt > 0).then(|| round_n(prev_used_sum / prev_used_cnt as f64, 2));
    let avg_copy_hit_pct = (!cur_copy_hits.is_empty()).then(|| {
        round_n(
            cur_copy_hits.iter().sum::<f64>() / cur_copy_hits.len() as f64,
            1,
        )
    });

    let domain = DigestMemoryFileCacheDomain {
        samples: total_samples,
        active_copy_samples: cur_copy_hits.len(),
        avg_used_ram_gib: (cur_used_cnt > 0)
            .then(|| round_n(cur_used_sum / cur_used_cnt as f64, 2)),
        max_used_ram_gib: (cur_used_cnt > 0).then(|| round_n(max_used, 2)),
        avg_commit_pct: (cur_commit_cnt > 0)
            .then(|| round_n(cur_commit_sum / cur_commit_cnt as f64, 1)),
        min_standby_gib: min_sb.is_finite().then(|| round_n(min_sb, 2)),
        avg_copy_hit_pct,
        p10_copy_hit_pct: quantile(&cur_copy_hits, 0.10).map(|v| round_n(v, 1)),
        avg_soft_hit_pct: (cur_soft_cnt > 0)
            .then(|| round_n(cur_soft_sum / cur_soft_cnt as f64, 1)),
        max_pages_in_sec: round_n(max_pin, 1),
        spike_events,
        mem_vram_reclaimed_gib: 0.0,
    };

    let used_stats = summarize_series(&used_pts, false, None, prev_used_mean);
    let sb_stats = summarize_series(&sb_pts, false, None, None);
    let hit_stats = summarize_series(&hit_pts, false, None, prev_copy_mean);

    let curves = vec![
        QuantitativeCurve {
            id: "mem_used_ram_gib".to_owned(),
            title: "RAM Used Avg / Peak and Commit%".to_owned(),
            domain: "memory_file_cache".to_owned(),
            metric_kind: "gauge".to_owned(),
            aggregation: "mean".to_owned(),
            unit: "GiB".to_owned(),
            secondary_unit: Some("Commit%".to_owned()),
            thresholds: Vec::new(),
            points: used_pts,
            stats: used_stats,
        },
        QuantitativeCurve {
            id: "mem_standby_min_gib".to_owned(),
            title: "Minimum Standby Page Cache Pool".to_owned(),
            domain: "memory_file_cache".to_owned(),
            metric_kind: "gauge".to_owned(),
            aggregation: "min".to_owned(),
            unit: "GiB".to_owned(),
            secondary_unit: None,
            thresholds: vec![CurveThreshold {
                label: format!("SQUEEZE_{:.1}GiB", cfg.sb_warn_gib),
                value: cfg.sb_warn_gib,
                severity: "red".to_owned(),
            }],
            points: sb_pts,
            stats: sb_stats,
        },
        QuantitativeCurve {
            id: "file_cache_hit_pct".to_owned(),
            title: "Active File-Cache CopyRead Hit%".to_owned(),
            domain: "memory_file_cache".to_owned(),
            metric_kind: "ratio".to_owned(),
            aggregation: "mean".to_owned(),
            unit: "%".to_owned(),
            secondary_unit: Some("SoftHit%".to_owned()),
            thresholds: vec![CurveThreshold {
                label: format!("WARN_{:.0}%", cfg.copy_warn_pct),
                value: cfg.copy_warn_pct,
                severity: "yellow".to_owned(),
            }],
            points: hit_pts,
            stats: hit_stats,
        },
    ];

    (domain, curves)
}
