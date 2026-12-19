use super::series_daily::build_daily_and_boot_series;
use super::trend_io::{RawHistMetricRow, avg_opt};
use super::trend_types::{DriverNameInterner, McBootRawRow, McThresholds, TrendPt};
use super::types::{DailyMcPoint, HourlyMcPoint, McBootBaseline, McDriver, McSpikeRecord};
use crate::json_extract::val_f64;
use maint_core::FastHashMap;
use maint_core::math::{quantile, round_n};

pub(super) struct SeriesOutput {
    pub top_drivers: Vec<McDriver>,
    pub hourly_series: Vec<HourlyMcPoint>,
    pub daily_series: Vec<DailyMcPoint>,
    pub boot_baseline: Vec<McBootBaseline>,
}

pub(super) struct SeriesInput<'a> {
    pub win_trend: &'a [TrendPt],
    pub all_trend: &'a [TrendPt],
    pub win_spikes: &'a [&'a McSpikeRecord],
    pub raw_hist: &'a [RawHistMetricRow],
    pub raw_boot: Vec<McBootRawRow>,
    pub active_basis: &'a str,
    pub cfg: &'a McThresholds,
    pub interner: &'a DriverNameInterner,
}

pub(super) fn build_series_and_drivers(input: SeriesInput<'_>) -> SeriesOutput {
    let SeriesInput {
        win_trend,
        all_trend,
        win_spikes,
        raw_hist,
        raw_boot,
        active_basis,
        cfg,
        interner,
    } = input;

    struct DrvAcc {
        family: String,
        trend_hits: usize,
        spike_hits: usize,
        low_hit_hits: usize,
        sum_mib: f64,
        max_mib: f64,
    }
    let mut drv_acc: FastHashMap<String, DrvAcc> = FastHashMap::default();
    let mut row_fam_sum: FastHashMap<u16, f64> =
        FastHashMap::with_capacity_and_hasher(8, Default::default());
    for pt in win_trend {
        row_fam_sum.clear();
        for idx in 0..usize::from(pt.top3_len) {
            *row_fam_sum.entry(pt.top3_ids[idx]).or_insert(0.0) += f64::from(pt.top3_mib[idx]);
        }
        for idx in 0..usize::from(pt.top_fam3_len) {
            let e = row_fam_sum.entry(pt.top_fam3_ids[idx]).or_insert(0.0);
            let mvd = f64::from(pt.top_fam3_mib[idx]);
            if mvd > *e {
                *e = mvd;
            }
        }
        let active_low = (pt.flags.high_ops_copy()
            || (pt.flags.copy_active().is_none() && pt.flags.likely_active_copy()))
            && pt.copy_hit_pct.get().is_some_and(|h| h < cfg.copy_warn_pct);
        for (&id, &val_mib) in &row_fam_sum {
            let Some(fk) = interner.resolve(id) else {
                continue;
            };
            let da = if let Some(existing) = drv_acc.get_mut(fk) {
                existing
            } else {
                drv_acc.entry(fk.to_owned()).or_insert_with(|| DrvAcc {
                    family: fk.to_owned(),
                    trend_hits: 0,
                    spike_hits: 0,
                    low_hit_hits: 0,
                    sum_mib: 0.0,
                    max_mib: 0.0,
                })
            };
            da.trend_hits += 1;
            da.sum_mib += val_mib;
            if val_mib > da.max_mib {
                da.max_mib = val_mib;
            }
            if active_low {
                da.low_hit_hits += 1;
            }
        }
    }

    let mut sp_fam: FastHashMap<&str, f64> =
        FastHashMap::with_capacity_and_hasher(8, Default::default());
    for sp in win_spikes {
        sp_fam.clear();
        for trp in &sp.top_raw {
            let Some(fnm) = trp.get("family").and_then(serde_json::Value::as_str) else {
                continue;
            };
            if fnm.is_empty() {
                continue;
            }
            let pm = val_f64(trp, "privMb").unwrap_or(0.0);
            *sp_fam.entry(fnm).or_insert(0.0) += pm;
        }
        for (&fk, &val_mib) in &sp_fam {
            let da = if let Some(existing) = drv_acc.get_mut(fk) {
                existing
            } else {
                drv_acc.entry(fk.to_owned()).or_insert_with(|| DrvAcc {
                    family: fk.to_owned(),
                    trend_hits: 0,
                    spike_hits: 0,
                    low_hit_hits: 0,
                    sum_mib: 0.0,
                    max_mib: 0.0,
                })
            };
            da.spike_hits += 1;
            if val_mib > da.max_mib {
                da.max_mib = val_mib;
            }
        }
    }

    let drv_vals = maint_core::select_top_k_unstable_by(drv_acc.into_values(), 10, |a, b| {
        let sa = a.spike_hits * 5 + a.low_hit_hits * 3 + a.trend_hits;
        let sb = b.spike_hits * 5 + b.low_hit_hits * 3 + b.trend_hits;
        sb.cmp(&sa).then_with(|| b.max_mib.total_cmp(&a.max_mib))
    });
    let top_drivers: Vec<McDriver> = drv_vals
        .into_iter()
        .map(|d| {
            let avg_mib = if d.trend_hits > 0 {
                round_n(d.sum_mib / d.trend_hits as f64, 1)
            } else {
                round_n(d.max_mib, 1)
            };
            McDriver {
                family: d.family,
                trend_hits: d.trend_hits,
                spike_hits: d.spike_hits,
                low_hit_hits: d.low_hit_hits,
                avg_priv_mib: avg_mib,
                max_priv_mib: round_n(d.max_mib, 1),
                presence_pct: if win_trend.is_empty() {
                    0.0
                } else {
                    round_n(d.trend_hits as f64 / win_trend.len() as f64 * 100.0, 1)
                },
            }
        })
        .collect();

    let mut spike_by_hour: FastHashMap<&str, usize> = FastHashMap::default();
    for sp in win_spikes {
        *spike_by_hour.entry(sp.hour_key.as_ref()).or_insert(0) += 1;
    }
    let mut hour_slices: Vec<(&str, &[TrendPt])> = Vec::with_capacity(24);
    let mut end = win_trend.len();
    while end > 0 && hour_slices.len() < 24 {
        let hk = win_trend[end - 1].hour_key_slice();
        let mut start = end - 1;
        while start > 0 && win_trend[start - 1].hour_key_slice() == hk {
            start -= 1;
        }
        hour_slices.push((hk, &win_trend[start..end]));
        end = start;
    }
    hour_slices.reverse();

    let mut hourly_series = Vec::with_capacity(hour_slices.len());
    let mut high_ops_h: Vec<f64> = Vec::with_capacity(128);
    let mut exact_act_h: Vec<f64> = Vec::with_capacity(128);
    let mut reg_cnts: FastHashMap<&str, usize> =
        FastHashMap::with_capacity_and_hasher(8, Default::default());
    let mut drv_cnts: FastHashMap<u16, usize> =
        FastHashMap::with_capacity_and_hasher(16, Default::default());
    for (hk, grp) in hour_slices {
        #[inline]
        fn stats_avg(st: &maint_core::RunningStats, d: i32) -> Option<f64> {
            (st.count > 0).then(|| round_n(st.mean(), d))
        }
        #[inline]
        fn stats_min(st: &maint_core::RunningStats, d: i32) -> Option<f64> {
            st.min.map(|v| round_n(v, d))
        }
        #[inline]
        fn stats_max(st: &maint_core::RunningStats, d: i32) -> Option<f64> {
            st.max.map(|v| round_n(v, d))
        }

        high_ops_h.clear();
        exact_act_h.clear();
        reg_cnts.clear();
        drv_cnts.clear();
        let mut all_copy = maint_core::RunningStats::default();
        let mut soft = maint_core::RunningStats::default();
        let mut sb = maint_core::RunningStats::default();
        let mut sb_real = maint_core::RunningStats::default();
        let mut fz = maint_core::RunningStats::default();
        let mut used = maint_core::RunningStats::default();
        let mut commit = maint_core::RunningStats::default();
        let mut pin = maint_core::RunningStats::default();
        let mut comp = maint_core::RunningStats::default();

        for p in grp {
            if let Some(ch) = p.copy_hit_pct.get() {
                all_copy.record(ch);
                if p.flags.high_ops_copy() {
                    high_ops_h.push(ch);
                }
                if p.flags.copy_active() == Some(true)
                    || (p.flags.copy_active().is_none() && p.flags.likely_active_copy())
                {
                    exact_act_h.push(ch);
                }
            }
            if let Some(v) = p.soft_hit_pct.get() {
                soft.record(v);
            }
            if let Some(v) = p.standby_gib.get() {
                sb.record(v);
                if !p.flags.is_cold_empty() {
                    sb_real.record(v);
                }
            }
            if let Some(v) = p.free_zero_gib.get() {
                fz.record(v);
            }
            used.record(f64::from(p.used_gib));
            commit.record(f64::from(p.commit_pct));
            pin.record(f64::from(p.pages_in_sec));
            comp.record(f64::from(p.comp_mib));

            *reg_cnts.entry(p.regime.as_ref()).or_insert(0) += 1;
            if p.top_fam3_len > 0 {
                *drv_cnts.entry(p.top_fam3_ids[0]).or_insert(0) += 1;
            } else if p.top3_len > 0 {
                *drv_cnts.entry(p.top3_ids[0]).or_insert(0) += 1;
            }
        }
        let act_h = if !high_ops_h.is_empty() {
            &high_ops_h
        } else {
            &exact_act_h
        };
        let act_h_cnt = if active_basis == "ops_gated_delta" {
            high_ops_h.len()
        } else {
            exact_act_h.len()
        };
        let h_copy_avg = avg_opt(act_h, 1).or_else(|| stats_avg(&all_copy, 1));
        let h_copy_p10 = if !act_h.is_empty() {
            quantile(act_h, 0.10)
        } else {
            h_copy_avg
        };
        let dom_reg = reg_cnts
            .iter()
            .max_by_key(|kv| *kv.1)
            .map(|(&k, _)| k.to_owned())
            .unwrap_or_default();
        let top_drv = drv_cnts
            .iter()
            .max_by_key(|kv| *kv.1)
            .and_then(|(&id, _)| interner.resolve(id))
            .map_or_else(|| "-".to_owned(), str::to_owned);

        hourly_series.push(HourlyMcPoint {
            hour: hk.to_owned(),
            label: grp[0].hour_label_str().to_owned(),
            samples: grp.len(),
            active_copy_count: act_h_cnt,
            avg_copy_hit_pct: h_copy_avg,
            p10_copy_hit_pct: h_copy_p10,
            avg_soft_hit_pct: stats_avg(&soft, 1),
            avg_used_gib: stats_avg(&used, 2).unwrap_or(0.0),
            max_used_gib: stats_max(&used, 2).unwrap_or(0.0),
            avg_commit_pct: stats_avg(&commit, 1).unwrap_or(0.0),
            avg_standby_gib: stats_avg(&sb, 2),
            min_standby_gib: stats_min(&sb_real, 2).or_else(|| stats_min(&sb, 2)),
            min_free_zero_gib: stats_min(&fz, 2),
            max_pages_in_sec: stats_max(&pin, 1).unwrap_or(0.0),
            avg_comp_mib: stats_avg(&comp, 0).unwrap_or(0.0),
            spike_count: *spike_by_hour.get(hk).unwrap_or(&0),
            dominant_regime: dom_reg,
            top_driver: top_drv,
        });
    }

    let (daily_series, boot_baseline) =
        build_daily_and_boot_series(all_trend, raw_hist, raw_boot, cfg);

    SeriesOutput {
        top_drivers,
        hourly_series,
        daily_series,
        boot_baseline,
    }
}
