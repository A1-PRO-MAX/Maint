use super::trend_io::RawHistMetricRow;
use super::trend_types::{McBootRawRow, McThresholds, TrendPt};
use super::types::{DailyMcPoint, McBootBaseline};
use maint_core::logging::parse_utc_datetime as parse_utc_flex;
use maint_core::math::round_n;
use std::collections::BTreeMap;

pub(super) fn build_daily_and_boot_series(
    all_trend: &[TrendPt],
    raw_hist: &[RawHistMetricRow],
    raw_boot: Vec<McBootRawRow>,
    cfg: &McThresholds,
) -> (Vec<DailyMcPoint>, Vec<McBootBaseline>) {
    #[derive(Default)]
    struct DayAcc {
        trend_cnt: usize,
        hist_cnt: usize,
        active_copy_cnt: usize,
        low_hit_cnt: usize,
        hard_fault_cnt: usize,
        copy_sum: f64,
        soft_cnt: usize,
        soft_sum: f64,
        used_sum: f64,
        used_max: f64,
        commit_sum: f64,
        sb: maint_core::RunningStats,
        sb_real: maint_core::RunningStats,
        max_pin: f64,
        boot_core: Option<f64>,
    }
    let mut day_map: BTreeMap<String, DayAcc> = BTreeMap::new();
    for pt in all_trend {
        let day_s = pt.day_slice();
        let dm = if let Some(existing) = day_map.get_mut(day_s) {
            existing
        } else {
            day_map.entry(day_s.to_owned()).or_default()
        };
        dm.trend_cnt += 1;
        let pt_used = f64::from(pt.used_gib);
        dm.used_sum += pt_used;
        if pt_used > dm.used_max {
            dm.used_max = pt_used;
        }
        dm.commit_sum += f64::from(pt.commit_pct);
        if let Some(sb) = pt.standby_gib.get() {
            dm.sb.record(sb);
            if !pt.flags.is_cold_empty() {
                dm.sb_real.record(sb);
            }
        }
        let pt_pin = f64::from(pt.pages_in_sec);
        if pt_pin > dm.max_pin {
            dm.max_pin = pt_pin;
        }
        if pt_pin >= cfg.cm_pages_warn {
            dm.hard_fault_cnt += 1;
        }
        if (pt.flags.high_ops_copy()
            || (pt.flags.copy_active().is_none() && pt.flags.likely_active_copy()))
            && let Some(ch) = pt.copy_hit_pct.get()
        {
            dm.active_copy_cnt += 1;
            dm.copy_sum += ch;
            if ch < cfg.copy_warn_pct {
                dm.low_hit_cnt += 1;
            }
        }
        if let Some(sh) = pt.soft_hit_pct.get() {
            dm.soft_cnt += 1;
            dm.soft_sum += sh;
        }
    }
    for hm in raw_hist {
        let Some(hdt) = hm.ts.as_deref().and_then(parse_utc_flex) else {
            continue;
        };
        let dm = day_map.entry(hdt.to_ymd()).or_default();
        dm.hist_cnt += 1;
        let h_used = hm.mem_used_gib;
        if let Some(mu) = h_used {
            if dm.trend_cnt == 0 {
                dm.used_sum += mu;
            }
            if mu > dm.used_max {
                dm.used_max = mu;
            }
        }
        if let Some(cp) = hm.commit_pct
            && dm.trend_cnt == 0
        {
            dm.commit_sum += cp;
        }
        let sbv = hm.standby_gib;
        let fzv = hm.free_zero_gib;
        let hm_cold = sbv.is_some_and(|s| s < cfg.sb_warn_gib)
            && (fzv.is_some_and(|f| f >= cfg.sb_max_fz_gib)
                || (fzv.is_none() && h_used.is_some_and(|u| u < 12.0)));
        if let Some(s) = sbv {
            dm.sb.record(s);
            if !hm_cold {
                dm.sb_real.record(s);
            }
        }
        if let Some(pin) = hm.pages_in_sec
            && pin > dm.max_pin
        {
            dm.max_pin = pin;
        }
        if let Some(cb) = hm.core_boot_priv_gib {
            dm.boot_core = Some(cb);
        }
    }

    let daily_series: Vec<DailyMcPoint> = day_map
        .into_iter()
        .map(|(day, dm)| {
            let denom_u = if dm.trend_cnt > 0 {
                dm.trend_cnt
            } else {
                dm.hist_cnt.max(1)
            };
            DailyMcPoint {
                day,
                samples: dm.trend_cnt + dm.hist_cnt,
                trend_samples: dm.trend_cnt,
                active_copy_count: dm.active_copy_cnt,
                avg_copy_hit_pct: if dm.active_copy_cnt > 0 {
                    Some(round_n(dm.copy_sum / dm.active_copy_cnt as f64, 1))
                } else {
                    None
                },
                avg_soft_hit_pct: if dm.soft_cnt > 0 {
                    Some(round_n(dm.soft_sum / dm.soft_cnt as f64, 1))
                } else {
                    None
                },
                low_hit_count: dm.low_hit_cnt,
                hard_fault_count: dm.hard_fault_cnt,
                avg_used_gib: round_n(dm.used_sum / denom_u as f64, 2),
                max_used_gib: round_n(dm.used_max, 2),
                avg_commit_pct: round_n(dm.commit_sum / denom_u as f64, 1),
                min_standby_gib: dm.sb_real.min.or(dm.sb.min).map(|v| round_n(v, 2)),
                max_pages_in_sec: round_n(dm.max_pin, 1),
                core_boot_gib: dm.boot_core,
            }
        })
        .collect();

    let mut sorted_boots = raw_boot;
    sorted_boots.sort_by(|a, b| {
        a.boot_time_utc
            .as_deref()
            .unwrap_or_default()
            .cmp(b.boot_time_utc.as_deref().unwrap_or_default())
    });
    let boot_skip = sorted_boots.len().saturating_sub(10);
    let boot_baseline: Vec<McBootBaseline> = sorted_boots
        .into_iter()
        .skip(boot_skip)
        .map(|b| {
            let core_top = b
                .core_top_families
                .iter()
                .take(3)
                .map(|f| {
                    format!(
                        "{}:{}MiB",
                        f.family.as_deref().unwrap_or_default(),
                        f.priv_mb.unwrap_or(0.0).round() as i64
                    )
                })
                .collect::<Vec<_>>()
                .join(",");
            McBootBaseline {
                boot_time_utc: b.boot_time_utc.unwrap_or_default(),
                core_boot_priv_gib: b.core_boot_priv_gb.unwrap_or(0.0),
                early_app_priv_gib: b.early_app_priv_gb.unwrap_or(0.0),
                used_gib: b.used_gb.unwrap_or(0.0),
                compressed_mib: b.compressed_mb.unwrap_or(0.0),
                pagefile_peak_mib: b.pagefile_peak_mb.unwrap_or(0.0) as i64,
                sys_main_state: b.sys_main_state.unwrap_or_default(),
                hiberboot_enabled: b.hiberboot_enabled,
                core_top,
                peak_used_gib: b.peak_used_gb,
                peak_commit_pct: b.peak_commit_pct,
                peak_boot_cpu_pct: b.peak_boot_cpu_pct,
                startup_offenders: b.startup_offenders,
            }
        })
        .collect();

    (daily_series, boot_baseline)
}
