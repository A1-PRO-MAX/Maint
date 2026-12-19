use super::super::types::VolumeRunwayForecast;
use maint_core::UtcTimestamp;
use maint_core::config::{AutoGcCfg, Policy};
use maint_core::math::round_n;
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::Path;

pub(super) struct VolPt {
    pub ts: String,
    pub dt: UtcTimestamp,
    pub sys_free: Option<f64>,
    pub dev_free: Option<f64>,
}

pub(super) fn pal_drive_free_gib(drive: &str) -> Option<f64> {
    match maint_core::platform_ports()
        .fs_volume
        .query_drive_free_gb(drive)
    {
        maint_core::PortOutcome::Ok(gb) => Some(gb),
        maint_core::PortOutcome::Err(_) | maint_core::PortOutcome::Unsupported(_) => None,
    }
}

pub(super) fn pal_fixed_volumes() -> Vec<maint_core::VolumeSpaceInfo> {
    match maint_core::platform_ports().fs_volume.query_fixed_volumes() {
        maint_core::PortOutcome::Ok(vols) => vols,
        maint_core::PortOutcome::Err(_) | maint_core::PortOutcome::Unsupported(_) => Vec::new(),
    }
}

// ALLOW_REASON: forecast builder binds volume series, timestamps, and thresholds without allocating an extra parameter struct.
#[allow(clippy::too_many_arguments)]
pub(super) fn build_volume_forecasts_and_runways(
    out_dir: &Path,
    sys_drv: &str,
    dev_drv_opt: Option<&str>,
    pol_opt: Option<&Policy>,
    now_utc: UtcTimestamp,
    vol_series: &[VolPt],
    last_dev_reclaim_ts: Option<UtcTimestamp>,
    live_sys: Option<f64>,
    live_dev: Option<f64>,
    yellow_thresh: f64,
) -> (Option<f64>, Option<f64>, Vec<VolumeRunwayForecast>) {
    let mut ordered_dev: Vec<&VolPt> = vol_series
        .iter()
        .filter(|v| v.dev_free.is_some() && (now_utc - v.dt).num_seconds() <= 7 * 86_400)
        .collect();
    ordered_dev.sort_by(|a, b| a.ts.cmp(&b.ts));
    let mut dev_burn_per_day = None;
    let mut dev_days_to_yellow = None;
    if ordered_dev.len() >= 2
        && let Some(live_r_v) = live_dev
    {
        let mut used_post_gc = false;
        if let Some(lgc) = last_dev_reclaim_ts
            && let Some(anchor) = ordered_dev.iter().find(|v| v.dt >= lgc)
        {
            let post_days = (now_utc - anchor.dt).num_seconds() as f64 / 86_400.0;
            let post_drop = anchor.dev_free.unwrap_or(0.0) - live_r_v;
            if post_days >= 0.25 && post_drop > 0.3 {
                dev_burn_per_day = Some(round_n(post_drop / post_days, 2));
                used_post_gc = true;
            }
        }
        if !used_post_gc {
            let obs_days = (now_utc - ordered_dev[0].dt).num_seconds() as f64 / 86_400.0;
            if obs_days >= 0.25 {
                let mut net_consume = 0.0;
                let mut active_span = 0.0;
                for pair in ordered_dev.windows(2) {
                    let dt_step = (pair[1].dt - pair[0].dt).num_seconds() as f64 / 86_400.0;
                    if dt_step <= 0.0 {
                        continue;
                    }
                    let d_r = pair[0].dev_free.unwrap_or(0.0) - pair[1].dev_free.unwrap_or(0.0);
                    if d_r < -0.25 {
                        continue;
                    }
                    net_consume += d_r;
                    active_span += dt_step;
                }
                if active_span >= 0.25 && net_consume > 0.3 {
                    dev_burn_per_day = Some(round_n(net_consume / active_span, 2));
                }
            }
        }
        if let Some(burn) = dev_burn_per_day
            && burn > 0.01
        {
            let headroom = live_r_v - yellow_thresh;
            dev_days_to_yellow = Some(if headroom <= 0.0 {
                0.0
            } else {
                round_n(headroom / burn, 1)
            });
        }
    }

    let sys_burn_per_day: Option<f64> = {
        let mut ordered_sys: Vec<&VolPt> = vol_series
            .iter()
            .filter(|v| v.sys_free.is_some() && (now_utc - v.dt).num_seconds() <= 7 * 86_400)
            .collect();
        ordered_sys.sort_by(|a, b| a.ts.cmp(&b.ts));
        let mut out_b = None;
        if ordered_sys.len() >= 2 {
            let mut net_c = 0.0;
            let mut span_c = 0.0;
            for pair in ordered_sys.windows(2) {
                let dt_step = (pair[1].dt - pair[0].dt).num_seconds() as f64 / 86_400.0;
                if dt_step <= 0.0 {
                    continue;
                }
                let d_c = pair[0].sys_free.unwrap_or(0.0) - pair[1].sys_free.unwrap_or(0.0);
                if d_c < -0.25 {
                    continue;
                }
                net_c += d_c;
                span_c += dt_step;
            }
            if span_c >= 0.25 && net_c > 0.2 {
                out_b = Some(round_n(net_c / span_c, 2));
            }
        }
        out_b
    };

    let fixed_vols_now = pal_fixed_volumes();
    let gov_burn_emas: BTreeMap<String, f64> = maint_core::sync::read_json_no_bom::<Value>(
        &maint_core::OutPaths::new(out_dir).runtime_governor_state(),
    )
    .ok()
    .and_then(|v| v.get("volumeBurnEmas").cloned())
    .and_then(|v| maint_core::config::parse_json_value(&v).ok())
    .unwrap_or_default();

    let mut volume_forecasts = Vec::new();
    if let Some(cf) = live_sys {
        let sys_y = pol_opt.map_or_else(
            || {
                maint_core::config::ThresholdsCfg::default()
                    .resolved_system_volume_free_healthy_gib()
            },
            |p| p.thresholds.resolved_system_volume_free_healthy_gib(),
        );
        let sys_r = pol_opt.map_or_else(
            || {
                maint_core::config::ThresholdsCfg::default()
                    .resolved_system_volume_free_critical_gib()
            },
            |p| p.thresholds.resolved_system_volume_free_critical_gib(),
        );
        let eff_burn = sys_burn_per_day.or_else(|| gov_burn_emas.get(sys_drv).copied());
        let sys_days = eff_burn.and_then(|b| {
            (b > 0.01).then(|| {
                if cf <= sys_y {
                    0.0
                } else {
                    round_n((cf - sys_y) / b, 1)
                }
            })
        });
        volume_forecasts.push(VolumeRunwayForecast {
            volume_id: sys_drv.to_owned(),
            role: "system",
            free_gib: round_n(cf, 2),
            yellow_gib: sys_y,
            red_gib: sys_r,
            burn_gib_per_day: eff_burn,
            days_to_yellow: sys_days,
            watermark: if cf < sys_r {
                "RED"
            } else if cf < sys_y {
                "YELLOW"
            } else {
                "GREEN"
            },
        });
    }
    if let (Some(dd), Some(rf)) = (dev_drv_opt, live_dev) {
        let red_lim = pol_opt.map_or(20.0, |p| p.autogc.resolved_watermark_red_gb());
        let wm_s = if rf < red_lim {
            "RED"
        } else if rf < yellow_thresh {
            "YELLOW"
        } else {
            "GREEN"
        };
        let eff_r_burn = dev_burn_per_day.or_else(|| gov_burn_emas.get(dd).copied());
        volume_forecasts.push(VolumeRunwayForecast {
            volume_id: dd.to_owned(),
            role: "dev_drive",
            free_gib: round_n(rf, 2),
            yellow_gib: round_n(yellow_thresh, 2),
            red_gib: round_n(red_lim, 2),
            burn_gib_per_day: eff_r_burn,
            days_to_yellow: dev_days_to_yellow,
            watermark: wm_s,
        });
    }
    if let Some(pol) = pol_opt {
        let wy = pol.autogc.resolved_data_drive_yellow_gb();
        let wr = pol.autogc.resolved_data_drive_red_gb();
        for wd in pol.autogc.resolved_watched_data_drives() {
            if wd.eq_ignore_ascii_case(sys_drv)
                || dev_drv_opt.is_some_and(|d| d.eq_ignore_ascii_case(&wd))
            {
                continue;
            }
            if let Some(v) = fixed_vols_now.iter().find(|vol| {
                vol.drive
                    .trim_end_matches(['\\', '/'])
                    .eq_ignore_ascii_case(&wd)
            }) {
                let d_burn = gov_burn_emas.get(&wd).copied();
                let d_days = d_burn.and_then(|b| {
                    (b > 0.01).then(|| {
                        if v.free_gb <= wy {
                            0.0
                        } else {
                            round_n((v.free_gb - wy) / b, 1)
                        }
                    })
                });
                volume_forecasts.push(VolumeRunwayForecast {
                    volume_id: wd,
                    role: "watched_data",
                    free_gib: round_n(v.free_gb, 2),
                    yellow_gib: wy,
                    red_gib: wr,
                    burn_gib_per_day: d_burn,
                    days_to_yellow: d_days,
                    watermark: if v.free_gb < wr {
                        "RED"
                    } else if v.free_gb < wy {
                        "YELLOW"
                    } else {
                        "GREEN"
                    },
                });
            }
        }
    }
    (dev_burn_per_day, dev_days_to_yellow, volume_forecasts)
}

pub(super) fn resolve_live_watermark_with_size(
    live_dev: Option<f64>,
    live_dev_size: Option<f64>,
    cached_watermark: &str,
    autogc_cfg: Option<&AutoGcCfg>,
) -> String {
    if live_dev.is_some() {
        let default_cfg = AutoGcCfg::default();
        let cfg = autogc_cfg.unwrap_or(&default_cfg);
        return crate::json_extract::evaluate_dev_watermark(live_dev, live_dev_size, cfg)
            .to_owned();
    }
    if cached_watermark.trim().is_empty() {
        "UNKNOWN".to_owned()
    } else {
        cached_watermark.to_owned()
    }
}
