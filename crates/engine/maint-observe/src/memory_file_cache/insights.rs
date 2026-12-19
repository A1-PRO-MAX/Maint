use super::trend_types::{McThresholds, TrendPt};
use super::types::{McDriver, McInsight, McNextAction, McSpikeRecord};
use crate::json_extract::val_bool;
use maint_core::math::round_n;
use maint_core::{Severity, UtcTimestamp};
use serde_json::Value;

pub(super) struct InsightsInput<'a> {
    pub now_utc: UtcTimestamp,
    pub all_trend: &'a [TrendPt],
    pub elev_snap: Option<&'a Value>,
    pub cache_miss_win: &'a [&'a McSpikeRecord],
    pub latest_pt: Option<&'a TrendPt>,
    pub max_rep_sec: Option<f64>,
    pub sb_squeeze_cnt: usize,
    pub max_pages_in: f64,
    pub avg_active_copy_hit: Option<f64>,
    pub p10_copy_hit: Option<f64>,
    pub low_copy_hit_cnt: usize,
    pub avg_soft_hit: Option<f64>,
    pub min_standby_gib: Option<f64>,
    pub top_drivers: &'a [McDriver],
    pub hours_to_standby_low: Option<f64>,
    pub eff_sb_slope: Option<f64>,
    pub hours_to_commit_warn: Option<f64>,
    pub used_slope_2h: Option<f64>,
    pub eff_commit_slope: Option<f64>,
    pub is_tail_recovering: bool,
    pub cfg: &'a McThresholds,
}

pub(super) struct InsightsOutput {
    pub insights: Vec<McInsight>,
    pub verdict: String,
    pub healthy: bool,
    pub next_actions: Vec<McNextAction>,
    pub max_pages_in_2h: Option<f64>,
    pub min_standby_2h: Option<f64>,
    pub recent_2h_cache_miss: usize,
    pub thrash_in_2h: usize,
}

pub(super) fn build_insights_and_verdict(inp: &InsightsInput<'_>) -> InsightsOutput {
    let InsightsInput {
        now_utc,
        all_trend,
        elev_snap,
        cache_miss_win,
        latest_pt,
        max_rep_sec,
        sb_squeeze_cnt,
        max_pages_in,
        avg_active_copy_hit,
        p10_copy_hit,
        low_copy_hit_cnt,
        avg_soft_hit,
        min_standby_gib,
        top_drivers,
        hours_to_standby_low,
        eff_sb_slope,
        hours_to_commit_warn,
        used_slope_2h,
        eff_commit_slope,
        is_tail_recovering,
        cfg,
    } = *inp;

    let mut max_pages_2h_raw: Option<f64> = None;
    let mut min_sb_non_cold: Option<f64> = None;
    let mut min_sb_any: Option<f64> = None;
    let mut thrash_in_2h = 0usize;
    for p in all_trend {
        if (now_utc - p.dt).num_seconds() > 7200 {
            continue;
        }
        let pin = f64::from(p.pages_in_sec);
        max_pages_2h_raw = Some(max_pages_2h_raw.map_or(pin, |m| m.max(pin)));
        if let Some(sb) = p.standby_gib.get() {
            min_sb_any = Some(min_sb_any.map_or(sb, |m| m.min(sb)));
            if !p.flags.is_cold_empty() {
                min_sb_non_cold = Some(min_sb_non_cold.map_or(sb, |m| m.min(sb)));
            }
        }
        if matches!(
            p.regime.as_ref(),
            "HARD_FAULT_BURST" | "STANDBY_SQUEEZE" | "REPURPOSE_THRASH"
        ) {
            thrash_in_2h += 1;
        }
    }
    let max_pages_in_2h = max_pages_2h_raw.map(|v| round_n(v, 1));
    let min_standby_2h = min_sb_non_cold.or(min_sb_any).map(|v| round_n(v, 2));
    let recent_2h_cache_miss = cache_miss_win
        .iter()
        .filter(|s| (now_utc - s.dt).num_seconds() <= 7200)
        .count();

    let mut insights: Vec<McInsight> = Vec::new();
    let mem_comp_enabled = elev_snap
        .as_ref()
        .and_then(|e| e.get("mmAgent"))
        .and_then(|m| val_bool(m, "memoryCompression"))
        .unwrap_or(true);
    if !mem_comp_enabled {
        insights.push(McInsight {
            code: "memory_cache.compression_disabled".to_owned(),
            severity: Severity::Medium.as_str().to_owned(),
            message: "OS memory compression is disabled; hard paging amplification risk increases under high load".to_owned(),
            command: format!(
                "{} uac-batch --plan <tune-memory-plan.json>",
                maint_core::discovery::maint_exe_display()
            ),
        });
    }
    let pin2h_disp = max_pages_in_2h.map_or_else(|| "n/a".to_owned(), |v| format!("{v}/s"));
    let sb2h_disp = min_standby_2h.map_or_else(|| "n/a".to_owned(), |v| format!("{v} GiB"));
    if recent_2h_cache_miss >= 2 || thrash_in_2h >= 2 {
        insights.push(McInsight {
            code: "memory_cache.cache_thrash".to_owned(),
            severity: Severity::Medium.as_str().to_owned(),
            message: format!(
                "Repeated hard-fault/cache thrashing in trailing 2h (cache_miss={recent_2h_cache_miss}, thrash_windows={thrash_in_2h}, 2h_peak_pages_in={pin2h_disp}, 2h_min_standby={sb2h_disp}, 24h_peak={max_pages_in}/s)"
            ),
            command: format!("{} governor --once", maint_core::discovery::maint_exe_display()),
        });
    } else if max_rep_sec.is_some_and(|r| r >= cfg.rep_thrash_lim) && sb_squeeze_cnt > 0 {
        insights.push(McInsight {
            code: "memory_cache.historical_thrash".to_owned(),
            severity: Severity::Low.as_str().to_owned(),
            message: format!(
                "Standby page repurpose thrashing observed in trailing 24h (max_repurposed={}/s, squeeze_count={sb_squeeze_cnt}, 24h_peak_pages_in={max_pages_in}/s, 2h_peak={pin2h_disp})",
                max_rep_sec.unwrap_or(0.0)
            ),
            command: String::new(),
        });
    }
    if let Some(avg_c) = avg_active_copy_hit
        && (avg_c < cfg.copy_warn_pct || p10_copy_hit.is_some_and(|p| p < 45.0))
    {
        let top_d = top_drivers
            .first()
            .map(|d| d.family.as_str())
            .unwrap_or("unknown");
        insights.push(McInsight {
            code: "memory_cache.low_copy_hit".to_owned(),
            severity: Severity::Medium.as_str().to_owned(),
            message: format!(
                "Active file-cache copy hit ratio is low (avg={avg_c}%, p10={}%, below {}% samples={low_copy_hit_cnt}, top_driver={top_d})",
                p10_copy_hit.unwrap_or(0.0),
                cfg.copy_warn_pct
            ),
            command: format!(
                "{} report memory-file-cache --agent-summary",
                maint_core::discovery::maint_exe_display()
            ),
        });
    }
    if let Some(avg_s) = avg_soft_hit
        && avg_s < cfg.soft_warn_pct
    {
        insights.push(McInsight {
            code: "memory_cache.low_soft_hit".to_owned(),
            severity: Severity::Medium.as_str().to_owned(),
            message: format!(
                "Standby/modified page soft-fault hit ratio is low (avg={avg_s}% < {}%)",
                cfg.soft_warn_pct
            ),
            command: format!(
                "{} audit --scope Quick --no-wsl --agent-summary",
                maint_core::discovery::maint_exe_display()
            ),
        });
    }
    let latest_sb_val = latest_pt
        .and_then(|p| p.standby_gib.get())
        .map(|v| round_n(v, 2));
    let latest_com_val = latest_pt.map_or(0.0, |p| round_n(f64::from(p.commit_pct), 1));
    let latest_sb_disp = latest_sb_val.map_or_else(|| "n/a".to_owned(), |v| format!("{v} GiB"));
    let sb_under_stress =
        latest_sb_val.is_some_and(|v| v < 8.0) || min_standby_2h.is_some_and(|v| v < 6.0);
    if sb_squeeze_cnt > 0 || (hours_to_standby_low.is_some_and(|h| h <= 4.0) && sb_under_stress) {
        let runway_str = hours_to_standby_low.map_or_else(String::new, |h| {
            format!(
                ", slope={} GiB/h projected {h}h to {} GiB threshold",
                eff_sb_slope.unwrap_or(0.0),
                cfg.sb_warn_gib
            )
        });
        insights.push(McInsight {
            code: "memory_cache.standby_squeeze".to_owned(),
            severity: Severity::Medium.as_str().to_owned(),
            message: format!(
                "Standby cache headroom under pressure (latest={latest_sb_disp}, 2h_min={sb2h_disp}, squeeze_count={sb_squeeze_cnt}{runway_str})"
            ),
            command: format!("{} governor --once", maint_core::discovery::maint_exe_display()),
        });
    } else if hours_to_standby_low.is_some_and(|h| h <= 4.0) {
        insights.push(McInsight {
            code: "memory_cache.standby_trend".to_owned(),
            severity: Severity::Low.as_str().to_owned(),
            message: format!(
                "Standby cache declining with adequate headroom (latest={latest_sb_disp}, 2h_min={sb2h_disp}, slope={} GiB/h)",
                eff_sb_slope.unwrap_or(0.0)
            ),
            command: String::new(),
        });
    }

    let high_commit_climb = (hours_to_commit_warn.is_some_and(|h| h <= 3.5)
        && latest_com_val >= 65.0
        && !is_tail_recovering)
        || (used_slope_2h.is_some_and(|s| s >= cfg.creep_slope_lim)
            && latest_com_val >= 70.0
            && !is_tail_recovering);
    if high_commit_climb {
        let h_msg = hours_to_commit_warn.map_or_else(
            || format!("commit={latest_com_val}% climbing"),
            |h| {
                format!(
                    "projected {h}h to {}% commit threshold",
                    cfg.commit_warn_pct
                )
            },
        );
        insights.push(McInsight {
            code: "memory_cache.memory_creep_runway".to_owned(),
            severity: Severity::Medium.as_str().to_owned(),
            message: format!(
                "Sustained memory growth (2h_used_slope={} GiB/h, commit_slope={}%/h, {h_msg})",
                used_slope_2h.unwrap_or(0.0),
                eff_commit_slope.unwrap_or(0.0)
            ),
            command: format!(
                "{} audit --scope Quick --no-wsl --agent-summary",
                maint_core::discovery::maint_exe_display()
            ),
        });
    } else if used_slope_2h.is_some_and(|s| s >= cfg.creep_slope_lim * 2.0)
        && !is_tail_recovering
        && latest_com_val < 70.0
    {
        insights.push(McInsight {
            code: "memory_cache.workload_ramp".to_owned(),
            severity: Severity::Low.as_str().to_owned(),
            message: format!(
                "Normal workload ramp over trailing 2h (2h_used_slope={} GiB/h, commit={latest_com_val}%, standby={latest_sb_disp})",
                used_slope_2h.unwrap_or(0.0)
            ),
            command: String::new(),
        });
    }
    if let Some(td0) = top_drivers.first()
        && td0.spike_hits >= 2
    {
        insights.push(McInsight {
            code: "memory_cache.driver_pressure".to_owned(),
            severity: Severity::Low.as_str().to_owned(),
            message: format!(
                "Top memory-spike driver family: {} (spike_hits={}, max_priv={} MiB, presence={}%)",
                td0.family, td0.spike_hits, td0.max_priv_mib, td0.presence_pct
            ),
            command: String::new(),
        });
    }
    if insights.is_empty() {
        let ch_disp = avg_active_copy_hit.map_or_else(|| "n/a".to_owned(), |v| format!("{v}%"));
        let sb_disp = min_standby_gib.map_or_else(|| "n/a".to_owned(), |v| format!("{v} GiB"));
        insights.push(McInsight {
            code: "memory_cache.ok".to_owned(),
            severity: Severity::Info.as_str().to_owned(),
            message: format!(
                "Cache hit ratios and standby pool healthy during observation window (avg_active_copy_hit={ch_disp}, min_standby={sb_disp})"
            ),
            command: String::new(),
        });
    }

    let med_cnt = insights
        .iter()
        .filter(|i| i.severity == Severity::Medium.as_str())
        .count();
    let verdict = if recent_2h_cache_miss >= 3
        || (thrash_in_2h >= 3 && min_standby_gib.is_some_and(|m| m < 2.5))
    {
        "CRITICAL_THRASH"
    } else if med_cnt >= 2 {
        "DEGRADED"
    } else if med_cnt >= 1 {
        "ADVISORY"
    } else {
        "HEALTHY"
    }
    .to_owned();
    let healthy = matches!(verdict.as_str(), "HEALTHY" | "ADVISORY")
        && recent_2h_cache_miss < 2
        && thrash_in_2h < 2;

    let mut next_actions: Vec<McNextAction> = Vec::new();
    for ins in &insights {
        if !ins.command.is_empty() && !next_actions.iter().any(|n| n.command == ins.command) {
            next_actions.push(McNextAction {
                code: ins.code.clone(),
                severity: ins.severity.clone(),
                command: ins.command.clone(),
            });
        }
    }

    InsightsOutput {
        insights,
        verdict,
        healthy,
        next_actions,
        max_pages_in_2h,
        min_standby_2h,
        recent_2h_cache_miss,
        thrash_in_2h,
    }
}
