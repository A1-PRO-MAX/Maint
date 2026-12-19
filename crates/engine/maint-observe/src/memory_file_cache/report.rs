use super::analytics::get_maint_memory_file_cache_analytics;
use super::types::{BuiltMemoryFileCacheReport, McInsight};
use maint_core::error::Result;
use maint_core::limits::{MEMCACHE_AGENT_SUMMARY_MAX_CHARS, MEMCACHE_DEFAULT_SPIKE_LIMIT};
use serde::Serialize;
use serde_json::Value;
use std::borrow::Cow;
use std::path::Path;

/// Build pure read-only memory & file-cache analytics DTO (zero disk writes, zero Markdown).
pub fn build_maint_memory_file_cache_report(
    out_dir: &Path,
    main_dir: &Path,
    hours: i64,
    live_sample: Option<&Value>,
) -> Result<BuiltMemoryFileCacheReport> {
    let analytics = get_maint_memory_file_cache_analytics(
        out_dir,
        main_dir,
        hours,
        MEMCACHE_DEFAULT_SPIKE_LIMIT,
        live_sample,
    )?;
    Ok(BuiltMemoryFileCacheReport { analytics })
}

/// Bounded JSON summary (<= 3800 chars), serialized directly from borrowed typed views.
#[must_use]
pub fn format_memory_file_cache_agent_summary(
    built: &BuiltMemoryFileCacheReport,
    _out_dir: &Path,
) -> String {
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct HourlyCompact<'a> {
        hour: &'a str,
        samples: usize,
        avg_copy_hit_pct: Option<f64>,
        p10_copy_hit_pct: Option<f64>,
        avg_soft_hit_pct: Option<f64>,
        max_used_gib: f64,
        min_standby_gib: Option<f64>,
        max_pages_in_sec: f64,
        spike_count: usize,
        dominant_regime: &'a str,
        top_driver: &'a str,
    }
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct DailyCompact<'a> {
        day: &'a str,
        samples: usize,
        avg_copy_hit_pct: Option<f64>,
        avg_soft_hit_pct: Option<f64>,
        low_hit_count: usize,
        hard_fault_count: usize,
        max_used_gib: f64,
        min_standby_gib: Option<f64>,
        core_boot_gib: Option<f64>,
    }
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct DriverCompact<'a> {
        family: &'a str,
        trend_hits: usize,
        spike_count: usize,
        low_hit_hits: usize,
        avg_priv_mib: f64,
        max_priv_mib: f64,
    }
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct SpikeCompact<'a> {
        timestamp: &'a str,
        triggers: String,
        used_gib: f32,
        commit_pct: f32,
        standby_gib: maint_core::OptF32,
        pages_in_sec: maint_core::OptF32,
        copy_hit_pct: maint_core::OptF32,
        soft_hit_pct: maint_core::OptF32,
        top_processes: Cow<'a, str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        top_io: Option<&'a str>,
    }
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct AgentSummaryPayload<'a, S: Serialize, SL: Serialize> {
        schema_version: &'a str,
        generated_at: &'a str,
        contract: &'a str,
        window_hours: i64,
        verdict: &'a str,
        healthy: bool,
        summary: &'a S,
        slopes: &'a SL,
        hourly: Vec<HourlyCompact<'a>>,
        daily: Vec<DailyCompact<'a>>,
        top_drivers: Vec<DriverCompact<'a>>,
        spikes: Vec<SpikeCompact<'a>>,
        insights: &'a [McInsight],
    }

    let an = &built.analytics;
    let build = |h_n: usize, d_n: usize, drv_n: usize, sp_n: usize, ins_n: usize| -> String {
        let h_skip = an.hourly_series.len().saturating_sub(h_n);
        let hourly = an.hourly_series[h_skip..]
            .iter()
            .map(|h| HourlyCompact {
                hour: &h.label,
                samples: h.samples,
                avg_copy_hit_pct: h.avg_copy_hit_pct,
                p10_copy_hit_pct: h.p10_copy_hit_pct,
                avg_soft_hit_pct: h.avg_soft_hit_pct,
                max_used_gib: h.max_used_gib,
                min_standby_gib: h.min_standby_gib,
                max_pages_in_sec: h.max_pages_in_sec,
                spike_count: h.spike_count,
                dominant_regime: &h.dominant_regime,
                top_driver: &h.top_driver,
            })
            .collect();
        let d_skip = an.daily_series.len().saturating_sub(d_n);
        let daily = an.daily_series[d_skip..]
            .iter()
            .map(|d| DailyCompact {
                day: &d.day,
                samples: d.samples,
                avg_copy_hit_pct: d.avg_copy_hit_pct,
                avg_soft_hit_pct: d.avg_soft_hit_pct,
                low_hit_count: d.low_hit_count,
                hard_fault_count: d.hard_fault_count,
                max_used_gib: d.max_used_gib,
                min_standby_gib: d.min_standby_gib,
                core_boot_gib: d.core_boot_gib,
            })
            .collect();
        let top_drivers = an
            .top_drivers
            .iter()
            .take(drv_n)
            .map(|d| DriverCompact {
                family: &d.family,
                trend_hits: d.trend_hits,
                spike_count: d.spike_hits,
                low_hit_hits: d.low_hit_hits,
                avg_priv_mib: d.avg_priv_mib,
                max_priv_mib: d.max_priv_mib,
            })
            .collect();
        let spikes = an
            .recent_spikes
            .iter()
            .take(sp_n)
            .map(|sp| {
                let top_processes = if sp.top_procs.chars().count() > 75 {
                    let mut t: String = sp.top_procs.chars().take(72).collect();
                    t.push_str("...");
                    Cow::Owned(t)
                } else {
                    Cow::Borrowed(sp.top_procs.as_ref())
                };
                SpikeCompact {
                    timestamp: &sp.ts,
                    triggers: sp.triggers.join(","),
                    used_gib: sp.used_gib,
                    commit_pct: sp.commit_pct,
                    standby_gib: sp.standby_gib,
                    pages_in_sec: sp.pages_in_sec,
                    copy_hit_pct: sp.copy_hit_pct,
                    soft_hit_pct: sp.soft_hit_pct,
                    top_processes,
                    top_io: (!sp.top_io.is_empty()).then_some(sp.top_io.as_ref()),
                }
            })
            .collect();
        let ins_end = ins_n.min(an.insights.len());
        let payload = AgentSummaryPayload {
            schema_version: &an.schema_version,
            generated_at: &an.generated_at,
            contract: &an.contract,
            window_hours: an.window_hours,
            verdict: &an.verdict,
            healthy: an.healthy,
            summary: &an.summary,
            slopes: &an.slopes,
            hourly,
            daily,
            top_drivers,
            spikes,
            insights: &an.insights[..ins_end],
        };
        serde_json::to_string(&payload).unwrap_or_default()
    };
    let mut s = build(8, 5, 4, 3, 5);
    if s.chars().count() > MEMCACHE_AGENT_SUMMARY_MAX_CHARS {
        s = build(6, 4, 4, 2, 5);
        if s.chars().count() > MEMCACHE_AGENT_SUMMARY_MAX_CHARS {
            s = build(4, 4, 3, 2, 3);
        }
    }
    s
}
