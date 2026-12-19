pub(crate) use maint_core::OptF32;
use maint_core::UtcTimestamp;
use serde::Serialize;
use serde_json::Value;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HourlyMcPoint {
    pub hour: String,
    pub label: String,
    pub samples: usize,
    pub active_copy_count: usize,
    pub avg_copy_hit_pct: Option<f64>,
    pub p10_copy_hit_pct: Option<f64>,
    pub avg_soft_hit_pct: Option<f64>,
    pub avg_used_gib: f64,
    pub max_used_gib: f64,
    pub avg_commit_pct: f64,
    pub avg_standby_gib: Option<f64>,
    pub min_standby_gib: Option<f64>,
    pub min_free_zero_gib: Option<f64>,
    pub max_pages_in_sec: f64,
    pub avg_comp_mib: f64,
    pub spike_count: usize,
    pub dominant_regime: String,
    pub top_driver: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DailyMcPoint {
    pub day: String,
    pub samples: usize,
    pub trend_samples: usize,
    pub active_copy_count: usize,
    pub avg_copy_hit_pct: Option<f64>,
    pub avg_soft_hit_pct: Option<f64>,
    pub low_hit_count: usize,
    pub hard_fault_count: usize,
    pub avg_used_gib: f64,
    pub max_used_gib: f64,
    pub avg_commit_pct: f64,
    pub min_standby_gib: Option<f64>,
    pub max_pages_in_sec: f64,
    pub core_boot_gib: Option<f64>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct McDriver {
    pub family: String,
    pub trend_hits: usize,
    pub spike_hits: usize,
    pub low_hit_hits: usize,
    pub avg_priv_mib: f64,
    pub max_priv_mib: f64,
    pub presence_pct: f64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct McSpikeRecord {
    pub ts: Box<str>,
    #[serde(skip_serializing)]
    pub dt: UtcTimestamp,
    pub day: Box<str>,
    pub hour_key: Box<str>,
    pub source: Box<str>,
    pub triggers: Box<[Box<str>]>,
    pub regime: Box<str>,
    pub top_procs: Box<str>,
    pub top_io: Box<str>,
    pub top_raw: Box<[Value]>,
    pub used_gib: f32,
    pub commit_pct: f32,
    pub standby_gib: OptF32,
    pub free_gib: OptF32,
    pub pages_in_sec: OptF32,
    pub copy_hit_pct: OptF32,
    pub soft_hit_pct: OptF32,
    pub repurposed_sec: OptF32,
    pub is_benign_cold: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct McBootBaseline {
    pub boot_time_utc: String,
    pub core_boot_priv_gib: f64,
    pub early_app_priv_gib: f64,
    pub used_gib: f64,
    pub compressed_mib: f64,
    pub pagefile_peak_mib: i64,
    pub sys_main_state: String,
    pub hiberboot_enabled: Option<i64>,
    pub core_top: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub peak_used_gib: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub peak_commit_pct: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub peak_boot_cpu_pct: Option<f64>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub startup_offenders: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct McInsight {
    pub code: String,
    pub severity: String,
    pub message: String,
    pub command: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct McNextAction {
    pub code: String,
    pub severity: String,
    pub command: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct McSummary {
    pub total_trend_samples: usize,
    pub window_samples: usize,
    pub active_copy_samples: usize,
    pub idle_copy_samples: usize,
    pub low_ops_filtered_samples: usize,
    pub active_hit_basis: String,
    pub avg_active_copy_hit_pct: Option<f64>,
    pub p10_active_copy_hit_pct: Option<f64>,
    pub min_active_copy_hit_pct: Option<f64>,
    pub low_copy_hit_count: usize,
    pub latest_boot_copy_hit_pct: Option<f64>,
    pub soft_samples: usize,
    pub avg_soft_fault_hit_pct: Option<f64>,
    pub p10_soft_fault_hit_pct: Option<f64>,
    pub latest_boot_soft_hit_pct: Option<f64>,
    pub avg_used_gib: Option<f64>,
    pub max_used_gib: Option<f64>,
    pub latest_used_gib: Option<f64>,
    pub avg_commit_pct: Option<f64>,
    pub max_commit_pct: Option<f64>,
    pub latest_commit_pct: Option<f64>,
    pub avg_standby_gib: Option<f64>,
    pub min_standby_gib: Option<f64>,
    pub latest_standby_gib: Option<f64>,
    pub min_free_zero_gib: Option<f64>,
    pub avg_sys_cache_mib: Option<f64>,
    pub avg_comp_mib: f64,
    pub avg_pages_in_sec: f64,
    pub max_pages_in_sec: f64,
    #[serde(rename = "maxPagesInSec2h")]
    pub max_pages_in_sec_2h: Option<f64>,
    #[serde(rename = "minStandbyGib2h")]
    pub min_standby_gib_2h: Option<f64>,
    pub hard_fault_count: usize,
    pub standby_squeeze_count: usize,
    pub cold_boot_standby_points: usize,
    pub max_repurposed_sec: Option<f64>,
    #[serde(rename = "cacheMissSpikes24h")]
    pub cache_miss_spikes_24h: usize,
    #[serde(rename = "memSpikes24h")]
    pub mem_spikes_24h: usize,
    #[serde(rename = "recent2hCacheMiss")]
    pub recent_2h_cache_miss: usize,
    #[serde(rename = "recent2hThrash")]
    pub recent_2h_thrash: usize,
    pub latest_regime: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct McSlopes {
    #[serde(rename = "usedSlope2hGibH")]
    pub used_slope_2h_gib_h: Option<f64>,
    #[serde(rename = "usedSlope6hGibH")]
    pub used_slope_6h_gib_h: Option<f64>,
    #[serde(rename = "commitSlope2hPctH")]
    pub commit_slope_2h_pct_h: Option<f64>,
    #[serde(rename = "commitSlope6hPctH")]
    pub commit_slope_6h_pct_h: Option<f64>,
    #[serde(rename = "standbySlope2hGibH")]
    pub standby_slope_2h_gib_h: Option<f64>,
    #[serde(rename = "standbySlope6hGibH")]
    pub standby_slope_6h_gib_h: Option<f64>,
    pub hours_to_commit_warn: Option<f64>,
    pub hours_to_standby_low: Option<f64>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MemoryFileCacheAnalytics {
    pub schema_version: String,
    pub generated_at: String,
    pub contract: String,
    pub window_hours: i64,
    pub verdict: String,
    pub healthy: bool,
    pub summary: McSummary,
    pub slopes: McSlopes,
    pub hourly_series: Vec<HourlyMcPoint>,
    pub daily_series: Vec<DailyMcPoint>,
    pub top_drivers: Vec<McDriver>,
    pub recent_spikes: Vec<McSpikeRecord>,
    pub boot_baseline: Vec<McBootBaseline>,
    pub insights: Vec<McInsight>,
    pub next_actions: Vec<McNextAction>,
}

#[derive(Debug, Clone)]
pub struct BuiltMemoryFileCacheReport {
    pub analytics: MemoryFileCacheAnalytics,
}
