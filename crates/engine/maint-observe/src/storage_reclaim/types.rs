use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct ReclaimLedgerItem {
    pub id: String,
    pub category: String,
    #[serde(rename = "volumeId")]
    pub volume_id: String,
    pub mib: f64,
    pub target: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ReclaimLedgerEvent {
    pub schema: u32,
    #[serde(rename = "eventId")]
    pub event_id: String,
    pub ts: String,
    pub day: String,
    pub source: String,
    pub mode: String,
    #[serde(rename = "opId")]
    pub op_id: String,
    #[serde(rename = "logRef")]
    pub log_ref: String,
    pub realm: String,
    #[serde(rename = "diskReclaimedMib")]
    pub disk_reclaimed_mib: f64,
    #[serde(rename = "byVolumeMib")]
    pub by_volume_mib: BTreeMap<String, f64>,
    #[serde(rename = "byCategoryMib")]
    pub by_category_mib: BTreeMap<String, f64>,
    #[serde(rename = "memReclaimedMib")]
    pub mem_reclaimed_mib: f64,
    #[serde(rename = "vramReclaimedMib")]
    pub vram_reclaimed_mib: f64,
    #[serde(rename = "orphansPruned")]
    pub orphans_pruned: i64,
    #[serde(rename = "systemFreeBeforeGib")]
    pub system_free_before_gib: maint_core::OptF32,
    #[serde(rename = "systemFreeAfterGib")]
    pub system_free_after_gib: maint_core::OptF32,
    #[serde(rename = "devFreeBeforeGib")]
    pub dev_free_before_gib: maint_core::OptF32,
    #[serde(rename = "devFreeAfterGib")]
    pub dev_free_after_gib: maint_core::OptF32,
    pub items: Vec<ReclaimLedgerItem>,
    pub backfilled: bool,
}

impl Default for ReclaimLedgerEvent {
    fn default() -> Self {
        Self {
            schema: 2,
            event_id: String::new(),
            ts: String::new(),
            day: String::new(),
            source: String::new(),
            mode: String::new(),
            op_id: String::new(),
            log_ref: String::new(),
            realm: "DISK".to_owned(),
            disk_reclaimed_mib: 0.0,
            by_volume_mib: BTreeMap::new(),
            by_category_mib: BTreeMap::new(),
            mem_reclaimed_mib: 0.0,
            vram_reclaimed_mib: 0.0,
            orphans_pruned: 0,
            system_free_before_gib: maint_core::OptF32::NONE,
            system_free_after_gib: maint_core::OptF32::NONE,
            dev_free_before_gib: maint_core::OptF32::NONE,
            dev_free_after_gib: maint_core::OptF32::NONE,
            items: Vec::new(),
            backfilled: false,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StorageReclaimSourceSummary {
    pub source: String,
    pub runs: usize,
    pub disk_gib: f64,
    pub by_volume_gib: BTreeMap<String, f64>,
    pub mem_gib: f64,
    pub vram_gib: f64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StorageReclaimCategorySummary {
    pub category: String,
    pub realm: String,
    pub volumes: Vec<String>,
    pub mib: f64,
    pub gib: f64,
    pub share_pct: f64,
    pub count: usize,
    pub max_mib: f64,
    pub last_ts: String,
    pub samples: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StorageReclaimDailyPoint {
    pub day: String,
    pub disk_runs: usize,
    pub mem_runs: usize,
    pub disk_gib: f64,
    pub disk_mib: f64,
    pub by_volume_gib: BTreeMap<String, f64>,
    pub lzx_mib: f64,
    pub cum_disk_gib: f64,
    pub cum_by_volume_gib: BTreeMap<String, f64>,
    pub cum_lzx_gib: f64,
    pub mem_mib: f64,
    pub vram_mib: f64,
    pub cum_mem_vram_gib: f64,
    pub orphans: i64,
    pub system_free_end_gib: Option<f64>,
    pub dev_free_end_gib: Option<f64>,
    pub traces: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StorageReclaimRecentRun {
    pub ts: String,
    pub source: String,
    pub mode: String,
    pub realm: String,
    pub volumes: String,
    pub disk_mib: f64,
    pub mem_mib: f64,
    pub vram_mib: f64,
    pub system_free: String,
    pub dev_free: String,
    pub top_items: String,
    pub op_id: String,
    pub log_ref: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StorageReclaimInsight {
    pub code: String,
    pub severity: String,
    pub message: String,
    pub command: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VolumeRunwayForecast {
    pub volume_id: String,
    pub role: &'static str,
    pub free_gib: f64,
    pub yellow_gib: f64,
    pub red_gib: f64,
    pub burn_gib_per_day: Option<f64>,
    pub days_to_yellow: Option<f64>,
    pub watermark: &'static str,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StorageReclaimSummary {
    pub days_observed: usize,
    pub first_day: Option<String>,
    pub last_day: Option<String>,
    pub total_events: usize,
    pub disk_runs: usize,
    pub mem_runs: usize,
    pub cum_disk_gib: f64,
    pub cum_disk_mib: f64,
    pub by_volume_gib: BTreeMap<String, f64>,
    pub cum_lzx_gib: f64,
    pub cum_mem_gib: f64,
    pub cum_vram_gib: f64,
    pub orphans_pruned: i64,
    pub last_24h_disk_gib: f64,
    pub last_7d_disk_gib: f64,
    pub avg_daily_7d_gib: f64,
    pub last_24h_mem_gib: f64,
    pub last_7d_mem_gib: f64,
    pub live_system_free_gib: Option<f64>,
    pub live_dev_free_gib: Option<f64>,
    pub watermark: String,
    pub pending_safe_gib: Option<f64>,
    pub pending_total_gib: Option<f64>,
    pub auto_reclaim_updated_at: Option<String>,
    #[serde(default)]
    pub volume_forecasts: Vec<VolumeRunwayForecast>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StorageReclaimAnalytics {
    pub schema_version: String,
    pub generated_at: String,
    pub contract: String,
    pub summary: StorageReclaimSummary,
    pub by_volume_gib: BTreeMap<String, f64>,
    pub by_source: Vec<StorageReclaimSourceSummary>,
    pub by_category: Vec<StorageReclaimCategorySummary>,
    pub daily_series: Vec<StorageReclaimDailyPoint>,
    pub recent_runs: Vec<StorageReclaimRecentRun>,
    pub insights: Vec<StorageReclaimInsight>,
}

#[derive(Debug, Clone)]
pub struct BuiltStorageReclaimReport {
    pub analytics: StorageReclaimAnalytics,
    pub ledger_path: PathBuf,
}
