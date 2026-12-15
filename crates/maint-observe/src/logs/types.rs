use maint_core::{FastHashMap, SymId, UtcTimestamp};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DistillSummary {
    #[serde(rename = "bundlesCreated")]
    pub bundles_created: usize,
    #[serde(rename = "anomaliesSeen")]
    pub anomalies_seen: usize,
    #[serde(rename = "skippedExisting")]
    pub skipped_existing: usize,
    #[serde(rename = "structuredIndex")]
    pub structured_index: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct IncidentMeta {
    pub id: String,
    pub day: String,
    pub origin: String,
    pub domains: Vec<String>,
    #[serde(rename = "hitsRaw")]
    pub hits_raw: usize,
    #[serde(rename = "hitsUnique")]
    pub hits_unique: usize,
    #[serde(rename = "topSignature")]
    pub top_signature: String,
    #[serde(rename = "bundleFile")]
    pub bundle_file: String,
    #[serde(rename = "mtimeUtc")]
    pub mtime_utc: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DistillStatsEntry {
    #[serde(rename = "hitsRaw")]
    pub hits_raw: usize,
    #[serde(rename = "hitsUnique")]
    pub hits_unique: usize,
    #[serde(rename = "updatedUtc")]
    pub updated_utc: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DistillFileCursor {
    pub len: u64,
    #[serde(rename = "mtimeNs")]
    pub mtime_ns: u128,
    #[serde(rename = "daysSeen")]
    pub days_seen: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DistillIndex {
    pub schema: u32,
    #[serde(rename = "updatedUtc")]
    pub updated_utc: String,
    #[serde(rename = "extractedDays")]
    pub extracted_days: Vec<String>,
    #[serde(rename = "extractedStats")]
    pub extracted_stats: BTreeMap<String, DistillStatsEntry>,
    #[serde(rename = "fileCursors")]
    pub file_cursors: BTreeMap<String, DistillFileCursor>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct IncidentsIndex {
    pub schema: u32,
    #[serde(rename = "updatedUtc")]
    pub updated_utc: String,
    #[serde(rename = "totalBundles")]
    pub total_bundles: usize,
    pub incidents: Vec<IncidentMeta>,
}

pub struct SigAgg {
    pub signature: String,
    pub domain: String,
    pub count: usize,
    pub first_utc: UtcTimestamp,
    pub last_utc: UtcTimestamp,
    pub op_ids: BTreeSet<String>,
    pub sample: String,
}

pub struct DayOriginGroup {
    pub day_utc: UtcTimestamp,
    pub day_str: String,
    pub origin: String,
    pub sig_map: FastHashMap<String, SigAgg>,
    pub domains: BTreeSet<String>,
    pub raw_hits: usize,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct SpikeMemData {
    pub used_gb: f64,
    pub commit_pct: f64,
    pub standby_gb: f64,
    pub rt_ok: Option<bool>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct SpikeCpuData {
    pub load_pct: f64,
    pub queue: i64,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct SpikeGpuData {
    pub temp_c: f64,
    pub vram_pct: f64,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct SpikeDiskData {
    pub max_lat_ms: f64,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct SpikePayload {
    pub ts: String,
    pub triggers: Vec<String>,
    pub mem: Option<SpikeMemData>,
    pub cpu: Option<SpikeCpuData>,
    pub gpu: Option<SpikeGpuData>,
    pub disk: Option<SpikeDiskData>,
}

pub struct SpikeRow {
    pub utc: UtcTimestamp,
    pub ts_iso: String,
    pub data: SpikePayload,
}

pub(super) struct ClusterAccum {
    pub(super) sig_id: Box<str>,
    pub(super) domain: SymId,
    pub(super) level: SymId,
    pub(super) component: SymId,
    pub(super) event: SymId,
    pub(super) source_scope: SymId,
    pub(super) level_rank: u8,
    pub(super) count: usize,
    pub(super) suppressed_total: u64,
    pub(super) first_ts_ms: i64,
    pub(super) last_ts_ms: i64,
    pub(super) latest_op_id: String,
    pub(super) op_ids: maint_core::FastHashSet<String>,
    pub(super) sample_msg: String,
    pub(super) hint_cmd: String,
}

#[derive(Debug, Clone, Default)]
pub struct LogFilterOpts {
    pub hours: i64,
    pub levels: Vec<String>,
    pub components: Vec<String>,
    pub domains: Vec<String>,
    pub op_id: String,
    pub trace_id: String,
    pub include_external: bool,
    pub source_scope: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DomainCount {
    pub total: usize,
    #[serde(rename = "warnError")]
    pub warn_error: usize,
}

#[inline]
fn box_str_is_empty(s: &str) -> bool {
    s.is_empty()
}

#[derive(Debug, Clone, Serialize)]
pub struct LogCluster {
    #[serde(rename = "sigId")]
    pub sig_id: Box<str>,
    pub domain: Box<str>,
    pub level: Box<str>,
    pub component: Box<str>,
    pub event: Box<str>,
    pub count: usize,
    #[serde(rename = "suppressedTotal")]
    pub suppressed_total: u64,
    #[serde(rename = "firstTs")]
    pub first_ts: Box<str>,
    #[serde(rename = "lastTs")]
    pub last_ts: Box<str>,
    #[serde(rename = "latestOpId")]
    pub latest_op_id: Box<str>,
    #[serde(rename = "opCount")]
    pub op_count: usize,
    #[serde(rename = "sampleMsg")]
    pub sample_msg: Box<str>,
    #[serde(rename = "hintCmd")]
    pub hint_cmd: Box<str>,
    #[serde(rename = "sourceScope", default)]
    pub source_scope: Box<str>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RecentWarnErr {
    pub ts: Box<str>,
    pub level: Box<str>,
    pub domain: Box<str>,
    pub component: Box<str>,
    pub event: Box<str>,
    #[serde(rename = "opId")]
    pub op_id: Box<str>,
    #[serde(rename = "suppressedCount", skip_serializing_if = "Option::is_none")]
    pub suppressed_count: Option<u64>,
    #[serde(rename = "sourceScope", default)]
    pub source_scope: Box<str>,
    pub message: Box<str>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CorrelatedSpikeSummary {
    pub ts: Box<str>,
    pub triggers: Box<[Box<str>]>,
    #[serde(rename = "memUsedGb")]
    pub mem_used_gb: maint_core::OptF32,
    #[serde(rename = "commitPct")]
    pub commit_pct: maint_core::OptF32,
    #[serde(rename = "standbyGb")]
    pub standby_gb: maint_core::OptF32,
    #[serde(rename = "cpuPct")]
    pub cpu_pct: maint_core::OptF32,
    #[serde(rename = "gpuTempC")]
    pub gpu_temp_c: maint_core::OptF32,
    #[serde(rename = "diskLatMs")]
    pub disk_lat_ms: maint_core::OptF32,
    #[serde(rename = "rtOk")]
    pub rt_ok: Option<bool>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ExtAnomaly {
    pub origin: String,
    pub file: String,
    pub domain: String,
    pub count: usize,
    #[serde(rename = "firstTs")]
    pub first_ts: String,
    #[serde(rename = "lastTs")]
    pub last_ts: String,
    pub sample: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct OpTraceEntry {
    pub ts: Box<str>,
    pub source: Box<str>,
    pub level: Box<str>,
    pub domain: Box<str>,
    pub component: Box<str>,
    pub event: Box<str>,
    #[serde(rename = "opId", skip_serializing_if = "box_str_is_empty")]
    pub op_id: Box<str>,
    #[serde(rename = "traceId", skip_serializing_if = "Option::is_none")]
    pub trace_id: Option<Box<str>>,
    #[serde(rename = "parentOpId", skip_serializing_if = "Option::is_none")]
    pub parent_op_id: Option<Box<str>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub outcome: Option<Box<str>>,
    #[serde(rename = "durationMs", skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
    #[serde(rename = "suppressedCount", skip_serializing_if = "Option::is_none")]
    pub suppressed_count: Option<u64>,
    #[serde(rename = "sourceScope", default)]
    pub source_scope: Box<str>,
    pub message: Box<str>,
}

#[cfg(test)]
mod layout_tests {
    use super::{CorrelatedSpikeSummary, LogCluster, OpTraceEntry, RecentWarnErr};

    #[test]
    fn logs_hot_types_respect_compact_layout_budgets() {
        assert!(
            std::mem::size_of::<CorrelatedSpikeSummary>() <= 64,
            "CorrelatedSpikeSummary regressed to {} B",
            std::mem::size_of::<CorrelatedSpikeSummary>()
        );
        assert!(
            std::mem::size_of::<RecentWarnErr>() <= 144,
            "RecentWarnErr regressed to {} B",
            std::mem::size_of::<RecentWarnErr>()
        );
        assert!(
            std::mem::size_of::<LogCluster>() <= 208,
            "LogCluster regressed to {} B",
            std::mem::size_of::<LogCluster>()
        );
        assert!(
            std::mem::size_of::<OpTraceEntry>() <= 224,
            "OpTraceEntry regressed to {} B",
            std::mem::size_of::<OpTraceEntry>()
        );
    }
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct LogHealthSnapshot {
    #[serde(rename = "totalStorageMb")]
    pub total_storage_mb: f64,
    #[serde(rename = "budgetMb")]
    pub budget_mb: f64,
    #[serde(rename = "budgetUsedPct")]
    pub budget_used_pct: f64,
    #[serde(rename = "centralJsonlBytes")]
    pub central_jsonl_bytes: u64,
    #[serde(rename = "pendingCompressFiles")]
    pub pending_compress_files: usize,
    #[serde(rename = "thirdPartyStorageMb", default)]
    pub third_party_storage_mb: f64,
    #[serde(rename = "thirdPartyLogFiles", default)]
    pub third_party_log_files: usize,
    #[serde(rename = "runtimeMetrics")]
    pub runtime_metrics: maint_core::logging::LogRuntimeSnapshot,
}

#[derive(Debug, Clone, Serialize)]
pub struct LastByComponentEntry {
    pub ts: String,
    pub event: String,
    pub level: String,
    pub domain: String,
    #[serde(rename = "opId")]
    pub op_id: String,
    #[serde(rename = "sourceScope", default)]
    pub source_scope: String,
    pub msg: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct LogAnalyticsReport {
    pub schema: u32,
    #[serde(rename = "schemaVersion")]
    pub schema_version: String,
    pub contract: String,
    #[serde(rename = "windowHours")]
    pub window_hours: i64,
    #[serde(rename = "triageVerdict")]
    pub triage_verdict: String,
    #[serde(rename = "triageReason", skip_serializing_if = "String::is_empty")]
    pub triage_reason: String,
    #[serde(rename = "totalMatchedEvents")]
    pub total_matched_events: usize,
    #[serde(rename = "byLevel")]
    pub by_level: BTreeMap<String, usize>,
    #[serde(rename = "byComponent")]
    pub by_component: BTreeMap<String, usize>,
    #[serde(rename = "byDomain")]
    pub by_domain: BTreeMap<String, DomainCount>,
    #[serde(rename = "bySourceScope", default)]
    pub by_source_scope: BTreeMap<String, usize>,
    #[serde(rename = "warnErrorCount")]
    pub warn_error_count: usize,
    #[serde(rename = "uniqueClustersCount")]
    pub unique_clusters_count: usize,
    #[serde(rename = "warnErrorClusters")]
    pub warn_error_clusters: Vec<LogCluster>,
    #[serde(rename = "recentWarnErrors")]
    pub recent_warn_errors: Vec<RecentWarnErr>,
    #[serde(rename = "correlatedSpikes")]
    pub correlated_spikes: Vec<CorrelatedSpikeSummary>,
    #[serde(rename = "externalAnomalies")]
    pub external_anomalies: Vec<ExtAnomaly>,
    #[serde(rename = "opTrace")]
    pub op_trace: Vec<OpTraceEntry>,
    #[serde(rename = "lastByComponent")]
    pub last_by_component: BTreeMap<String, LastByComponentEntry>,
    #[serde(rename = "recentIncidents")]
    pub recent_incidents: Vec<IncidentMeta>,
    #[serde(rename = "logHealth")]
    pub log_health: LogHealthSnapshot,
    #[serde(rename = "topNextCmd")]
    pub top_next_cmd: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct RetentionSummary {
    #[serde(rename = "distilledBundles")]
    pub distilled_bundles: usize,
    pub compressed: usize,
    pub reclaimed: usize,
    #[serde(rename = "savedKb")]
    pub saved_kb: f64,
}
