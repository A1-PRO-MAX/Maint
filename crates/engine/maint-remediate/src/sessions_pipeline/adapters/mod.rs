mod archive;
mod collect;
mod reclaim;
mod reclaim_rules;

pub(super) use archive::{load_gateway_tracking, scan_agent_archive_dirs};
#[doc(hidden)]
pub use collect::{AdapterCollectArgs, collect_by_adapter_specs};
pub(super) use reclaim::collect_reclaim_candidates;

use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReclaimCandidateItem {
    pub rule_id: String,
    pub agent: String,
    pub title: String,
    pub path: String,
    pub bytes: u64,
    pub mb: f64,
    pub action_kind: String,
    pub tier: String,
    pub safe_auto: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub session_id: String,
    #[serde(default)]
    pub age_days: f64,
    #[serde(default)]
    pub require_distilled: bool,
    #[serde(default)]
    pub distilled_verified: bool,
    #[serde(default)]
    pub is_subagent: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub role_label: String,
    #[serde(default)]
    pub signal_score: u32,
    #[serde(default)]
    pub pinned: bool,
    #[serde(default)]
    pub parent_active: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct GatewayRequestArchiveCands {
    #[serde(rename = "totalFiles")]
    pub total_files: usize,
    #[serde(rename = "totalPhysicalMb")]
    pub total_physical_mb: f64,
    #[serde(rename = "compactCount")]
    pub compact_count: usize,
    #[serde(rename = "compactTargetLogicalMb")]
    pub compact_target_logical_mb: f64,
    #[serde(rename = "compactEstSavedMb")]
    pub compact_est_saved_mb: f64,
    #[serde(rename = "compactPaths")]
    pub compact_paths: Vec<String>,
    #[serde(rename = "pruneFilesCount")]
    pub prune_files_count: usize,
    #[serde(rename = "prunePhysicalMb")]
    pub prune_physical_mb: f64,
    #[serde(rename = "pruneFiles")]
    pub prune_files: Vec<String>,
}
