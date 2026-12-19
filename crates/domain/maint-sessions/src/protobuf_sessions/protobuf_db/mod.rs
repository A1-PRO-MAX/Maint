mod wire;

pub use wire::{AgyDbMetrics, parse_agy_step_pb, parse_agy_step_pb_with_spec};
pub(crate) use wire::{PbFieldIter, PbWireValue, inspect_agy_db_with_spec};

use crate::catalog::{DbCacheEntry, StaticDirCacheEntry};
use maint_core::FastHashMap;
use maint_core::math::{bytes_to_gb, bytes_to_mb, round_n};
use maint_core::sha256_hex_bytes;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

pub const STATIC_ASSET_DIRS: &[&str] = &[
    "binaries",
    "plugins",
    "connectors-marketplace",
    "mcp",
    "profiles",
    "dsh-ops",
    "dsh-runtimes",
    "node_modules",
    ".git",
    "target",
    "worktrees",
    "app",
    "workspace",
];

#[inline]
#[must_use]
pub fn mb_f(bytes: u64) -> f64 {
    bytes_to_mb(bytes, 2)
}

#[inline]
#[must_use]
pub fn gb_f(bytes: u64) -> f64 {
    bytes_to_gb(bytes, 2)
}

#[must_use]
pub fn is_uuid_name(s: &str) -> bool {
    maint_core::is_ascii_uuid(s)
}

#[must_use]
pub fn sha256_hex_str(s: &str) -> String {
    sha256_hex_bytes(s.as_bytes())
}

/// Return true when a gateway cache contains an entry matching any non-empty key.
#[must_use]
pub fn gateway_cache_matches_any<'a>(
    cache_stems: &HashSet<String>,
    keys: impl IntoIterator<Item = &'a str>,
) -> bool {
    if cache_stems.is_empty() {
        return false;
    }
    keys.into_iter()
        .filter(|k| !k.is_empty())
        .any(|k| cache_stems.contains(&sha256_hex_str(k)))
}

/// Return true when a gateway cache indexes `<db_path>#<session_id>` for a multi-session SQLite store.
#[must_use]
pub fn gateway_cache_matches_sqlite_session(
    cache_stems: &HashSet<String>,
    db_path: &Path,
    session_id: &str,
) -> bool {
    if cache_stems.is_empty() || session_id.is_empty() {
        return false;
    }
    let key = format!("{}#{session_id}", db_path.display());
    cache_stems.contains(&sha256_hex_str(&key))
}

/// Join a slash/backslash-separated relative subpath using native OS path separators.
#[must_use]
pub fn join_native_rel(base: &Path, rel: &str) -> PathBuf {
    rel.split(['/', '\\'])
        .filter(|s| !s.is_empty())
        .fold(base.to_path_buf(), |acc, seg| acc.join(seg))
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct CachedDirStats {
    #[serde(default)]
    pub logical: u64,
    #[serde(default)]
    pub physical: u64,
    #[serde(default)]
    pub files: u64,
    #[serde(rename = "compressedFiles", default)]
    pub compressed_files: u64,
    #[serde(rename = "latestMtime", default)]
    pub latest_mtime: f64,
}

#[must_use]
pub fn dir_stats_full(root: &Path, fast_logical_only: bool) -> CachedDirStats {
    if !root.exists() {
        return CachedDirStats::default();
    }
    let port = maint_core::kernel_probe_port();
    let st = port.get_dir_stats(root, !fast_logical_only);
    let latest_mtime = if st.max_write_ft > 0 {
        port.filetime_to_utc(st.max_write_ft).map_or(0.0, |dt| {
            dt.timestamp() as f64 + (dt.timestamp_subsec_nanos() as f64 / 1e9)
        })
    } else {
        0.0
    };
    CachedDirStats {
        logical: st.logical_bytes,
        physical: st.physical_bytes,
        files: st.file_count,
        compressed_files: 0,
        latest_mtime,
    }
}

#[must_use]
pub fn stat_file_ntfs(path: &Path) -> (u64, u64, bool, f64) {
    let st = maint_core::kernel_probe_port().stat_file_physical(path);
    (st.logical, st.physical, st.is_compressed, st.mtime_secs)
}

#[must_use]
pub fn cached_dir_stats(
    path_obj: &Path,
    cache_map: &mut FastHashMap<String, DbCacheEntry>,
    cache_key: &str,
    now_ts: f64,
    fast_logical_only: bool,
) -> CachedDirStats {
    let Ok(meta) = std::fs::metadata(path_obj) else {
        return CachedDirStats::default();
    };
    let mtime_ns = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    if let Some(DbCacheEntry::StaticDir(entry)) = cache_map.get(cache_key)
        && u128::from(entry.mtime_ns) == mtime_ns
        && (now_ts - entry.ts) < 3600.0
    {
        return entry.stats.clone();
    }
    let st = dir_stats_full(path_obj, fast_logical_only);
    cache_map.insert(
        cache_key.to_owned(),
        DbCacheEntry::StaticDir(StaticDirCacheEntry {
            mtime_ns: mtime_ns as u64,
            ts: round_n(now_ts, 1),
            stats: st.clone(),
        }),
    );
    st
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SessionIndexRow {
    pub agent: String,
    pub id: String,
    pub role: String,
    #[serde(rename = "parentId")]
    pub parent_id: String,
    pub archived: bool,
    pub pinned: bool,
    pub hot: bool,
    #[serde(rename = "ageDays")]
    pub age_days: f64,
    #[serde(rename = "lastModifiedTs")]
    pub last_modified_ts: f64,
    pub workspace: String,
    pub title: String,
    pub steps: usize,
    pub requests: i64,
    #[serde(rename = "logicalMb")]
    pub logical_mb: f64,
    #[serde(rename = "physicalMb")]
    pub physical_mb: f64,
    #[serde(rename = "execMetaMb")]
    pub exec_meta_mb: f64,
    #[serde(rename = "inTokens")]
    pub in_tokens: i64,
    #[serde(rename = "outTokens")]
    pub out_tokens: i64,
    #[serde(rename = "cacheTokens")]
    pub cache_tokens: i64,
    #[serde(rename = "signalScore")]
    pub signal_score: u32,
    #[serde(rename = "kindHint")]
    pub kind_hint: String,
    #[serde(rename = "gatewayCache")]
    pub gateway_cache: bool,
    #[serde(rename = "gatewayDistilled")]
    pub gateway_distilled: bool,
    #[serde(rename = "distilledPath")]
    pub distilled_path: String,
    #[serde(
        rename = "subagentMeta",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub subagent_meta: Option<Box<crate::core::SubagentDescriptorMeta>>,
}

#[derive(Debug, Clone, Default)]
pub struct AgentCandidates {
    pub old_bin_files: Vec<String>,
    pub old_bin_bytes: u64,
    pub scratch_dirs: Vec<String>,
    pub scratch_bytes: u64,
    pub brain_scratch_dirs: Vec<String>,
    pub brain_scratch_bytes: u64,
    pub orphan_wal_files: Vec<String>,
    pub orphan_wal_bytes: u64,
    pub tf_files: Vec<String>,
    pub tf_bytes: u64,
    pub logs_chunks_dirs: Vec<String>,
    pub logs_chunks_bytes: u64,
    pub brain_media_files: Vec<String>,
    pub brain_media_bytes: u64,
    pub shard_dirs: Vec<String>,
    pub shard_bytes: u64,
    pub compact_paths: Vec<String>,
    pub compact_logical: u64,
    pub sub_arch_paths: Vec<String>,
    pub sub_arch_bytes: u64,
    pub subagent_artifact_paths: Vec<String>,
    pub subagent_artifact_bytes: u64,
    pub zcode_cache_dirs: Vec<String>,
    pub zcode_cache_bytes: u64,
    pub zcode_rollout_files: Vec<String>,
    pub zcode_rollout_bytes: u64,
}

#[derive(Debug, Clone, Default)]
pub struct AgentStats {
    pub agent: String,
    pub logical_bytes: u64,
    pub physical_bytes: u64,
    pub files: u64,
    pub compressed_files: u64,
    pub sessions: usize,
    pub roots: usize,
    pub subagents: usize,
    pub distilled: usize,
    pub newly_distilled: usize,
    pub gateway_cache_matched: usize,
    pub exec_meta_bytes: u64,
    pub candidates: AgentCandidates,
    pub new_digests: Vec<crate::core::DistilledDigest>,
    pub source_paths: HashMap<String, String>,
}
