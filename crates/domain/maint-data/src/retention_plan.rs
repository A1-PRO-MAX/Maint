//! Pure read-only retention planning (zero disk writes or deletions).
//!
//! Computes deterministic [`RetentionPlan`] descriptors that `maint-remediate` executes
//! strictly under a `GovernancePermit`.

use maint_core::{TimeDelta, UtcTimestamp};
use serde::Serialize;
use std::path::{Path, PathBuf};

/// Active rollback protection window (30 minutes): no `plan-*` quarantine directory modified
/// within this window may ever be planned or evicted by automated retention or FIFO budget logic.
pub const QUARANTINE_ROLLBACK_PROTECT_SECS: i64 = 1800;

/// Mutating action kind planned for a dataset artifact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum RetentionActionKind {
    CompressGzip,
    RemoveFile,
    RemoveDir,
    ArchiveMove,
    RemoveStaleCache,
}

/// Single planned retention action produced by read-only scanning.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RetentionAction {
    pub dataset_id: &'static str,
    pub kind: RetentionActionKind,
    pub path: PathBuf,
    pub bytes: u64,
    pub reason: String,
}

/// Aggregate read-only retention plan ready for governance authorization & execution.
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RetentionPlan {
    pub actions: Vec<RetentionAction>,
    pub estimated_reclaim_bytes: u64,
}

/// Pure read-only planner identifying stale `dedup-edge-cache-blake3.bin` and historical `.migrated.bak` artifacts.
#[must_use]
pub fn plan_stale_dataset_cleanup(out_dir: &Path, now_utc: UtcTimestamp) -> RetentionPlan {
    let mut plan = RetentionPlan::default();
    let op = maint_core::OutPaths::new(out_dir);
    let cutoff = now_utc - TimeDelta::days(30);

    // 1. Bounded dedup-edge-cache-blake3.bin (>30d or >32MiB)
    const MAX_DEDUP_CACHE_BIN_BYTES: u64 = 32 * 1024 * 1024;
    let bp = op
        .state_dir()
        .join(maint_core::config::catalog::FILE_DEDUP_EDGE_CACHE_BLAKE3_BIN);
    if let Ok(meta) = bp.metadata()
        && meta.is_file()
    {
        let sz = meta.len();
        let expired = meta
            .modified()
            .map(|t| UtcTimestamp::from(t) < cutoff)
            .unwrap_or(false);
        if expired || sz > MAX_DEDUP_CACHE_BIN_BYTES {
            plan.estimated_reclaim_bytes = plan.estimated_reclaim_bytes.saturating_add(sz);
            plan.actions.push(RetentionAction {
                dataset_id: "state.dedup_edge_cache",
                kind: RetentionActionKind::RemoveStaleCache,
                path: bp,
                bytes: sz,
                reason: if sz > MAX_DEDUP_CACHE_BIN_BYTES {
                    "exceeded 32 MiB cache budget".to_owned()
                } else {
                    "exceeded 30d TTL".to_owned()
                },
            });
        }
    }

    // 2. Historical one-shot migration backups under analytics/, analytics/sessions/, and reports/
    for dir in [
        op.analytics_dir(),
        op.analytics_sessions_dir(),
        op.reports_dir(),
    ] {
        let Ok(rd) = std::fs::read_dir(&dir) else {
            continue;
        };
        for ent in rd.flatten() {
            let name = ent.file_name().to_string_lossy().into_owned();
            let low = name.to_ascii_lowercase();
            if !(low.ends_with(".migrated.bak") || (low.contains(".v0.") && low.ends_with(".bak")))
            {
                continue;
            }
            let Ok(meta) = ent.metadata() else {
                continue;
            };
            if !meta.is_file() {
                continue;
            }
            let expired = meta
                .modified()
                .map(|t| UtcTimestamp::from(t) < cutoff)
                .unwrap_or(false);
            if expired {
                let sz = meta.len();
                plan.estimated_reclaim_bytes = plan.estimated_reclaim_bytes.saturating_add(sz);
                plan.actions.push(RetentionAction {
                    dataset_id: "logs.central",
                    kind: RetentionActionKind::RemoveFile,
                    path: ent.path(),
                    bytes: sz,
                    reason: "expired migration backup (>30d)".to_owned(),
                });
            }
        }
    }
    plan
}

fn dir_bytes_bounded(dir: &Path, depth: u32) -> u64 {
    if depth >= 8 {
        return 0;
    }
    let Ok(rd) = std::fs::read_dir(dir) else {
        return 0;
    };
    let mut sum = 0u64;
    for ent in rd.flatten() {
        let Ok(meta) = std::fs::symlink_metadata(ent.path()) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            sum = sum.saturating_add(dir_bytes_bounded(&ent.path(), depth + 1));
        } else {
            sum = sum.saturating_add(meta.len());
        }
    }
    sum
}

/// Pure read-only FIFO eviction planner for `quarantine/plan-*` directories.
///
/// Unconditionally protects any `plan-*` directory younger than [`QUARANTINE_ROLLBACK_PROTECT_SECS`] (30m).
/// Selects directories for eviction when:
/// 1. Age exceeds `ttl_days` (minimum 1 day), OR
/// 2. Aggregate `plan-*` bytes exceed `max_total_mb`, evicting oldest non-protected directories first
///    until remaining occupancy falls to `<= 80%` of `max_total_mb`.
#[must_use]
pub fn plan_quarantine_fifo_eviction(
    out_dir: &Path,
    now_utc: UtcTimestamp,
    ttl_days: u32,
    max_total_mb: u64,
) -> RetentionPlan {
    let mut plan = RetentionPlan::default();
    let q_dir = maint_core::OutPaths::new(out_dir).quarantine_dir();
    let Ok(rd) = std::fs::read_dir(&q_dir) else {
        return plan;
    };

    struct EntryInfo {
        path: PathBuf,
        mtime_epoch: i64,
        age_secs: i64,
        bytes: u64,
        protected: bool,
    }

    let ttl_secs = i64::from(ttl_days.max(1)).saturating_mul(86_400);
    let max_bytes = max_total_mb.max(128).saturating_mul(1_048_576);
    let target_bytes = max_bytes.saturating_mul(80) / 100;
    let mut entries = Vec::new();
    let mut total_bytes = 0u64;

    for ent in rd.flatten() {
        let name = ent.file_name().to_string_lossy().into_owned();
        if !name.starts_with("plan-") {
            continue;
        }
        let path = ent.path();
        let Ok(meta) = ent.metadata() else {
            continue;
        };
        if !meta.is_dir() {
            continue;
        }
        let receipt_mt = path
            .join(maint_core::config::catalog::FILE_ROLLBACK_JSON)
            .metadata()
            .ok()
            .and_then(|m| m.modified().ok());
        let ref_mt = receipt_mt.or_else(|| meta.modified().ok());
        let mtime_utc = ref_mt.map(UtcTimestamp::from).unwrap_or(now_utc);
        let age_secs = (now_utc - mtime_utc).num_seconds().max(0);
        let bytes = dir_bytes_bounded(&path, 0);
        total_bytes = total_bytes.saturating_add(bytes);
        entries.push(EntryInfo {
            path,
            mtime_epoch: mtime_utc.timestamp(),
            age_secs,
            bytes,
            protected: age_secs < QUARANTINE_ROLLBACK_PROTECT_SECS,
        });
    }

    // Oldest-first FIFO ordering (tie-broken by path for full determinism).
    entries.sort_by(|a, b| {
        a.mtime_epoch
            .cmp(&b.mtime_epoch)
            .then_with(|| a.path.cmp(&b.path))
    });

    let mut remaining = total_bytes;
    for item in entries {
        if item.protected {
            continue;
        }
        let ttl_expired = item.age_secs >= ttl_secs;
        let budget_over = total_bytes > max_bytes && remaining > target_bytes;
        if !ttl_expired && !budget_over {
            continue;
        }
        remaining = remaining.saturating_sub(item.bytes);
        plan.estimated_reclaim_bytes = plan.estimated_reclaim_bytes.saturating_add(item.bytes);
        plan.actions.push(RetentionAction {
            dataset_id: "quarantine.plans",
            kind: RetentionActionKind::RemoveDir,
            path: item.path,
            bytes: item.bytes,
            reason: if ttl_expired {
                format!("exceeded {}d quarantine TTL", ttl_days.max(1))
            } else {
                format!(
                    "FIFO budget eviction (quarantine > {} MiB; target <= 80%)",
                    max_total_mb.max(128)
                )
            },
        });
    }
    plan
}
