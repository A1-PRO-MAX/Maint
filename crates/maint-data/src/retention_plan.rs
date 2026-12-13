//! Pure read-only retention planning (zero disk writes or deletions).
//!
//! Computes deterministic [`RetentionPlan`] descriptors that `maint-remediate` executes
//! strictly under a `GovernancePermit`.

use maint_core::{TimeDelta, UtcTimestamp};
use serde::Serialize;
use std::path::{Path, PathBuf};

/// Mutating action kind planned for a dataset artifact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum RetentionActionKind {
    CompressGzip,
    RemoveFile,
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

    // 2. Historical one-shot migration backups under analytics/ and reports/
    for dir in [op.analytics_dir(), op.reports_dir()] {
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
