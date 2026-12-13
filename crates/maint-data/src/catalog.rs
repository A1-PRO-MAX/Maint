//! Single Source of Truth (SSOT) registry governing every persisted dataset on disk.

use maint_core::OutPaths;
use serde::Serialize;
use std::path::{Path, PathBuf};

/// Storage container format for a governed dataset.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum DatasetFormat {
    JsonlRolling,
    AtomicJson,
    SqliteWal,
    BinaryCache,
    QuarantineDir,
    LkgSnapshotRing,
}

/// Declarative persistence contract for a governed dataset under `<out_dir>`.
#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DatasetContract {
    pub id: &'static str,
    pub rel_dir: &'static str,
    pub file_pattern: &'static str,
    pub format: DatasetFormat,
    pub default_ttl_days: u32,
    pub max_budget_mb: u64,
    pub requires_redaction: bool,
    pub owner_layer: &'static str,
}

/// Canonical 14-dataset SSOT catalog covering all Maint persistent artifacts.
pub const DATASET_CATALOG: &[DatasetContract] = &[
    DatasetContract {
        id: "logs.central",
        rel_dir: "logs",
        file_pattern: "maintenance.jsonl",
        format: DatasetFormat::JsonlRolling,
        default_ttl_days: 7,
        max_budget_mb: 128,
        requires_redaction: true,
        owner_layer: "maint-data",
    },
    DatasetContract {
        id: "logs.audit",
        rel_dir: "logs",
        file_pattern: "audit.log",
        format: DatasetFormat::JsonlRolling,
        default_ttl_days: 7,
        max_budget_mb: 64,
        requires_redaction: true,
        owner_layer: "maint-data",
    },
    DatasetContract {
        id: "logs.boot_snapshots",
        rel_dir: "logs",
        file_pattern: "boot-snapshots.jsonl",
        format: DatasetFormat::JsonlRolling,
        default_ttl_days: 60,
        max_budget_mb: 16,
        requires_redaction: true,
        owner_layer: "maint-data",
    },
    DatasetContract {
        id: "governance.decisions",
        rel_dir: "logs",
        file_pattern: "governance-decisions.jsonl",
        format: DatasetFormat::JsonlRolling,
        default_ttl_days: 90,
        max_budget_mb: 32,
        requires_redaction: true,
        owner_layer: "maint-governance",
    },
    DatasetContract {
        id: "telemetry.push_events",
        rel_dir: "telemetry",
        file_pattern: "push-events.jsonl",
        format: DatasetFormat::JsonlRolling,
        default_ttl_days: 7,
        max_budget_mb: 32,
        requires_redaction: true,
        owner_layer: "maint-bus",
    },
    DatasetContract {
        id: "telemetry.push_dlq",
        rel_dir: "telemetry",
        file_pattern: "push-dlq.jsonl",
        format: DatasetFormat::JsonlRolling,
        default_ttl_days: 14,
        max_budget_mb: 16,
        requires_redaction: true,
        owner_layer: "maint-bus",
    },
    DatasetContract {
        id: "telemetry.history_metrics",
        rel_dir: "analytics",
        file_pattern: "history-metrics.jsonl",
        format: DatasetFormat::JsonlRolling,
        default_ttl_days: 90,
        max_budget_mb: 32,
        requires_redaction: true,
        owner_layer: "maint-observe",
    },
    DatasetContract {
        id: "quarantine.plans",
        rel_dir: "quarantine",
        file_pattern: "plan-*",
        format: DatasetFormat::QuarantineDir,
        default_ttl_days: 7,
        max_budget_mb: 2048,
        requires_redaction: false,
        owner_layer: "maint-remediate",
    },
    DatasetContract {
        id: "state.config_lkg",
        rel_dir: "state/config-lkg",
        file_pattern: "*.lkg.json",
        format: DatasetFormat::LkgSnapshotRing,
        default_ttl_days: 90,
        max_budget_mb: 8,
        requires_redaction: false,
        owner_layer: "maint-data",
    },
    DatasetContract {
        id: "state.dedup_edge_cache",
        rel_dir: "state",
        file_pattern: "dedup-edge-cache-blake3.bin",
        format: DatasetFormat::BinaryCache,
        default_ttl_days: 30,
        max_budget_mb: 32,
        requires_redaction: false,
        owner_layer: "maint-remediate",
    },
    DatasetContract {
        id: "state.daemon_runtime",
        rel_dir: "state",
        file_pattern: "daemon-*.json",
        format: DatasetFormat::AtomicJson,
        default_ttl_days: 14,
        max_budget_mb: 4,
        requires_redaction: true,
        owner_layer: "maint-ops",
    },
    DatasetContract {
        id: "sqlite.usage_ledger",
        rel_dir: "analytics/sessions",
        file_pattern: "usage-ledger.sqlite",
        format: DatasetFormat::SqliteWal,
        default_ttl_days: 30,
        max_budget_mb: 512,
        requires_redaction: true,
        owner_layer: "maint-sessions",
    },
    DatasetContract {
        id: "sqlite.sessions_catalog",
        rel_dir: "analytics/sessions",
        file_pattern: "sessions-catalog.sqlite",
        format: DatasetFormat::SqliteWal,
        default_ttl_days: 90,
        max_budget_mb: 512,
        requires_redaction: true,
        owner_layer: "maint-sessions",
    },
    DatasetContract {
        id: "deployments.ledger",
        rel_dir: "logs",
        file_pattern: "deployments.jsonl",
        format: DatasetFormat::JsonlRolling,
        default_ttl_days: 365,
        max_budget_mb: 8,
        requires_redaction: true,
        owner_layer: "maint-ops",
    },
];

/// Look up a governed dataset contract by canonical ID.
#[must_use]
pub fn find_dataset(id: &str) -> Option<&'static DatasetContract> {
    DATASET_CATALOG.iter().find(|c| c.id == id)
}

/// Filter all dataset contracts owned by a specific architecture layer.
#[must_use]
pub fn datasets_for_layer(owner_layer: &str) -> Vec<&'static DatasetContract> {
    DATASET_CATALOG
        .iter()
        .filter(|c| c.owner_layer == owner_layer)
        .collect()
}

/// Read-only budget telemetry row for one governed dataset under `<out_dir>`.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DatasetBudgetAuditRow {
    pub id: &'static str,
    pub owner_layer: &'static str,
    pub resolved_dir: String,
    pub observed_bytes: u64,
    pub max_budget_bytes: u64,
    pub over_budget: bool,
}

fn dir_size_matching_simple(dir: &Path, pattern: &str) -> u64 {
    if !dir.is_dir() {
        return 0;
    }
    let Ok(rd) = std::fs::read_dir(dir) else {
        return 0;
    };
    let mut total = 0u64;
    for ent in rd.flatten() {
        let name = ent.file_name().to_string_lossy().into_owned();
        if !maint_core::rules::glob_match_ci(pattern, &name) {
            continue;
        }
        let p = ent.path();
        if p.is_file() {
            total = total.saturating_add(ent.metadata().map_or(0, |m| m.len()));
        } else if p.is_dir() {
            total = total.saturating_add(recursive_dir_bytes(&p, 0));
        }
    }
    total
}

fn recursive_dir_bytes(dir: &Path, depth: u32) -> u64 {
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
            sum = sum.saturating_add(recursive_dir_bytes(&ent.path(), depth + 1));
        } else {
            sum = sum.saturating_add(meta.len());
        }
    }
    sum
}

/// Pure read-only audit of observed byte footprints against [`DATASET_CATALOG`] budgets.
#[must_use]
pub fn audit_dataset_budgets(out_dir: &Path) -> Vec<DatasetBudgetAuditRow> {
    let base = OutPaths::new(out_dir).root().to_path_buf();
    audit_dataset_budgets_with(&base, DATASET_CATALOG)
}

/// Domain-agnostic read-only audit of observed byte footprints under `root` against any caller-supplied dataset catalog.
#[must_use]
pub fn audit_dataset_budgets_with(
    root: &Path,
    catalog: &[DatasetContract],
) -> Vec<DatasetBudgetAuditRow> {
    catalog
        .iter()
        .map(|spec| {
            let mut dir = PathBuf::from(root);
            for seg in spec.rel_dir.split('/') {
                if !seg.is_empty() {
                    dir.push(seg);
                }
            }
            let observed_bytes = dir_size_matching_simple(&dir, spec.file_pattern);
            let max_budget_bytes = spec.max_budget_mb.saturating_mul(1_048_576);
            DatasetBudgetAuditRow {
                id: spec.id,
                owner_layer: spec.owner_layer,
                resolved_dir: dir.display().to_string(),
                observed_bytes,
                max_budget_bytes,
                over_budget: max_budget_bytes > 0 && observed_bytes > max_budget_bytes,
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn dataset_catalog_ids_are_unique_and_bounded() {
        let mut seen = HashSet::new();
        for c in DATASET_CATALOG {
            assert!(!c.id.is_empty());
            assert!(seen.insert(c.id), "duplicate dataset id: {}", c.id);
            assert!(c.max_budget_mb > 0, "dataset {} must have a budget", c.id);
            assert!(c.default_ttl_days > 0, "dataset {} must have a TTL", c.id);
        }
        assert!(find_dataset("governance.decisions").is_some());
        assert!(find_dataset("quarantine.plans").is_some());
    }

    #[test]
    fn audit_dataset_budgets_reports_over_budget_entries_readonly() {
        let Ok(td) = tempfile::tempdir() else { return };
        let logs = td.path().join("logs");
        assert!(std::fs::create_dir_all(&logs).is_ok());
        assert!(std::fs::write(logs.join("maintenance.jsonl"), b"{\"ok\":true}\n").is_ok());
        let rows = audit_dataset_budgets(td.path());
        assert_eq!(rows.len(), DATASET_CATALOG.len());
        let central = rows.iter().find(|r| r.id == "logs.central");
        assert!(central.is_some());
        if let Some(c) = central {
            assert_eq!(c.observed_bytes, 12);
            assert!(!c.over_budget);
        }
    }
}
