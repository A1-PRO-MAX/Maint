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
    ArchiveVault,
    BackupDir,
    ColumnarFramed,
}

/// Root directory anchor for a governed dataset (`<out_dir>` vs `<main_dir>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum DatasetRootScope {
    OutDir,
    MainHome,
}

/// Declarative persistence contract for a governed dataset.
#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DatasetContract {
    pub id: &'static str,
    pub root_scope: DatasetRootScope,
    pub rel_dir: &'static str,
    pub file_pattern: &'static str,
    pub format: DatasetFormat,
    pub default_ttl_days: u32,
    pub max_budget_mb: u64,
    pub requires_redaction: bool,
    pub owner_layer: &'static str,
}

impl DatasetContract {
    /// Resolve the dataset's concrete directory under `main_dir` / `out_dir`.
    #[must_use]
    pub fn resolve_dir(&self, main_dir: Option<&Path>, out_dir: &Path) -> PathBuf {
        let anchor = match self.root_scope {
            DatasetRootScope::OutDir => out_dir,
            DatasetRootScope::MainHome => main_dir.unwrap_or(out_dir),
        };
        let mut dir = PathBuf::from(anchor);
        for seg in self.rel_dir.split('/') {
            if !seg.is_empty() {
                dir.push(seg);
            }
        }
        dir
    }
}

/// Canonical 23-dataset SSOT catalog covering all Maint persistent artifacts across `<out_dir>` and `<main_dir>`.
pub const DATASET_CATALOG: &[DatasetContract] = &[
    DatasetContract {
        id: "logs.central",
        root_scope: DatasetRootScope::OutDir,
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
        root_scope: DatasetRootScope::OutDir,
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
        root_scope: DatasetRootScope::OutDir,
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
        root_scope: DatasetRootScope::OutDir,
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
        root_scope: DatasetRootScope::OutDir,
        rel_dir: "analytics",
        file_pattern: "push-stream.jsonl",
        format: DatasetFormat::JsonlRolling,
        default_ttl_days: 7,
        max_budget_mb: 32,
        requires_redaction: true,
        owner_layer: "maint-bus",
    },
    DatasetContract {
        id: "telemetry.push_dlq",
        root_scope: DatasetRootScope::OutDir,
        rel_dir: "analytics",
        file_pattern: "push-dlq.jsonl",
        format: DatasetFormat::JsonlRolling,
        default_ttl_days: 14,
        max_budget_mb: 16,
        requires_redaction: true,
        owner_layer: "maint-bus",
    },
    DatasetContract {
        id: "telemetry.history_metrics",
        root_scope: DatasetRootScope::OutDir,
        rel_dir: "reports",
        file_pattern: "history-metrics.jsonl",
        format: DatasetFormat::JsonlRolling,
        default_ttl_days: 90,
        max_budget_mb: 32,
        requires_redaction: true,
        owner_layer: "maint-observe",
    },
    DatasetContract {
        id: "quarantine.plans",
        root_scope: DatasetRootScope::OutDir,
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
        root_scope: DatasetRootScope::OutDir,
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
        root_scope: DatasetRootScope::OutDir,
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
        root_scope: DatasetRootScope::OutDir,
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
        root_scope: DatasetRootScope::OutDir,
        rel_dir: "analytics/sessions",
        file_pattern: "usage-ledger.sqlite*",
        format: DatasetFormat::SqliteWal,
        default_ttl_days: 30,
        max_budget_mb: 512,
        requires_redaction: true,
        owner_layer: "maint-sessions",
    },
    DatasetContract {
        id: "sqlite.sessions_catalog",
        root_scope: DatasetRootScope::OutDir,
        rel_dir: "analytics/sessions",
        file_pattern: "sessions-catalog.sqlite*",
        format: DatasetFormat::SqliteWal,
        default_ttl_days: 90,
        max_budget_mb: 512,
        requires_redaction: true,
        owner_layer: "maint-sessions",
    },
    DatasetContract {
        id: "deployments.ledger",
        root_scope: DatasetRootScope::MainHome,
        rel_dir: "releases",
        file_pattern: "deployments.jsonl",
        format: DatasetFormat::JsonlRolling,
        default_ttl_days: 365,
        max_budget_mb: 8,
        requires_redaction: true,
        owner_layer: "maint-ops",
    },
    DatasetContract {
        id: "telemetry.runtime_trend",
        root_scope: DatasetRootScope::OutDir,
        rel_dir: "reports",
        file_pattern: "runtime-trend.jsonl*",
        format: DatasetFormat::JsonlRolling,
        default_ttl_days: 90,
        max_budget_mb: 32,
        requires_redaction: true,
        owner_layer: "maint-observe",
    },
    DatasetContract {
        id: "telemetry.gc_ledger",
        root_scope: DatasetRootScope::OutDir,
        rel_dir: "reports",
        file_pattern: "gc-ledger.jsonl*",
        format: DatasetFormat::JsonlRolling,
        default_ttl_days: 90,
        max_budget_mb: 16,
        requires_redaction: true,
        owner_layer: "maint-observe",
    },
    DatasetContract {
        id: "telemetry.resource_spikes",
        root_scope: DatasetRootScope::OutDir,
        rel_dir: "reports",
        file_pattern: "resource-spikes.jsonl*",
        format: DatasetFormat::JsonlRolling,
        default_ttl_days: 30,
        max_budget_mb: 16,
        requires_redaction: true,
        owner_layer: "maint-observe",
    },
    DatasetContract {
        id: "telemetry.digest_history",
        root_scope: DatasetRootScope::OutDir,
        rel_dir: "analytics",
        file_pattern: "telemetry-digest-history.jsonl*",
        format: DatasetFormat::JsonlRolling,
        default_ttl_days: 90,
        max_budget_mb: 16,
        requires_redaction: true,
        owner_layer: "maint-observe",
    },
    DatasetContract {
        id: "sessions.archives",
        root_scope: DatasetRootScope::OutDir,
        rel_dir: "analytics/sessions/archives",
        file_pattern: "*",
        format: DatasetFormat::ArchiveVault,
        default_ttl_days: 180,
        max_budget_mb: 512,
        requires_redaction: true,
        owner_layer: "maint-sessions",
    },
    DatasetContract {
        id: "sessions.distilled",
        root_scope: DatasetRootScope::OutDir,
        rel_dir: "analytics/sessions/distilled",
        file_pattern: "*",
        format: DatasetFormat::ArchiveVault,
        default_ttl_days: 90,
        max_budget_mb: 64,
        requires_redaction: true,
        owner_layer: "maint-sessions",
    },
    DatasetContract {
        id: "backups.all",
        root_scope: DatasetRootScope::OutDir,
        rel_dir: "backups",
        file_pattern: "*",
        format: DatasetFormat::BackupDir,
        default_ttl_days: 60,
        max_budget_mb: 64,
        requires_redaction: false,
        owner_layer: "maint-data",
    },
    DatasetContract {
        id: "plans.manifests",
        root_scope: DatasetRootScope::OutDir,
        rel_dir: "plans",
        file_pattern: "*.json",
        format: DatasetFormat::AtomicJson,
        default_ttl_days: 30,
        max_budget_mb: 16,
        requires_redaction: false,
        owner_layer: "maint-remediate",
    },
    DatasetContract {
        id: "deployments.backups",
        root_scope: DatasetRootScope::MainHome,
        rel_dir: ".deploy-backup",
        file_pattern: "*",
        format: DatasetFormat::BackupDir,
        default_ttl_days: 30,
        max_budget_mb: 48,
        requires_redaction: false,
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

/// Pure read-only audit of observed byte footprints against [`DATASET_CATALOG`] budgets across both `<main_dir>` and `<out_dir>`.
#[must_use]
pub fn audit_dataset_budgets_full(main_dir: &Path, out_dir: &Path) -> Vec<DatasetBudgetAuditRow> {
    let base_out = OutPaths::new(out_dir).root().to_path_buf();
    DATASET_CATALOG
        .iter()
        .map(|spec| {
            let dir = spec.resolve_dir(Some(main_dir), &base_out);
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

/// Pure read-only audit of observed byte footprints against [`DATASET_CATALOG`] budgets under `<out_dir>`.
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
