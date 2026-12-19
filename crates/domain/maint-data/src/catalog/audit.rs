use super::{DATASET_CATALOG, DatasetContract};
use maint_core::OutPaths;
use serde::Serialize;
use std::path::Path;
use std::path::PathBuf;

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

/// Bounded recursive directory byte summation skipping symlinks (max depth 8).
#[must_use]
pub fn recursive_dir_bytes(dir: &Path, depth: u32) -> u64 {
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
