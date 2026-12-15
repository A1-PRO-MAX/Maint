//! Mutating native Cargo artifact-graph prune executor owned by `maint-remediate`.
//!
//! Consumes pure read-only [`CargoPrunePlan`] computed by `maint-observe::autogc_scan::cargo_pruner`.

use maint_core::config::Policy;
use maint_core::error::Result;
use maint_win32::filesystem_ntfs::remove_tree_safe;
use std::fs;
use std::path::Path;

pub use maint_observe::autogc_scan::cargo_pruner::{
    CargoPrunePlan, NativeCargoPruneOpts, NativeCargoPruneReport, PrunableCargoEntry,
    collect_cargo_profile_dirs, extract_cargo_metadata_hash, plan_cargo_target_prune,
};

/// Surgically prune stale artifacts in a Cargo `target` / bucket directory.
pub fn prune_cargo_target_native(
    policy: &Policy,
    target_root: &Path,
    opts: NativeCargoPruneOpts,
) -> Result<NativeCargoPruneReport> {
    let plan = plan_cargo_target_prune(policy, target_root, opts)?;
    if opts.dry_run {
        return Ok(plan.report);
    }
    let mut rep = NativeCargoPruneReport {
        profiles_scanned: plan.report.profiles_scanned,
        protected_hashes: plan.report.protected_hashes,
        dry_run: false,
        ..Default::default()
    };
    for item in plan.targets {
        if policy.ensure_unprotected(&item.path).is_err() {
            continue;
        }
        let ok = if item.is_dir {
            remove_tree_safe(policy, &item.path, false).is_ok()
        } else {
            fs::remove_file(&item.path).is_ok()
        };
        if ok {
            rep.reclaimed_bytes = rep.reclaimed_bytes.saturating_add(item.bytes);
            rep.pruned_entries += 1;
            if rep.sample_pruned_paths.len() < 12 {
                rep.sample_pruned_paths
                    .push(item.path.display().to_string());
            }
        }
    }
    Ok(rep)
}
