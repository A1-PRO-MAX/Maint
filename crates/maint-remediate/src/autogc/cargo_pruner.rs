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

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::SystemTime;

    #[test]
    fn native_cargo_pruner_exec_drops_unreferenced_stale_deps_and_keeps_active_exe() {
        let Ok(td) = tempfile::tempdir() else { return };
        let tgt = td.path().join("target");
        let prof = tgt.join("x86_64-pc-windows-msvc").join("release");
        let fp_new = prof.join(".fingerprint").join("app-1111222233334444");
        let fp_old = prof.join(".fingerprint").join("app-aaaa0000bbbb1111");
        let deps = prof.join("deps");
        let incr_old = prof.join("incremental").join("app-old00001");
        let incr_new = prof.join("incremental").join("app-new00002");
        assert!(fs::create_dir_all(&fp_new).is_ok());
        assert!(fs::create_dir_all(&fp_old).is_ok());
        assert!(fs::create_dir_all(&deps).is_ok());
        assert!(fs::create_dir_all(&incr_old).is_ok());
        assert!(fs::create_dir_all(&incr_new).is_ok());

        let old_dep = deps.join("libapp-aaaa0000bbbb1111.rlib");
        let new_dep = deps.join("libapp-1111222233334444.rlib");
        let exe_p = prof.join("app.exe");
        assert!(fs::write(&old_dep, vec![0x41u8; 64 * 1024]).is_ok());
        assert!(fs::write(&new_dep, vec![0x42u8; 32 * 1024]).is_ok());
        assert!(fs::write(&exe_p, b"MZ-active-binary").is_ok());
        assert!(fs::write(incr_old.join("state.bin"), vec![0x11u8; 16 * 1024]).is_ok());
        assert!(fs::write(incr_new.join("state.bin"), vec![0x22u8; 16 * 1024]).is_ok());

        let old_time = SystemTime::now() - std::time::Duration::from_secs(10 * 86_400);
        let _ = maint_win32::set_dir_modified(&fp_old, old_time);
        let _ = maint_win32::set_dir_modified(&incr_old, old_time);

        let pol = Policy::default();
        let rep = prune_cargo_target_native(
            &pol,
            &tgt,
            NativeCargoPruneOpts {
                cap_mb: 0,
                max_age_days: 5,
                force_age_prune: true,
                preserve_binaries: true,
                keep_incremental_sessions: 1,
                dry_run: false,
            },
        );
        assert!(rep.is_ok());
        if let Ok(r) = rep {
            assert!(r.pruned_entries >= 2);
            assert!(r.reclaimed_bytes > 0);
        }
        assert!(exe_p.is_file(), "active executable must be preserved");
        assert!(!old_dep.exists(), "stale unreferenced dep must be pruned");
    }
}
