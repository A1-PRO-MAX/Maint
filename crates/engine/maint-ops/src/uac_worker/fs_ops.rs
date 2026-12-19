pub use super::remove_guard::{
    execute_scoped_removals, remove_dir_no_reparse, validate_installer_msi_path,
    validate_scoped_remove_path,
};

use super::UacPlan;
use maint_core::config::{Policy, expand_env_vars};
use maint_core::error::{MaintError, Result};
use maint_core::math::round_n;
use maint_observe::storage_reclaim::ReclaimLedgerItem;
use maint_win32::filesystem_ntfs::{get_dir_stats_kernel_simple, remove_tree_safe};
use maint_win32::memory_pdh::{snapshot_processes_soa, terminate_process_pid};
use maint_win32::network_win::ScopedServicePauseGuard;
use maint_win32::tasks::{run_scheduled_task, stop_scheduled_task};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

/// Validate scheduled task identifier to prevent command/path injection.
pub fn is_safe_task_name(s: &str) -> bool {
    let trimmed = s.trim();
    !trimmed.is_empty()
        && trimmed.len() <= 200
        && trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '\\' | '-' | '_' | '.' | ' '))
}

/// Record reclaimed disk space into aggregated reclaim summary buckets.
pub struct ReclaimAccumulator<'a> {
    pub sys_key: &'a str,
    pub tot_mb: &'a mut f64,
    pub by_drive: &'a mut BTreeMap<String, f64>,
    pub by_cat: &'a mut BTreeMap<String, f64>,
    pub items: &'a mut Vec<ReclaimLedgerItem>,
}

impl ReclaimAccumulator<'_> {
    pub(super) fn record(&mut self, id: &str, cat: &str, path: &Path, mb: f64) {
        if mb >= 0.05 {
            *self.tot_mb += mb;
            *self.by_drive.entry(self.sys_key.to_owned()).or_insert(0.0) += mb;
            *self.by_cat.entry(cat.to_owned()).or_insert(0.0) += mb;
            self.items.push(ReclaimLedgerItem {
                id: id.to_owned(),
                category: cat.to_owned(),
                volume_id: self.sys_key.to_owned(),
                mib: mb,
                target: path.display().to_string(),
            });
        }
    }
}

pub fn clean_tree_mb(policy: &Policy, p: &Path) -> f64 {
    if !p.is_dir() {
        return 0.0;
    }
    let before = get_dir_stats_kernel_simple(p, false).logical_bytes;
    let skipped = remove_tree_safe(policy, p, true).unwrap_or(0);
    if skipped > 0 && policy.clean_behavior.delay_delete_on_reboot {
        for ent in fs::read_dir(p).ok().into_iter().flatten().flatten() {
            let child = ent.path();
            if child.is_file() && !policy.is_protected_path(&child) {
                let _ = maint_win32::schedule_delete_on_reboot(&child);
            }
        }
    }
    let after = get_dir_stats_kernel_simple(p, false).logical_bytes;
    round_n(before.saturating_sub(after) as f64 / 1_048_576.0, 2)
}

/// Clean elevated OS/driver temporary caches resolved dynamically from `policy.deploy_pipeline` and env vars.
pub(super) fn execute_elevated_cache_cleanup(
    plan: &UacPlan,
    policy: &Policy,
    reclaim: &mut ReclaimAccumulator<'_>,
    executed: &mut Vec<String>,
) {
    if plan.sys_temp {
        for raw in policy.deploy_pipeline.resolved_elevated_temp_paths() {
            let stp = PathBuf::from(expand_env_vars(&raw));
            let mb = clean_tree_mb(policy, &stp);
            reclaim.record("A1-SYS", "System Temp", &stp, mb);
            executed.push(format!("SysTemp:{mb}MB"));
        }
    }

    if plan.win_update {
        let _wu_guard = if policy.clean_behavior.coordinate_update_services {
            ScopedServicePauseGuard::pause_allowlisted(
                "wuauserv",
                std::time::Duration::from_secs(5),
            )
        } else {
            None
        };
        for raw in policy.deploy_pipeline.resolved_elevated_update_paths() {
            let wud = PathBuf::from(expand_env_vars(&raw));
            let _do_guard = if policy.clean_behavior.coordinate_update_services
                && raw.to_ascii_lowercase().contains("deliveryoptimization")
            {
                ScopedServicePauseGuard::pause_allowlisted(
                    "DoSvc",
                    std::time::Duration::from_secs(4),
                )
            } else {
                None
            };
            let mb = clean_tree_mb(policy, &wud);
            reclaim.record("A8-WUD", "Windows Update", &wud, mb);
            executed.push(format!("WinUpdate:{mb}MB"));
        }
    }

    if plan.nvidia_cache {
        for raw in policy.deploy_pipeline.resolved_elevated_gpu_cache_paths() {
            let p = PathBuf::from(expand_env_vars(&raw));
            let mb = clean_tree_mb(policy, &p);
            reclaim.record("A2-GPU", "GPU Cache", &p, mb);
            executed.push(format!("GpuCache:{mb}MB"));
        }
    }
}

/// Atomically swap a binary/config pair, isolating displaced locked files in `purgatory_dir` on the same volume.
pub(super) fn sync_file_pair_with_purgatory(
    src: &Path,
    dst: &Path,
    purgatory_dir: Option<&Path>,
) -> Result<()> {
    if !src.is_file() {
        return Err(MaintError::IoPath {
            path: src.to_path_buf(),
            source: std::io::Error::new(std::io::ErrorKind::NotFound, "sync source missing"),
        });
    }
    if let Some(par) = dst.parent() {
        fs::create_dir_all(par)?;
    }
    fn normalized_volume_key(path: &Path) -> Option<String> {
        if let Some(std::path::Component::Prefix(pfx)) = path.components().next() {
            let s = pfx.as_os_str().to_string_lossy();
            let stripped = s
                .strip_prefix(r"\\?\UNC\")
                .map(|rest| format!(r"\\{rest}"))
                .unwrap_or_else(|| s.strip_prefix(r"\\?\").unwrap_or(&s).to_owned());
            return Some(stripped.to_ascii_lowercase());
        }
        None
    }

    let old = dst.with_extension("old-sync");
    let mut old_target = if let Some(pdir) = purgatory_dir {
        let same_drive = normalized_volume_key(pdir)
            .zip(normalized_volume_key(dst))
            .is_some_and(|(a, b)| a == b);
        if same_drive && fs::create_dir_all(pdir).is_ok() {
            let leaf = dst
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("bin.exe");
            pdir.join(format!("{leaf}.{}.old-sync", std::process::id()))
        } else {
            old.clone()
        }
    } else {
        old.clone()
    };
    if fs::symlink_metadata(&old).is_ok()
        && let Err(err) = fs::remove_file(&old)
        && err.kind() != std::io::ErrorKind::NotFound
    {
        let _ = maint_win32::schedule_delete_on_reboot(&old);
        if old_target == old {
            old_target = dst.with_extension(format!("{}.old-sync", std::process::id()));
            let _ = fs::remove_file(&old_target);
        }
    }
    let tmp = dst.with_extension("tmp-sync");
    if let Err(err) = fs::copy(src, &tmp) {
        let _ = fs::remove_file(&tmp);
        return Err(err.into());
    }
    if dst.exists() {
        if let Err(err) = fs::rename(dst, &old_target) {
            let _ = fs::remove_file(&tmp);
            return Err(err.into());
        }
        if let Err(e) = fs::rename(&tmp, dst) {
            let _ = fs::rename(&old_target, dst);
            let _ = fs::remove_file(&tmp);
            return Err(e.into());
        }
        if let Err(err) = fs::remove_file(&old_target)
            && err.kind() != std::io::ErrorKind::NotFound
        {
            let _ = maint_win32::schedule_delete_on_reboot(&old_target);
        }
    } else if let Err(e) = fs::rename(&tmp, dst) {
        let _ = fs::remove_file(&tmp);
        return Err(e.into());
    }
    Ok(())
}

fn autogc_lock_is_alive(out_dir: &Path) -> bool {
    maint_win32::daemon_rt::is_autogc_active_lock_alive(out_dir)
}

/// Gracefully signal stop events, respect active AutoGC lock within budget, stop tasks, and sweep leftovers.
pub(super) fn wait_stop_resident_daemons(
    bin_dir: &Path,
    out_dir: &Path,
    policy: &Policy,
    net_profile: &maint_core::config::NetworkProfileCfg,
    user_task: &str,
    sup_task: Option<&str>,
) {
    let dp = &policy.deploy_pipeline;
    let poll_ms = dp.resolved_daemon_stop_poll_ms().max(50);
    let max_wait_ms = dp.resolved_daemon_stop_wait_ms().max(1000);
    let kill_after_ms = dp.resolved_daemon_force_kill_after_ms();
    let purgatory_dir = bin_dir
        .parent()
        .map(|home| home.join(maint_core::config::catalog::REL_PURGATORY_BACKUP));

    let gc_grace_iters = 10u32;
    for _ in 0..gc_grace_iters {
        if !autogc_lock_is_alive(out_dir) {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(poll_ms));
    }
    if dp.drain_bg_workers_on_deploy
        && let Some(home_dir) = bin_dir.parent()
    {
        let drain_iters = (dp.resolved_drain_wait_ms() / poll_ms).max(1) as u32;
        for _ in 0..drain_iters {
            let snap = maint_win32::discover_resident_daemons(home_dir, net_profile);
            if snap.bg_worker_pids.is_empty() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(poll_ms));
        }
    }

    let _ = maint_win32::sync::NamedEvent::signal_existing(net_profile.resolved_sys_stop_event());
    let _ = maint_win32::sync::NamedEvent::signal_existing(net_profile.resolved_user_stop_event());

    let mut tasks = Vec::new();
    if is_safe_task_name(user_task) {
        tasks.push(user_task.trim());
    }
    if let Some(st) = sup_task
        .map(str::trim)
        .filter(|s| !s.is_empty() && is_safe_task_name(s))
    {
        tasks.insert(0, st);
    }

    let max_attempts = (max_wait_ms / poll_ms).max(1) as u32;
    let task_stop_attempt = ((kill_after_ms.min(1800)) / poll_ms).max(4) as u32;
    let kill_attempt = ((kill_after_ms / poll_ms) as u32).max(task_stop_attempt + 2);
    let mut task_stopped_once = false;
    let mut terminated_once = false;
    for attempt in 0..max_attempts {
        let procs = snapshot_processes_soa();
        let alive: Vec<u32> = procs
            .iter()
            .filter(|p| maint_win32::canonical_daemon_bin_name(p.name_lower).is_some())
            .filter(|p| {
                let cmd = maint_win32::query_process_command_line(p.pid)
                    .unwrap_or_default()
                    .to_ascii_lowercase();
                !cmd.contains("--bg-exec")
                    && !cmd.contains(maint_core::config::catalog::TASK_ARG_DOH_GUARD)
            })
            .map(|p| p.pid)
            .collect();
        if alive.is_empty() {
            break;
        }
        if !task_stopped_once && attempt >= task_stop_attempt {
            task_stopped_once = true;
            for tn in &tasks {
                let _ = stop_scheduled_task(tn);
            }
        }
        if !terminated_once && attempt >= kill_attempt {
            terminated_once = true;
            for pid in alive {
                let _ = terminate_process_pid(pid);
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(poll_ms));
    }
    std::thread::sleep(std::time::Duration::from_millis(200));
    let _ = maint_core::sync::sweep_stale_sync_artifacts_in(
        bin_dir,
        std::time::Duration::from_secs(60),
    );
    if let Some(ref pdir) = purgatory_dir {
        let _ = maint_core::sync::sweep_stale_sync_artifacts_in(
            pdir,
            std::time::Duration::from_secs(1),
        );
    }
}

/// Start supervisor and user resident daemons via scheduled tasks and verify processes appear.
pub(super) fn ensure_start_resident_daemons(
    executed: &mut Vec<String>,
    policy: &Policy,
    user_task: &str,
    sup_task: Option<&str>,
) {
    let dp = &policy.deploy_pipeline;
    let retries = dp.resolved_daemon_start_retries();
    let probe_attempts = dp.resolved_daemon_start_probe_attempts();
    let probe_ms = dp.resolved_daemon_start_probe_ms();

    let mut tasks = Vec::new();
    if is_safe_task_name(user_task) {
        tasks.push((
            user_task.trim(),
            maint_core::config::catalog::STEM_MAINTD_USER,
        ));
    }
    if let Some(st) = sup_task
        .map(str::trim)
        .filter(|s| !s.is_empty() && is_safe_task_name(s))
    {
        tasks.insert(0, (st, maint_core::config::catalog::STEM_MAINTD_SYS));
    }
    for (tn, stem) in tasks {
        let mut alive = false;
        for try_idx in 0..retries {
            if let Err(_e) = run_scheduled_task(tn) {
                std::thread::sleep(std::time::Duration::from_millis(350));
                let _ = run_scheduled_task(tn);
            }
            for _ in 0..probe_attempts {
                std::thread::sleep(std::time::Duration::from_millis(probe_ms));
                if snapshot_processes_soa().any_name_lower(|nl| nl.trim_end_matches(".exe") == stem)
                {
                    alive = true;
                    break;
                }
            }
            if alive {
                break;
            }
            if try_idx + 1 < retries {
                std::thread::sleep(std::time::Duration::from_millis(600));
            }
        }
        executed.push(format!("RestartDaemon:{tn}={alive}"));
    }
}

/// Move verified orphaned `.msi`/`.msp` packages into a reversible `quarantine/<op_id>/msi` directory with JSON receipt.
pub(super) fn quarantine_orphaned_msi_files(
    plan: &UacPlan,
    out_dir: &Path,
    op_id: &str,
    reclaim: &mut ReclaimAccumulator<'_>,
    executed: &mut Vec<String>,
    errors: &mut Vec<String>,
) {
    if plan.quarantine_orphan_msi.is_empty() {
        return;
    }
    let sys_root = maint_win32::cached_system_root().to_path_buf();
    let registered = maint_win32::collect_registered_msi_packages();
    if registered.is_empty() {
        errors.push("QuarantineOrphanMsi refused: empty active MSI registry".to_owned());
        return;
    }
    let q_dir = maint_core::OutPaths::new(out_dir)
        .quarantine_dir()
        .join(op_id)
        .join("msi");
    if let Err(e) = fs::create_dir_all(&q_dir) {
        errors.push(format!("Create MSI quarantine dir failed: {e}"));
        return;
    }

    let mut receipt_items: Vec<serde_json::Value> = Vec::new();
    for raw in &plan.quarantine_orphan_msi {
        let Some(src) = validate_installer_msi_path(raw, &sys_root) else {
            errors.push(format!("Rejected unsafe Installer path: {raw}"));
            continue;
        };
        let Ok(meta) = fs::symlink_metadata(&src) else {
            continue;
        };
        if !meta.is_file() || meta.file_type().is_symlink() {
            continue;
        }
        let leaf_low = src
            .file_name()
            .and_then(|s| s.to_str())
            .map(str::to_ascii_lowercase)
            .unwrap_or_default();
        let src_low = src.to_string_lossy().to_ascii_lowercase();
        if registered.contains(&src_low) || registered.contains(&leaf_low) {
            errors.push(format!("Refused registered MSI package: {}", src.display()));
            continue;
        }
        let Some(leaf) = src.file_name() else {
            continue;
        };
        let dst = q_dir.join(leaf);
        let bytes = meta.len();
        let moved = if fs::rename(&src, &dst).is_ok() {
            true
        } else if fs::copy(&src, &dst).is_ok() {
            fs::remove_file(&src).is_ok()
        } else {
            false
        };
        if moved {
            let mb = round_n(bytes as f64 / 1_048_576.0, 2);
            reclaim.record("A17-MSI", "Windows Installer Quarantine", &src, mb);
            executed.push(format!("QuarantineMsi:{}=ok({mb}MB)", src.display()));
            receipt_items.push(serde_json::json!({
                "originalPath": src.display().to_string(),
                "quarantinedPath": dst.display().to_string(),
                "bytes": bytes,
            }));
        } else {
            errors.push(format!("QuarantineMsi move failed: {}", src.display()));
        }
    }
    if !receipt_items.is_empty() {
        let rec_path = q_dir.join(maint_core::config::catalog::FILE_QUARANTINE_MSI_RECEIPT_JSON);
        let payload = serde_json::json!({
            "schema": 1,
            "opId": op_id,
            "items": receipt_items,
        });
        if let Ok(mut raw_json) = maint_core::to_pretty_json(&payload) {
            raw_json.push('\n');
            let _ = maint_core::sync::write_atomic_utf8(&rec_path, &raw_json);
        }
    }
}
