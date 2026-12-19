use super::ZoneBuckets;
use super::finding_helpers::{FindingInput, dir_finding_bytes, make_finding};
use crate::clean_catalog::CleanRuleApproval;
use crate::json_extract::{AuditFinding, is_proc_macro_temp_dir};
use maint_core::config::Policy;
use maint_core::rules::ZONE_OS_TEMP;
use maint_win32::filesystem_ntfs::{get_dir_stats_kernel_simple, list_top_level_entries_win32};
use rayon::prelude::*;
use std::path::{Path, PathBuf};

fn scan_aged_temp_snapshot(temp_dir: &Path, days: i64) -> (u64, usize, u64) {
    let cut = maint_core::UtcTimestamp::now() - maint_core::TimeDelta::days(days.max(1));
    let cut_ft = maint_core::unix_secs_to_filetime_100ns(cut.timestamp());
    let entries = list_top_level_entries_win32(temp_dir);
    let mut tot = 0u64;
    let mut old_cnt = 0usize;
    let mut old_b = 0u64;
    let mut subdirs: Vec<(PathBuf, bool, bool)> = Vec::new();
    for ent in entries {
        let is_old = ent.write_ft < cut_ft;
        let skip_age = is_proc_macro_temp_dir(&ent.name, ent.is_dir);
        if ent.is_dir {
            subdirs.push((temp_dir.join(&ent.name), skip_age, is_old));
        } else {
            tot = tot.saturating_add(ent.logical_bytes);
            if !skip_age && is_old {
                old_cnt += 1;
                old_b = old_b.saturating_add(ent.logical_bytes);
            }
        }
    }
    let dir_sizes: Vec<(u64, bool, bool)> = if subdirs.len() >= 4 {
        crate::pool::run_in_default_bounded_pool(|| {
            subdirs
                .into_par_iter()
                .map(|(p, skip_age, is_old)| {
                    (
                        get_dir_stats_kernel_simple(&p, false).logical_bytes,
                        skip_age,
                        is_old,
                    )
                })
                .collect()
        })
    } else {
        subdirs
            .into_iter()
            .map(|(p, skip_age, is_old)| {
                (
                    get_dir_stats_kernel_simple(&p, false).logical_bytes,
                    skip_age,
                    is_old,
                )
            })
            .collect()
    };
    for (b, skip_age, is_old) in dir_sizes {
        tot = tot.saturating_add(b);
        if !skip_age && is_old {
            old_cnt += 1;
            old_b = old_b.saturating_add(b);
        }
    }
    (tot, old_cnt, old_b)
}

pub(super) fn collect_os_temp_zone(policy: &Policy, by_zone: &mut ZoneBuckets) {
    let temp_dir = std::env::temp_dir();
    let retention_days = policy.thresholds.resolved_temp_file_retention_days();
    let (temp_tot, old_cnt, old_b) = scan_aged_temp_snapshot(&temp_dir, retention_days);
    let temp_old_label = format!("Temp >{retention_days}d ({old_cnt} items)");
    by_zone.extend(
        ZONE_OS_TEMP,
        [
            make_finding(FindingInput {
                id: "os.user_temp_total",
                name: "User Temp Directory Snapshot",
                path: &temp_dir,
                bytes: temp_tot,
                approval: CleanRuleApproval::PolicyRule.as_str(),
                elevate: false,
                cleanable: false,
                running_lock: false,
                note: "Aged entries eligible while excluding live toolchain scratch dirs",
            }),
            make_finding(FindingInput {
                id: "os.user_temp",
                name: &temp_old_label,
                path: &temp_dir,
                bytes: old_b,
                approval: CleanRuleApproval::Never.as_str(),
                elevate: false,
                cleanable: old_b > 0,
                running_lock: false,
                note: "",
            }),
        ],
    );
}

#[doc(hidden)]
#[must_use]
pub fn parse_dism_component_store_recommendation(stdout: &str) -> (bool, Option<String>) {
    let mut recommended = false;
    let mut size_str: Option<String> = None;
    let mut pkg_count: Option<String> = None;
    for line in stdout.lines() {
        let tr = line.trim();
        let low = tr.to_ascii_lowercase();
        if low.contains("component store cleanup recommended") && low.ends_with("yes") {
            recommended = true;
        }
        if low.starts_with("back-up and disabled features")
            || low.starts_with("backups and disabled features")
            || low.starts_with("backup and disabled features")
        {
            if let Some((_, rhs)) = tr.split_once(':') {
                let clean = rhs.trim();
                if !clean.is_empty() {
                    size_str = Some(clean.to_owned());
                }
            }
        } else if low.starts_with("reclaimable packages")
            && let Some((_, rhs)) = tr.split_once(':')
        {
            let clean = rhs.trim();
            if !clean.is_empty() {
                pkg_count = Some(clean.to_owned());
            }
        }
    }
    let hint = size_str.or_else(|| pkg_count.map(|n| format!("{n} packages")));
    (recommended, hint)
}

#[doc(hidden)]
#[must_use]
pub fn parse_human_size_bytes(raw: &str) -> u64 {
    let tr = raw.trim();
    let num_end = tr
        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
        .unwrap_or(tr.len());
    let Ok(val) = tr[..num_end].trim().parse::<f64>() else {
        return 0;
    };
    let unit = tr[num_end..].trim().to_ascii_lowercase();
    let mult: f64 = if unit.starts_with("tb") {
        1_099_511_627_776.0
    } else if unit.starts_with("gb") {
        1_073_741_824.0
    } else if unit.starts_with("mb") {
        1_048_576.0
    } else if unit.starts_with("kb") {
        1024.0
    } else {
        1.0
    };
    (val.max(0.0) * mult).round() as u64
}

#[must_use]
pub fn probe_winsxs_dism_reclaimable(sys_root: &Path) -> Option<AuditFinding> {
    let (ok, raw) = maint_win32::run_command_capture_bounded(
        maint_core::config::catalog::EXE_DISM,
        &["/Online", "/Cleanup-Image", "/AnalyzeComponentStore"],
        None,
        std::time::Duration::from_millis(
            maint_core::config::catalog::DEFAULT_DISM_ANALYZE_TIMEOUT_MS,
        ),
    )?;
    if !ok {
        return None;
    }
    let stdout = maint_win32::decode_win_cli_bytes(&raw);
    let (recommended, pkg_hint) = parse_dism_component_store_recommendation(&stdout);
    if !recommended {
        return None;
    }
    let bytes = pkg_hint.as_deref().map_or(0, parse_human_size_bytes);
    let detail = pkg_hint.unwrap_or_else(|| "Yes".to_owned());
    let winsxs = sys_root.join("WinSxS");
    Some(make_finding(FindingInput {
        id: "os.winsxs_component_store",
        name: "WinSxS Component Store Reclaimable (DISM Read-Only)",
        path: &winsxs,
        bytes,
        approval: CleanRuleApproval::ExplicitApprove.as_str(),
        elevate: true,
        cleanable: false,
        running_lock: false,
        note: &format!(
            "DISM AnalyzeComponentStore recommends cleanup (reclaimable={detail}); review before /StartComponentCleanup"
        ),
    }))
}

#[must_use]
pub fn probe_driver_store_stale(sys_root: &Path) -> Option<AuditFinding> {
    let rep = maint_win32::scan_stale_driver_packages();
    if rep.stale_packages.is_empty() || rep.total_stale_bytes < 32 * 1024 * 1024 {
        return None;
    }
    let repo_dir = sys_root.join(r"System32\DriverStore\FileRepository");
    let top_infs: Vec<&str> = rep
        .stale_packages
        .iter()
        .take(4)
        .map(|s| s.published_name.as_str())
        .collect();
    Some(make_finding(FindingInput {
        id: "os.stale_driver_packages",
        name: "DriverStore Redundant Historical Driver Packages (Read-Only)",
        path: &repo_dir,
        bytes: rep.total_stale_bytes,
        approval: CleanRuleApproval::ExplicitApprove.as_str(),
        elevate: true,
        cleanable: false,
        running_lock: false,
        note: &format!(
            "Found {} unreferenced OEM driver package(s) (examples: {}); elevated batch approval required",
            rep.stale_packages.len(),
            top_infs.join(", ")
        ),
    }))
}

#[must_use]
pub fn probe_installer_orphans(sys_root: &Path) -> Option<AuditFinding> {
    let rep = maint_win32::scan_orphaned_msi_packages(sys_root);
    if rep.orphans.is_empty() || rep.orphan_total_bytes < 32 * 1024 * 1024 {
        return None;
    }
    Some(make_finding(FindingInput {
        id: "os.installer_orphans",
        name: "Windows Installer Orphaned Packages / Patches (Read-Only)",
        path: &rep.installer_dir,
        bytes: rep.orphan_total_bytes,
        approval: CleanRuleApproval::ExplicitApprove.as_str(),
        elevate: true,
        cleanable: false,
        running_lock: false,
        note: &format!(
            "Found {} orphaned .msi/.msp file(s) outside active product registrations; elevated quarantine advisory only",
            rep.orphans.len()
        ),
    }))
}

fn is_dotted_numeric_version(name: &str) -> bool {
    let mut dot_count = 0usize;
    let mut seg_has_digit = false;
    for b in name.bytes() {
        if b.is_ascii_digit() {
            seg_has_digit = true;
        } else if b == b'.' && seg_has_digit {
            dot_count += 1;
            seg_has_digit = false;
        } else {
            return false;
        }
    }
    dot_count >= 1 && seg_has_digit
}

#[must_use]
pub fn collect_multi_version_app_dirs(policy: &Policy) -> Vec<AuditFinding> {
    let rx_pool = maint_core::global_regex_pool();
    let excl_rx = (!policy.exclude_dir_regex.trim().is_empty())
        .then(|| rx_pool.get_or_compile(&policy.exclude_dir_regex).ok())
        .flatten();
    let localapp = maint_core::host_user_dirs().data_dir;
    let pf = maint_win32::cached_program_files_dir().to_path_buf();
    let pf86 = maint_win32::cached_program_files_x86_dir().to_path_buf();

    let mut roots: Vec<(PathBuf, usize)> = vec![(pf, 4), (pf86, 4)];
    if !localapp.as_os_str().is_empty() {
        roots.push((localapp.join("Programs"), 3));
    }

    let mut out = Vec::new();
    let min_old_bytes = policy.thresholds.resolved_rule_default_min_mib() * 1_048_576;
    let mut inspect_dir = |app_dir: &Path| {
        let low = app_dir.to_string_lossy().to_ascii_lowercase();
        if low.contains("windowsapps") || low.contains(r"\windows ") {
            return;
        }
        if excl_rx.as_ref().is_some_and(|r| r.is_match(&low)) {
            return;
        }
        let mut vers: Vec<(u64, PathBuf)> = Vec::new();
        for ch in list_top_level_entries_win32(app_dir) {
            if ch.is_dir && is_dotted_numeric_version(&ch.name) {
                vers.push((ch.write_ft, app_dir.join(&ch.name)));
            }
        }
        if vers.len() >= 2 {
            vers.sort_by_key(|a| std::cmp::Reverse(a.0));
            let old_b: u64 = vers
                .iter()
                .skip(1)
                .map(|(_, p)| dir_finding_bytes(p, true))
                .sum();
            if old_b >= min_old_bytes {
                let name = format!(
                    "Multi-Version Application Directory ({} versions): {}",
                    vers.len(),
                    app_dir
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or("app")
                );
                out.push(make_finding(FindingInput {
                    id: "storage.multi_version_app",
                    name: &name,
                    path: app_dir,
                    bytes: old_b,
                    approval: CleanRuleApproval::ExplicitApprove.as_str(),
                    elevate: true,
                    cleanable: false,
                    running_lock: false,
                    note: "Verify non-hardlinked coexistence before elevated removal of older versions",
                }));
            }
        }
    };

    for (root, max_d) in roots {
        if !root.is_dir() {
            continue;
        }
        let mut stack: Vec<(PathBuf, usize)> = vec![(root, 0)];
        while let Some((cur, depth)) = stack.pop() {
            inspect_dir(&cur);
            if depth >= max_d {
                continue;
            }
            for ent in list_top_level_entries_win32(&cur) {
                if ent.is_dir && !is_dotted_numeric_version(&ent.name) {
                    let next = cur.join(&ent.name);
                    let next_low = next.to_string_lossy().to_ascii_lowercase();
                    if !next_low.contains("windowsapps") && !next_low.contains("winsxs") {
                        stack.push((next, depth + 1));
                    }
                }
            }
        }
    }
    out
}
