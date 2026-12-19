use super::{FindingInput, make_finding};
use crate::clean_catalog::CleanRuleApproval;
use crate::json_extract::AuditFinding;
use maint_core::FastHashSet;
use maint_core::config::Policy;
use maint_core::config::catalog::ACCESS_TIER_READ_ONLY;
use maint_core::math::{BYTES_PER_MIB_U64, SECS_PER_DAY_U64};
use maint_win32::filesystem_ntfs::{
    HotspotScanOpts, KernelDirScanOpts, get_dir_stats_kernel, list_top_level_entries_win32,
    probe_dir_hotspot_tree, select_adaptive_hotspot_nodes,
};
use rayon::prelude::*;
use std::path::{Path, PathBuf};

#[doc(hidden)]
#[must_use]
pub fn is_orphan_app_candidate(
    policy: &Policy,
    dir: &Path,
    leaf_lower: &str,
    installed_lower: &[String],
) -> bool {
    let extra = build_extra_safelist_lower(policy, &policy.agent_adapters);
    is_orphan_app_candidate_with_ft(policy, &extra, dir, leaf_lower, installed_lower, 0, 0)
}

fn build_extra_safelist_lower(
    policy: &Policy,
    effective_adapters: &[maint_core::config::AgentAdapterSpec],
) -> Vec<Box<str>> {
    policy
        .blindspot_vendor_safelist_extra
        .iter()
        .chain(
            effective_adapters
                .iter()
                .filter(|a| a.enabled)
                .flat_map(|a| a.vendor_safelist_names.iter()),
        )
        .filter_map(|s| {
            let low = s.trim().to_ascii_lowercase();
            (!low.is_empty()).then(|| low.into_boxed_str())
        })
        .collect()
}

/// Generic OS, runtime, and package-manager container segments that are never third-party vendor leftovers.
const GENERIC_SAFELIST_SEGMENTS: &[&str] = &[
    "microsoft",
    "programs",
    "cache",
    "caches",
    "windows",
    "packages",
    "git",
    "rust",
    "cargo",
    "uv",
    "npm",
    "pnpm",
    "python",
    "temp",
    "crashdumps",
    "d3dscache",
    "pip",
    "go",
    "local",
    "roaming",
    "application",
    "data",
    "user data",
];

fn is_generic_safelist(leaf_lower: &str) -> bool {
    GENERIC_SAFELIST_SEGMENTS
        .iter()
        .any(|s| leaf_lower.contains(s))
}

fn is_orphan_app_candidate_with_ft(
    policy: &Policy,
    extra_safelist_lower: &[Box<str>],
    dir: &Path,
    leaf_lower: &str,
    installed_lower: &[String],
    max_write_ft: u64,
    cutoff_45d_ft: u64,
) -> bool {
    if policy.is_protected_path(dir) || leaf_lower.len() < 3 {
        return false;
    }
    if !policy.autogc.blindspot_vendor_safelist_replace && is_generic_safelist(leaf_lower) {
        return false;
    }
    if extra_safelist_lower
        .iter()
        .any(|low| leaf_lower.contains(low.as_ref()))
    {
        return false;
    }
    if installed_lower
        .iter()
        .any(|app| app.contains(leaf_lower) || leaf_lower.contains(app.as_str()))
    {
        return false;
    }
    if max_write_ft > 0 && cutoff_45d_ft > 0 {
        return max_write_ft <= cutoff_45d_ft;
    }
    dir.metadata()
        .ok()
        .and_then(|m| m.modified().ok())
        .and_then(|t| std::time::SystemTime::now().duration_since(t).ok())
        .is_some_and(|d| d.as_secs() >= 45 * SECS_PER_DAY_U64)
}

fn is_blindspot_container_segment(seg_low: &str) -> bool {
    matches!(
        seg_low,
        "microsoft"
            | "programs"
            | "cache"
            | "caches"
            | "user data"
            | "application"
            | "data"
            | "roaming"
            | "local"
    )
}

fn is_blindspot_container_node(rel_path: &str, l1_low: &str) -> bool {
    if is_blindspot_container_segment(l1_low) && !rel_path.contains('\\') {
        return true;
    }
    rel_path
        .rsplit('\\')
        .next()
        .is_some_and(|seg| is_blindspot_container_segment(&seg.to_ascii_lowercase()))
}

fn is_blindspot_atomic_leaf(rel_path: &str) -> bool {
    maint_core::config::catalog::is_safe_cache_leaf_segment(rel_path)
}

#[doc(hidden)]
#[must_use]
pub fn scan_blind_spot_dirs(
    policy: &Policy,
    home: &Path,
    localapp: &str,
    appdata: &str,
    known_skip: &FastHashSet<&str>,
    main_dir: Option<&Path>,
) -> Vec<AuditFinding> {
    let min_bytes: u64 = policy
        .thresholds
        .resolved_rule_default_min_mib()
        .saturating_mul(BYTES_PER_MIB_U64);
    let drill_depth = policy.autogc.resolved_hotspot_drilldown_depth();
    let installed_cell: std::sync::OnceLock<Vec<String>> = std::sync::OnceLock::new();
    let get_installed = || {
        installed_cell.get_or_init(|| {
            maint_win32::list_installed_app_footprints()
                .into_iter()
                .map(|s| s.to_ascii_lowercase())
                .filter(|s| s.len() >= 3)
                .collect()
        })
    };
    let mut targets: Vec<(String, String, PathBuf, bool)> = Vec::new();
    for (base, prefix, is_appdata_scope) in [
        (home.to_path_buf(), "UserHome", false),
        (PathBuf::from(localapp), "LocalAppData", true),
        (PathBuf::from(appdata), "Roaming", true),
        (home.join(".config"), "~/.config", false),
    ] {
        for ent in list_top_level_entries_win32(&base) {
            if !ent.is_dir {
                continue;
            }
            let p = base.join(&ent.name);
            let low = ent.name.to_ascii_lowercase();
            if base == home && !ent.name.starts_with('.') {
                continue;
            }
            if is_appdata_scope
                && matches!(
                    low.as_str(),
                    "temp" | "packages" | "maint" | "crashdumps" | "d3dscache"
                )
            {
                continue;
            }
            if known_skip.contains(low.as_str()) || policy.is_protected_path(&p) {
                continue;
            }
            targets.push((prefix.to_owned(), ent.name, p, is_appdata_scope));
        }
    }
    let kopts = KernelDirScanOpts {
        compute_physical: true,
        probe_wof_physical: false,
        dedup_hardlinks: true,
        max_tracked_file_ids: 200_000,
        max_depth: None,
    };
    let cutoff_45d_ft: u64 = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|d| {
            d.as_secs()
                .checked_sub(45 * SECS_PER_DAY_U64)
                .map(|unix_cut| {
                    unix_cut
                        .saturating_add(maint_core::UNIX_EPOCH_IN_FILETIME_SECS.max(0) as u64)
                        .saturating_mul(maint_core::FILETIME_TICKS_PER_SEC)
                })
        })
        .unwrap_or(0);
    let roam_app = if !appdata.is_empty() {
        PathBuf::from(appdata)
    } else {
        home.join("AppData").join("Roaming")
    };
    let effective_adapters = crate::discovery::resolve_effective_adapters_for_home(
        Some(policy),
        home,
        &roam_app,
        main_dir,
    );
    let extra_safelist_lower = build_extra_safelist_lower(policy, &effective_adapters);
    let report_only = CleanRuleApproval::ReportOnly.as_str();
    let list_all: Vec<AuditFinding> = crate::pool::run_in_bounded_pool(
        crate::compute_guard::evaluate_hardware_guard_with_mode(
            &policy.hardware_guard,
            false,
            false,
            crate::compute_guard::HardwareGuardMode::ReadOnlyFast,
        )
        .effective_threads,
        policy.hardware_guard.background_io_priority,
        || {
            targets
                .into_par_iter()
                .flat_map(|(scope_label, l1_name, p, is_appdata_scope)| {
                    let low = l1_name.to_ascii_lowercase();
                    if !is_appdata_scope {
                        let st = get_dir_stats_kernel(&p, kopts);
                        let b = st.physical_bytes;
                        if b < min_bytes {
                            return Vec::new();
                        }
                        return vec![make_finding(FindingInput {
                            id: "storage.blindspot",
                            name: &format!("{scope_label} large dir: {l1_name}"),
                            path: &p,
                            bytes: b,
                            approval: report_only,
                            elevate: false,
                            cleanable: false,
                            running_lock: false,
                            note: "Runtime blindspot observation (>= rule_default_min_mib)",
                        })];
                    }

                    let nodes = probe_dir_hotspot_tree(
                        &p,
                        HotspotScanOpts {
                            max_hotspot_depth: drill_depth,
                            compute_physical: true,
                            probe_wof_physical: false,
                            dedup_hardlinks: true,
                            max_tracked_file_ids: 200_000,
                            workers: 1,
                            bg_priority: true,
                        },
                    );
                    let Some(root_node) = nodes.iter().find(|n| n.depth == 0) else {
                        return Vec::new();
                    };
                    if root_node.physical_bytes < min_bytes {
                        return Vec::new();
                    }
                    let drilled = select_adaptive_hotspot_nodes(
                        &nodes,
                        min_bytes,
                        6,
                        |n| n.depth <= 1 || is_blindspot_container_node(&n.rel_path, &low),
                        |n| is_blindspot_atomic_leaf(&n.rel_path),
                    );
                    let mut findings = Vec::new();
                    for hn in drilled {
                        if policy.is_protected_path(&hn.path) {
                            continue;
                        }
                        let leaf_seg_low = hn
                            .rel_path
                            .rsplit('\\')
                            .next()
                            .unwrap_or("")
                            .to_ascii_lowercase();
                        if known_skip.contains(leaf_seg_low.as_str()) {
                            continue;
                        }
                        let orphan = is_orphan_app_candidate_with_ft(
                            policy,
                            &extra_safelist_lower,
                            &hn.path,
                            &low,
                            get_installed(),
                            hn.max_write_ft,
                            cutoff_45d_ft,
                        );
                        let note = if orphan {
                            "Blindspot observation: possible residual cache after uninstall (read-only)"
                        } else {
                            "Hierarchical blindspot observation (>= rule_default_min_mib)"
                        };
                        findings.push(make_finding(FindingInput {
                            id: "storage.blindspot",
                            name: &format!("{scope_label} blindspot: {l1_name}\\{}", hn.rel_path),
                            path: &hn.path,
                            bytes: hn.physical_bytes,
                            approval: report_only,
                            elevate: false,
                            cleanable: false,
                            running_lock: false,
                            note,
                        }));
                    }
                    if findings.is_empty() && !is_blindspot_container_segment(&low) {
                        let orphan = is_orphan_app_candidate_with_ft(
                            policy,
                            &extra_safelist_lower,
                            &p,
                            &low,
                            get_installed(),
                            root_node.max_write_ft,
                            cutoff_45d_ft,
                        );
                        let note = if orphan {
                            "Blindspot observation: possible residual cache after uninstall (read-only)"
                        } else {
                            "Runtime blindspot observation (>= rule_default_min_mib)"
                        };
                        findings.push(make_finding(FindingInput {
                            id: "storage.blindspot",
                            name: &format!("{scope_label} large dir: {l1_name}"),
                            path: &p,
                            bytes: root_node.physical_bytes,
                            approval: report_only,
                            elevate: false,
                            cleanable: false,
                            running_lock: false,
                            note,
                        }));
                    }
                    let _ = ACCESS_TIER_READ_ONLY;
                    findings
                })
                .collect()
        },
    );
    maint_core::select_top_k_unstable_by(list_all, 20, |a, b| b.bytes.cmp(&a.bytes))
}
