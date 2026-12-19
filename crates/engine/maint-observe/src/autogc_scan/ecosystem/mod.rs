//! Generic build-artifact recognizer, Nix-style `GcRootsIndex`, dead-toolchain `.rustc_info.json`
//! / `.fingerprint` pruner (`cargo-sweep`), and CAS hardlink detector (`pnpm`/`uv`).

mod dead_toolchain;

use super::scanners::{
    DiscoveredProject, discover_dev_projects_kondo, latest_write_age_days,
    resolve_toolchain_store_roots_with_env,
};
use maint_core::PathPrefixTrie;
use maint_core::config::{Policy, expand_env_vars, normalize_win_path};
use maint_win32::filesystem_ntfs::{get_dir_stats_kernel_simple, sample_dir_hardlink_sharing};
use std::path::{Path, PathBuf};

pub use dead_toolchain::{
    DeadToolchainBuildHit, rustc_info_matches_installed,
    scan_dead_rust_toolchain_artifacts_with_projects,
};

/// Nix-inspired active Garbage Collection Roots index protecting live builds, active git worktrees,
/// toolchain roots, and explicit `gc_protected_roots` from silent background reclamation.
#[derive(Debug, Clone)]
pub struct GcRootsIndex {
    trie: PathPrefixTrie,
    protected_roots: Vec<String>,
}

impl GcRootsIndex {
    /// Construct active GC roots from `policy.autogc.gc_protected_roots`, `policy.protected_prefixes`,
    /// resolved toolchain stores, and any active `.git/index.lock` or `.cargo-lock` directories.
    #[must_use]
    pub fn build(policy: &Policy, home: &Path, projects: &[DiscoveredProject]) -> Self {
        let mut roots: Vec<String> = Vec::new();
        let mut push_p = |p: &Path| {
            let norm = normalize_win_path(p).to_ascii_lowercase();
            if !norm.is_empty() && !roots.iter().any(|existing| existing == &norm) {
                roots.push(norm);
            }
        };

        for raw in &policy.autogc.gc_protected_roots {
            let expanded = expand_env_vars(raw.trim());
            if !expanded.is_empty() {
                push_p(Path::new(&expanded));
            }
        }
        for raw in &policy.protected_prefixes {
            let expanded = expand_env_vars(raw.trim());
            if !expanded.is_empty() {
                push_p(Path::new(&expanded));
            }
        }

        let dev_root_opt = policy.resolved_dev_drive();
        let cargo_env = std::env::var_os("CARGO_HOME").map(PathBuf::from);
        let rustup_env = std::env::var_os("RUSTUP_HOME").map(PathBuf::from);
        let nuget_env = std::env::var_os("NUGET_PACKAGES").map(PathBuf::from);
        for tc in resolve_toolchain_store_roots_with_env(
            home,
            dev_root_opt.as_deref(),
            cargo_env.as_deref(),
            rustup_env.as_deref(),
            nuget_env.as_deref(),
        ) {
            push_p(Path::new(&tc));
        }

        for proj in projects {
            if proj.root_dir.join(".git").join("index.lock").is_file()
                || proj.root_dir.join(".cargo-lock").is_file()
            {
                push_p(&proj.root_dir);
            }
        }

        let trie = PathPrefixTrie::compile(&roots);
        Self {
            trie,
            protected_roots: roots,
        }
    }

    #[must_use]
    pub fn is_protected(&self, path: &Path) -> bool {
        self.trie.contains_or_is_descendant(path) || self.trie.is_ancestor_or_equal(path)
    }

    #[must_use]
    pub fn root_count(&self) -> usize {
        self.protected_roots.len()
    }
}

/// Enriched dormant build artifact candidate with CAS hardlink awareness & policy eligibility.
#[derive(Debug, Clone)]
pub struct EnrichedDormantArtifact {
    pub ecosystem: &'static str,
    pub pkg_name: String,
    pub path: PathBuf,
    pub logical_bytes: u64,
    pub effective_reclaimable_bytes: u64,
    pub age_days: f64,
    pub cas_hardlinked: bool,
    pub safe_auto: bool,
    pub protected_by: Option<&'static str>,
    pub reason: String,
}

#[inline]
#[must_use]
pub fn is_safe_auto_cache_dir(dir: &Path) -> bool {
    dir.file_name().and_then(|n| n.to_str()).is_some_and(|nm| {
        matches!(
            nm,
            ".mypy_cache"
                | ".ruff_cache"
                | ".pytest_cache"
                | "__pycache__"
                | ".turbo"
                | ".vite"
                | ".parcel-cache"
        )
    })
}

fn dir_protection_reason(
    policy: &Policy,
    gc_roots: &GcRootsIndex,
    dir: &Path,
) -> Option<&'static str> {
    if policy.is_protected_path(dir) {
        Some("protected_prefixes")
    } else if gc_roots.is_protected(dir) {
        Some("gc_protected_roots")
    } else {
        None
    }
}

/// Evaluate dormant non-Rust project artifacts against a pre-discovered kondo project slice.
#[must_use]
pub fn evaluate_ecosystem_artifacts_with_projects(
    policy: &Policy,
    home: &Path,
    projects: &[DiscoveredProject],
    default_min_age_days: f64,
    default_min_bytes: u64,
    include_non_auto: bool,
) -> (Vec<EnrichedDormantArtifact>, usize) {
    let gc_roots = GcRootsIndex::build(policy, home, projects);
    let root_count = gc_roots.root_count();

    let mut items = Vec::new();
    for proj in projects {
        if proj.ecosystem == "rust" && !policy.autogc.prune_in_repo_targets {
            continue;
        }
        let custom_spec = proj
            .custom_marker_idx
            .and_then(|idx| policy.custom_project_markers.get(idx));
        let min_age = custom_spec
            .and_then(|c| c.max_age_days)
            .unwrap_or(default_min_age_days);
        let min_bytes = custom_spec
            .and_then(|c| c.min_mb)
            .map_or(default_min_bytes, |mb| mb.saturating_mul(1_048_576));
        let marker_safe_auto = custom_spec.is_some_and(|c| c.safe_auto)
            || matches!(proj.ecosystem, "python" | "node" | "llvm")
                && proj.artifact_dirs.iter().any(|d| is_safe_auto_cache_dir(d));
        let allow_auto = marker_safe_auto || policy.autogc.auto_clean_dormant_artifacts;

        if proj.ecosystem == "rust" {
            for dir in &proj.artifact_dirs {
                if !dir.is_dir() {
                    continue;
                }
                let prot_by = dir_protection_reason(policy, &gc_roots, dir);
                if prot_by.is_some() && !policy.autogc.report_protected_dev_artifacts {
                    continue;
                }
                let stats = get_dir_stats_kernel_simple(dir, true);
                if stats.logical_bytes < min_bytes {
                    continue;
                }
                let age_days = if stats.max_write_ft > 0 {
                    let dt = maint_win32::filetime_to_datetime_utc(stats.max_write_ft);
                    ((maint_core::UtcTimestamp::now() - dt).num_seconds().max(0) as f64) / 86_400.0
                } else {
                    latest_write_age_days(dir, 2).0
                };
                if let Ok(prune_plan) = super::cargo_pruner::plan_cargo_target_prune(
                    policy,
                    dir,
                    super::cargo_pruner::NativeCargoPruneOpts {
                        cap_mb: policy.autogc.resolved_cargo_cap_mb("YELLOW"),
                        max_age_days: (min_age.round() as u64).max(7),
                        force_age_prune: age_days >= min_age,
                        preserve_binaries: policy.autogc.preserve_cargo_binaries,
                        keep_incremental_sessions: policy
                            .autogc
                            .resolved_cargo_incremental_keep_sessions(),
                        dry_run: true,
                    },
                ) && prune_plan.report.reclaimed_bytes >= min_bytes.min(32 * 1024 * 1024)
                {
                    let prune_rep = prune_plan.report;
                    let base_reason = format!(
                        "rust '{}' in-repo target fingerprint graph safely prunable {:.1} MiB ({} items, active binaries preserved)",
                        proj.pkg_name,
                        prune_rep.reclaimed_bytes as f64 / 1_048_576.0,
                        prune_rep.pruned_entries
                    );
                    items.push(EnrichedDormantArtifact {
                        ecosystem: "rust-target",
                        pkg_name: proj.pkg_name.clone(),
                        path: dir.clone(),
                        logical_bytes: stats.logical_bytes,
                        effective_reclaimable_bytes: if prot_by.is_some() {
                            0
                        } else {
                            prune_rep.reclaimed_bytes
                        },
                        age_days,
                        cas_hardlinked: false,
                        safe_auto: prot_by.is_none(),
                        protected_by: prot_by,
                        reason: if let Some(pb) = prot_by {
                            format!("[read-only: protected by {pb}] {base_reason}")
                        } else {
                            base_reason
                        },
                    });
                }
            }
            continue;
        }

        if !include_non_auto && !marker_safe_auto {
            continue;
        }
        let proj_has_independent_subcache = policy.autogc.dormant_subcache_independent_age
            && proj
                .artifact_dirs
                .iter()
                .any(|d| is_safe_auto_cache_dir(d) || custom_spec.is_some_and(|c| c.safe_auto));
        if !proj_has_independent_subcache && proj.manifest_age_days < min_age {
            continue;
        }

        for dir in &proj.artifact_dirs {
            if !dir.is_dir() {
                continue;
            }
            let prot_by = dir_protection_reason(policy, &gc_roots, dir);
            if prot_by.is_some() && !policy.autogc.report_protected_dev_artifacts {
                continue;
            }
            let dir_independent_age = policy.autogc.dormant_subcache_independent_age
                && (is_safe_auto_cache_dir(dir) || custom_spec.is_some_and(|c| c.safe_auto));
            if !dir_independent_age && proj.manifest_age_days < min_age {
                continue;
            }
            if let Some(cs) = custom_spec {
                let blocked_by_marker = cs.protect_if_present.iter().any(|rel| {
                    !rel.trim().is_empty()
                        && (dir.join(rel).exists() || proj.root_dir.join(rel).exists())
                });
                if blocked_by_marker {
                    continue;
                }
            }
            let stats = get_dir_stats_kernel_simple(dir, true);
            if stats.logical_bytes < min_bytes {
                continue;
            }
            let age_days = if stats.max_write_ft > 0 {
                let dt = maint_win32::filetime_to_datetime_utc(stats.max_write_ft);
                maint_core::math::round_n(
                    ((maint_core::UtcTimestamp::now() - dt).num_seconds().max(0) as f64) / 86_400.0,
                    1,
                )
            } else {
                latest_write_age_days(dir, 2).0
            };
            if age_days < min_age {
                continue;
            }

            let cas_sample = if matches!(proj.ecosystem, "node" | "python") {
                sample_dir_hardlink_sharing(dir, 24)
            } else {
                Default::default()
            };
            let cas_linked = cas_sample.is_predominantly_hardlinked();
            let effective_recl = if cas_linked && cas_sample.sampled_logical_bytes > 0 {
                let non_linked_ratio = 1.0
                    - (cas_sample.external_hardlinked_bytes as f64
                        / cas_sample.sampled_logical_bytes as f64)
                        .clamp(0.0, 0.98);
                ((stats.physical_bytes as f64) * non_linked_ratio) as u64
            } else {
                stats.physical_bytes
            };
            if cas_linked && effective_recl < min_bytes / 4 {
                continue;
            }

            let safe_auto = prot_by.is_none() && allow_auto && !cas_linked;
            let base_reason = if cas_linked {
                format!(
                    "{} '{}' idle {:.1} days; external CAS hardlinks detected ({}/{}), independent physical footprint {:.1} MiB",
                    proj.ecosystem,
                    proj.pkg_name,
                    age_days,
                    cas_sample.external_hardlinked_files,
                    cas_sample.sampled_files,
                    effective_recl as f64 / 1_048_576.0
                )
            } else if safe_auto {
                format!(
                    "{} '{}' idle {:.1} days; policy-authorized reversible reclaim",
                    proj.ecosystem, proj.pkg_name, age_days
                )
            } else {
                format!(
                    "{} '{}' idle {:.1} days; report-only or requires policy approval",
                    proj.ecosystem, proj.pkg_name, age_days
                )
            };
            let reason = if let Some(pb) = prot_by {
                format!("[read-only: protected by {pb}] {base_reason}")
            } else {
                base_reason
            };

            items.push(EnrichedDormantArtifact {
                ecosystem: proj.ecosystem,
                pkg_name: proj.pkg_name.clone(),
                path: dir.clone(),
                logical_bytes: stats.logical_bytes,
                effective_reclaimable_bytes: if prot_by.is_some() { 0 } else { effective_recl },
                age_days,
                cas_hardlinked: cas_linked,
                safe_auto,
                protected_by: prot_by,
                reason,
            });
        }
    }
    items.sort_by_key(|a| std::cmp::Reverse(a.effective_reclaimable_bytes));
    (items, root_count)
}

#[must_use]
pub fn evaluate_ecosystem_artifacts(
    policy: &Policy,
    home: &Path,
    default_min_age_days: f64,
    default_min_bytes: u64,
    include_non_auto: bool,
) -> (Vec<EnrichedDormantArtifact>, usize) {
    let projects = discover_dev_projects_kondo(policy, home);
    evaluate_ecosystem_artifacts_with_projects(
        policy,
        home,
        &projects,
        default_min_age_days,
        default_min_bytes,
        include_non_auto,
    )
}
