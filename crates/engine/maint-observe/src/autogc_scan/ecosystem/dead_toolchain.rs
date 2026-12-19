use super::super::scanners::{DiscoveredProject, latest_write_age_days};
use maint_core::config::Policy;
use maint_win32::filesystem_ntfs::get_dir_stats_kernel_simple;
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

/// Candidate Cargo `.rustc_info.json` / `.fingerprint` stale-toolchain build dir (`cargo-sweep` inspired).
#[derive(Debug, Clone)]
pub struct DeadToolchainBuildHit {
    pub path: PathBuf,
    pub bytes: u64,
    pub recorded_rustc: String,
    pub age_days: f64,
}

fn collect_installed_rustc_versions(home: &Path, dev_root: Option<&Path>) -> BTreeSet<String> {
    let mut versions = BTreeSet::new();
    let mut rustup_roots = Vec::new();
    if let Some(rh) = std::env::var_os("RUSTUP_HOME").map(PathBuf::from) {
        rustup_roots.push(rh.join("toolchains"));
    }
    if let Some(dr) = dev_root {
        rustup_roots.push(dr.join(r"rustup\toolchains"));
    }
    rustup_roots.push(home.join(r".rustup\toolchains"));

    for tc_dir in rustup_roots {
        let Ok(rd) = fs::read_dir(&tc_dir) else {
            continue;
        };
        for ent in rd.flatten() {
            if !ent.path().is_dir() {
                continue;
            }
            let dir_name = ent.file_name().to_string_lossy().to_ascii_lowercase();
            versions.insert(dir_name);
            let tc_root = ent.path();
            for rel in [r"share\doc\rust\html\version_info.html", "version"] {
                let p = tc_root.join(rel);
                if let Ok(txt) = fs::read_to_string(&p)
                    && let Some(ver) = extract_semver_triple(&txt)
                {
                    versions.insert(ver);
                }
            }
        }
    }
    if let Ok(out) = maint_win32::hidden_command(maint_core::config::catalog::EXE_RUSTC)
        .arg("--version")
        .output()
        && out.status.success()
    {
        let line = String::from_utf8_lossy(&out.stdout).to_ascii_lowercase();
        if let Some(ver) = extract_semver_triple(&line) {
            versions.insert(ver);
        }
        for tok in line.split_whitespace() {
            let clean = tok.trim_matches(['(', ')']);
            if clean.len() >= 7 && clean.chars().all(|c| c.is_ascii_hexdigit()) {
                versions.insert(clean.to_owned());
            }
        }
    }
    versions
}

fn extract_semver_triple(raw: &str) -> Option<String> {
    for tok in raw.split(|c: char| !(c.is_ascii_alphanumeric() || c == '.' || c == '-')) {
        let parts: Vec<&str> = tok.split('.').collect();
        if parts.len() >= 3
            && parts[0].chars().all(|c| c.is_ascii_digit())
            && parts[1].chars().all(|c| c.is_ascii_digit())
            && parts[2]
                .split('-')
                .next()
                .is_some_and(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()))
        {
            return Some(tok.to_ascii_lowercase());
        }
    }
    None
}

#[doc(hidden)]
pub fn rustc_info_matches_installed(
    info_raw: &str,
    installed: &BTreeSet<String>,
) -> (bool, String) {
    let low = info_raw.to_ascii_lowercase();
    let recorded_ver = extract_semver_triple(&low).unwrap_or_default();
    if installed.is_empty() || recorded_ver.is_empty() {
        return (true, recorded_ver);
    }
    let ver_prefix = recorded_ver.split('-').next().unwrap_or(&recorded_ver);
    let hit = installed
        .iter()
        .any(|iv| iv == &recorded_ver || iv.starts_with(ver_prefix) || low.contains(iv));
    (hit, recorded_ver)
}

/// Detect `<dev_root>\cargo-build\**` or `<project>\target` directories whose `.rustc_info.json`
/// references an uninstalled/superseded Rust compiler version and have gone idle (`>= min_age_days`).
#[must_use]
pub fn scan_dead_rust_toolchain_artifacts_with_projects(
    policy: &Policy,
    home: &Path,
    projects: &[DiscoveredProject],
    min_age_days: f64,
    min_bytes: u64,
) -> Vec<DeadToolchainBuildHit> {
    let dev_root_opt = policy.resolved_dev_drive();
    let installed = collect_installed_rustc_versions(home, dev_root_opt.as_deref());
    if installed.is_empty() {
        return Vec::new();
    }

    let mut roots_to_check: Vec<PathBuf> = Vec::new();
    for proj in projects {
        if proj.ecosystem == "rust" {
            for ad in &proj.artifact_dirs {
                if ad.is_dir() {
                    roots_to_check.push(ad.clone());
                }
            }
        }
    }
    if let Some(ref dr) = dev_root_opt {
        let cb = dr.join("cargo-build");
        roots_to_check.extend(super::super::scanners::discover_cargo_build_buckets(&cb));
    }

    let mut hits = Vec::new();
    for target_dir in roots_to_check {
        let info_p = target_dir.join(".rustc_info.json");
        if !info_p.is_file() || policy.is_protected_path(&target_dir) {
            continue;
        }
        let Ok(raw) = fs::read_to_string(&info_p) else {
            continue;
        };
        let (matches_installed, recorded) = rustc_info_matches_installed(&raw, &installed);
        if matches_installed || recorded.is_empty() {
            continue;
        }
        let (age_days, _) = latest_write_age_days(&target_dir, 1);
        if age_days < min_age_days {
            continue;
        }
        let stats = get_dir_stats_kernel_simple(&target_dir, false);
        if stats.logical_bytes >= min_bytes {
            hits.push(DeadToolchainBuildHit {
                path: target_dir,
                bytes: stats.logical_bytes,
                recorded_rustc: recorded,
                age_days,
            });
        }
    }
    hits.sort_by_key(|h| std::cmp::Reverse(h.bytes));
    hits
}
