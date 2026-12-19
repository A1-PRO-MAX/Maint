use super::super::cargo_pruner;
use crate::clean_catalog::resolve_toolchain_store_dirs_with_env;
use maint_core::math::round_n;
use maint_core::{FastHashSet, TimeDelta, UtcTimestamp};
use maint_win32::filesystem_ntfs::{
    DirVisitSink, KernelDirScanOpts, KernelEntryRef, filetime_to_datetime_utc,
    get_dir_stats_kernel_simple, is_file_locked, walk_kernel_tree_with,
};
use rayon::prelude::*;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

#[must_use]
pub fn latest_write_age_days(dir: &Path, max_depth: usize) -> (f64, UtcTimestamp) {
    let mut newest: Option<UtcTimestamp> = dir
        .symlink_metadata()
        .ok()
        .and_then(|m| m.modified().ok())
        .map(UtcTimestamp::from);
    if max_depth > 0 {
        struct MaxWriteFtSink {
            best: std::sync::atomic::AtomicU64,
        }
        impl DirVisitSink for MaxWriteFtSink {
            type Local = u64;
            fn should_enter_dir(
                &self,
                local: &mut Self::Local,
                entry: &KernelEntryRef<'_>,
            ) -> bool {
                if entry.last_write_ft > *local {
                    *local = entry.last_write_ft;
                }
                true
            }
            fn on_file(&self, local: &mut Self::Local, entry: &KernelEntryRef<'_>) {
                if entry.last_write_ft > *local {
                    *local = entry.last_write_ft;
                }
            }
            fn merge(&self, locals: Vec<Self::Local>) {
                if let Some(m) = locals.into_iter().max() {
                    self.best.fetch_max(m, std::sync::atomic::Ordering::Relaxed);
                }
            }
        }
        let sink = MaxWriteFtSink {
            best: std::sync::atomic::AtomicU64::new(0),
        };
        walk_kernel_tree_with(
            dir,
            KernelDirScanOpts {
                max_depth: Some(max_depth.saturating_sub(1)),
                ..Default::default()
            },
            1,
            true,
            &sink,
        );
        let best_ft = sink.best.load(std::sync::atomic::Ordering::Relaxed);
        if best_ft > 0 {
            let ft_dt = filetime_to_datetime_utc(best_ft);
            if newest.is_none_or(|prev| ft_dt > prev) {
                newest = Some(ft_dt);
            }
        }
    }
    let dt = newest.unwrap_or_else(UtcTimestamp::now);
    let age_days = ((UtcTimestamp::now() - dt).num_seconds().max(0) as f64) / 86_400.0;
    (round_n(age_days, 1), dt)
}

#[must_use]
pub fn is_bucket_locked(dir: &Path, cargo_busy: bool) -> bool {
    if !dir.is_dir() {
        return false;
    }
    let lock_f = dir.join(".cargo-lock");
    if lock_f.is_file() && is_file_locked(&lock_f) {
        return true;
    }
    let pm = dir
        .join("debug")
        .join(maint_core::config::catalog::EXE_RUST_ANALYZER_PROC_MACRO_SRV);
    if pm.is_file() && is_file_locked(&pm) {
        return true;
    }
    cargo_busy
}

/// Collect redundant per-crate Rust incremental sessions and stale `tmp/` entries.
#[must_use]
pub fn collect_redundant_incremental_sessions(
    bucket: &Path,
    min_age_hours: f64,
    keep_per_crate: usize,
) -> (u64, Vec<PathBuf>) {
    let mut victims: Vec<PathBuf> = Vec::new();
    let keep_n = keep_per_crate.max(1);
    let cutoff = UtcTimestamp::now() - TimeDelta::seconds((min_age_hours.max(0.0) * 3600.0) as i64);
    let tmp_cutoff = UtcTimestamp::now() - TimeDelta::hours(24);

    for prof in cargo_pruner::collect_cargo_profile_dirs(bucket) {
        let incr_dir = prof.join("incremental");
        if !incr_dir.is_dir() {
            continue;
        }
        let mut by_crate: BTreeMap<String, Vec<(UtcTimestamp, PathBuf)>> = BTreeMap::new();
        if let Ok(rd_sess) = fs::read_dir(&incr_dir) {
            for ent in rd_sess.flatten() {
                if ent
                    .file_type()
                    .map_or(true, |t| !t.is_dir() || t.is_symlink())
                {
                    continue;
                }
                let sp = ent.path();
                let nm = ent.file_name().to_string_lossy().into_owned();
                let stem = nm
                    .rsplit_once('-')
                    .map_or(nm.as_str(), |(s, _)| s)
                    .to_owned();
                let dt = ent
                    .metadata()
                    .ok()
                    .and_then(|m| m.modified().ok())
                    .map(UtcTimestamp::from)
                    .unwrap_or_else(UtcTimestamp::now);
                by_crate.entry(stem).or_default().push((dt, sp));
            }
        }
        for (_stem, mut list) in by_crate {
            list.sort_by_key(|a| std::cmp::Reverse(a.0));
            for (dt, sp) in list.into_iter().skip(keep_n) {
                if dt < cutoff {
                    victims.push(sp);
                }
            }
        }
    }

    let tmp_dir = bucket.join("tmp");
    if tmp_dir.is_dir()
        && let Ok(rd_tmp) = fs::read_dir(&tmp_dir)
    {
        for ent in rd_tmp.flatten() {
            if ent.file_type().is_ok_and(|t| t.is_symlink()) {
                continue;
            }
            let dt = ent
                .metadata()
                .ok()
                .and_then(|m| m.modified().ok())
                .map(UtcTimestamp::from)
                .unwrap_or_else(UtcTimestamp::now);
            if dt < tmp_cutoff {
                victims.push(ent.path());
            }
        }
    }

    let freed: u64 = crate::pool::run_in_default_bounded_pool(|| {
        victims
            .par_iter()
            .map(|v| get_dir_stats_kernel_simple(v, true).physical_bytes)
            .sum()
    });
    (freed, victims)
}

/// Discover active `Cargo\registry\src` unpacked source caches.
#[must_use]
pub fn discover_cargo_registry_src_roots(home: &Path, dev_root: Option<&Path>) -> Vec<PathBuf> {
    let cargo_env = std::env::var_os("CARGO_HOME").map(PathBuf::from);
    let dirs =
        resolve_toolchain_store_dirs_with_env(home, dev_root, cargo_env.as_deref(), None, None);

    let mut seen: FastHashSet<String> = FastHashSet::default();
    let mut out = Vec::new();
    for base in dirs.cargo {
        let p = base.join(r"registry\src");
        if !p.is_dir() {
            continue;
        }
        let canon = fs::canonicalize(&p).unwrap_or_else(|_| p.clone());
        let key = canon.to_string_lossy().to_ascii_lowercase();
        if seen.insert(key) {
            out.push(p);
        }
    }
    out
}

#[must_use]
pub fn collect_sccache_lru_candidates(
    root: &Path,
    cap_gb: f64,
    min_age_hours: f64,
) -> (u64, u64, Vec<PathBuf>) {
    if !root.is_dir() {
        return (0, 0, Vec::new());
    }
    let cutoff = UtcTimestamp::now() - TimeDelta::seconds((min_age_hours * 3600.0) as i64);
    let cutoff_ft = maint_core::unix_secs_to_filetime_100ns(cutoff.timestamp().max(0));
    let mut total_bytes = 0u64;
    let mut top_cold: Vec<(i64, u64, PathBuf)> = Vec::new();
    let mut subdirs: Vec<PathBuf> = Vec::new();
    if let Ok(rd) = fs::read_dir(root) {
        for ent in rd.flatten() {
            let p = ent.path();
            let Ok(ft) = ent.file_type() else {
                continue;
            };
            if ft.is_symlink() {
                continue;
            }
            if ft.is_dir() {
                subdirs.push(p);
            } else if ft.is_file()
                && let Ok(meta) = ent.metadata()
            {
                let len = meta.len();
                total_bytes = total_bytes.saturating_add(len);
                if let Ok(mt) = meta.modified() {
                    let dt: UtcTimestamp = mt.into();
                    if dt < cutoff {
                        top_cold.push((dt.timestamp(), len, p));
                    }
                }
            }
        }
    }

    type SccacheShardScan = (u64, Vec<(i64, u64, PathBuf)>);
    let shard_results: Vec<SccacheShardScan> = crate::pool::run_in_default_bounded_pool(|| {
        subdirs
            .into_par_iter()
            .map(|sub| {
                struct SccacheShardSink {
                    cutoff_ft: u64,
                    out: std::sync::Mutex<SccacheShardScan>,
                }
                impl DirVisitSink for SccacheShardSink {
                    type Local = SccacheShardScan;
                    fn on_file(&self, local: &mut Self::Local, entry: &KernelEntryRef<'_>) {
                        let len = entry.logical_eof;
                        local.0 = local.0.saturating_add(len);
                        if entry.last_write_ft > 0 && entry.last_write_ft < self.cutoff_ft {
                            let dt = filetime_to_datetime_utc(entry.last_write_ft);
                            local.1.push((dt.timestamp(), len, entry.full_path()));
                        }
                    }
                    fn merge(&self, locals: Vec<Self::Local>) {
                        if let Ok(mut g) = self.out.lock() {
                            for (bytes, hits) in locals {
                                g.0 = g.0.saturating_add(bytes);
                                g.1.extend(hits);
                            }
                        }
                    }
                }
                let sink = SccacheShardSink {
                    cutoff_ft,
                    out: std::sync::Mutex::new((0u64, Vec::new())),
                };
                walk_kernel_tree_with(&sub, KernelDirScanOpts::default(), 1, true, &sink);
                sink.out.into_inner().unwrap_or_default()
            })
            .collect()
    });

    let mut cold_files = top_cold;
    for (st, sc) in shard_results {
        total_bytes = total_bytes.saturating_add(st);
        cold_files.extend(sc);
    }
    let cap_bytes = (cap_gb * 1_073_741_824.0) as u64;
    if total_bytes <= cap_bytes {
        return (total_bytes, 0, Vec::new());
    }
    cold_files.sort_by_key(|x| x.0);
    let need_free = total_bytes.saturating_sub(cap_bytes);
    let mut freed = 0u64;
    let mut victims = Vec::new();
    for (_, sz, p) in cold_files {
        if freed >= need_free {
            break;
        }
        freed = freed.saturating_add(sz);
        victims.push(p);
    }
    (total_bytes, freed, victims)
}

#[must_use]
pub fn prune_gradle_old_versions(dir: &Path, keep_n: usize) -> (u64, Vec<PathBuf>) {
    if !dir.is_dir() {
        return (0, Vec::new());
    }
    let mut subs: Vec<(u64, u64, PathBuf)> = Vec::new();
    if let Ok(rd) = fs::read_dir(dir) {
        for ent in rd.flatten() {
            let p = ent.path();
            if p.is_dir() {
                let st = get_dir_stats_kernel_simple(&p, true);
                subs.push((st.max_write_ft, st.physical_bytes, p));
            }
        }
    }
    if subs.len() <= keep_n {
        return (0, Vec::new());
    }
    subs.sort_unstable_by_key(|a| std::cmp::Reverse(a.0));
    let mut bytes = 0u64;
    let mut victims = Vec::new();
    for (_, b, p) in subs.into_iter().skip(keep_n) {
        bytes = bytes.saturating_add(b);
        victims.push(p);
    }
    (bytes, victims)
}
