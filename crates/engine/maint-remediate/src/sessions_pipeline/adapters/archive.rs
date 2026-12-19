use super::GatewayRequestArchiveCands;
use maint_core::config::{AgentAdapterSpec, Policy};
use maint_core::math::{SECS_PER_DAY_F64, round_n};
use maint_observe::discovery::expand_adapter_path;
use maint_sessions::protobuf_sessions::{mb_f, stat_file_ntfs};
use rayon::prelude::*;
use serde_json::Value;
use std::collections::HashSet;
use std::path::{Path, PathBuf};

/// Scan configured agent archive directories for cold compression (`LZX`) and stale file pruning.
pub(in crate::sessions_pipeline) fn scan_agent_archive_dirs(
    adapters: &[AgentAdapterSpec],
    home: &Path,
    roam_app: &Path,
    default_comp_days: f64,
    default_prune_days: f64,
    now_ts: f64,
) -> GatewayRequestArchiveCands {
    let mut candidate_files: Vec<(PathBuf, f64, f64)> = Vec::new();
    for ad in adapters {
        if !ad.enabled || ad.archive_dirs.is_empty() {
            continue;
        }
        let comp_days = if ad.archive_compact_days > 0 {
            ad.archive_compact_days as f64
        } else {
            default_comp_days
        };
        let prune_days = if ad.archive_prune_days > 0 {
            ad.archive_prune_days as f64
        } else {
            default_prune_days
        };
        for raw_dir in &ad.archive_dirs {
            let ra_dir = expand_adapter_path(raw_dir, home, roam_app);
            if !ra_dir.is_dir() {
                continue;
            }
            let mut stack = vec![ra_dir];
            while let Some(cur) = stack.pop() {
                let Ok(rd) = std::fs::read_dir(&cur) else {
                    continue;
                };
                for ent in rd.flatten() {
                    let p = ent.path();
                    let Ok(meta) = std::fs::symlink_metadata(&p) else {
                        continue;
                    };
                    if meta.file_type().is_symlink() {
                        continue;
                    }
                    if meta.is_dir() {
                        stack.push(p);
                    } else if meta.is_file() {
                        candidate_files.push((p, comp_days, prune_days));
                    }
                }
            }
        }
    }
    enum RaFileClass {
        Compact(String, u64),
        Prune(String, u64),
        Keep,
    }
    let total_files = candidate_files.len();
    let per_file: Vec<(u64, RaFileClass)> =
        maint_observe::pool::run_in_default_bounded_pool(|| {
            candidate_files
                .into_par_iter()
                .map(|(p, comp_days, prune_days)| {
                    let (l, p_sz, is_c, mt) = stat_file_ntfs(&p);
                    let age_d = ((now_ts - mt) / SECS_PER_DAY_F64).max(0.0);
                    if age_d >= prune_days {
                        (p_sz, RaFileClass::Prune(p.display().to_string(), p_sz))
                    } else if age_d >= comp_days
                        && !is_c
                        && l >= maint_win32::wof::DEFAULT_LZX_MIN_BYTES
                    {
                        (p_sz, RaFileClass::Compact(p.display().to_string(), l))
                    } else {
                        (p_sz, RaFileClass::Keep)
                    }
                })
                .collect()
        });

    let mut comp_paths = Vec::new();
    let mut comp_logical = 0u64;
    let mut prune_files = Vec::new();
    let mut prune_physical = 0u64;
    let mut total_physical = 0u64;
    for (p_sz, cls) in per_file {
        total_physical += p_sz;
        match cls {
            RaFileClass::Compact(cp, l) => {
                comp_paths.push(cp);
                comp_logical += l;
            }
            RaFileClass::Prune(pp, ps) => {
                prune_files.push(pp);
                prune_physical += ps;
            }
            RaFileClass::Keep => {}
        }
    }
    let cl_mb = mb_f(comp_logical);
    GatewayRequestArchiveCands {
        total_files,
        total_physical_mb: mb_f(total_physical),
        compact_count: comp_paths.len(),
        compact_target_logical_mb: cl_mb,
        compact_est_saved_mb: round_n(
            cl_mb * maint_core::config::catalog::DEFAULT_LZX_EST_SAVINGS_RATIO,
            1,
        ),
        compact_paths: comp_paths,
        prune_files_count: prune_files.len(),
        prune_physical_mb: mb_f(prune_physical),
        prune_files,
    }
}

pub(in crate::sessions_pipeline) fn load_gateway_tracking(
    _adapters: &[AgentAdapterSpec],
    home: &Path,
    roam_app: &Path,
    policy: Option<&Policy>,
) -> (HashSet<String>, HashSet<String>) {
    let mut distill_ids = HashSet::new();
    let mut gob_stems = HashSet::new();

    if let Some(pol) = policy {
        for gw in &pol.session_governance.gateway_interop {
            if !gw.enabled {
                continue;
            }
            if !gw.tracking_distill_json.trim().is_empty() {
                let dp = expand_adapter_path(&gw.tracking_distill_json, home, roam_app);
                if let Ok(obj) = maint_core::sync::read_json_no_bom::<Value>(&dp)
                    && let Some(done) = obj.get("done").and_then(Value::as_object)
                {
                    for k in done.keys() {
                        if let Some((_, tail)) = k.split_once('/') {
                            distill_ids.insert(tail.to_owned());
                        }
                    }
                }
            }
            if !gw.calls_cache_dir.trim().is_empty() {
                let cdir = expand_adapter_path(&gw.calls_cache_dir, home, roam_app);
                let ext_want = gw.calls_cache_ext.trim().trim_start_matches('.');
                if let Ok(rd) = std::fs::read_dir(&cdir) {
                    for ent in rd.flatten() {
                        let p = ent.path();
                        let ext_ok = ext_want.is_empty()
                            || p.extension()
                                .and_then(|s| s.to_str())
                                .is_some_and(|e| e.eq_ignore_ascii_case(ext_want));
                        if ext_ok && let Some(stem) = p.file_stem().and_then(|s| s.to_str()) {
                            gob_stems.insert(stem.to_owned());
                        }
                    }
                }
            }
        }
    }

    (distill_ids, gob_stems)
}
