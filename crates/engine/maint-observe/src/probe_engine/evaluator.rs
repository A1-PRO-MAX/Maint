use maint_core::error::Result;
use maint_core::rules::resolve_origin_path;
use maint_core::{
    HostPathEnv, MatchedLeaf, PathOriginSpec, ProbeEvaluation, RuleEvalOpts, RuleEvaluatorPort,
    RuleMatcherSpec, SystemClockPort, evaluate_rule_matcher_pure_with_opts,
};
use maint_win32::filesystem_ntfs::{
    KernelDirScanOpts, Win32KernelFsPort, get_dir_stats_kernel, get_physical_file_size,
    query_recycle_bin_bytes,
};
use std::path::Path;
use std::time::Instant;

/// Host-native Win32 evaluator backed by `get_dir_stats_kernel` (with `FileId` hardlink dedup) and `ProbeEvaluation`.
#[derive(Debug, Clone, Copy)]
pub struct HostRuleEvaluator {
    pub sys_drive_len_probe: bool,
    pub compute_physical: bool,
    pub probe_wof_physical: bool,
    pub dedup_hardlinks: bool,
    pub include_total_bytes: bool,
}

impl Default for HostRuleEvaluator {
    fn default() -> Self {
        Self {
            sys_drive_len_probe: true,
            compute_physical: true,
            probe_wof_physical: false,
            dedup_hardlinks: true,
            include_total_bytes: true,
        }
    }
}

impl HostRuleEvaluator {
    pub(super) fn kernel_opts(&self) -> KernelDirScanOpts {
        KernelDirScanOpts {
            compute_physical: self.compute_physical,
            probe_wof_physical: self.probe_wof_physical,
            dedup_hardlinks: self.dedup_hardlinks,
            max_tracked_file_ids: 250_000,
            max_depth: None,
        }
    }

    #[cfg(feature = "sqlite-sessions")]
    fn eval_sqlite_matcher(
        resolved: &Path,
        table: Option<&str>,
        count_sql: Option<&str>,
        min_size_mb: f64,
    ) -> ProbeEvaluation {
        let sw = Instant::now();
        let mut eval = ProbeEvaluation {
            resolved_path: Some(resolved.display().to_string()),
            exists: resolved.is_file(),
            is_dir: false,
            ..Default::default()
        };
        if !eval.exists {
            eval.eval_ms = sw.elapsed().as_millis() as u64;
            return eval;
        }
        let sz = resolved.metadata().map(|m| m.len()).unwrap_or(0);
        eval.total_bytes = sz;
        if (sz as f64 / 1_048_576.0) < min_size_mb {
            eval.eval_ms = sw.elapsed().as_millis() as u64;
            return eval;
        }
        let matched = if let Some(sql_txt) = count_sql.filter(|s| !s.trim().is_empty()) {
            maint_sessions::core::open_readonly_sqlite(
                resolved,
                maint_core::config::catalog::DEFAULT_SQLITE_READONLY_TIMEOUT_MS,
            )
            .ok()
            .and_then(|con| con.query_row(sql_txt, [], |r| r.get::<_, i64>(0)).ok())
            .unwrap_or(0)
                > 0
        } else if let Some(tbl) = table.filter(|s| !s.trim().is_empty()) {
            maint_sessions::core::open_readonly_sqlite(
                resolved,
                maint_core::config::catalog::DEFAULT_SQLITE_READONLY_TIMEOUT_MS,
            )
            .ok()
            .and_then(|con| {
                con.query_row(&format!("SELECT COUNT(*) FROM \"{tbl}\""), [], |r| {
                    r.get::<_, i64>(0)
                })
                .ok()
            })
            .unwrap_or(0)
                > 0
        } else {
            true
        };
        if matched {
            eval.matched_logical_bytes = sz;
            eval.matched_physical_bytes = sz;
            eval.hit_count = 1;
            let p_str = resolved.display().to_string();
            eval.sample_targets.push(MatchedLeaf {
                path: p_str.clone(),
                is_dir: false,
                logical_bytes: sz,
                physical_bytes: sz,
                age_days: 0.0,
            });
            eval.victim_paths.push(p_str);
        }
        eval.eval_ms = sw.elapsed().as_millis() as u64;
        eval
    }

    #[cfg(not(feature = "sqlite-sessions"))]
    fn eval_sqlite_matcher(
        resolved: &Path,
        _table: Option<&str>,
        _count_sql: Option<&str>,
        min_size_mb: f64,
    ) -> ProbeEvaluation {
        let sz = resolved.metadata().map(|m| m.len()).unwrap_or(0);
        ProbeEvaluation {
            resolved_path: Some(resolved.display().to_string()),
            exists: resolved.is_file(),
            total_bytes: sz,
            matched_logical_bytes: if (sz as f64 / 1_048_576.0) >= min_size_mb {
                sz
            } else {
                0
            },
            matched_physical_bytes: if (sz as f64 / 1_048_576.0) >= min_size_mb {
                sz
            } else {
                0
            },
            ..Default::default()
        }
    }
}

impl RuleEvaluatorPort for HostRuleEvaluator {
    fn evaluate_rule(
        &self,
        origin: Option<&PathOriginSpec>,
        matcher: &RuleMatcherSpec,
        env: &HostPathEnv,
        is_protected: &dyn Fn(&Path) -> bool,
    ) -> Result<ProbeEvaluation> {
        let sw = Instant::now();
        if matches!(matcher, RuleMatcherSpec::RecycleBinQuery) {
            return Ok(eval_recycle_bin(env, is_protected, sw));
        }

        let Some(ori) = origin else {
            return Ok(ProbeEvaluation::default());
        };
        let Some(resolved) = resolve_origin_path(ori, env) else {
            return Ok(ProbeEvaluation::default());
        };
        if is_protected(&resolved) {
            return Ok(ProbeEvaluation {
                resolved_path: Some(resolved.display().to_string()),
                exists: resolved.exists(),
                is_dir: resolved.is_dir(),
                is_protected: true,
                skipped_protected: 1,
                eval_ms: sw.elapsed().as_millis() as u64,
                ..Default::default()
            });
        }

        match matcher {
            RuleMatcherSpec::AgedLogsAndBackups {
                extensions,
                min_size_bytes,
                min_age_days,
                exclude_path_regex,
            } => {
                let mut ev = self.eval_aged_logs_kernel(
                    &resolved,
                    extensions,
                    *min_size_bytes,
                    *min_age_days,
                    exclude_path_regex,
                    is_protected,
                )?;
                ev.eval_ms = sw.elapsed().as_millis() as u64;
                Ok(ev)
            }
            RuleMatcherSpec::GlobFiles {
                patterns,
                exclude_patterns,
                min_age_days,
                recursive,
            } => {
                let mut ev = self.eval_glob_files_kernel(
                    &resolved,
                    patterns,
                    exclude_patterns,
                    *min_age_days,
                    *recursive,
                    is_protected,
                );
                ev.eval_ms = sw.elapsed().as_millis() as u64;
                Ok(ev)
            }
            RuleMatcherSpec::SqliteTablePrune { table, .. } => Ok(Self::eval_sqlite_matcher(
                &resolved,
                Some(table.as_str()),
                None,
                0.0,
            )),
            RuleMatcherSpec::SqliteHealth {
                table,
                count_sql,
                min_size_mb,
                ..
            } => Ok(Self::eval_sqlite_matcher(
                &resolved,
                table.as_deref(),
                count_sql.as_deref(),
                *min_size_mb,
            )),
            RuleMatcherSpec::DirSize
            | RuleMatcherSpec::ReadOnlyNotice
            | RuleMatcherSpec::OrphanRegistryAndPathAudit
            | RuleMatcherSpec::StaleVscodeWorkspaces => {
                let mut ev = ProbeEvaluation {
                    resolved_path: Some(resolved.display().to_string()),
                    exists: resolved.exists(),
                    is_dir: resolved.is_dir(),
                    ..Default::default()
                };
                if !ev.exists {
                    ev.eval_ms = sw.elapsed().as_millis() as u64;
                    return Ok(ev);
                }
                let stats = get_dir_stats_kernel(&resolved, self.kernel_opts());
                ev.total_bytes = stats.logical_bytes;
                ev.matched_logical_bytes = stats.logical_bytes;
                ev.matched_physical_bytes = stats.physical_bytes;
                ev.hardlink_dedup_saved_bytes = stats.hardlink_saved_bytes;
                ev.hit_count = usize::from(stats.physical_bytes > 0 || stats.file_count > 0);
                if ev.hit_count > 0 {
                    let p_str = resolved.display().to_string();
                    ev.sample_targets.push(MatchedLeaf {
                        path: p_str.clone(),
                        is_dir: ev.is_dir,
                        logical_bytes: stats.logical_bytes,
                        physical_bytes: stats.physical_bytes,
                        age_days: 0.0,
                    });
                    ev.victim_paths.push(p_str);
                }
                ev.eval_ms = sw.elapsed().as_millis() as u64;
                Ok(ev)
            }
            _ => {
                let mut ev = evaluate_rule_matcher_pure_with_opts(
                    &Win32KernelFsPort,
                    &SystemClockPort,
                    Some(ori),
                    matcher,
                    env,
                    is_protected,
                    RuleEvalOpts {
                        compute_total_bytes: false,
                        compute_victim_sizes: false,
                    },
                )?;
                let kopts = self.kernel_opts();
                if ev.is_dir
                    && !ev.victim_paths.is_empty()
                    && matches!(
                        matcher,
                        RuleMatcherSpec::KeepNewestSubdirs { .. }
                            | RuleMatcherSpec::VersionedSubdirs { .. }
                            | RuleMatcherSpec::AgedEntries { .. }
                    )
                {
                    upgrade_dir_victim_sizes(&mut ev, kopts);
                }
                if self.include_total_bytes && ev.is_dir && ev.total_bytes == 0 {
                    ev.total_bytes = get_dir_stats_kernel(&resolved, kopts).logical_bytes;
                }
                ev.eval_ms = sw.elapsed().as_millis() as u64;
                Ok(ev)
            }
        }
    }
}

fn eval_recycle_bin(
    env: &HostPathEnv,
    is_protected: &dyn Fn(&Path) -> bool,
    sw: Instant,
) -> ProbeEvaluation {
    let vols = maint_win32::filesystem_ntfs::query_fixed_volumes();
    let mut tot_bytes = 0u64;
    let mut tot_count = 0u64;
    let mut active_bins = Vec::new();
    let sys_drv = env.system_drive_prefix();
    let roots: Vec<String> = if vols.is_empty() {
        vec![sys_drv.clone()]
    } else {
        vols.into_iter().map(|v| v.drive).collect()
    };
    for drv in roots {
        let rb_path = format!("{drv}\\$Recycle.Bin");
        if is_protected(Path::new(&rb_path)) {
            continue;
        }
        let root = format!("{drv}\\");
        if let Some((bytes, count)) = query_recycle_bin_bytes(Some(&root)) {
            tot_bytes = tot_bytes.saturating_add(bytes);
            tot_count = tot_count.saturating_add(count);
            if bytes > 0 {
                active_bins.push(rb_path);
            }
        }
    }
    ProbeEvaluation {
        resolved_path: Some(if active_bins.is_empty() {
            format!("{sys_drv}\\$Recycle.Bin")
        } else {
            active_bins.join(", ")
        }),
        exists: true,
        is_dir: true,
        total_bytes: tot_bytes,
        matched_logical_bytes: tot_bytes,
        matched_physical_bytes: tot_bytes,
        hit_count: tot_count as usize,
        eval_ms: sw.elapsed().as_millis() as u64,
        ..Default::default()
    }
}

fn measure_victim(
    ev: &ProbeEvaluation,
    idx: usize,
    vp: &str,
    kopts: KernelDirScanOpts,
) -> (u64, u64, u64) {
    let is_dir_victim = ev
        .sample_targets
        .get(idx)
        .map_or_else(|| Path::new(vp).is_dir(), |s| s.is_dir);
    if is_dir_victim {
        let st = get_dir_stats_kernel(Path::new(vp), kopts);
        (st.logical_bytes, st.physical_bytes, st.hardlink_saved_bytes)
    } else if let Some(sample) = ev.sample_targets.get(idx) {
        (sample.logical_bytes, sample.physical_bytes, 0)
    } else if let Some(pb) = get_physical_file_size(Path::new(vp)) {
        let lb = Path::new(vp).metadata().map_or(pb, |m| m.len());
        (lb, pb, 0)
    } else {
        (0, 0, 0)
    }
}

fn upgrade_dir_victim_sizes(ev: &mut ProbeEvaluation, kopts: KernelDirScanOpts) {
    use rayon::prelude::*;
    let per_victim: Vec<(u64, u64, u64)> = if ev.victim_paths.len() >= 4 {
        crate::pool::run_in_default_bounded_pool(|| {
            ev.victim_paths
                .par_iter()
                .enumerate()
                .map(|(idx, vp)| measure_victim(ev, idx, vp, kopts))
                .collect()
        })
    } else {
        ev.victim_paths
            .iter()
            .enumerate()
            .map(|(idx, vp)| measure_victim(ev, idx, vp, kopts))
            .collect()
    };
    let mut log_sum = 0u64;
    let mut phys_sum = 0u64;
    let mut dedup_saved = 0u64;
    for (idx, (lb, pb, ds)) in per_victim.into_iter().enumerate() {
        log_sum = log_sum.saturating_add(lb);
        phys_sum = phys_sum.saturating_add(pb);
        dedup_saved = dedup_saved.saturating_add(ds);
        if let Some(sample) = ev.sample_targets.get_mut(idx) {
            sample.logical_bytes = lb;
            sample.physical_bytes = pb;
        }
    }
    ev.matched_logical_bytes = log_sum;
    ev.matched_physical_bytes = phys_sum;
    ev.hardlink_dedup_saved_bytes = dedup_saved;
}
