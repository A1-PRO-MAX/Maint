use super::reclaim::{ReclaimCandInput, ReclaimPushContext, push_reclaim_candidate};
use maint_core::config::AgentAdapterSpec;
use maint_core::glob_match_relpath_ci;
use maint_observe::discovery::expand_adapter_path;
use maint_sessions::protobuf_sessions::stat_file_ntfs;
use maint_win32::filesystem_ntfs::{
    DirVisitSink, KernelDirScanOpts, KernelEntryRef, walk_kernel_tree_with,
};
use std::path::{Path, PathBuf};

/// Extract normalized session ID hint from brain/conversation/rollout/subagent path when applicable.
pub(super) fn infer_session_id_from_path(raw: &str) -> String {
    let p = Path::new(raw);
    for comp in p.components() {
        let s = comp.as_os_str().to_string_lossy();
        let stem = s.strip_suffix(".db").unwrap_or(&s);
        if maint_core::is_ascii_uuid(stem) {
            return stem.to_ascii_lowercase();
        }
    }
    if let Some(fname) = p.file_name().and_then(|n| n.to_str()) {
        if let Some(uid) = maint_sessions::line_reader::extract_uuid_from_filename(fname) {
            return uid;
        }
        let clean = fname
            .strip_suffix(".jsonl.zstd")
            .or_else(|| fname.strip_suffix(".jsonl.zst"))
            .or_else(|| fname.strip_suffix(".jsonl"))
            .or_else(|| fname.strip_suffix(".json"))
            .unwrap_or(fname)
            .to_ascii_lowercase();
        if clean.starts_with("agent-") || clean.contains("subagent") {
            return clean;
        }
    }
    String::new()
}

pub(super) fn collect_declarative_adapter_reclaims(
    adapters: &[AgentAdapterSpec],
    home: &Path,
    roam_app: &Path,
    now_ts: f64,
    ctx: &mut ReclaimPushContext<'_>,
) {
    for ad in adapters {
        if !ad.enabled || ad.reclaim_rules.is_empty() {
            continue;
        }
        for rule in &ad.reclaim_rules {
            let is_clean_or_seal = matches!(
                rule.action_kind.as_str(),
                "QuarantineClean" | "SealColdArchive"
            );
            if !is_clean_or_seal || rule.rel_globs.is_empty() {
                continue;
            }
            if !rule.lock_procs.is_empty()
                && maint_win32::any_process_matches_ci(&rule.lock_procs, &[])
            {
                continue;
            }
            let roots: Vec<PathBuf> = match rule.scope.as_str() {
                "bin_dir" => ad
                    .bin_paths
                    .iter()
                    .map(|p| expand_adapter_path(p, home, roam_app))
                    .collect(),
                "archive_dir" => ad
                    .archive_dirs
                    .iter()
                    .map(|p| expand_adapter_path(p, home, roam_app))
                    .collect(),
                "extra_cache" => ad
                    .extra_cache_dirs
                    .iter()
                    .map(|p| expand_adapter_path(p, home, roam_app))
                    .collect(),
                "store_root" => ad
                    .store_paths
                    .iter()
                    .map(|p| expand_adapter_path(p, home, roam_app))
                    .collect(),
                _ => continue,
            };
            for root in roots {
                if !root.is_dir() {
                    continue;
                }
                let hits_out = std::sync::Mutex::new(Vec::<(String, u64)>::new());
                let check_hit = |p: &Path, check_lock: bool| -> Option<(String, u64)> {
                    let rel = p.strip_prefix(&root).ok()?;
                    let rel_s = rel.to_string_lossy().replace('\\', "/");
                    if !rule
                        .rel_globs
                        .iter()
                        .any(|g| glob_match_relpath_ci(g, &rel_s))
                        || rule
                            .exclude_globs
                            .iter()
                            .any(|g| glob_match_relpath_ci(g, &rel_s))
                    {
                        return None;
                    }
                    let (l, p_sz, _c, mt) = stat_file_ntfs(p);
                    let age_d = ((now_ts - mt) / 86_400.0).max(0.0);
                    let sz = p_sz.max(l);
                    if age_d >= f64::from(rule.min_age_days)
                        && sz >= rule.min_bytes
                        && (!check_lock || !maint_win32::is_file_locked(p))
                    {
                        Some((p.display().to_string(), sz))
                    } else {
                        None
                    }
                };
                struct AdapterHitSink<'a, F: Fn(&Path, bool) -> Option<(String, u64)> + Sync> {
                    root: &'a Path,
                    check_hit: &'a F,
                    out: std::sync::Mutex<Vec<(String, u64)>>,
                }
                impl<F: Fn(&Path, bool) -> Option<(String, u64)> + Sync> DirVisitSink for AdapterHitSink<'_, F> {
                    type Local = Vec<(String, u64)>;
                    fn should_enter_dir(
                        &self,
                        local: &mut Self::Local,
                        entry: &KernelEntryRef<'_>,
                    ) -> bool {
                        let p = entry.full_path();
                        if let Some(hit) = (self.check_hit)(&p, false) {
                            local.push(hit);
                        }
                        p.strip_prefix(self.root)
                            .is_ok_and(|rel| rel.components().count() < 4)
                    }
                    fn on_file(&self, local: &mut Self::Local, entry: &KernelEntryRef<'_>) {
                        let p = entry.full_path();
                        if let Some(hit) = (self.check_hit)(&p, true) {
                            local.push(hit);
                        }
                    }
                    fn merge(&self, locals: Vec<Self::Local>) {
                        if let Ok(mut g) = self.out.lock() {
                            for batch in locals {
                                g.extend(batch);
                            }
                        }
                    }
                }
                let sink = AdapterHitSink {
                    root: &root,
                    check_hit: &check_hit,
                    out: hits_out,
                };
                walk_kernel_tree_with(
                    &root,
                    KernelDirScanOpts {
                        max_depth: Some(4),
                        ..Default::default()
                    },
                    1,
                    false,
                    &sink,
                );
                if let Ok(hits) = sink.out.into_inner() {
                    for (path_str, sz) in hits {
                        push_reclaim_candidate(
                            ctx,
                            ReclaimCandInput {
                                rule_id: &rule.id,
                                agent: &ad.id,
                                title: &rule.title,
                                path: path_str,
                                bytes: sz,
                                action_kind: &rule.action_kind,
                                tier: rule.tier,
                                safe_auto: rule.safe_auto,
                                age_override: None,
                                req_distilled: rule.require_distilled_backup,
                            },
                        );
                    }
                }
            }
        }
    }
}
