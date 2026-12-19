use super::git_probe::{GitAutoGcScan, format_git_reason, sidecar_insert};
use super::rules::{CandidateSpec, build_candidate};
use maint_core::config::catalog::{ACTION_KIND_NONE, ACTION_KIND_REMOVE_PATHS_SIDECAR};
use maint_win32::filesystem_ntfs::get_dir_stats_kernel_simple;
use maint_win32::git_probe::GitDirKernelStats;
use serde_json::json;

pub(super) struct GitProbeRepoCtx<'a> {
    pub st: &'a GitDirKernelStats,
    pub is_protected: bool,
    pub locked_by_git: bool,
    pub prot_by: Option<&'a str>,
    pub repo_name: &'a str,
}

pub(super) fn collect_dead_worktrees(
    ctx: &GitProbeRepoCtx<'_>,
    out: &mut GitAutoGcScan,
    safe_auto_cfg: bool,
    alloc_id: &mut impl FnMut() -> String,
) {
    let GitProbeRepoCtx {
        st,
        is_protected,
        locked_by_git,
        prot_by,
        repo_name,
    } = *ctx;
    let dead_wts: Vec<_> = st
        .worktrees
        .iter()
        .filter(|w| !w.target_alive && !w.locked && !w.unsafe_target)
        .collect();
    if dead_wts.is_empty() {
        return;
    }
    let (mut dead_bytes, mut dead_paths, mut dead_names) = (0u64, Vec::new(), Vec::new());
    let wt_parent = st.git_dir.join("worktrees");
    for w in &dead_wts {
        if w.admin_dir.starts_with(&wt_parent) && w.admin_dir.is_dir() {
            dead_bytes = dead_bytes.saturating_add(
                get_dir_stats_kernel_simple(&w.admin_dir, true)
                    .physical_bytes
                    .max(4096),
            );
            dead_paths.push(w.admin_dir.display().to_string());
            dead_names.push(w.name.clone());
        }
    }
    if dead_paths.is_empty() {
        return;
    }
    let id = alloc_id();
    let action_kind = if is_protected {
        ACTION_KIND_NONE
    } else {
        sidecar_insert(&mut out.sidecar, &id, dead_paths);
        ACTION_KIND_REMOVE_PATHS_SIDECAR
    };
    out.candidates.push(build_candidate(CandidateSpec {
        id,
        category: "GitRepoBloat",
        path: &st.git_dir,
        total_bytes_for_display: dead_bytes,
        title: format!(
            "Git Dead Linked Worktrees ({}): {repo_name}",
            dead_names.len()
        ),
        reclaimable_bytes: if is_protected { 0 } else { dead_bytes },
        safe_auto: !is_protected && !locked_by_git && safe_auto_cfg,
        locked: is_protected || locked_by_git,
        action_kind,
        reason: format_git_reason(
            prot_by,
            st.lock_reason.as_deref(),
            format!(
                "Detected {} dead worktree(s) with missing targets: {}",
                dead_names.len(),
                dead_names.join(", ")
            ),
        ),
        action_meta: json!({
            "subKind": "dead_worktrees",
            "repoRoot": st.repo_root.display().to_string(),
            "deadWorktrees": dead_names,
            "protectedBy": prot_by,
        }),
    }));
}

pub(super) fn collect_stale_git_tmps(
    ctx: &GitProbeRepoCtx<'_>,
    out: &mut GitAutoGcScan,
    tmp_min_age_h: f64,
    safe_auto_cfg: bool,
    alloc_id: &mut impl FnMut() -> String,
) {
    let GitProbeRepoCtx {
        st,
        is_protected,
        locked_by_git,
        prot_by,
        repo_name,
    } = *ctx;
    let stale_tmps: Vec<_> = st
        .tmp_pack_entries
        .iter()
        .chain(st.lfs_tmp_entries.iter())
        .filter(|e| e.age_hours >= tmp_min_age_h)
        .collect();
    if stale_tmps.is_empty() {
        return;
    }
    let stale_bytes: u64 = stale_tmps.iter().map(|e| e.bytes).sum();
    let stale_paths: Vec<String> = stale_tmps
        .iter()
        .map(|e| e.path.display().to_string())
        .collect();
    let id = alloc_id();
    let action_kind = if is_protected {
        ACTION_KIND_NONE
    } else {
        sidecar_insert(&mut out.sidecar, &id, stale_paths);
        ACTION_KIND_REMOVE_PATHS_SIDECAR
    };
    out.candidates.push(build_candidate(CandidateSpec {
        id,
        category: "GitRepoBloat",
        path: &st.git_dir,
        total_bytes_for_display: stale_bytes,
        title: format!(
            "Git Interrupted Temp Objects ({}): {repo_name}",
            stale_tmps.len()
        ),
        reclaimable_bytes: if is_protected { 0 } else { stale_bytes },
        safe_auto: !is_protected && !locked_by_git && safe_auto_cfg,
        locked: is_protected || locked_by_git,
        action_kind,
        reason: format_git_reason(
            prot_by,
            st.lock_reason.as_deref(),
            format!(
                "Detected {} stale tmp_pack/lfs temporary file(s) idle >= {tmp_min_age_h:.1}h",
                stale_tmps.len()
            ),
        ),
        action_meta: json!({
            "subKind": "stale_tmp_objects",
            "repoRoot": st.repo_root.display().to_string(),
            "fileCount": stale_tmps.len(),
            "protectedBy": prot_by,
        }),
    }));
}
