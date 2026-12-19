use crate::protobuf_sessions::{
    AgentCandidates, AgentStats, SessionIndexRow, dir_stats_full, gateway_cache_matches_any, mb_f,
    stat_file_ntfs,
};
use crate::usage_ledger::now_unix_secs;
use maint_core::math::round_n;
use std::collections::{HashMap, HashSet};
use std::path::Path;

fn scan_misc_root_and_subtrees(
    base_dir: &Path,
    gob_stems: &HashSet<String>,
    now_ts: f64,
    comp_days: i64,
) -> (usize, Vec<String>, u64) {
    let mut hits = 0usize;
    let mut compact_paths = Vec::new();
    let mut compact_logical = 0u64;
    if !base_dir.is_dir() {
        return (0, compact_paths, compact_logical);
    }
    let is_session_file = |p: &Path| -> bool {
        let low = p
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        low.ends_with(".jsonl")
            || low.ends_with(".jsonl.zst")
            || low.ends_with(".jsonl.zstd")
            || low.ends_with(".db")
            || low.ends_with(".sqlite")
    };
    let check_gob = !gob_stems.is_empty();
    if let Ok(rd) = std::fs::read_dir(base_dir) {
        for ent in rd.flatten() {
            let p = ent.path();
            if !p.is_file() {
                continue;
            }
            if check_gob && is_session_file(&p) {
                let k = p.display().to_string();
                if gateway_cache_matches_any(gob_stems, [k.as_str()]) {
                    hits += 1;
                }
            }
            let ext_ok = p
                .extension()
                .and_then(|s| s.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("db") || e.eq_ignore_ascii_case("sqlite"));
            if ext_ok {
                let (l, _, c, mt) = stat_file_ntfs(&p);
                if l >= 1_048_576
                    && !c
                    && ((now_ts - mt) / 86_400.0) >= comp_days as f64
                    && !maint_core::kernel_probe_port().sqlite_has_active_sidecar(&p)
                {
                    compact_paths.push(p.display().to_string());
                    compact_logical += l;
                }
            }
        }
    }
    if check_gob {
        for sub in ["projects", "session-state", "sessions"] {
            let sdir = base_dir.join(sub);
            if !sdir.is_dir() {
                continue;
            }
            let mut stack = vec![sdir];
            while let Some(cur) = stack.pop() {
                let Ok(rd) = std::fs::read_dir(&cur) else {
                    continue;
                };
                for ent in rd.flatten() {
                    let p = ent.path();
                    if p.is_dir() {
                        stack.push(p);
                    } else if p.is_file() && is_session_file(&p) {
                        let k = p.display().to_string();
                        if gateway_cache_matches_any(gob_stems, [k.as_str()]) {
                            hits += 1;
                        }
                    }
                }
            }
        }
    }
    (hits, compact_paths, compact_logical)
}

/// Lightweight auxiliary store collector (`pi`, `copilot-cli`, `claude`, `cc-switch`).
pub fn collect_misc_light_agent(
    agent_name: &str,
    base_dir: &Path,
    comp_days: i64,
    gob_stems: &HashSet<String>,
) -> (Vec<SessionIndexRow>, AgentStats) {
    let now_ts = now_unix_secs();
    let tot_st = dir_stats_full(base_dir, false);
    let (gob_matched, compact_paths, compact_logical) =
        scan_misc_root_and_subtrees(base_dir, gob_stems, now_ts, comp_days);
    let mut rows = Vec::new();
    if tot_st.logical > 0 {
        let latest = if tot_st.latest_mtime > 0.0 {
            tot_st.latest_mtime
        } else {
            now_ts
        };
        let age_days = ((now_ts - latest) / 86_400.0).max(0.0);
        rows.push(SessionIndexRow {
            agent: agent_name.to_owned(),
            id: format!("{agent_name}-store"),
            role: "root".to_owned(),
            parent_id: String::new(),
            archived: false,
            pinned: false,
            hot: tot_st.latest_mtime > 0.0 && age_days <= 3.0,
            age_days: round_n(age_days, 1),
            last_modified_ts: latest,
            workspace: "(multi-repo)".to_owned(),
            title: format!("{agent_name} store inventory"),
            steps: tot_st.files as usize,
            requests: 0,
            logical_mb: mb_f(tot_st.logical),
            physical_mb: mb_f(tot_st.physical),
            exec_meta_mb: 0.0,
            in_tokens: 0,
            out_tokens: 0,
            cache_tokens: 0,
            signal_score: 0,
            kind_hint: "note".to_owned(),
            gateway_cache: gob_matched > 0,
            gateway_distilled: false,
            distilled_path: String::new(),
            subagent_meta: None,
        });
    }
    let cnt = rows.len();
    (
        rows,
        AgentStats {
            agent: agent_name.to_owned(),
            logical_bytes: tot_st.logical,
            physical_bytes: tot_st.physical,
            files: tot_st.files,
            compressed_files: tot_st.compressed_files,
            sessions: cnt,
            roots: cnt,
            subagents: 0,
            distilled: 0,
            newly_distilled: 0,
            gateway_cache_matched: gob_matched,
            exec_meta_bytes: 0,
            candidates: AgentCandidates {
                compact_paths,
                compact_logical,
                ..Default::default()
            },
            new_digests: Vec::new(),
            source_paths: HashMap::new(),
        },
    )
}
