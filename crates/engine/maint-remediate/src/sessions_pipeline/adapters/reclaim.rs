use super::reclaim_rules::{collect_declarative_adapter_reclaims, infer_session_id_from_path};
use super::{GatewayRequestArchiveCands, ReclaimCandidateItem};
use maint_core::config::AgentAdapterSpec;
use maint_core::config::catalog::{
    ACTION_KIND_QUARANTINE_CLEAN, ACTION_KIND_SEAL_COLD_ARCHIVE,
    RULE_GATEWAY_REQUEST_ARCHIVE_PRUNE, RULE_SESSION_BRAIN_MEDIA, RULE_SESSION_BRAIN_SCRATCH,
    RULE_SESSION_ELECTRON_CACHE, RULE_SESSION_LOGS_CHUNKS, RULE_SESSION_OLD_BIN,
    RULE_SESSION_ORPHAN_WAL, RULE_SESSION_ROLLOUT_LOGS, RULE_SESSION_SCRATCH_TARGETS,
    RULE_SESSION_SUBAGENT_ARTIFACTS, RULE_SESSION_SUBAGENT_COLD, RULE_SESSION_SYSGEN_SHARDS,
    RULE_SESSION_TRANSCRIPT_FULL, SESSION_ROLE_SUBAGENT,
};
use maint_core::math::{SECS_PER_DAY_F64, round_n};
use maint_core::{AccessTier, FastHashMap, FastHashSet};
use maint_sessions::protobuf_sessions::{AgentStats, SessionIndexRow, mb_f, stat_file_ntfs};
use std::path::Path;

pub(super) struct ReclaimPushContext<'a> {
    pub now_ts: f64,
    pub row_by_key: &'a FastHashMap<(String, String), &'a SessionIndexRow>,
    pub active_sessions: &'a FastHashSet<(String, String)>,
    pub pinned_sessions: &'a FastHashSet<(String, String)>,
    pub source_to_key: &'a FastHashMap<String, (String, String)>,
    pub seen: &'a mut FastHashSet<String>,
    pub out: &'a mut Vec<ReclaimCandidateItem>,
}

pub(super) struct ReclaimCandInput<'a> {
    pub rule_id: &'a str,
    pub agent: &'a str,
    pub title: &'a str,
    pub path: String,
    pub bytes: u64,
    pub action_kind: &'a str,
    pub tier: AccessTier,
    pub safe_auto: bool,
    pub age_override: Option<f64>,
    pub req_distilled: bool,
}

pub(super) fn push_reclaim_candidate(ctx: &mut ReclaimPushContext<'_>, inp: ReclaimCandInput<'_>) {
    if inp.path.is_empty() || !ctx.seen.insert(inp.path.to_ascii_lowercase()) {
        return;
    }
    let eff_bytes = if inp.bytes > 0 {
        inp.bytes
    } else {
        maint_win32::filesystem_ntfs::get_dir_stats_kernel_simple(Path::new(&inp.path), true)
            .physical_bytes
    };
    if eff_bytes == 0 && !inp.rule_id.eq(RULE_SESSION_ORPHAN_WAL) {
        return;
    }
    let path_low = inp.path.to_ascii_lowercase();
    let session_id = ctx
        .source_to_key
        .get(&path_low)
        .map(|(_, sid)| sid.clone())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| infer_session_id_from_path(&inp.path));
    let agent_low = inp.agent.to_ascii_lowercase();
    let sess_key = (agent_low.clone(), session_id.clone());
    let row_opt = (!session_id.is_empty())
        .then(|| ctx.row_by_key.get(&sess_key).copied())
        .flatten();
    let distilled_verified = if !session_id.is_empty() {
        row_opt.is_some_and(|r| !r.distilled_path.is_empty())
    } else {
        !inp.req_distilled
    };
    let is_subagent = row_opt.is_some_and(|r| r.role == SESSION_ROLE_SUBAGENT)
        || inp.rule_id == RULE_SESSION_SUBAGENT_COLD
        || inp.rule_id == RULE_SESSION_SUBAGENT_ARTIFACTS
        || inp.rule_id.contains(SESSION_ROLE_SUBAGENT);
    let role_label = row_opt
        .and_then(|r| r.subagent_meta.as_ref())
        .map(|m| {
            if !m.role_label.is_empty() {
                m.role_label.clone()
            } else {
                m.type_name.clone()
            }
        })
        .unwrap_or_default();
    let signal_score = row_opt.map_or(0, |r| r.signal_score);
    let parent_pinned = row_opt.is_some_and(|r| {
        !r.parent_id.is_empty()
            && ctx
                .pinned_sessions
                .contains(&(agent_low.clone(), r.parent_id.to_ascii_lowercase()))
    });
    let pinned = row_opt.is_some_and(|r| r.pinned) || parent_pinned;
    let parent_active = row_opt.is_some_and(|r| {
        r.hot
            || (!r.parent_id.is_empty()
                && ctx
                    .active_sessions
                    .contains(&(agent_low, r.parent_id.to_ascii_lowercase())))
    });
    let age_days = inp
        .age_override
        .or_else(|| row_opt.map(|r| r.age_days))
        .unwrap_or_else(|| {
            let (_, _, _, mt) = stat_file_ntfs(Path::new(&inp.path));
            if mt > 0.0 {
                round_n(((ctx.now_ts - mt) / SECS_PER_DAY_F64).max(0.0), 1)
            } else {
                0.0
            }
        });
    ctx.out.push(ReclaimCandidateItem {
        rule_id: inp.rule_id.to_owned(),
        agent: inp.agent.to_owned(),
        title: inp.title.to_owned(),
        path: inp.path,
        bytes: eff_bytes,
        mb: mb_f(eff_bytes),
        action_kind: inp.action_kind.to_owned(),
        tier: inp.tier.as_str().to_owned(),
        safe_auto: inp.safe_auto,
        session_id,
        age_days,
        require_distilled: inp.req_distilled,
        distilled_verified,
        is_subagent,
        role_label,
        signal_score,
        pinned,
        parent_active,
    });
}

/// Convert structured per-agent reclaim buckets + archive prune files + declarative
/// `AgentAdapterSpec::reclaim_rules` into unified `ReclaimCandidateItem`s cleanly.
pub(in crate::sessions_pipeline) fn collect_reclaim_candidates(
    adapters: &[AgentAdapterSpec],
    home: &Path,
    roam_app: &Path,
    now_ts: f64,
    all_rows: &[SessionIndexRow],
    agent_stats: &[AgentStats],
    ra_cands: &GatewayRequestArchiveCands,
) -> Vec<ReclaimCandidateItem> {
    let mut row_by_key: FastHashMap<(String, String), &SessionIndexRow> = FastHashMap::default();
    let mut active_sessions: FastHashSet<(String, String)> = FastHashSet::default();
    let mut pinned_sessions: FastHashSet<(String, String)> = FastHashSet::default();
    for r in all_rows {
        let key = (r.agent.to_ascii_lowercase(), r.id.to_ascii_lowercase());
        if r.hot {
            active_sessions.insert(key.clone());
        }
        if r.pinned {
            pinned_sessions.insert(key.clone());
        }
        row_by_key.insert(key, r);
    }
    let mut source_to_key: FastHashMap<String, (String, String)> = FastHashMap::default();
    for st in agent_stats {
        let ag_low = st.agent.to_ascii_lowercase();
        for (sid, spath) in &st.source_paths {
            source_to_key.insert(
                spath.to_ascii_lowercase(),
                (ag_low.clone(), sid.to_ascii_lowercase()),
            );
        }
    }

    let mut out = Vec::new();
    let mut seen: FastHashSet<String> = FastHashSet::default();
    let mut ctx = ReclaimPushContext {
        now_ts,
        row_by_key: &row_by_key,
        active_sessions: &active_sessions,
        pinned_sessions: &pinned_sessions,
        source_to_key: &source_to_key,
        seen: &mut seen,
        out: &mut out,
    };

    type ReclaimBucketSpec<'a> = (
        &'a str,
        &'a str,
        &'a [String],
        AccessTier,
        bool,
        Option<f64>,
        bool,
    );

    for s in agent_stats {
        let c = &s.candidates;
        let buckets: &[ReclaimBucketSpec<'_>] = &[
            (
                RULE_SESSION_OLD_BIN,
                "Old language-server binary remnants",
                &c.old_bin_files,
                AccessTier::ReversibleLocal,
                true,
                None,
                false,
            ),
            (
                RULE_SESSION_SCRATCH_TARGETS,
                "Stale scratch directories",
                &c.scratch_dirs,
                AccessTier::ReversibleLocal,
                true,
                None,
                false,
            ),
            (
                RULE_SESSION_TRANSCRIPT_FULL,
                "Redundant transcript_full.jsonl backup",
                &c.tf_files,
                AccessTier::ReversibleLocal,
                true,
                None,
                true,
            ),
            (
                RULE_SESSION_LOGS_CHUNKS,
                "Cold transcript log chunks",
                &c.logs_chunks_dirs,
                AccessTier::ReversibleLocal,
                true,
                None,
                false,
            ),
            (
                RULE_SESSION_BRAIN_MEDIA,
                "Aged non-uploaded screenshots/recordings",
                &c.brain_media_files,
                AccessTier::ElevatedSystem,
                false,
                None,
                false,
            ),
            (
                RULE_SESSION_SYSGEN_SHARDS,
                "Aged .system_generated temp shards",
                &c.shard_dirs,
                AccessTier::ReversibleLocal,
                true,
                None,
                false,
            ),
            (
                RULE_SESSION_ELECTRON_CACHE,
                "Rebuildable Electron GPU/Code caches",
                &c.zcode_cache_dirs,
                AccessTier::ReversibleLocal,
                true,
                None,
                false,
            ),
            (
                RULE_SESSION_ROLLOUT_LOGS,
                "Aged model-io rollout logs",
                &c.zcode_rollout_files,
                AccessTier::ReversibleLocal,
                true,
                None,
                false,
            ),
            (
                RULE_SESSION_SUBAGENT_ARTIFACTS,
                "Cold SubAgent heavy payload artifacts (scratch/chunks/steps)",
                &c.subagent_artifact_paths,
                AccessTier::ReversibleLocal,
                false,
                None,
                true,
            ),
            (
                RULE_SESSION_BRAIN_SCRATCH,
                "Cold brain/<id>/scratch sandbox directories",
                &c.brain_scratch_dirs,
                AccessTier::ReversibleLocal,
                true,
                None,
                false,
            ),
            (
                RULE_SESSION_ORPHAN_WAL,
                "Orphan SQLite -wal/-shm sidecar without parent .db",
                &c.orphan_wal_files,
                AccessTier::ReversibleLocal,
                true,
                Some(3.0),
                false,
            ),
        ];
        for (rule_id, title, paths, tier, safe_auto, age_ov, req_distilled) in buckets {
            for p in *paths {
                push_reclaim_candidate(
                    &mut ctx,
                    ReclaimCandInput {
                        rule_id,
                        agent: &s.agent,
                        title,
                        path: p.clone(),
                        bytes: 0,
                        action_kind: ACTION_KIND_QUARANTINE_CLEAN,
                        tier: *tier,
                        safe_auto: *safe_auto,
                        age_override: *age_ov,
                        req_distilled: *req_distilled,
                    },
                );
            }
        }
        for p in &c.sub_arch_paths {
            push_reclaim_candidate(
                &mut ctx,
                ReclaimCandInput {
                    rule_id: RULE_SESSION_SUBAGENT_COLD,
                    agent: &s.agent,
                    title: "Cold subagent/archived session store",
                    path: p.clone(),
                    bytes: 0,
                    action_kind: ACTION_KIND_SEAL_COLD_ARCHIVE,
                    tier: AccessTier::ElevatedSystem,
                    safe_auto: false,
                    age_override: None,
                    req_distilled: true,
                },
            );
        }
    }

    for p in &ra_cands.prune_files {
        push_reclaim_candidate(
            &mut ctx,
            ReclaimCandInput {
                rule_id: RULE_GATEWAY_REQUEST_ARCHIVE_PRUNE,
                agent: "gateway",
                title: "Aged gateway request-archive payloads",
                path: p.clone(),
                bytes: 0,
                action_kind: ACTION_KIND_QUARANTINE_CLEAN,
                tier: AccessTier::ReversibleLocal,
                safe_auto: true,
                age_override: None,
                req_distilled: false,
            },
        );
    }

    collect_declarative_adapter_reclaims(adapters, home, roam_app, now_ts, &mut ctx);
    out
}
