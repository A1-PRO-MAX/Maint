mod subtrees;

use super::brain::parse_agy_summaries_with_spec;
use super::protobuf_db::{
    AgentStats, SessionIndexRow, gateway_cache_matches_any, mb_f, stat_file_ntfs,
};
use super::transcript_distill::{
    TranscriptDistillInput, distill_antigravity_db_fallback, distill_antigravity_transcript,
};
use crate::catalog::{DbCacheEntry, DistillCacheEntry};
use crate::core::{
    DISTILL_SCHEMA_VERSION, SubagentDescriptorMeta, WorkspaceNormCfg,
    infer_workspace_from_texts_with, redact_secret_text,
};
use crate::usage_ledger::{LedgerSessionTokens, now_unix_secs};
use maint_core::FastHashMap;
use maint_core::UtcTimestamp;
use maint_core::config::AgentStorageGovCfg;
use maint_core::math::round_n;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use subtrees::{
    ScannedUuid, SubtreeAgeLimits, SubtreeCollectState, UuidScanEnv,
    collect_subtree_reclaim_candidates, discover_protobuf_tree, scan_single_uuid_store,
};

pub struct AntigravityCollectCtx<'a> {
    pub agent_name: &'a str,
    pub base_dir: &'a Path,
    pub bin_dir: Option<&'a Path>,
    pub mode: &'a str,
    pub hot_days: i64,
    pub policy_cfg: &'a AgentStorageGovCfg,
    pub noise_keywords: &'a [String],
    pub gob_stems: &'a HashSet<String>,
    pub mp_distill_ids: &'a HashSet<String>,
    pub distilled_root: &'a Path,
    pub db_cache: &'a mut FastHashMap<String, DbCacheEntry>,
    pub active_conv: &'a str,
    pub ledger_sess_map: &'a FastHashMap<String, LedgerSessionTokens>,
    pub workspace_norm: &'a WorkspaceNormCfg,
    pub wire_map: Option<&'a maint_core::config::session_cfg::ProtobufWireMapSpec>,
    /// Config-driven flag enabling deep artifact/transcript sub-tree pruning & reclaim collection.
    pub collect_subtrees: bool,
}

/// Parallel NTFS + SQLite collector & Dialogue-V3 distiller for protobuf + JSONL session stores.
pub fn collect_antigravity_family(
    ctx: &mut AntigravityCollectCtx<'_>,
) -> (Vec<SessionIndexRow>, AgentStats) {
    let now_ts = now_unix_secs();
    let limits = SubtreeAgeLimits::from_ctx(ctx);
    let brain_dir = ctx.base_dir.join("brain");
    let conv_dir = ctx.base_dir.join("conversations");
    let summaries = parse_agy_summaries_with_spec(
        &ctx.base_dir.join("conversation_summaries.db"),
        ctx.wire_map,
    );

    let tree = discover_protobuf_tree(ctx, &brain_dir, &conv_dir, now_ts);
    let (other_l, other_p, other_f, other_c) =
        (tree.other_l, tree.other_p, tree.other_f, tree.other_c);
    let brain_dirs = tree.brain_dirs;
    let conv_dbs = tree.conv_dbs;
    let all_uuids = tree.all_uuids;
    let mut cands = tree.cands;

    let collect_subtrees = ctx.collect_subtrees;
    let scan_env = UuidScanEnv {
        brain_dirs: &brain_dirs,
        conv_dbs: &conv_dbs,
        conv_dir_ref: &conv_dir,
        collect_subtrees,
        cache_snapshot: ctx.db_cache,
        agent_name: ctx.agent_name,
        now_ts,
        wire_map: ctx.wire_map,
    };
    let scanned: Vec<ScannedUuid> = if all_uuids.len() >= 24 {
        maint_core::scope_map_bounded(&all_uuids, &|uid| scan_single_uuid_store(uid, &scan_env))
    } else {
        all_uuids
            .iter()
            .map(|uid| scan_single_uuid_store(uid, &scan_env))
            .collect()
    };

    let mut subagent_desc_map: HashMap<String, (String, SubagentDescriptorMeta)> = HashMap::new();
    for sc in &scanned {
        for desc in &sc.b_stat.subagent_descriptors {
            subagent_desc_map
                .entry(desc.conversation_id.clone())
                .or_insert_with(|| (sc.uid.clone(), desc.meta.clone()));
        }
    }

    if let Some(bd) = ctx.bin_dir
        && let Ok(rd) = std::fs::read_dir(bd)
    {
        for ent in rd.flatten() {
            let p = ent.path();
            if p.extension().and_then(|s| s.to_str()) == Some("old") && p.is_file() {
                let (l, _, _, mt) = stat_file_ntfs(&p);
                if now_ts - mt > 86_400.0 {
                    cands.old_bin_files.push(p.display().to_string());
                    cands.old_bin_bytes += l;
                }
            }
        }
    }

    let (mut tot_l, mut tot_p, mut tot_f, mut tot_c) = (other_l, other_p, other_f, other_c);
    let (mut distilled_cnt, mut newly_distilled, mut gob_matched, mut exec_meta_tot) =
        (0usize, 0usize, 0usize, 0u64);
    let mut tf_seen: HashSet<String> = HashSet::new();
    let mut new_digests = Vec::new();
    let mut source_paths: HashMap<String, String> = HashMap::new();
    let mut rows: Vec<SessionIndexRow> = Vec::with_capacity(scanned.len());

    for mut sc in scanned {
        if let Some((k, v)) = sc.new_db_cache.take() {
            ctx.db_cache.insert(k, v);
        }
        if let Some((k, v)) = sc.new_bw_cache.take() {
            ctx.db_cache.insert(k, v);
        }
        tot_l += sc.b_stat.logical + sc.db_l;
        tot_p += sc.b_stat.physical + sc.db_p;
        tot_f += sc.b_stat.files + u64::from(sc.db_path.is_some());
        tot_c += sc.b_stat.compressed_files + u64::from(sc.db_comp);

        let sm = summaries.get(&sc.uid).cloned().unwrap_or_default();
        let sub_link = subagent_desc_map.get(&sc.uid).cloned();
        let eff_parent_id = if !sm.parent_id.is_empty() {
            sm.parent_id.clone()
        } else {
            sub_link.as_ref().map(|x| x.0.clone()).unwrap_or_default()
        };
        let eff_sub_meta = sub_link.map(|x| x.1);
        let eff_ts = [sm.last_modified_ts, sc.b_stat.latest_mtime, sc.db_mt]
            .into_iter()
            .fold(0.0_f64, f64::max);
        let eff_ts = if eff_ts > 0.0 { eff_ts } else { now_ts };
        let age_days = ((now_ts - eff_ts) / 86_400.0).max(0.0);
        let is_sub = !eff_parent_id.is_empty() || eff_sub_meta.is_some();
        let is_hot = age_days <= ctx.hot_days as f64
            || sc.uid == ctx.active_conv
            || sc.wal_l > 0
            || sm.running;

        let db_key = sc.db_path.as_ref().map(|dp| dp.display().to_string());
        let has_gob = gateway_cache_matches_any(
            ctx.gob_stems,
            db_key
                .as_deref()
                .into_iter()
                .chain(sc.b_stat.tr_full.as_ref().map(|t| t.0.as_str()))
                .chain(sc.b_stat.tr_json.as_ref().map(|t| t.0.as_str())),
        );
        if has_gob {
            gob_matched += 1;
        }
        exec_meta_tot += sc.db_m.exec_meta_bytes;

        let month_tag = UtcTimestamp::from_timestamp(eff_ts as i64, 0)
            .unwrap_or_else(UtcTimestamp::now)
            .to_ym();
        let distill_gz = ctx
            .distilled_root
            .join(ctx.agent_name)
            .join(&month_tag)
            .join(format!("{}.json.gz", sc.uid));
        let mut has_distill = distill_gz.is_file();
        let sig_key = format!("dist2:{}:{}", ctx.agent_name, sc.uid);
        let cached_d = ctx
            .db_cache
            .get(&sig_key)
            .and_then(DbCacheEntry::as_distill)
            .cloned();
        let eff_ts_round = round_n(eff_ts, 1);

        let need_extract = ctx.mode == "distill"
            && !is_hot
            && (!has_distill
                || cached_d.as_ref().is_none_or(|cd| {
                    cd.ver != DISTILL_SCHEMA_VERSION || cd.eff_ts != eff_ts_round
                }));

        let mut signal_score = cached_d.as_ref().map_or(0, |c| c.signal_score);
        let mut kind_hint = cached_d
            .as_ref()
            .filter(|c| !c.kind_hint.is_empty())
            .map_or_else(|| "note".to_owned(), |c| c.kind_hint.clone());
        let mut ws_canonical = cached_d
            .as_ref()
            .map_or_else(String::new, |c| c.workspace.clone());

        let led_tok = ctx.ledger_sess_map.get(&sc.uid);
        let eff_in_tok = if sc.db_m.in_tokens > 0 {
            sc.db_m.in_tokens
        } else {
            led_tok.map_or(0, |t| t.in_tokens)
        };
        let eff_out_tok = if sc.db_m.out_tokens > 0 {
            sc.db_m.out_tokens
        } else {
            led_tok.map_or(0, |t| t.out_tokens)
        };
        let eff_cache_tok = if sc.db_m.cache_tokens > 0 {
            sc.db_m.cache_tokens
        } else {
            led_tok.map_or(0, |t| t.cache_read_tokens)
        };
        let eff_reqs = led_tok.map_or(0, |t| t.requests);

        let src_tr = sc
            .b_stat
            .tr_json
            .as_ref()
            .map(|t| PathBuf::from(&t.0))
            .or_else(|| sc.b_stat.tr_full.as_ref().map(|t| PathBuf::from(&t.0)));
        if need_extract {
            let distill_res = if let Some(tr_path) = src_tr {
                distill_antigravity_transcript(TranscriptDistillInput {
                    agent_name: ctx.agent_name,
                    uid: &sc.uid,
                    is_sub,
                    eff_ts,
                    tr_path: &tr_path,
                    distill_gz: &distill_gz,
                    db_m: &sc.db_m,
                    sm_title: &sm.title,
                    sm_parent_id: &eff_parent_id,
                    sm_workspaces: &sm.workspaces,
                    sm_step_count: sm.step_count,
                    eff_in_tok,
                    eff_out_tok,
                    eff_cache_tok,
                    eff_reqs,
                    noise_keywords: ctx.noise_keywords,
                    workspace_norm: ctx.workspace_norm,
                    subagent_meta: eff_sub_meta.as_ref(),
                    wire_map: ctx.wire_map,
                })
            } else if let Some(ref dbp) = sc.db_path {
                distill_antigravity_db_fallback(
                    dbp,
                    TranscriptDistillInput {
                        agent_name: ctx.agent_name,
                        uid: &sc.uid,
                        is_sub,
                        eff_ts,
                        tr_path: dbp,
                        distill_gz: &distill_gz,
                        db_m: &sc.db_m,
                        sm_title: &sm.title,
                        sm_parent_id: &eff_parent_id,
                        sm_workspaces: &sm.workspaces,
                        sm_step_count: sm.step_count,
                        eff_in_tok,
                        eff_out_tok,
                        eff_cache_tok,
                        eff_reqs,
                        noise_keywords: ctx.noise_keywords,
                        workspace_norm: ctx.workspace_norm,
                        subagent_meta: eff_sub_meta.as_ref(),
                        wire_map: ctx.wire_map,
                    },
                )
            } else {
                None
            };
            if let Some(d_out) = distill_res {
                has_distill = true;
                signal_score = d_out.signal_score;
                kind_hint = d_out.kind_hint;
                ws_canonical = d_out.ws_canonical;
                new_digests.push(d_out.digest);
                ctx.db_cache.insert(
                    sig_key,
                    DbCacheEntry::Distill(Box::new(DistillCacheEntry {
                        ver: DISTILL_SCHEMA_VERSION,
                        eff_ts: eff_ts_round,
                        signal_score,
                        kind_hint: kind_hint.clone(),
                        workspace: ws_canonical.clone(),
                        is_sub: None,
                        parent_id: None,
                        subagent_meta: None,
                        steps: None,
                        title: None,
                    })),
                );
                newly_distilled += 1;
            }
        } else if ws_canonical.is_empty() {
            let (ws_can, _) =
                infer_workspace_from_texts_with(&sc.db_m.cmds, &sm.workspaces, ctx.workspace_norm);
            ws_canonical = ws_can;
        }

        if has_distill {
            distilled_cnt += 1;
        }

        if collect_subtrees {
            collect_subtree_reclaim_candidates(
                &SubtreeCollectState {
                    sc: &sc,
                    sm: &sm,
                    is_hot,
                    is_sub,
                    has_distill,
                    age_days,
                    now_ts,
                },
                &limits,
                &mut cands,
                &mut tf_seen,
            );
        }

        if age_days >= limits.comp_days && !is_hot {
            if let Some(ref dp) = sc.db_path
                && sc.db_l >= 524_288
                && !sc.db_comp
                && !maint_core::kernel_probe_port().sqlite_has_active_sidecar(dp)
            {
                cands.compact_paths.push(dp.display().to_string());
                cands.compact_logical += sc.db_l;
            }
            for (jp, jl, _, jc) in [&sc.b_stat.tr_json, &sc.b_stat.tr_full]
                .into_iter()
                .flatten()
            {
                if *jl >= 262_144 && !*jc && !tf_seen.contains(jp) {
                    cands.compact_paths.push(jp.clone());
                    cands.compact_logical += *jl;
                }
            }
        }

        let ws_final = if ws_canonical.is_empty() {
            "(no-workspace)".to_owned()
        } else {
            ws_canonical
        };
        if let Some(sp) = sc.db_path.as_ref().or(sc.b_path.as_ref()) {
            source_paths.insert(sc.uid.clone(), sp.display().to_string());
        }
        rows.push(SessionIndexRow {
            agent: ctx.agent_name.to_owned(),
            id: sc.uid,
            role: if is_sub { "subagent" } else { "root" }.to_owned(),
            parent_id: eff_parent_id,
            archived: sm.archived,
            pinned: sm.pinned,
            hot: is_hot,
            age_days: round_n(age_days, 1),
            last_modified_ts: eff_ts,
            workspace: ws_final,
            title: redact_secret_text(&sm.title, 140, true),
            steps: if sc.db_m.steps > 0 {
                sc.db_m.steps
            } else {
                sm.step_count
            },
            requests: eff_reqs,
            logical_mb: mb_f(sc.b_stat.logical + sc.db_l),
            physical_mb: mb_f(sc.b_stat.physical + sc.db_p),
            exec_meta_mb: mb_f(sc.db_m.exec_meta_bytes),
            in_tokens: eff_in_tok,
            out_tokens: eff_out_tok,
            cache_tokens: eff_cache_tok,
            signal_score,
            kind_hint,
            gateway_cache: has_gob,
            gateway_distilled: false,
            distilled_path: if has_distill {
                distill_gz.display().to_string()
            } else {
                String::new()
            },
            subagent_meta: eff_sub_meta.map(Box::new),
        });
    }

    for r in &mut rows {
        r.gateway_distilled = ctx.mp_distill_ids.contains(&r.id);
    }

    let roots_cnt = rows.iter().filter(|r| r.role == "root").count();
    let sub_cnt = rows.len() - roots_cnt;
    let stats = AgentStats {
        agent: ctx.agent_name.to_owned(),
        logical_bytes: tot_l,
        physical_bytes: tot_p,
        files: tot_f,
        compressed_files: tot_c,
        sessions: rows.len(),
        roots: roots_cnt,
        subagents: sub_cnt,
        distilled: distilled_cnt,
        newly_distilled,
        gateway_cache_matched: gob_matched,
        exec_meta_bytes: exec_meta_tot,
        candidates: cands,
        new_digests,
        source_paths,
    };
    (rows, stats)
}
