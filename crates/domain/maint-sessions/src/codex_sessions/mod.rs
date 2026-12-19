mod schema;
mod sqlite_load;

use crate::catalog::{CodexTokenCacheEntry, DbCacheEntry, DistillCacheEntry};
use crate::core::{
    DISTILL_SCHEMA_VERSION, ExtractArtifactsInput, RawTurn, WorkspaceNormCfg,
    extract_engineering_artifacts, infer_workspace_from_texts_with, redact_secret_text, sha1_hex,
    write_distilled_gz,
};
use crate::line_reader::extract_uuid_from_filename;
use crate::protobuf_sessions::{
    AgentCandidates, AgentStats, SessionIndexRow, dir_stats_full, gateway_cache_matches_any, mb_f,
    stat_file_ntfs,
};
use crate::usage_ledger::{LedgerSessionTokens, now_unix_secs};
use maint_core::FastHashMap;
use maint_core::UtcTimestamp;
use maint_core::math::round_n;
use schema::{CodexDigestBuildInput, CodexStateMeta, build_codex_digest};
use sqlite_load::{
    JsonlTurnScanAcc, collect_codex_session_files, load_codex_sqlite_metadata,
    load_thread_items_batch, scan_codex_jsonl_turns,
};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

pub struct CodexCollectCtx<'a> {
    pub agent_name: &'a str,
    pub base_dir: &'a Path,
    pub mode: &'a str,
    pub hot_days: i64,
    pub comp_days: i64,
    pub noise_keywords: &'a [String],
    pub gob_stems: &'a HashSet<String>,
    pub mp_distill_ids: &'a HashSet<String>,
    pub distilled_root: &'a Path,
    pub db_cache: &'a mut FastHashMap<String, DbCacheEntry>,
    pub ledger_sess_map: &'a FastHashMap<String, LedgerSessionTokens>,
    pub workspace_norm: &'a WorkspaceNormCfg,
}

struct StagedCodex {
    sf: PathBuf,
    l: u64,
    p_sz: u64,
    mt: f64,
    age_days: f64,
    is_hot: bool,
    has_gob: bool,
    sid: String,
    sm: CodexStateMeta,
    th_steps: usize,
    eff_ts: f64,
    distill_gz: PathBuf,
    ck: String,
    cd: Option<DistillCacheEntry>,
    need_extract: bool,
}

/// Collector for `codex`-layout JSONL/SQLite session stores supporting `.jsonl.zst`.
pub fn collect_codex_family(ctx: &mut CodexCollectCtx<'_>) -> (Vec<SessionIndexRow>, AgentStats) {
    let now_ts = now_unix_secs();
    let mut rows = Vec::new();
    let mut compact_paths = Vec::new();
    let mut compact_logical = 0u64;
    let (mut gob_matched, mut distilled_cnt, mut newly_distilled) = (0usize, 0usize, 0usize);
    let mut new_digests = Vec::new();
    let mut source_paths: HashMap<String, String> = HashMap::new();

    let tot_st = dir_stats_full(ctx.base_dir, false);
    for db_name in ["thread_history_1.sqlite", "logs_2.sqlite"] {
        let p = ctx.base_dir.join(db_name);
        if p.is_file() {
            let (l, _, c, mt) = stat_file_ntfs(&p);
            if l >= 1_048_576
                && !c
                && ((now_ts - mt) / 86_400.0) >= ctx.comp_days as f64
                && !maint_core::kernel_probe_port().sqlite_has_active_sidecar(&p)
            {
                compact_paths.push(p.display().to_string());
                compact_logical += l;
            }
        }
    }

    let mut sub_arch_paths = Vec::new();
    let mut sub_arch_bytes = 0u64;
    let (state_meta, th_meta) = load_codex_sqlite_metadata(ctx.base_dir);
    let sess_files = collect_codex_session_files(ctx.base_dir);

    let mut staged = Vec::with_capacity(sess_files.len());
    let mut need_th_ids: Vec<String> = Vec::new();
    for (sf, l, p_sz, is_c, mt) in sess_files {
        let age_days = ((now_ts - mt) / 86_400.0).max(0.0);
        let is_hot = age_days <= ctx.hot_days as f64;
        let path_key = sf.display().to_string();
        let has_gob = gateway_cache_matches_any(ctx.gob_stems, [path_key.as_str()]);
        if has_gob {
            gob_matched += 1;
        }
        let fname = sf.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if fname.ends_with(".jsonl")
            && !is_c
            && !is_hot
            && l >= 262_144
            && age_days >= ctx.comp_days as f64
        {
            compact_paths.push(sf.display().to_string());
            compact_logical += l;
        }

        let sid = extract_uuid_from_filename(fname).unwrap_or_else(|| {
            sha1_hex(&sf.display().to_string())
                .chars()
                .take(16)
                .collect()
        });
        let sm = state_meta.get(&sid).cloned().unwrap_or_default();
        let (th_ts, th_steps) = th_meta.get(&sid).copied().unwrap_or((0.0, 0));
        let eff_ts = sm.ts.max(th_ts).max(mt);
        let month_tag = UtcTimestamp::from_timestamp(eff_ts as i64, 0)
            .unwrap_or_else(UtcTimestamp::now)
            .to_ym();
        let distill_gz = ctx
            .distilled_root
            .join(ctx.agent_name)
            .join(&month_tag)
            .join(format!("{sid}.json.gz"));
        let ck = format!("dist2:{}:{sid}", ctx.agent_name);
        let cd = ctx
            .db_cache
            .get(&ck)
            .and_then(DbCacheEntry::as_distill)
            .cloned();
        let eff_r = round_n(eff_ts, 1);
        let need_extract = ctx.mode == "distill"
            && !is_hot
            && (!distill_gz.is_file()
                || cd
                    .as_ref()
                    .is_none_or(|c| c.ver != DISTILL_SCHEMA_VERSION || c.eff_ts != eff_r));
        let need_fallback = !need_extract && cd.is_none() && sm.cwd.is_empty() && th_steps > 0;
        if (need_extract || need_fallback) && th_meta.contains_key(&sid) {
            need_th_ids.push(sid.clone());
        }
        staged.push(StagedCodex {
            sf,
            l,
            p_sz,
            mt,
            age_days,
            is_hot,
            has_gob,
            sid,
            sm,
            th_steps,
            eff_ts,
            distill_gz,
            ck,
            cd,
            need_extract,
        });
    }

    let th = ctx.base_dir.join("thread_history_1.sqlite");
    let mut th_items = load_thread_items_batch(&th, &mut need_th_ids);

    for it in staged {
        let mut thi = th_items.remove(&it.sid).unwrap_or_default();
        thi.ordered_turns
            .sort_by_key(|(ts_ms, ord, _)| (*ts_ms, *ord));
        let mut steps_eff = if thi.steps > 0 {
            thi.steps
        } else {
            it.th_steps
        };
        let led_tok = ctx.ledger_sess_map.get(&it.sid);

        let tok_ck = format!("ctok:{}:{}", ctx.agent_name, it.sid);
        let mt_round = round_n(it.mt, 2);
        let tok_cache_hit = match ctx
            .db_cache
            .get(&tok_ck)
            .and_then(DbCacheEntry::as_codex_tokens)
        {
            Some(c) if c.size == it.l && c.mtime_sec == mt_round => {
                Some((c.in_tok, c.out, c.cache, c.reqs))
            }
            _ => None,
        };
        let mut u_msgs = thi.u;
        let mut a_msgs = thi.a;
        let mut cmds = thi.c;
        let raw_p = thi.paths;
        let mut exp_cwds = if it.sm.cwd.is_empty() {
            Vec::new()
        } else {
            vec![it.sm.cwd.clone()]
        };
        let mut raw_turns: Vec<RawTurn> =
            thi.ordered_turns.into_iter().map(|(_, _, t)| t).collect();

        let (tok_in, tok_out, tok_cache, reqs_eff) = if let Some(hit) = tok_cache_hit {
            if it.need_extract && raw_turns.is_empty() {
                let mut acc = JsonlTurnScanAcc {
                    steps_eff: &mut steps_eff,
                    exp_cwds: &mut exp_cwds,
                    u_msgs: &mut u_msgs,
                    a_msgs: &mut a_msgs,
                    cmds: &mut cmds,
                    raw_turns: &mut raw_turns,
                };
                let _ = scan_codex_jsonl_turns(&it.sf, true, false, &mut acc);
            }
            hit
        } else {
            let want_turns = it.need_extract && raw_turns.is_empty();
            let mut acc = JsonlTurnScanAcc {
                steps_eff: &mut steps_eff,
                exp_cwds: &mut exp_cwds,
                u_msgs: &mut u_msgs,
                a_msgs: &mut a_msgs,
                cmds: &mut cmds,
                raw_turns: &mut raw_turns,
            };
            let (t_in, t_out, t_cache, reqs) =
                scan_codex_jsonl_turns(&it.sf, want_turns, true, &mut acc);
            ctx.db_cache.insert(
                tok_ck,
                DbCacheEntry::CodexTokens(CodexTokenCacheEntry {
                    size: it.l,
                    mtime_sec: mt_round,
                    in_tok: t_in,
                    out: t_out,
                    cache: t_cache,
                    reqs,
                }),
            );
            (t_in, t_out, t_cache, reqs)
        };

        let mut eff_in = led_tok
            .map(|t| t.in_tokens)
            .filter(|&v| v > 0)
            .unwrap_or(tok_in);
        let eff_out = led_tok
            .map(|t| t.out_tokens)
            .filter(|&v| v > 0)
            .unwrap_or(tok_out);
        let eff_cache = led_tok
            .map(|t| t.cache_read_tokens)
            .filter(|&v| v > 0)
            .unwrap_or(tok_cache);
        let eff_reqs = led_tok
            .map(|t| t.requests)
            .filter(|&v| v > 0)
            .unwrap_or(reqs_eff);
        if eff_in == 0 && eff_out == 0 && it.sm.tokens > 0 {
            eff_in = it.sm.tokens;
        }

        let mut eff_is_sub = it.sm.is_sub;
        let mut eff_parent_id = it.sm.parent_id.clone();
        let mut eff_sub_meta = it.sm.subagent_meta.clone();
        if !eff_is_sub
            && let Some(cd_v) = it.cd.as_ref()
            && cd_v.is_sub == Some(true)
        {
            eff_is_sub = true;
            eff_parent_id = cd_v.parent_id.clone().unwrap_or_default();
            if eff_sub_meta.is_none() {
                eff_sub_meta = cd_v.subagent_meta.clone();
            }
        }
        let ws_can: String;
        if it.need_extract {
            let mut txts = u_msgs.clone();
            let a_t = a_msgs.len().saturating_sub(6);
            txts.extend(a_msgs[a_t..].iter().cloned());
            txts.extend(cmds.iter().cloned());
            let (ws_inferred, rp_extra) =
                infer_workspace_from_texts_with(&txts, &exp_cwds, ctx.workspace_norm);
            let mut merged_paths = raw_p;
            merged_paths.extend(rp_extra);
            let art = extract_engineering_artifacts(&ExtractArtifactsInput {
                aliases: &ctx.workspace_norm.aliases,
                user_msgs: &u_msgs,
                assistant_msgs: &a_msgs,
                commands: &cmds,
                raw_paths: &merged_paths,
                workspace: &ws_inferred,
                title: &it.sm.title,
                errors: &[],
                noise_keywords: ctx.noise_keywords,
            });
            let digest = build_codex_digest(CodexDigestBuildInput {
                title: &it.sm.title,
                sid: &it.sid,
                agent_name: ctx.agent_name,
                eff_is_sub,
                eff_parent_id: &eff_parent_id,
                ws_inferred: &ws_inferred,
                eff_ts: it.eff_ts,
                steps_n: steps_eff,
                eff_reqs,
                eff_in,
                eff_out,
                eff_cache,
                art: art.clone(),
                u_msgs,
                raw_turns: &raw_turns,
                eff_sub_meta: eff_sub_meta.clone(),
            });
            if write_distilled_gz(&digest, &it.distill_gz).is_ok() {
                new_digests.push(digest);
                ctx.db_cache.insert(
                    it.ck.clone(),
                    DbCacheEntry::Distill(Box::new(DistillCacheEntry {
                        ver: DISTILL_SCHEMA_VERSION,
                        eff_ts: round_n(it.eff_ts, 1),
                        signal_score: art.signal_score,
                        kind_hint: art.kind_hint,
                        workspace: ws_inferred.clone(),
                        is_sub: Some(eff_is_sub),
                        parent_id: Some(eff_parent_id.clone()),
                        subagent_meta: eff_sub_meta.clone(),
                        steps: None,
                        title: None,
                    })),
                );
                newly_distilled += 1;
            }
            ws_can = ws_inferred;
        } else if let Some(ref c) = it.cd {
            ws_can = if c.workspace.is_empty() {
                "(no-workspace)".to_owned()
            } else {
                c.workspace.clone()
            };
        } else {
            let exp = if it.sm.cwd.is_empty() {
                Vec::new()
            } else {
                vec![it.sm.cwd.clone()]
            };
            ws_can = infer_workspace_from_texts_with(&cmds, &exp, ctx.workspace_norm).0;
        }

        let has_dist = it.distill_gz.is_file();
        if has_dist {
            distilled_cnt += 1;
        }
        if eff_is_sub && !it.sm.pinned && !it.is_hot && it.age_days >= 7.0 {
            sub_arch_paths.push(it.sf.display().to_string());
            sub_arch_bytes += it.p_sz;
        }
        let cd_now = ctx.db_cache.get(&it.ck).and_then(DbCacheEntry::as_distill);
        let title_row = if !it.sm.title.is_empty() {
            it.sm.title.as_str()
        } else {
            it.sm.first_msg.as_str()
        };
        let has_mp_dist = ctx.mp_distill_ids.contains(&it.sid);
        source_paths.insert(it.sid.clone(), it.sf.display().to_string());
        rows.push(SessionIndexRow {
            agent: ctx.agent_name.to_owned(),
            id: it.sid,
            role: if eff_is_sub { "subagent" } else { "root" }.to_owned(),
            parent_id: eff_parent_id,
            archived: it.sm.archived,
            pinned: it.sm.pinned,
            hot: it.is_hot,
            age_days: round_n(it.age_days, 1),
            last_modified_ts: it.eff_ts,
            workspace: if ws_can.is_empty() {
                "(no-workspace)".to_owned()
            } else {
                ws_can
            },
            title: redact_secret_text(title_row, 140, true),
            steps: steps_eff,
            requests: eff_reqs,
            logical_mb: mb_f(it.l),
            physical_mb: mb_f(it.p_sz),
            exec_meta_mb: 0.0,
            in_tokens: eff_in,
            out_tokens: eff_out,
            cache_tokens: eff_cache,
            signal_score: cd_now.map_or(0, |c| c.signal_score),
            kind_hint: cd_now
                .filter(|c| !c.kind_hint.is_empty())
                .map_or_else(|| "note".to_owned(), |c| c.kind_hint.clone()),
            gateway_cache: it.has_gob,
            gateway_distilled: has_mp_dist,
            distilled_path: if has_dist {
                it.distill_gz.display().to_string()
            } else {
                String::new()
            },
            subagent_meta: eff_sub_meta.map(Box::new),
        });
    }

    let roots_cnt = rows.iter().filter(|r| r.role == "root").count();
    let sub_cnt = rows.len() - roots_cnt;
    let stats = AgentStats {
        agent: ctx.agent_name.to_owned(),
        logical_bytes: tot_st.logical,
        physical_bytes: tot_st.physical,
        files: tot_st.files,
        compressed_files: tot_st.compressed_files,
        sessions: rows.len(),
        roots: roots_cnt,
        subagents: sub_cnt,
        distilled: distilled_cnt,
        newly_distilled,
        gateway_cache_matched: gob_matched,
        exec_meta_bytes: 0,
        candidates: AgentCandidates {
            compact_paths,
            compact_logical,
            sub_arch_paths,
            sub_arch_bytes,
            ..Default::default()
        },
        new_digests,
        source_paths,
    };
    (rows, stats)
}
