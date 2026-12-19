mod distill;

use crate::catalog::DbCacheEntry;
use crate::core::{
    DISTILL_SCHEMA_VERSION, WorkspaceNormCfg, infer_workspace_from_texts_with, redact_secret_text,
};
use crate::line_reader::sql_val_to_f64;
use crate::protobuf_sessions::{
    AgentCandidates, AgentStats, SessionIndexRow, dir_stats_full,
    gateway_cache_matches_sqlite_session, join_native_rel, mb_f, stat_file_ntfs,
};
use crate::usage_ledger::{LedgerSessionTokens, now_unix_secs};
use distill::{SqliteDistillRowInput, collect_extra_cache_dirs, distill_sqlite_session_row};
use maint_core::FastHashMap;
use maint_core::UtcTimestamp;
use maint_core::math::round_n;
use maint_core::net_url::sanitize_path_component;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

pub struct SqliteAgentCtx<'a> {
    pub agent_name: &'a str,
    pub base_dir: &'a Path,
    pub db_rel: &'a str,
    pub extra_cache_dirs: &'a [PathBuf],
    pub rollout_dir: Option<&'a Path>,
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

/// Collector for `opencode` and `zcode` SQLite + Electron caches.
pub fn collect_sqlite_opencode_or_zcode(
    ctx: &mut SqliteAgentCtx<'_>,
) -> (Vec<SessionIndexRow>, AgentStats) {
    let now_ts = now_unix_secs();
    let mut rows = Vec::new();
    let mut cands = AgentCandidates::default();
    let mut new_digests = Vec::new();
    let source_paths: HashMap<String, String> = HashMap::new();
    let (mut gob_matched, mut distilled_cnt, mut newly_distilled) = (0usize, 0usize, 0usize);

    let mut tot_st = dir_stats_full(ctx.base_dir, false);
    collect_extra_cache_dirs(ctx.extra_cache_dirs, &mut tot_st, &mut cands);

    let db_path = join_native_rel(ctx.base_dir, ctx.db_rel);
    if db_path.is_file() {
        let (dl, dphy, dc, dmt) = stat_file_ntfs(&db_path);
        if !dc
            && dl >= 524_288
            && ((now_ts - dmt) / 86_400.0) >= ctx.comp_days as f64
            && !maint_core::kernel_probe_port().sqlite_has_active_sidecar(&db_path)
        {
            cands.compact_paths.push(db_path.display().to_string());
            cands.compact_logical += dl;
        }
        if let Ok(con) = crate::core::open_readonly_sqlite(
            &db_path,
            maint_core::config::catalog::DEFAULT_SQLITE_READONLY_TIMEOUT_MS,
        ) {
            let cols = crate::core::sqlite_table_columns(&con, "session");
            let sel = format!(
                "SELECT id, {}, {}, {}, {}, {}, {}, {} FROM session",
                crate::core::col_or(&cols, "directory", "''"),
                crate::core::col_or(&cols, "title", "''"),
                crate::core::col_or(&cols, "parent_id", "''"),
                crate::core::col_or(&cols, "time_updated", "0"),
                crate::core::col_or(&cols, "tokens_input", "0"),
                crate::core::col_or(&cols, "tokens_output", "0"),
                crate::core::col_or(&cols, "time_archived", "NULL"),
            );
            type SRow = (
                String,
                Option<String>,
                Option<String>,
                Option<String>,
                rusqlite::types::Value,
                Option<i64>,
                Option<i64>,
                rusqlite::types::Value,
            );
            let mut sess_rows: Vec<SRow> = Vec::new();
            if let Ok(mut st) = con.prepare(&sel)
                && let Ok(iter) = st.query_map([], |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                        r.get(7)?,
                    ))
                })
            {
                sess_rows.extend(iter.flatten());
            }
            let div = sess_rows.len().max(1) as u64;
            let avg_db_per_sess = dl / div;
            let avg_phy_per_sess = dphy / div;

            for (sid_s, dir_opt, title_opt, pid_opt, t_upd, t_in, t_out, t_arch) in sess_rows {
                let ts_up = sql_val_to_f64(&t_upd);
                let eff_ts = if ts_up > 0.0 { ts_up } else { dmt };
                let age_days = ((now_ts - eff_ts) / 86_400.0).max(0.0);
                let pid = pid_opt.unwrap_or_default();
                let is_sub = !pid.is_empty() || sid_s.to_ascii_lowercase().contains("subagent");
                let is_hot = age_days <= ctx.hot_days as f64;
                let month_tag = UtcTimestamp::from_timestamp(eff_ts as i64, 0)
                    .unwrap_or_else(UtcTimestamp::now)
                    .to_ym();
                let distill_gz = ctx
                    .distilled_root
                    .join(ctx.agent_name)
                    .join(&month_tag)
                    .join(format!("{}.json.gz", sanitize_path_component(&sid_s)));
                let ck = format!("dist2:{}:{sid_s}", ctx.agent_name);
                let cd_entry = ctx
                    .db_cache
                    .get(&ck)
                    .and_then(DbCacheEntry::as_distill)
                    .cloned();
                let led_tok = ctx.ledger_sess_map.get(&sid_s.to_ascii_lowercase());
                let eff_in = t_in
                    .filter(|&v| v > 0)
                    .unwrap_or_else(|| led_tok.map_or(0, |t| t.in_tokens));
                let eff_out = t_out
                    .filter(|&v| v > 0)
                    .unwrap_or_else(|| led_tok.map_or(0, |t| t.out_tokens));
                let eff_cache = led_tok.map_or(0, |t| t.cache_read_tokens);
                let eff_reqs = led_tok.map_or(0, |t| t.requests);

                let eff_r = round_n(eff_ts, 1);
                let need_extract = ctx.mode == "distill"
                    && !is_hot
                    && (!distill_gz.is_file()
                        || cd_entry
                            .as_ref()
                            .is_none_or(|c| c.ver != DISTILL_SCHEMA_VERSION || c.eff_ts != eff_r));
                let title_str = title_opt.unwrap_or_default();
                let dir_str = dir_opt.unwrap_or_default();

                let ws_can = if need_extract {
                    distill_sqlite_session_row(
                        &con,
                        ctx,
                        &SqliteDistillRowInput {
                            sid_s: &sid_s,
                            pid: &pid,
                            is_sub,
                            dir_str: &dir_str,
                            title_str: &title_str,
                            eff_ts,
                            eff_r,
                            eff_in,
                            eff_out,
                            eff_cache,
                            eff_reqs,
                            ck: &ck,
                            distill_gz: &distill_gz,
                        },
                        &mut new_digests,
                        &mut newly_distilled,
                    )
                } else if let Some(ref c) = cd_entry {
                    if c.workspace.is_empty() {
                        "(no-workspace)".to_owned()
                    } else {
                        c.workspace.clone()
                    }
                } else {
                    let exp = if dir_str.is_empty() {
                        Vec::new()
                    } else {
                        vec![dir_str]
                    };
                    infer_workspace_from_texts_with(&[], &exp, ctx.workspace_norm).0
                };

                let has_dist = distill_gz.is_file();
                if has_dist {
                    distilled_cnt += 1;
                }
                let cd_now = ctx.db_cache.get(&ck).and_then(DbCacheEntry::as_distill);
                let has_gob = gateway_cache_matches_sqlite_session(ctx.gob_stems, &db_path, &sid_s);
                if has_gob {
                    gob_matched += 1;
                }
                let has_mp_dist = ctx.mp_distill_ids.contains(&sid_s);
                let is_archived = !matches!(t_arch, rusqlite::types::Value::Null);
                let steps_val = cd_now.and_then(|c| c.steps).unwrap_or(0);
                let _shared_db_ref = &db_path;
                rows.push(SessionIndexRow {
                    agent: ctx.agent_name.to_owned(),
                    id: sid_s,
                    role: if is_sub { "subagent" } else { "root" }.to_owned(),
                    parent_id: pid,
                    archived: is_archived,
                    pinned: false,
                    hot: is_hot,
                    age_days: round_n(age_days, 1),
                    last_modified_ts: eff_ts,
                    workspace: if ws_can.is_empty() {
                        "(no-workspace)".to_owned()
                    } else {
                        ws_can
                    },
                    title: redact_secret_text(&title_str, 140, true),
                    steps: steps_val,
                    requests: eff_reqs,
                    logical_mb: mb_f(avg_db_per_sess),
                    physical_mb: mb_f(avg_phy_per_sess),
                    exec_meta_mb: 0.0,
                    in_tokens: eff_in,
                    out_tokens: eff_out,
                    cache_tokens: eff_cache,
                    signal_score: cd_now.map_or(0, |c| c.signal_score),
                    kind_hint: cd_now
                        .filter(|c| !c.kind_hint.is_empty())
                        .map_or_else(|| "note".to_owned(), |c| c.kind_hint.clone()),
                    gateway_cache: has_gob,
                    gateway_distilled: has_mp_dist,
                    distilled_path: if has_dist {
                        distill_gz.display().to_string()
                    } else {
                        String::new()
                    },
                    subagent_meta: None,
                });
            }
        }
    }

    if let Some(rd_dir) = ctx.rollout_dir
        && let Ok(rd) = std::fs::read_dir(rd_dir)
    {
        for ent in rd.flatten() {
            let p = ent.path();
            let nm = ent.file_name().to_string_lossy().into_owned();
            if p.is_file() && nm.starts_with("model-io-") && nm.ends_with(".jsonl") {
                let (rl, rp, rc, rmt) = stat_file_ntfs(&p);
                let age_r = (now_ts - rmt) / 86_400.0;
                if age_r >= 14.0 {
                    cands.zcode_rollout_files.push(p.display().to_string());
                    cands.zcode_rollout_bytes += rp;
                } else if age_r >= ctx.comp_days as f64 && !rc && rl >= 262_144 {
                    cands.compact_paths.push(p.display().to_string());
                    cands.compact_logical += rl;
                }
            }
        }
    }

    let roots = rows.iter().filter(|r| r.role == "root").count();
    let subagents = rows.len() - roots;
    let stats = AgentStats {
        agent: ctx.agent_name.to_owned(),
        logical_bytes: tot_st.logical,
        physical_bytes: tot_st.physical,
        files: tot_st.files,
        compressed_files: tot_st.compressed_files,
        sessions: rows.len(),
        roots,
        subagents,
        distilled: distilled_cnt,
        newly_distilled,
        gateway_cache_matched: gob_matched,
        exec_meta_bytes: 0,
        candidates: cands,
        new_digests,
        source_paths,
    };
    (rows, stats)
}
