mod extract;
mod generic_json;
mod schema;

pub use generic_json::collect_misc_light_agent;

use super::codex_sessions::CodexCollectCtx;
use crate::catalog::DbCacheEntry;
use crate::core::{
    DISTILL_SCHEMA_VERSION, SubagentDescriptorMeta, infer_workspace_from_texts_with,
    redact_secret_text,
};
use crate::line_reader::sql_val_to_f64;
use crate::protobuf_sessions::{
    AgentCandidates, AgentStats, STATIC_ASSET_DIRS, SessionIndexRow, cached_dir_stats,
    gateway_cache_matches_any, mb_f, stat_file_ntfs,
};
use crate::usage_ledger::now_unix_secs;
use extract::{DesktopExtractInput, extract_desktop_session_digest};
use maint_core::UtcTimestamp;
use maint_core::math::round_n;
use maint_core::net_url::sanitize_path_component;
use std::collections::HashMap;
use std::path::PathBuf;

/// Collector for `workbuddy` (~/.workbuddy) and `dsh` (~/.dsh `.jsonl.zstd`).
pub fn collect_workbuddy_or_dsh(
    ctx: &mut CodexCollectCtx<'_>,
) -> (Vec<SessionIndexRow>, AgentStats) {
    let now_ts = now_unix_secs();
    let mut rows = Vec::new();
    let mut compact_paths = Vec::new();
    let mut compact_logical = 0u64;
    let mut sub_arch_paths = Vec::new();
    let mut sub_arch_bytes = 0u64;
    let (mut gob_matched, mut distilled_cnt, mut newly_distilled) = (0usize, 0usize, 0usize);
    let mut new_digests = Vec::new();
    let mut source_paths: HashMap<String, String> = HashMap::new();

    let mut wb_dbs: Vec<PathBuf> = Vec::new();
    let mut file_entries: Vec<(PathBuf, u64, u64, bool, f64)> = Vec::new();
    let (mut tot_l, mut tot_p, mut tot_f, mut tot_c) = (0u64, 0u64, 0u64, 0u64);

    if ctx.base_dir.is_dir() {
        let proj_prefix =
            format!("{}\\", ctx.base_dir.join("projects").display()).to_ascii_lowercase();
        let chats_prefix =
            format!("{}\\", ctx.base_dir.join("chats").display()).to_ascii_lowercase();
        let fh_prefix =
            format!("{}\\", ctx.base_dir.join("file-history").display()).to_ascii_lowercase();
        let dsh_prefix =
            format!("{}\\", ctx.base_dir.join("sessions").display()).to_ascii_lowercase();
        let mut stack = vec![ctx.base_dir.to_path_buf()];
        while let Some(cur) = stack.pop() {
            let at_root = cur == ctx.base_dir;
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
                let nm = ent.file_name().to_string_lossy().into_owned();
                if meta.is_dir() {
                    let nl = nm.to_ascii_lowercase();
                    if at_root && STATIC_ASSET_DIRS.contains(&nl.as_str()) {
                        let cst = cached_dir_stats(
                            &p,
                            ctx.db_cache,
                            &format!("static:{}:{nm}", ctx.agent_name),
                            now_ts,
                            true,
                        );
                        tot_l += cst.logical;
                        tot_p += cst.physical;
                        tot_f += cst.files;
                        tot_c += cst.compressed_files;
                        continue;
                    }
                    stack.push(p);
                } else if meta.is_file() {
                    let (l, p_sz, is_c, mt) = stat_file_ntfs(&p);
                    tot_l += l;
                    tot_p += p_sz;
                    tot_f += 1;
                    tot_c += u64::from(is_c);
                    let ep_low = p.display().to_string().to_ascii_lowercase();
                    let en_low = nm.to_ascii_lowercase();
                    if en_low.ends_with(".db") || en_low.ends_with(".sqlite") {
                        if en_low == "workbuddy.db" {
                            wb_dbs.push(p);
                        } else if l >= 1_048_576
                            && !is_c
                            && ((now_ts - mt) / 86_400.0) >= ctx.comp_days as f64
                            && !maint_core::kernel_probe_port().sqlite_has_active_sidecar(&p)
                        {
                            compact_paths.push(p.display().to_string());
                            compact_logical += l;
                        }
                    } else if ep_low.starts_with(&fh_prefix)
                        && l >= 262_144
                        && !is_c
                        && ((now_ts - mt) / 86_400.0) >= ctx.comp_days as f64
                    {
                        compact_paths.push(p.display().to_string());
                        compact_logical += l;
                    } else if (ep_low.starts_with(&proj_prefix) && en_low.ends_with(".jsonl"))
                        || (ep_low.starts_with(&dsh_prefix)
                            && (en_low.ends_with(".jsonl.zstd")
                                || en_low.ends_with(".jsonl.zst")
                                || en_low.ends_with(".jsonl")))
                        || (ep_low.starts_with(&chats_prefix)
                            && (en_low.ends_with(".jsonl") || en_low.ends_with(".json")))
                        || (ep_low.contains("\\chats\\") && en_low.ends_with(".json"))
                        || (ep_low.contains("\\chatsessions\\")
                            && (en_low.ends_with(".jsonl") || en_low.ends_with(".json")))
                    {
                        file_entries.push((p, l, p_sz, is_c, mt));
                    }
                }
            }
        }
    }

    let mut wb_meta: HashMap<String, (String, String, f64)> = HashMap::new();
    if ctx.agent_name == "workbuddy" {
        for wdb in wb_dbs {
            if let Ok(con) = crate::core::open_readonly_sqlite(
                &wdb,
                maint_core::config::catalog::DEFAULT_SQLITE_READONLY_TIMEOUT_MS,
            ) && let Ok(mut st) = con.prepare(
                "SELECT id, cwd, COALESCE(custom_title, title, ''), updated_at FROM sessions",
            ) && let Ok(iter) = st.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, Option<String>>(1)?,
                    r.get::<_, Option<String>>(2)?,
                    r.get::<_, rusqlite::types::Value>(3)?,
                ))
            }) {
                for (sid, cwd, title, upd) in iter.flatten() {
                    wb_meta.insert(
                        sid.to_ascii_lowercase(),
                        (
                            cwd.unwrap_or_default(),
                            title.unwrap_or_default(),
                            sql_val_to_f64(&upd),
                        ),
                    );
                }
            }
        }
    }

    for (sf, l, p_sz, is_c, mt) in file_entries {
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

        let sid = sf
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .replace(".jsonl", "")
            .to_ascii_lowercase();
        let mut is_sub = sf
            .display()
            .to_string()
            .to_ascii_lowercase()
            .contains("subagent")
            || sid.starts_with("agent-");
        let (sm_cwd, sm_title, sm_ts) = wb_meta.get(&sid).cloned().unwrap_or_default();
        let path_parent_hint = sf
            .parent()
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.eq_ignore_ascii_case("subagents"))
            })
            .and_then(|p| p.parent())
            .and_then(|p| p.file_name())
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        let sub_meta_opt = is_sub.then(|| SubagentDescriptorMeta {
            type_name: "subagent".to_owned(),
            role_label: if sid.starts_with("agent-") {
                "agent".to_owned()
            } else {
                "subagent".to_owned()
            },
            state: String::new(),
            spawn_step_index: 0,
        });
        let eff_ts = if sm_ts > 0.0 { sm_ts } else { mt };
        let month_tag = UtcTimestamp::from_timestamp(eff_ts as i64, 0)
            .unwrap_or_else(UtcTimestamp::now)
            .to_ym();
        let distill_gz = ctx
            .distilled_root
            .join(ctx.agent_name)
            .join(&month_tag)
            .join(format!("{}.json.gz", sanitize_path_component(&sid)));
        let ck = format!("dist2:{}:{sid}", ctx.agent_name);
        let cd = ctx
            .db_cache
            .get(&ck)
            .and_then(DbCacheEntry::as_distill)
            .cloned();

        let led_tok = ctx.ledger_sess_map.get(&sid);
        let eff_in = led_tok.map_or(0, |t| t.in_tokens);
        let eff_out = led_tok.map_or(0, |t| t.out_tokens);
        let eff_cache = led_tok.map_or(0, |t| t.cache_read_tokens);
        let eff_reqs = led_tok.map_or(0, |t| t.requests);

        let eff_r = round_n(eff_ts, 1);
        let need_extract = ctx.mode == "distill"
            && !is_hot
            && (!distill_gz.is_file()
                || cd
                    .as_ref()
                    .is_none_or(|c| c.ver != DISTILL_SCHEMA_VERSION || c.eff_ts != eff_r));

        let mut extracted_meta: Option<(usize, String, String)> = None;
        let ws_can = if need_extract {
            let ex = extract_desktop_session_digest(
                ctx,
                &DesktopExtractInput {
                    sf: &sf,
                    fname,
                    logical_len: l,
                    sid: &sid,
                    sm_cwd: &sm_cwd,
                    sm_title: &sm_title,
                    path_parent_hint: &path_parent_hint,
                    eff_ts,
                    eff_r,
                    eff_in,
                    eff_out,
                    eff_cache,
                    eff_reqs,
                    ck: &ck,
                    distill_gz: &distill_gz,
                    sub_meta_opt: sub_meta_opt.as_ref(),
                },
                is_sub,
            );
            is_sub = ex.is_sub;
            extracted_meta = Some(ex.extracted_meta);
            if let Some(d) = ex.new_digest {
                new_digests.push(d);
            }
            if ex.newly_distilled {
                newly_distilled += 1;
            }
            ex.ws_inf
        } else if let Some(ref c) = cd {
            if c.workspace.is_empty() {
                "(no-workspace)".to_owned()
            } else {
                c.workspace.clone()
            }
        } else {
            let exp = if sm_cwd.is_empty() {
                Vec::new()
            } else {
                vec![sm_cwd]
            };
            infer_workspace_from_texts_with(&[], &exp, ctx.workspace_norm).0
        };

        let has_dist = distill_gz.is_file();
        if has_dist {
            distilled_cnt += 1;
        }
        let cd_now = ctx.db_cache.get(&ck).and_then(DbCacheEntry::as_distill);
        let has_mp_dist = ctx.mp_distill_ids.contains(&sid);
        let (steps_out, parent_out_raw, title_out) = extracted_meta.unwrap_or_else(|| {
            (
                cd_now.and_then(|c| c.steps).unwrap_or(0),
                path_parent_hint.clone(),
                cd_now
                    .and_then(|c| c.title.clone())
                    .unwrap_or_else(|| sm_title.clone()),
            )
        });
        let parent_out = if !parent_out_raw.is_empty() {
            parent_out_raw
        } else {
            path_parent_hint
        };
        if is_sub && !is_hot && age_days >= 7.0 {
            sub_arch_paths.push(sf.display().to_string());
            sub_arch_bytes += p_sz;
        }
        source_paths.insert(sid.clone(), sf.display().to_string());
        rows.push(SessionIndexRow {
            agent: ctx.agent_name.to_owned(),
            id: sid,
            role: if is_sub { "subagent" } else { "root" }.to_owned(),
            parent_id: parent_out,
            archived: false,
            pinned: false,
            hot: is_hot,
            age_days: round_n(age_days, 1),
            last_modified_ts: eff_ts,
            workspace: if ws_can.is_empty() {
                "(no-workspace)".to_owned()
            } else {
                ws_can
            },
            title: redact_secret_text(&title_out, 140, true),
            steps: steps_out,
            requests: eff_reqs,
            logical_mb: mb_f(l),
            physical_mb: mb_f(p_sz),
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
            subagent_meta: sub_meta_opt.map(Box::new),
        });
    }

    let sessions_cnt = rows.len();
    let roots = rows.iter().filter(|r| r.role == "root").count();
    let subagents = sessions_cnt - roots;
    (
        rows,
        AgentStats {
            agent: ctx.agent_name.to_owned(),
            logical_bytes: tot_l,
            physical_bytes: tot_p,
            files: tot_f,
            compressed_files: tot_c,
            sessions: sessions_cnt,
            roots,
            subagents,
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
        },
    )
}
