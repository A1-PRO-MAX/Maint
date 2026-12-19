use maint_core::FastHashMap;
use maint_core::config::{AgentAdapterSpec, AgentStorageGovCfg};
use maint_observe::discovery::expand_adapter_path;
use maint_sessions::catalog::DbCacheEntry;
use maint_sessions::codex_sessions::{CodexCollectCtx, collect_codex_family};
use maint_sessions::core::WorkspaceNormCfg;
use maint_sessions::desktop_agents::{collect_misc_light_agent, collect_workbuddy_or_dsh};
use maint_sessions::protobuf_sessions::{
    AgentStats, AntigravityCollectCtx, SessionIndexRow, collect_antigravity_family, join_native_rel,
};
use maint_sessions::sqlite_agents::{SqliteAgentCtx, collect_sqlite_opencode_or_zcode};
use maint_sessions::usage_ledger::LedgerSessionTokens;
use std::collections::HashSet;
use std::path::{Path, PathBuf};

#[doc(hidden)]
pub struct AdapterCollectArgs<'a> {
    pub home: &'a Path,
    pub roam_app: &'a Path,
    pub mode: &'a str,
    pub hot_days: i64,
    pub comp_days: i64,
    pub policy_cfg: &'a AgentStorageGovCfg,
    pub noise_keywords: &'a [String],
    pub gob_stems: &'a HashSet<String>,
    pub mp_distill_ids: &'a HashSet<String>,
    pub distilled_root: &'a Path,
    pub db_cache: &'a mut FastHashMap<String, DbCacheEntry>,
    pub active_conv: &'a str,
    pub ledger_sess_map: &'a FastHashMap<String, LedgerSessionTokens>,
    pub workspace_norm: &'a WorkspaceNormCfg,
}

#[doc(hidden)]
pub fn collect_by_adapter_specs(
    adapters: &[AgentAdapterSpec],
    args: &mut AdapterCollectArgs<'_>,
) -> (Vec<SessionIndexRow>, Vec<AgentStats>) {
    let mut all_rows: Vec<SessionIndexRow> = Vec::new();
    let mut agent_stats: Vec<AgentStats> = Vec::new();

    for spec in adapters {
        let store_dir = spec
            .store_paths
            .iter()
            .map(|p| expand_adapter_path(p, args.home, args.roam_app))
            .find(|p| p.exists());
        let Some(base_dir) = store_dir else {
            continue;
        };
        let bin_dir = spec
            .bin_paths
            .iter()
            .map(|p| expand_adapter_path(p, args.home, args.roam_app))
            .find(|p| p.exists());

        let driver = spec
            .parser
            .as_ref()
            .map(|p| p.driver.as_str())
            .filter(|d| !d.trim().is_empty())
            .unwrap_or(spec.kind.as_str())
            .to_ascii_lowercase();

        match driver.as_str() {
            "protobuf_plus_jsonl" => {
                let wire_map = spec.parser.as_ref().and_then(|p| p.pb_spec.as_ref());
                let collect_subtrees = !spec.reclaim_rules.is_empty()
                    || spec.parser.as_ref().is_some_and(|p| p.pb_spec.is_some());
                let mut ctx = AntigravityCollectCtx {
                    agent_name: &spec.id,
                    base_dir: &base_dir,
                    bin_dir: bin_dir.as_deref(),
                    mode: args.mode,
                    hot_days: args.hot_days,
                    policy_cfg: args.policy_cfg,
                    noise_keywords: args.noise_keywords,
                    gob_stems: args.gob_stems,
                    mp_distill_ids: args.mp_distill_ids,
                    distilled_root: args.distilled_root,
                    db_cache: args.db_cache,
                    active_conv: args.active_conv,
                    ledger_sess_map: args.ledger_sess_map,
                    workspace_norm: args.workspace_norm,
                    wire_map,
                    collect_subtrees,
                };
                let (r, s) = collect_antigravity_family(&mut ctx);
                all_rows.extend(r);
                agent_stats.push(s);
            }
            "codex" => {
                let mut ctx = CodexCollectCtx {
                    agent_name: &spec.id,
                    base_dir: &base_dir,
                    mode: args.mode,
                    hot_days: args.hot_days,
                    comp_days: args.comp_days,
                    noise_keywords: args.noise_keywords,
                    gob_stems: args.gob_stems,
                    mp_distill_ids: args.mp_distill_ids,
                    distilled_root: args.distilled_root,
                    db_cache: args.db_cache,
                    ledger_sess_map: args.ledger_sess_map,
                    workspace_norm: args.workspace_norm,
                };
                let (r, s) = collect_codex_family(&mut ctx);
                all_rows.extend(r);
                agent_stats.push(s);
            }
            "workbuddy" | "dsh" | "codex_compact" | "jsonl_turns" | "jsonl_zst" => {
                let mut ctx = CodexCollectCtx {
                    agent_name: &spec.id,
                    base_dir: &base_dir,
                    mode: args.mode,
                    hot_days: args.hot_days,
                    comp_days: args.comp_days,
                    noise_keywords: args.noise_keywords,
                    gob_stems: args.gob_stems,
                    mp_distill_ids: args.mp_distill_ids,
                    distilled_root: args.distilled_root,
                    db_cache: args.db_cache,
                    ledger_sess_map: args.ledger_sess_map,
                    workspace_norm: args.workspace_norm,
                };
                let (r, s) = collect_workbuddy_or_dsh(&mut ctx);
                all_rows.extend(r);
                agent_stats.push(s);
            }
            "sqlite" | "sqlite_query" => {
                let db_cands: Vec<&str> = spec
                    .db_rel
                    .split(['|', ','])
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .collect();
                let picked_db = db_cands
                    .iter()
                    .copied()
                    .find(|rel| join_native_rel(&base_dir, rel).is_file())
                    .or_else(|| db_cands.first().copied())
                    .unwrap_or("db.sqlite");
                let extra: Vec<PathBuf> = spec
                    .extra_cache_dirs
                    .iter()
                    .map(|p| expand_adapter_path(p, args.home, args.roam_app))
                    .collect();
                let rollout = (!spec.rollout_rel.trim().is_empty())
                    .then(|| join_native_rel(&base_dir, &spec.rollout_rel));
                let mut ctx = SqliteAgentCtx {
                    agent_name: &spec.id,
                    base_dir: &base_dir,
                    db_rel: picked_db,
                    extra_cache_dirs: &extra,
                    rollout_dir: rollout.as_deref(),
                    mode: args.mode,
                    hot_days: args.hot_days,
                    comp_days: args.comp_days,
                    noise_keywords: args.noise_keywords,
                    gob_stems: args.gob_stems,
                    mp_distill_ids: args.mp_distill_ids,
                    distilled_root: args.distilled_root,
                    db_cache: args.db_cache,
                    ledger_sess_map: args.ledger_sess_map,
                    workspace_norm: args.workspace_norm,
                };
                let (r, s) = collect_sqlite_opencode_or_zcode(&mut ctx);
                all_rows.extend(r);
                agent_stats.push(s);
            }
            _ => {
                let (r, s) =
                    collect_misc_light_agent(&spec.id, &base_dir, args.comp_days, args.gob_stems);
                all_rows.extend(r);
                agent_stats.push(s);
            }
        }
    }

    (all_rows, agent_stats)
}
