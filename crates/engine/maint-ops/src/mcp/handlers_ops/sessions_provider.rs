use crate::mcp::cached_policy_or_default;
use maint_core::config::OutPaths;
use maint_core::sync::read_json_no_bom;
use maint_observe::session_lifecycle::evaluate_session_lifecycle_due;
use maint_sessions::catalog::{
    list_cold_archives, open_sessions_catalog_readonly, query_recent_subagent_sessions,
    search_sessions_fts,
};
use serde_json::{Value, json};
use std::path::Path;

pub(super) struct SqlSessionLedgerProvider;

fn ensure_ok_true(mut val: Value) -> Value {
    if let Some(obj) = val.as_object_mut() {
        obj.entry("ok".to_owned()).or_insert_with(|| json!(true));
    }
    val
}

impl maint_observe::facade::SessionLedgerProvider for SqlSessionLedgerProvider {
    fn query_sessions(
        &self,
        main_dir: &Path,
        out_dir: &Path,
        q: &maint_observe::facade::SessionSectionQuery<'_>,
    ) -> maint_core::Result<Value> {
        let limit = q.limit.clamp(1, 500);
        let query = q.query.unwrap_or("");
        let agent_filter = q.agent.map(str::trim).filter(|s| !s.is_empty());
        match q.section {
            "search" => {
                let con = open_sessions_catalog_readonly(out_dir)?;
                let hits = search_sessions_fts(&con, query, agent_filter, limit.max(1))?;
                Ok(json!({
                    "ok": true,
                    "query": query,
                    "agent": agent_filter,
                    "count": hits.len(),
                    "hits": hits,
                }))
            }
            "archives" => {
                let con = open_sessions_catalog_readonly(out_dir)?;
                let archives = list_cold_archives(&con, limit.max(1))?;
                Ok(json!({
                    "ok": true,
                    "count": archives.len(),
                    "archives": archives,
                }))
            }
            "gateway" => {
                let pol = cached_policy_or_default(main_dir);
                let paths = OutPaths::new(out_dir);
                let ir_path = paths.sessions_ir_jsonl();
                Ok(json!({
                    "ok": true,
                    "activeGateway": pol.session_governance.active_gateway(),
                    "gateways": pol.session_governance.gateway_interop,
                    "sessionsCatalogPath": paths.sessions_catalog_sqlite().display().to_string(),
                    "sessionsIrPath": ir_path.display().to_string(),
                    "sessionsIrExists": ir_path.is_file(),
                }))
            }
            "tiers" | "reclaim" => {
                let pol = cached_policy_or_default(main_dir);
                let lifecycle_status = evaluate_session_lifecycle_due(out_dir, &pol);
                let p = OutPaths::new(out_dir).sessions_analytics_latest();
                let v: Value = read_json_no_bom(&p)?;
                let cands: Vec<Value> = v
                    .get("reclaimCandidates")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter(|item| {
                                agent_filter.is_none_or(|af| {
                                    item.get("agent")
                                        .and_then(Value::as_str)
                                        .is_some_and(|a| a.eq_ignore_ascii_case(af))
                                })
                            })
                            .take(limit)
                            .cloned()
                            .collect()
                    })
                    .unwrap_or_default();
                Ok(json!({
                    "ok": true,
                    "generatedAt": v.get("generatedAt"),
                    "tiers": v.get("tiers"),
                    "lifecycleStatus": lifecycle_status,
                    "reclaimSummary": v.get("reclaimSummary"),
                    "reclaimCandidates": cands,
                }))
            }
            "subagents" => {
                let pol = cached_policy_or_default(main_dir);
                let p = OutPaths::new(out_dir).sessions_analytics_latest();
                let v: Value = read_json_no_bom(&p)?;
                let cands: Vec<Value> = v
                    .get("reclaimCandidates")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter(|item| {
                                let is_sub = item
                                    .get("isSubagent")
                                    .and_then(Value::as_bool)
                                    .unwrap_or(false)
                                    || item
                                        .get("ruleId")
                                        .and_then(Value::as_str)
                                        .is_some_and(|r| r.contains("subagent"));
                                is_sub
                                    && agent_filter.is_none_or(|af| {
                                        item.get("agent")
                                            .and_then(Value::as_str)
                                            .is_some_and(|a| a.eq_ignore_ascii_case(af))
                                    })
                            })
                            .take(limit)
                            .cloned()
                            .collect()
                    })
                    .unwrap_or_default();
                let recent_sub_rows = open_sessions_catalog_readonly(out_dir)
                    .ok()
                    .and_then(|con| query_recent_subagent_sessions(&con, agent_filter, limit).ok())
                    .unwrap_or_default();
                Ok(json!({
                    "ok": true,
                    "generatedAt": v.get("generatedAt"),
                    "subagentGcConfig": pol.session_governance.subagent_gc,
                    "subagentSummary": v.get("subagentSummary"),
                    "tiers": v.get("tiers"),
                    "subagentCandidates": cands,
                    "recentSubagents": recent_sub_rows,
                }))
            }
            _ => {
                let pol = cached_policy_or_default(main_dir);
                let lifecycle_status = evaluate_session_lifecycle_due(out_dir, &pol);
                let p = OutPaths::new(out_dir).sessions_analytics_latest();
                let v: Value = read_json_no_bom(&p)?;
                if q.section == "all" {
                    let mut doc = ensure_ok_true(v);
                    if let Some(obj) = doc.as_object_mut() {
                        obj.insert(
                            "lifecycleStatus".to_owned(),
                            maint_core::to_json_value(&lifecycle_status).unwrap_or(Value::Null),
                        );
                    }
                    return Ok(doc);
                }
                let agents = v.get("agents").and_then(Value::as_array).map(|arr| {
                    Value::Array(
                        arr.iter()
                            .filter(|item| {
                                agent_filter.is_none_or(|af| {
                                    item.get("agent")
                                        .and_then(Value::as_str)
                                        .is_some_and(|a| a.eq_ignore_ascii_case(af))
                                })
                            })
                            .take(limit)
                            .cloned()
                            .collect(),
                    )
                });
                Ok(json!({
                    "ok": true,
                    "generatedAt": v.get("generatedAt"),
                    "totals": v.get("totals"),
                    "tiers": v.get("tiers"),
                    "lifecycleStatus": lifecycle_status,
                    "reclaimSummary": v.get("reclaimSummary"),
                    "agents": agents.unwrap_or_else(|| v.get("agents").cloned().unwrap_or(Value::Null)),
                }))
            }
        }
    }
}
