//! Session catalog row upserts, subagent queries, cold-archive candidate listing, and source resolution.

use crate::protobuf_sessions::protobuf_db::SessionIndexRow;
use crate::usage_ledger::now_unix_secs;
use maint_core::error::Result;
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ColdArchiveRecord {
    pub archive_id: String,
    pub agent: String,
    pub session_id: String,
    pub pack_path: String,
    pub file_count: usize,
    pub raw_bytes: u64,
    pub packed_bytes: u64,
    pub dedup_saved_bytes: u64,
    pub created_utc: String,
    pub restored_utc: Option<String>,
    pub state: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SubagentCatalogSummaryRow {
    pub agent: String,
    pub session_id: String,
    pub title: String,
    pub parent_id: String,
    pub pinned: bool,
    pub hot: bool,
    pub signal_score: i64,
    pub age_days: f64,
    pub physical_mb: f64,
    pub distilled: bool,
    pub archive_state: String,
}

#[derive(Debug, Clone)]
pub struct ColdSessionCandidateRow {
    pub agent: String,
    pub session_id: String,
    pub source_path: String,
    pub logical_mb: f64,
    pub last_modified_ts: String,
}

/// Upsert collected `SessionIndexRow` items into `agent_sessions` cleanly while preserving existing `sealed` archive links.
pub fn upsert_session_catalog_rows(
    con: &mut Connection,
    rows: &[SessionIndexRow],
    extra_meta: &BTreeMap<(String, String), (String, String)>,
) -> Result<usize> {
    let now = now_unix_secs();
    let tx = con.transaction()?;
    let mut written = 0usize;
    {
        let mut stmt = tx.prepare_cached(
            "INSERT INTO agent_sessions(
                agent, session_id, role, parent_id, archived, pinned, hot,
                age_days, last_modified_ts, workspace, title, steps, requests,
                logical_mb, physical_mb, exec_meta_mb, in_tokens, out_tokens, cache_tokens,
                signal_score, kind_hint, gateway_matched, gateway_distilled,
                source_path, wof_algo, distilled_path, updated_epoch
            ) VALUES (
                ?1, ?2, ?3, ?4, ?5, ?6, ?7,
                ?8, ?9, ?10, ?11, ?12, ?13,
                ?14, ?15, ?16, ?17, ?18, ?19,
                ?20, ?21, ?22, ?23,
                ?24, ?25, ?26, ?27
            )
            ON CONFLICT(agent, session_id) DO UPDATE SET
                role=excluded.role,
                parent_id=excluded.parent_id,
                archived=excluded.archived,
                pinned=excluded.pinned,
                hot=excluded.hot,
                age_days=excluded.age_days,
                last_modified_ts=excluded.last_modified_ts,
                workspace=CASE WHEN excluded.workspace != '' THEN excluded.workspace ELSE agent_sessions.workspace END,
                title=CASE WHEN excluded.title != '' THEN excluded.title ELSE agent_sessions.title END,
                steps=MAX(agent_sessions.steps, excluded.steps),
                requests=MAX(agent_sessions.requests, excluded.requests),
                logical_mb=excluded.logical_mb,
                physical_mb=excluded.physical_mb,
                exec_meta_mb=excluded.exec_meta_mb,
                in_tokens=MAX(agent_sessions.in_tokens, excluded.in_tokens),
                out_tokens=MAX(agent_sessions.out_tokens, excluded.out_tokens),
                cache_tokens=MAX(agent_sessions.cache_tokens, excluded.cache_tokens),
                signal_score=MAX(agent_sessions.signal_score, excluded.signal_score),
                kind_hint=CASE WHEN excluded.kind_hint != '' THEN excluded.kind_hint ELSE agent_sessions.kind_hint END,
                gateway_matched=MAX(agent_sessions.gateway_matched, excluded.gateway_matched),
                gateway_distilled=MAX(agent_sessions.gateway_distilled, excluded.gateway_distilled),
                source_path=CASE WHEN excluded.source_path != '' THEN excluded.source_path ELSE agent_sessions.source_path END,
                wof_algo=CASE WHEN excluded.wof_algo != '' THEN excluded.wof_algo ELSE agent_sessions.wof_algo END,
                distilled_path=CASE WHEN excluded.distilled_path != '' THEN excluded.distilled_path ELSE agent_sessions.distilled_path END,
                updated_epoch=excluded.updated_epoch",
        )?;
        for r in rows {
            let (src_path, wof_algo) = extra_meta
                .get(&(r.agent.clone(), r.id.clone()))
                .cloned()
                .unwrap_or_default();
            let _ = stmt.execute(params![
                r.agent,
                r.id,
                r.role,
                r.parent_id,
                i32::from(r.archived),
                i32::from(r.pinned),
                i32::from(r.hot),
                r.age_days,
                r.last_modified_ts,
                r.workspace,
                r.title,
                r.steps as i64,
                r.requests,
                r.logical_mb,
                r.physical_mb,
                r.exec_meta_mb,
                r.in_tokens,
                r.out_tokens,
                r.cache_tokens,
                i64::from(r.signal_score),
                r.kind_hint,
                i32::from(r.gateway_cache),
                i32::from(r.gateway_distilled),
                src_path,
                wof_algo,
                r.distilled_path,
                now,
            ]);
            written += 1;
        }
    }
    tx.commit()?;
    Ok(written)
}

/// Mark a batch of reclaimed sessions cleanly in `agent_sessions.archive_state`.
pub fn mark_sessions_reclaimed(
    con: &mut Connection,
    entries: &[(String, String)],
    archive_state: &str,
) -> Result<usize> {
    if entries.is_empty() {
        return Ok(0);
    }
    let now = now_unix_secs();
    let tx = con.transaction()?;
    let mut updated = 0usize;
    {
        let mut stmt = tx.prepare_cached(
            "UPDATE agent_sessions
             SET archive_state = ?1, updated_epoch = ?2
             WHERE LOWER(agent) = LOWER(?3) AND LOWER(session_id) = LOWER(?4)",
        )?;
        for (ag, sid) in entries {
            if let Ok(n) = stmt.execute(params![archive_state, now, ag, sid]) {
                updated += n;
            }
        }
    }
    tx.commit()?;
    Ok(updated)
}

/// Query recent child SubAgent sessions from `agent_sessions` safely.
pub fn query_recent_subagent_sessions(
    con: &Connection,
    agent_filter: Option<&str>,
    limit: usize,
) -> Result<Vec<SubagentCatalogSummaryRow>> {
    let cap = limit.clamp(1, 200) as i64;
    let sql = "SELECT agent, session_id, title, parent_id, pinned, hot, signal_score, age_days, physical_mb, distilled_path, archive_state
         FROM agent_sessions
         WHERE role = 'subagent'
           AND (?1 IS NULL OR LOWER(agent) = LOWER(?1))
         ORDER BY last_modified_ts DESC
         LIMIT ?2";
    let mut stmt = con.prepare(sql)?;
    let ag = agent_filter.map(str::trim).filter(|s| !s.is_empty());
    let rows = stmt.query_map(params![ag, cap], |r| {
        Ok(SubagentCatalogSummaryRow {
            agent: r.get(0)?,
            session_id: r.get(1)?,
            title: r.get(2)?,
            parent_id: r.get(3)?,
            pinned: r.get::<_, i64>(4)? != 0,
            hot: r.get::<_, i64>(5)? != 0,
            signal_score: r.get(6)?,
            age_days: r.get(7)?,
            physical_mb: r.get(8)?,
            distilled: !r.get::<_, String>(9)?.is_empty(),
            archive_state: r.get(10)?,
        })
    })?;
    Ok(rows.flatten().collect())
}

/// List cold archives recorded in `sessions-catalog.sqlite`.
pub fn list_cold_archives(con: &Connection, limit: usize) -> Result<Vec<ColdArchiveRecord>> {
    let lim = limit.clamp(1, 500) as i64;
    let mut stmt = con.prepare(
        "SELECT archive_id, agent, session_id, pack_path, file_count,
                raw_bytes, packed_bytes, dedup_saved_bytes, created_utc, restored_utc, state
         FROM cold_archives
         ORDER BY created_utc DESC
         LIMIT ?1",
    )?;
    let rows = stmt.query_map([lim], |r| {
        Ok(ColdArchiveRecord {
            archive_id: r.get(0)?,
            agent: r.get(1)?,
            session_id: r.get(2)?,
            pack_path: r.get(3)?,
            file_count: r.get::<_, i64>(4)?.max(0) as usize,
            raw_bytes: r.get::<_, i64>(5)?.max(0) as u64,
            packed_bytes: r.get::<_, i64>(6)?.max(0) as u64,
            dedup_saved_bytes: r.get::<_, i64>(7)?.max(0) as u64,
            created_utc: r.get(8)?,
            restored_utc: r.get(9)?,
            state: r.get(10)?,
        })
    })?;
    Ok(rows.flatten().collect())
}

/// Query top active session files from `agent_sessions` for cold-seal planning.
pub fn list_active_cold_candidates(
    con: &Connection,
    limit: usize,
) -> Result<Vec<ColdSessionCandidateRow>> {
    let lim = limit.clamp(1, 200) as i64;
    let mut stmt = con.prepare(
        "SELECT agent, session_id, source_path, logical_mb, last_modified_ts
         FROM agent_sessions
         WHERE archive_state = 'active' AND source_path != ''
         ORDER BY logical_mb DESC
         LIMIT ?1",
    )?;
    let rows = stmt.query_map([lim], |r| {
        let last_modified_ts = match r.get_ref(4)? {
            rusqlite::types::ValueRef::Real(v) => format!("{v:.0}"),
            rusqlite::types::ValueRef::Integer(v) => v.to_string(),
            rusqlite::types::ValueRef::Text(bytes) => String::from_utf8_lossy(bytes).into_owned(),
            rusqlite::types::ValueRef::Null | rusqlite::types::ValueRef::Blob(_) => "0".to_owned(),
        };
        Ok(ColdSessionCandidateRow {
            agent: r.get(0)?,
            session_id: r.get(1)?,
            source_path: r.get(2)?,
            logical_mb: r.get(3)?,
            last_modified_ts,
        })
    })?;
    Ok(rows.flatten().collect())
}

/// Resolve existing on-disk source paths for a session recorded in `agent_sessions`.
pub fn resolve_session_source_paths(
    con: &Connection,
    session_id: &str,
    agent_filter: Option<&str>,
) -> Result<(String, Vec<std::path::PathBuf>)> {
    let mut stmt = con.prepare(
        "SELECT agent, source_path FROM agent_sessions
         WHERE LOWER(session_id) = LOWER(?1)
           AND (?2 = '' OR LOWER(agent) = LOWER(?2))
           AND source_path != ''
         LIMIT 8",
    )?;
    let ag_param = agent_filter.unwrap_or("");
    let mut resolved_agent = agent_filter.unwrap_or("unknown").to_owned();
    let mut paths = Vec::new();
    let rows = stmt.query_map(params![session_id, ag_param], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
    })?;
    for (ag, sp) in rows.flatten() {
        if !ag.is_empty() {
            resolved_agent = ag;
        }
        let p = std::path::PathBuf::from(sp);
        if p.exists() {
            paths.push(p);
        }
    }
    Ok((resolved_agent, paths))
}
