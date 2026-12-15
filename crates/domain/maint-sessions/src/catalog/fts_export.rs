//! FTS5 full-text capsule indexing/search and normalized Session IR (`sessions-ir.jsonl`) exporter.

use crate::core::{DistilledDigest, read_distilled_gz};
use maint_core::error::{MaintError, Result};
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use std::io::{BufWriter, Write as _};
use std::path::Path;

use super::schema::SESSIONS_CATALOG_SCHEMA_VERSION;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct SessionSearchHit {
    pub agent: String,
    pub session_id: String,
    pub workspace: String,
    pub title: String,
    pub archive_state: String,
    pub archive_id: String,
    pub signal_score: u32,
    pub logical_mb: f64,
    pub physical_mb: f64,
    pub snippet: String,
    pub distilled_path: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NormalizedSessionIrRow {
    pub schema_version: u32,
    pub signal_score: u32,
    pub last_modified_ts: f64,
    pub steps: usize,
    pub requests: i64,
    pub logical_mb: f64,
    pub physical_mb: f64,
    pub in_tokens: i64,
    pub out_tokens: i64,
    pub cache_tokens: i64,
    pub agent: Box<str>,
    pub session_id: Box<str>,
    pub role: Box<str>,
    pub parent_id: Box<str>,
    pub workspace: Box<str>,
    pub title: Box<str>,
    pub kind_hint: Box<str>,
    pub archive_state: Box<str>,
    pub archive_id: Box<str>,
    pub wof_algo: Box<str>,
    pub source_path: Box<str>,
    pub distilled_path: Box<str>,
    pub gateway_matched: bool,
    pub gateway_distilled: bool,
}

/// Upsert a single distilled `DistilledDigest` into `session_capsules_fts`.
pub fn upsert_digest_fts(con: &Connection, digest: &DistilledDigest) -> Result<()> {
    upsert_digest_fts_stmt(con, digest)
}

fn upsert_digest_fts_stmt(con: &Connection, digest: &DistilledDigest) -> Result<()> {
    let mut headings_parts = digest.headings.clone();
    if let Some(ref sm) = digest.subagent_meta {
        if !sm.role_label.is_empty() {
            headings_parts.push(sm.role_label.clone());
        }
        if !sm.type_name.is_empty() {
            headings_parts.push(sm.type_name.clone());
        }
    }
    let headings = headings_parts.join(" | ");
    let mut fp_parts = digest.file_paths.clone();
    let mut conc_parts = digest.conclusions.clone();
    for ch in &digest.subagent_rollups {
        fp_parts.extend(ch.file_paths.iter().take(8).cloned());
        if !ch.role_label.is_empty() || !ch.conclusions.is_empty() {
            conc_parts.push(format!(
                "[subagent {} ({})] {}",
                ch.session_id,
                ch.role_label,
                ch.conclusions.join(" | ")
            ));
        }
    }
    let file_paths = fp_parts.join(" ");
    let symbols = digest.symbols.join(" ");
    let commands = digest.commands.join(" | ");
    let conclusions = conc_parts.join("\n");
    let user_head = digest.user_head.join("\n");
    let body_compact: String = digest
        .dialogue
        .iter()
        .filter_map(|t| t.text.as_deref())
        .collect::<Vec<_>>()
        .join("\n");

    let mut del_stmt = con
        .prepare_cached("DELETE FROM session_capsules_fts WHERE agent = ?1 AND session_id = ?2")?;
    del_stmt.execute(params![digest.agent, digest.id])?;
    let mut ins_stmt = con.prepare_cached(
        "INSERT INTO session_capsules_fts(
            agent, session_id, workspace, title, headings,
            file_paths, symbols, commands, conclusions, user_head, body_compact
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
    )?;
    ins_stmt.execute(params![
        digest.agent,
        digest.id,
        digest.workspace,
        digest.title,
        headings,
        file_paths,
        symbols,
        commands,
        conclusions,
        user_head,
        body_compact,
    ])?;
    Ok(())
}

/// Batch upsert multiple distilled digests into `session_capsules_fts` in one WAL transaction.
pub fn upsert_digests_fts_batch(
    con: &mut Connection,
    digests: &[DistilledDigest],
) -> Result<usize> {
    if digests.is_empty() {
        return Ok(0);
    }
    let tx = con.transaction()?;
    let mut indexed = 0usize;
    for dig in digests {
        if upsert_digest_fts_stmt(&tx, dig).is_ok() {
            indexed += 1;
        }
    }
    tx.commit()?;
    Ok(indexed)
}

/// Incrementally backfill existing distilled `.json.gz` capsules missing from `session_capsules_fts`.
pub fn backfill_missing_fts_from_distilled(
    con: &mut Connection,
    max_per_run: usize,
) -> Result<usize> {
    let cap = max_per_run.clamp(1, 2048) as i64;
    let mut candidates: Vec<(String, String, String)> = Vec::new();
    {
        let mut stmt = con.prepare(
            "SELECT s.agent, s.session_id, s.distilled_path
             FROM agent_sessions s
             WHERE s.distilled_path != ''
               AND NOT EXISTS (
                   SELECT 1 FROM session_capsules_fts f
                   WHERE f.agent = s.agent AND f.session_id = s.session_id
               )
             ORDER BY s.last_modified_ts DESC
             LIMIT ?1",
        )?;
        let rows = stmt.query_map([cap], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
            ))
        })?;
        for r in rows.flatten() {
            candidates.push(r);
        }
    }
    if candidates.is_empty() {
        return Ok(0);
    }
    let mut digests = Vec::with_capacity(candidates.len());
    for (agent, sid, dpath) in candidates {
        let p = Path::new(&dpath);
        if !p.is_file() {
            continue;
        }
        if let Ok(mut dig) = read_distilled_gz(p) {
            if dig.agent.is_empty() {
                dig.agent = agent;
            }
            if dig.id.is_empty() {
                dig.id = sid;
            }
            digests.push(dig);
        }
    }
    upsert_digests_fts_batch(con, &digests)
}

/// Return `(distilled_sessions, fts_indexed_sessions)` coverage counts from `sessions-catalog.sqlite`.
pub fn fts_coverage_stats(con: &Connection) -> Result<(usize, usize)> {
    let distilled_cnt: i64 = con
        .query_row(
            "SELECT COUNT(*) FROM agent_sessions WHERE distilled_path != ''",
            [],
            |r| r.get(0),
        )
        .unwrap_or(0);
    let fts_cnt: i64 = con
        .query_row("SELECT COUNT(*) FROM session_capsules_fts", [], |r| {
            r.get(0)
        })
        .unwrap_or(0);
    Ok((distilled_cnt.max(0) as usize, fts_cnt.max(0) as usize))
}

/// Build an FTS5 MATCH string safely from freeform user query words (quotes tokens to prevent syntax injection).
#[must_use]
pub fn sanitize_fts5_query(raw: &str) -> String {
    let tokens: Vec<String> = raw
        .split_whitespace()
        .map(|w| w.trim_matches('"').trim())
        .filter(|w| !w.is_empty())
        .take(12)
        .map(|w| format!("\"{}\"", w.replace('"', "")))
        .collect();
    tokens.join(" AND ")
}

/// Full-text search across distilled sessions (active, WOF-compressed, quarantined, or Level 4 sealed).
pub fn search_sessions_fts(
    con: &Connection,
    query: &str,
    agent_filter: Option<&str>,
    limit: usize,
) -> Result<Vec<SessionSearchHit>> {
    let safe_q = sanitize_fts5_query(query);
    if safe_q.is_empty() {
        return Ok(Vec::new());
    }
    let lim = limit.clamp(1, 200) as i64;
    let mut hits = Vec::new();
    let sql = "SELECT
            f.agent,
            f.session_id,
            COALESCE(NULLIF(s.workspace, ''), f.workspace),
            COALESCE(NULLIF(s.title, ''), f.title),
            COALESCE(s.archive_state, 'active'),
            COALESCE(s.archive_id, ''),
            COALESCE(s.signal_score, 0),
            COALESCE(s.logical_mb, 0.0),
            COALESCE(s.physical_mb, 0.0),
            snippet(session_capsules_fts, -1, '[', ']', ' ... ', 24),
            COALESCE(s.distilled_path, '')
        FROM session_capsules_fts f
        LEFT JOIN agent_sessions s
          ON s.agent = f.agent AND s.session_id = f.session_id
        WHERE session_capsules_fts MATCH ?1
          AND (?2 = '' OR LOWER(f.agent) = LOWER(?2))
        ORDER BY bm25(session_capsules_fts)
        LIMIT ?3";
    let mut stmt = con.prepare(sql)?;
    let ag = agent_filter.unwrap_or("");
    let rows = stmt.query_map(params![safe_q, ag, lim], |r| {
        Ok(SessionSearchHit {
            agent: r.get(0)?,
            session_id: r.get(1)?,
            workspace: r.get(2)?,
            title: r.get(3)?,
            archive_state: r.get(4)?,
            archive_id: r.get(5)?,
            signal_score: r.get::<_, i64>(6)?.max(0) as u32,
            logical_mb: r.get(7)?,
            physical_mb: r.get(8)?,
            snippet: r.get::<_, Option<String>>(9)?.unwrap_or_default(),
            distilled_path: r.get(10)?,
        })
    })?;
    for row in rows.flatten() {
        hits.push(row);
    }
    Ok(hits)
}

/// Export open normalized Session IR (`sessions-ir.jsonl`) for Magpie / DuckDB / downstream gateways.
pub fn export_normalized_ir_jsonl(con: &Connection, dest: &Path) -> Result<usize> {
    let mut stmt = con.prepare(
        "SELECT agent, session_id, role, parent_id, workspace, title, last_modified_ts,
                steps, requests, logical_mb, physical_mb, in_tokens, out_tokens, cache_tokens,
                signal_score, kind_hint, gateway_matched, gateway_distilled, archive_state,
                archive_id, wof_algo, source_path, distilled_path
         FROM v_normalized_sessions
         ORDER BY last_modified_ts DESC",
    )?;
    if let Some(parent) = dest.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent).map_err(|source| MaintError::IoPath {
            path: parent.to_path_buf(),
            source,
        })?;
    }
    let tmp = dest.with_extension("jsonl.tmp");
    let file = std::fs::File::create(&tmp).map_err(|source| MaintError::IoPath {
        path: tmp.clone(),
        source,
    })?;
    let mut writer =
        BufWriter::with_capacity(maint_core::config::catalog::DEFAULT_IO_BUF_BYTES, file);
    let mut count = 0usize;
    let rows = stmt.query_map([], |r| {
        Ok(NormalizedSessionIrRow {
            schema_version: SESSIONS_CATALOG_SCHEMA_VERSION,
            agent: r.get::<_, String>(0)?.into_boxed_str(),
            session_id: r.get::<_, String>(1)?.into_boxed_str(),
            role: r.get::<_, String>(2)?.into_boxed_str(),
            parent_id: r.get::<_, String>(3)?.into_boxed_str(),
            workspace: r.get::<_, String>(4)?.into_boxed_str(),
            title: r.get::<_, String>(5)?.into_boxed_str(),
            last_modified_ts: r.get(6)?,
            steps: r.get::<_, i64>(7)?.max(0) as usize,
            requests: r.get(8)?,
            logical_mb: r.get(9)?,
            physical_mb: r.get(10)?,
            in_tokens: r.get(11)?,
            out_tokens: r.get(12)?,
            cache_tokens: r.get(13)?,
            signal_score: r.get::<_, i64>(14)?.max(0) as u32,
            kind_hint: r.get::<_, String>(15)?.into_boxed_str(),
            gateway_matched: r.get::<_, i64>(16)? != 0,
            gateway_distilled: r.get::<_, i64>(17)? != 0,
            archive_state: r.get::<_, String>(18)?.into_boxed_str(),
            archive_id: r.get::<_, String>(19)?.into_boxed_str(),
            wof_algo: r.get::<_, String>(20)?.into_boxed_str(),
            source_path: r.get::<_, String>(21)?.into_boxed_str(),
            distilled_path: r.get::<_, String>(22)?.into_boxed_str(),
        })
    })?;
    let mut line_buf = Vec::with_capacity(512);
    for row in rows.flatten() {
        line_buf.clear();
        if serde_json::to_writer(&mut line_buf, &row).is_ok() {
            line_buf.push(b'\n');
            if writer.write_all(&line_buf).is_ok() {
                count += 1;
            }
        }
    }
    writer.flush().map_err(|source| MaintError::IoPath {
        path: tmp.clone(),
        source,
    })?;
    drop(writer);
    std::fs::rename(&tmp, dest).map_err(|source| MaintError::IoPath {
        path: dest.to_path_buf(),
        source,
    })?;
    Ok(count)
}
