use crate::core::open_wal_sqlite;
use maint_core::config::catalog::DEFAULT_SQLITE_BUSY_TIMEOUT_MS;
use maint_core::error::Result;
use rusqlite::{Connection, OpenFlags, params};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[doc(hidden)]
pub const DDL_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS api_calls (
    call_key TEXT PRIMARY KEY,
    ts TEXT NOT NULL,
    epoch REAL NOT NULL,
    day TEXT NOT NULL,
    month TEXT NOT NULL,
    source TEXT NOT NULL,
    agent TEXT NOT NULL,
    model TEXT NOT NULL,
    provider TEXT NOT NULL,
    session TEXT NOT NULL,
    input_tokens INTEGER NOT NULL DEFAULT 0,
    output_tokens INTEGER NOT NULL DEFAULT 0,
    cache_write_tokens INTEGER NOT NULL DEFAULT 0,
    cache_read_tokens INTEGER NOT NULL DEFAULT 0,
    reasoning_tokens INTEGER NOT NULL DEFAULT 0,
    cost_usd REAL NOT NULL DEFAULT 0.0,
    credits REAL NOT NULL DEFAULT 0.0,
    duration_ms INTEGER NOT NULL DEFAULT 0,
    ttft_ms INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT '',
    is_error INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_calls_epoch ON api_calls(epoch);
CREATE INDEX IF NOT EXISTS idx_calls_day ON api_calls(day);
CREATE INDEX IF NOT EXISTS idx_calls_month ON api_calls(month);
CREATE INDEX IF NOT EXISTS idx_calls_agent ON api_calls(agent);
CREATE INDEX IF NOT EXISTS idx_calls_model ON api_calls(model);
CREATE INDEX IF NOT EXISTS idx_calls_session ON api_calls(session);

CREATE TABLE IF NOT EXISTS session_rollups (
    agent TEXT NOT NULL,
    session TEXT NOT NULL,
    workspace TEXT NOT NULL DEFAULT '(no-workspace)',
    title TEXT NOT NULL DEFAULT '',
    role TEXT NOT NULL DEFAULT 'root',
    last_ts REAL NOT NULL DEFAULT 0.0,
    in_tokens INTEGER NOT NULL DEFAULT 0,
    out_tokens INTEGER NOT NULL DEFAULT 0,
    cache_tokens INTEGER NOT NULL DEFAULT 0,
    requests INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (agent, session)
);
CREATE INDEX IF NOT EXISTS idx_rollups_sess_ws ON session_rollups(session, workspace);
CREATE TABLE IF NOT EXISTS api_calls_rollups (
    day TEXT NOT NULL,
    month TEXT NOT NULL,
    agent TEXT NOT NULL,
    model TEXT NOT NULL,
    max_epoch REAL NOT NULL DEFAULT 0.0,
    requests INTEGER NOT NULL DEFAULT 0,
    error_requests INTEGER NOT NULL DEFAULT 0,
    input_tokens INTEGER NOT NULL DEFAULT 0,
    output_tokens INTEGER NOT NULL DEFAULT 0,
    cache_write_tokens INTEGER NOT NULL DEFAULT 0,
    cache_read_tokens INTEGER NOT NULL DEFAULT 0,
    reasoning_tokens INTEGER NOT NULL DEFAULT 0,
    cost_usd REAL NOT NULL DEFAULT 0.0,
    credits REAL NOT NULL DEFAULT 0.0,
    PRIMARY KEY (day, agent, model)
);
CREATE INDEX IF NOT EXISTS idx_rollups_epoch ON api_calls_rollups(max_epoch);
CREATE TABLE IF NOT EXISTS ledger_meta (
    k TEXT PRIMARY KEY,
    v TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS ledger_daily_strict_rollups (
    day TEXT NOT NULL,
    agent TEXT NOT NULL,
    requests INTEGER NOT NULL DEFAULT 0,
    error_requests INTEGER NOT NULL DEFAULT 0,
    total_tokens INTEGER NOT NULL DEFAULT 0,
    cost_usd REAL NOT NULL DEFAULT 0.0,
    PRIMARY KEY (day, agent)
) STRICT, WITHOUT ROWID;
"#;

/// Canonical persistent WAL SQLite path (`out_dir/analytics/sessions/usage-ledger.sqlite`).
#[must_use]
pub fn usage_ledger_db_path(out_dir: &Path) -> PathBuf {
    maint_core::OutPaths::new(out_dir).usage_ledger_sqlite()
}

/// Flush pending WAL frames safely back into the main SQLite database file (`PRAGMA wal_checkpoint(TRUNCATE)`).
pub fn checkpoint_sqlite_wal_file(db_path: &Path) -> Result<()> {
    if !db_path.is_file() || db_path.metadata().map(|m| m.len()).unwrap_or(0) < 100 {
        return Ok(());
    }
    let con = Connection::open_with_flags(
        db_path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    con.busy_timeout(Duration::from_millis(DEFAULT_SQLITE_BUSY_TIMEOUT_MS))?;
    let _: (i32, i32, i32) = con.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| {
        Ok((r.get(0)?, r.get(1)?, r.get(2)?))
    })?;
    Ok(())
}

/// Flush non-empty WAL frames for canonical SQLite stores (`sessions-catalog.sqlite` & `usage-ledger.sqlite`).
#[must_use]
pub fn checkpoint_canonical_wal_stores(out_dir: &Path) -> Vec<String> {
    let mut warnings = Vec::new();
    let out_paths = maint_core::OutPaths::new(out_dir);
    for db_p in [
        out_paths.sessions_catalog_sqlite(),
        out_paths.usage_ledger_sqlite(),
    ] {
        let wal_p = PathBuf::from(format!("{}-wal", db_p.display()));
        if db_p.is_file()
            && wal_p.is_file()
            && wal_p.metadata().map_or(0, |m| m.len()) > 0
            && let Err(e) = checkpoint_sqlite_wal_file(&db_p)
        {
            warnings.push(format!("WAL checkpoint skipped on {}: {e}", db_p.display()));
        }
    }
    warnings
}

/// Open (or create/migrate) persistent WAL SQLite `usage-ledger.sqlite`.
pub fn open_ledger(ledger_path: &Path) -> Result<Connection> {
    let con = open_wal_sqlite(ledger_path, DEFAULT_SQLITE_BUSY_TIMEOUT_MS)?;
    con.execute_batch(DDL_SQL)?;

    let mig: Option<String> = con
        .query_row("SELECT v FROM ledger_meta WHERE k='is_error_v2'", [], |r| {
            r.get(0)
        })
        .ok();
    if mig.is_none() {
        con.execute(
            "UPDATE api_calls SET is_error = CASE \
             WHEN lower(status) IN ('', '0', '200', '201', '204', 'ok', 'done', 'completed', 'success') THEN 0 \
             ELSE 1 END",
            [],
        )?;
        con.execute(
            "INSERT OR REPLACE INTO ledger_meta (k, v) VALUES ('is_error_v2', '1')",
            [],
        )?;
    }
    Ok(con)
}

/// Open existing `usage-ledger.sqlite` read-only with `busy_timeout` and tuned read cache pragmas, skipping DDL/migrations.
pub fn open_ledger_readonly(ledger_path: &Path) -> Result<Connection> {
    Ok(crate::core::open_readonly_sqlite(
        ledger_path,
        DEFAULT_SQLITE_BUSY_TIMEOUT_MS,
    )?)
}

/// Aggregate old `api_calls` rows older than `retain_days` into `api_calls_rollups` cleanly,
/// preserving 100% of `allTime` / `byAgent` / `byModel` / `monthly` totals while bounding `usage-ledger.sqlite` growth.
pub fn compact_api_calls_before_days(
    con: &Connection,
    retain_days: u32,
    now_ts: Option<f64>,
) -> Result<usize> {
    if retain_days == 0 {
        return Ok(0);
    }
    let now_epoch = now_ts.unwrap_or_else(now_unix_secs);
    let cutoff = now_epoch - f64::from(retain_days) * 86_400.0;
    let tx = con.unchecked_transaction()?;
    let old_cnt: i64 = tx.query_row(
        "SELECT COUNT(*) FROM api_calls WHERE epoch < ?1 AND day != '1970-01-01'",
        params![cutoff],
        |r| r.get(0),
    )?;
    if old_cnt <= 0 {
        return Ok(0);
    }
    tx.execute(
        "INSERT INTO api_calls_rollups (
            day, month, agent, model, max_epoch, requests, error_requests,
            input_tokens, output_tokens, cache_write_tokens, cache_read_tokens,
            reasoning_tokens, cost_usd, credits
         )
         SELECT day, month, agent, model, MAX(epoch), COUNT(*),
                COALESCE(SUM(CASE WHEN is_error=1 THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(input_tokens), 0), COALESCE(SUM(output_tokens), 0),
                COALESCE(SUM(cache_write_tokens), 0), COALESCE(SUM(cache_read_tokens), 0),
                COALESCE(SUM(reasoning_tokens), 0), COALESCE(SUM(cost_usd), 0.0),
                COALESCE(SUM(credits), 0.0)
         FROM api_calls
         WHERE epoch < ?1 AND day != '1970-01-01'
         GROUP BY day, month, agent, model
         ON CONFLICT(day, agent, model) DO UPDATE SET
            max_epoch = MAX(api_calls_rollups.max_epoch, excluded.max_epoch),
            requests = api_calls_rollups.requests + excluded.requests,
            error_requests = api_calls_rollups.error_requests + excluded.error_requests,
            input_tokens = api_calls_rollups.input_tokens + excluded.input_tokens,
            output_tokens = api_calls_rollups.output_tokens + excluded.output_tokens,
            cache_write_tokens = api_calls_rollups.cache_write_tokens + excluded.cache_write_tokens,
            cache_read_tokens = api_calls_rollups.cache_read_tokens + excluded.cache_read_tokens,
            reasoning_tokens = api_calls_rollups.reasoning_tokens + excluded.reasoning_tokens,
            cost_usd = api_calls_rollups.cost_usd + excluded.cost_usd,
            credits = api_calls_rollups.credits + excluded.credits",
        params![cutoff],
    )?;
    let deleted = tx.execute(
        "DELETE FROM api_calls WHERE epoch < ?1 AND day != '1970-01-01'",
        params![cutoff],
    )?;
    tx.commit()?;
    let _ = rebuild_daily_strict_rollups(con);
    if deleted >= 500 {
        let _ = con.execute_batch("VACUUM; PRAGMA wal_checkpoint(TRUNCATE);");
    }
    Ok(deleted)
}

/// Rebuild the `STRICT, WITHOUT ROWID` daily-by-agent projection table from live `api_calls`
/// and compacted `api_calls_rollups` inside a single atomic transaction.
pub fn rebuild_daily_strict_rollups(con: &Connection) -> Result<usize> {
    let tx = con.unchecked_transaction()?;
    tx.execute("DELETE FROM ledger_daily_strict_rollups", [])?;
    let rows = tx.execute(
        "INSERT INTO ledger_daily_strict_rollups (
            day, agent, requests, error_requests, total_tokens, cost_usd
         )
         SELECT day, agent,
                SUM(requests) AS requests,
                SUM(error_requests) AS error_requests,
                SUM(total_tokens) AS total_tokens,
                SUM(cost_usd) AS cost_usd
         FROM (
             SELECT day, agent,
                    COUNT(*) AS requests,
                    COALESCE(SUM(CASE WHEN is_error=1 THEN 1 ELSE 0 END), 0) AS error_requests,
                    COALESCE(SUM(input_tokens + output_tokens + cache_write_tokens + cache_read_tokens + reasoning_tokens), 0) AS total_tokens,
                    COALESCE(SUM(cost_usd), 0.0) AS cost_usd
             FROM api_calls
             WHERE day != '1970-01-01'
             GROUP BY day, agent
             UNION ALL
             SELECT day, agent,
                    requests,
                    error_requests,
                    (input_tokens + output_tokens + cache_write_tokens + cache_read_tokens + reasoning_tokens) AS total_tokens,
                    cost_usd
             FROM api_calls_rollups
             WHERE day != '1970-01-01'
         )
         GROUP BY day, agent",
        [],
    )?;
    tx.commit()?;
    Ok(rows)
}

#[must_use]
pub fn now_unix_secs() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}
