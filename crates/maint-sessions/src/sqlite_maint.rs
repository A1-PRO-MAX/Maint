use maint_core::error::Result;
use maint_core::math::round_n;
use rusqlite::{Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct SqliteMaintOpts {
    pub db_path: PathBuf,
    pub min_freelist_pct: f64,
    pub min_wal_bytes: u64,
    pub dry_run: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SqliteMaintReport {
    pub path: String,
    #[serde(rename = "beforeBytes")]
    pub before_bytes: u64,
    #[serde(rename = "afterBytes")]
    pub after_bytes: u64,
    #[serde(rename = "reclaimedBytes")]
    pub reclaimed_bytes: u64,
    #[serde(rename = "walBytes")]
    pub wal_bytes: u64,
    #[serde(rename = "beforeFreelistPct")]
    pub before_freelist_pct: f64,
    #[serde(rename = "afterFreelistPct")]
    pub after_freelist_pct: f64,
    pub vacuumed: bool,
    #[serde(rename = "skippedReason")]
    pub skipped_reason: Option<String>,
}

fn read_db_metrics(con: &Connection, db_path: &Path) -> Result<(u64, u64, f64)> {
    let page_count: i64 = con
        .query_row("PRAGMA page_count;", [], |r| r.get(0))
        .unwrap_or(0);
    let freelist_count: i64 = con
        .query_row("PRAGMA freelist_count;", [], |r| r.get(0))
        .unwrap_or(0);
    let page_size: i64 = con
        .query_row("PRAGMA page_size;", [], |r| r.get(0))
        .unwrap_or(4096);
    let file_bytes = db_path
        .metadata()
        .map(|m| m.len())
        .unwrap_or_else(|_| (page_count.max(0) * page_size.max(0)) as u64);
    let wal_path = PathBuf::from(format!("{}-wal", db_path.display()));
    let wal_bytes = wal_path.metadata().map(|m| m.len()).unwrap_or(0);
    let pct = if page_count > 0 {
        round_n(
            (freelist_count.max(0) as f64 * 100.0) / page_count as f64,
            2,
        )
    } else {
        0.0
    };
    Ok((file_bytes, wal_bytes, pct))
}

/// Inspect SQLite freelist/WAL bloat (`OnyX` discipline) and run safe checkpoint + `VACUUM` only when unlocked and fragmented. // typos:ignore
pub fn inspect_and_vacuum_sqlite(opts: &SqliteMaintOpts) -> Result<SqliteMaintReport> {
    if !opts.db_path.is_file() {
        return Ok(SqliteMaintReport {
            path: opts.db_path.display().to_string(),
            before_bytes: 0,
            after_bytes: 0,
            reclaimed_bytes: 0,
            wal_bytes: 0,
            before_freelist_pct: 0.0,
            after_freelist_pct: 0.0,
            vacuumed: false,
            skipped_reason: Some("missing".to_owned()),
        });
    }
    if maint_core::kernel_probe_port().is_file_locked(&opts.db_path) {
        let sz = opts.db_path.metadata().map(|m| m.len()).unwrap_or(0);
        return Ok(SqliteMaintReport {
            path: opts.db_path.display().to_string(),
            before_bytes: sz,
            after_bytes: sz,
            reclaimed_bytes: 0,
            wal_bytes: 0,
            before_freelist_pct: 0.0,
            after_freelist_pct: 0.0,
            vacuumed: false,
            skipped_reason: Some("locked".to_owned()),
        });
    }

    let flags = if opts.dry_run {
        OpenFlags::SQLITE_OPEN_READ_ONLY
    } else {
        OpenFlags::SQLITE_OPEN_READ_WRITE
    };
    let con = Connection::open_with_flags(&opts.db_path, flags)?;
    let (before_bytes, wal_bytes, before_pct) = read_db_metrics(&con, &opts.db_path)?;
    let needs_vacuum = before_pct >= opts.min_freelist_pct;
    let needs_wal_ckpt = wal_bytes >= opts.min_wal_bytes;

    if opts.dry_run || (!needs_vacuum && !needs_wal_ckpt) {
        return Ok(SqliteMaintReport {
            path: opts.db_path.display().to_string(),
            before_bytes,
            after_bytes: before_bytes,
            reclaimed_bytes: 0,
            wal_bytes,
            before_freelist_pct: before_pct,
            after_freelist_pct: before_pct,
            vacuumed: false,
            skipped_reason: Some(if opts.dry_run {
                "dry_run".to_owned()
            } else {
                "below_threshold".to_owned()
            }),
        });
    }

    let timeout_ms = maint_core::config::catalog::DEFAULT_SQLITE_BUSY_TIMEOUT_MS;
    // Optimize FTS5 shadow segments when maintaining a catalog DB with `sessions_fts`.
    let has_sessions_fts: bool = con
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='sessions_fts');",
            [],
            |r| r.get::<_, i64>(0),
        )
        .unwrap_or(0)
        > 0;
    if has_sessions_fts {
        let _ = con.execute_batch("INSERT INTO sessions_fts(sessions_fts) VALUES('optimize');");
    }
    let auto_vac_mode: i64 = con
        .query_row("PRAGMA auto_vacuum;", [], |r| r.get(0))
        .unwrap_or(0);
    if needs_vacuum {
        let sql = if auto_vac_mode != 2 {
            format!(
                "PRAGMA busy_timeout={timeout_ms}; PRAGMA auto_vacuum=INCREMENTAL; PRAGMA wal_checkpoint(TRUNCATE); VACUUM; PRAGMA wal_checkpoint(TRUNCATE);"
            )
        } else {
            format!(
                "PRAGMA busy_timeout={timeout_ms}; PRAGMA wal_checkpoint(TRUNCATE); PRAGMA incremental_vacuum(1024); VACUUM; PRAGMA wal_checkpoint(TRUNCATE);"
            )
        };
        con.execute_batch(&sql)?;
    } else {
        let sql = if auto_vac_mode == 2 {
            format!(
                "PRAGMA busy_timeout={timeout_ms}; PRAGMA incremental_vacuum(512); PRAGMA wal_checkpoint(TRUNCATE);"
            )
        } else {
            format!("PRAGMA busy_timeout={timeout_ms}; PRAGMA wal_checkpoint(TRUNCATE);")
        };
        con.execute_batch(&sql)?;
    }
    let (after_bytes, after_wal_bytes, after_pct) = read_db_metrics(&con, &opts.db_path)?;
    let reclaimed_bytes = before_bytes
        .saturating_add(wal_bytes)
        .saturating_sub(after_bytes.saturating_add(after_wal_bytes));

    Ok(SqliteMaintReport {
        path: opts.db_path.display().to_string(),
        before_bytes,
        after_bytes,
        reclaimed_bytes,
        wal_bytes: after_wal_bytes,
        before_freelist_pct: before_pct,
        after_freelist_pct: after_pct,
        vacuumed: needs_vacuum,
        skipped_reason: None,
    })
}

/// Prune `event` table inside any enabled SQLite conversation DB (`A5`) while strictly preserving `session`/`message`/`part` (R6).
pub fn prune_sqlite_event_table(
    db_path: &std::path::Path,
    dry_run: bool,
) -> Result<(u64, u64, u64, bool)> {
    if !db_path.is_file() {
        return Ok((0, 0, 0, true));
    }
    let before_bytes = db_path.metadata().map(|m| m.len()).unwrap_or(0);
    let flags = if dry_run {
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX
    } else {
        rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX
    };
    let con = rusqlite::Connection::open_with_flags(db_path, flags)
        .map_err(|e| maint_core::MaintError::InvalidConfig(e.to_string()))?;
    let _ = con.busy_timeout(std::time::Duration::from_millis(
        maint_core::config::catalog::DEFAULT_SQLITE_BUSY_TIMEOUT_MS,
    ));
    let event_cnt: i64 = con
        .query_row("SELECT COUNT(*) FROM event", [], |r| r.get(0))
        .unwrap_or(0);
    if event_cnt <= 0 || dry_run {
        return Ok((
            u64::try_from(event_cnt).unwrap_or(0),
            before_bytes,
            before_bytes,
            true,
        ));
    }
    con.execute_batch("DELETE FROM event; VACUUM; PRAGMA wal_checkpoint(TRUNCATE);")
        .map_err(|e| maint_core::MaintError::InvalidConfig(e.to_string()))?;
    let integrity: String = con
        .query_row("PRAGMA integrity_check", [], |r| r.get(0))
        .unwrap_or_else(|_| "error".to_owned());
    drop(con);
    let after_bytes = db_path.metadata().map(|m| m.len()).unwrap_or(before_bytes);
    Ok((
        u64::try_from(event_cnt).unwrap_or(0),
        before_bytes,
        after_bytes,
        integrity.eq_ignore_ascii_case("ok"),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sqlite_maint_inspects_fragmentation_and_vacuums_when_approved() {
        let Ok(td) = tempfile::tempdir() else {
            return;
        };
        let db_path = td.path().join("ledger.sqlite");
        {
            let con = Connection::open(&db_path);
            assert!(con.is_ok());
            if let Ok(c) = con {
                assert!(c
                    .execute_batch(
                        "PRAGMA journal_mode=WAL; CREATE TABLE items(id INTEGER PRIMARY KEY, body TEXT);"
                    )
                    .is_ok());
                for i in 0..800 {
                    assert!(
                        c.execute(
                            "INSERT INTO items(id, body) VALUES (?1, ?2)",
                            rusqlite::params![i, "x".repeat(512)]
                        )
                        .is_ok()
                    );
                }
                assert!(c.execute("DELETE FROM items WHERE id >= 80", []).is_ok());
            }
        }

        let dry = inspect_and_vacuum_sqlite(&SqliteMaintOpts {
            db_path: db_path.clone(),
            min_freelist_pct: 20.0,
            min_wal_bytes: 4 * 1024 * 1024,
            dry_run: true,
        });
        assert!(dry.is_ok());
        if let Ok(d) = dry {
            assert!(!d.vacuumed);
            assert!(
                d.before_freelist_pct >= 20.0,
                "expected high fragmentation, got {}",
                d.before_freelist_pct
            );
        }

        let live = inspect_and_vacuum_sqlite(&SqliteMaintOpts {
            db_path,
            min_freelist_pct: 20.0,
            min_wal_bytes: 4 * 1024 * 1024,
            dry_run: false,
        });
        assert!(live.is_ok(), "vacuum failed: {live:?}");
        if let Ok(l) = live {
            assert!(l.vacuumed);
            assert!(
                l.reclaimed_bytes > 0,
                "expected reclaimed bytes > 0 (before={}, after={}, wal={})",
                l.before_bytes,
                l.after_bytes,
                l.wal_bytes
            );
            assert_eq!(l.after_freelist_pct, 0.0);
        }
    }

    #[test]
    fn prune_sqlite_event_table_deletes_only_events_and_keeps_sessions() {
        let Ok(td) = tempfile::tempdir() else {
            return;
        };
        let dbp = td.path().join("opencode.db");
        let Ok(con) = rusqlite::Connection::open(&dbp) else {
            return;
        };
        assert!(
            con.execute_batch(
                "CREATE TABLE session (id TEXT PRIMARY KEY, title TEXT);
                 CREATE TABLE event (id INTEGER PRIMARY KEY, payload TEXT);
                 INSERT INTO session VALUES ('ses_1', 'keep me');
                 INSERT INTO event (payload) VALUES ('evt_a'), ('evt_b');",
            )
            .is_ok()
        );
        drop(con);

        let dry = prune_sqlite_event_table(&dbp, true);
        assert!(dry.is_ok());
        if let Ok((cnt, _, _, ok)) = dry {
            assert_eq!(cnt, 2);
            assert!(ok);
        }

        let exec = prune_sqlite_event_table(&dbp, false);
        assert!(exec.is_ok());
        if let Ok((cnt, _, _, ok)) = exec {
            assert_eq!(cnt, 2);
            assert!(ok);
        }

        let Ok(verify_con) = rusqlite::Connection::open(&dbp) else {
            return;
        };
        let ev_left: i64 = verify_con
            .query_row("SELECT COUNT(*) FROM event", [], |r| r.get(0))
            .unwrap_or(-1);
        let sess_left: i64 = verify_con
            .query_row("SELECT COUNT(*) FROM session", [], |r| r.get(0))
            .unwrap_or(-1);
        assert_eq!(ev_left, 0);
        assert_eq!(sess_left, 1);
    }
}
