//! WOF skip ledger persistence (`wof_skip_cache`) avoiding repeated compression retries on locked/uncompressible files.

use crate::usage_ledger::now_unix_secs;
use rusqlite::{Connection, params};
use std::path::Path;

/// Record a path skipped by WOF (`NOT_BENEFICIAL`, active lock, etc.).
pub fn record_wof_skip(
    con: &Connection,
    path: &Path,
    mtime_ns: i64,
    size_bytes: i64,
    reason: &str,
) {
    let key = path.display().to_string().to_ascii_lowercase();
    let now = now_unix_secs();
    let _ = con.execute(
        "INSERT OR REPLACE INTO wof_skip_cache(path_key, mtime_ns, size_bytes, reason, checked_epoch)
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![key, mtime_ns, size_bytes, reason, now],
    );
}

/// Batch-record skipped WOF paths inside a single SQLite transaction.
pub fn record_wof_skips_batch(con: &mut Connection, entries: &[(&Path, i64, i64, &str)]) {
    if entries.is_empty() {
        return;
    }
    let now = now_unix_secs();
    let Ok(tx) = con.unchecked_transaction() else {
        for &(path, mt, sz, reason) in entries {
            record_wof_skip(con, path, mt, sz, reason);
        }
        return;
    };
    if let Ok(mut stmt) = tx.prepare_cached(
        "INSERT OR REPLACE INTO wof_skip_cache(path_key, mtime_ns, size_bytes, reason, checked_epoch)
         VALUES (?1, ?2, ?3, ?4, ?5)",
    ) {
        for &(path, mt, sz, reason) in entries {
            let key = path.display().to_string().to_ascii_lowercase();
            let _ = stmt.execute(params![key, mt, sz, reason, now]);
        }
    }
    let _ = tx.commit();
}

/// True when `path` was previously recorded as skipped at the exact same `(mtime_ns, size_bytes)`.
#[must_use]
pub fn is_wof_skip_cached(con: &Connection, path: &Path, mtime_ns: i64, size_bytes: i64) -> bool {
    let key = path.display().to_string().to_ascii_lowercase();
    con.query_row(
        "SELECT 1 FROM wof_skip_cache WHERE path_key = ?1 AND mtime_ns = ?2 AND size_bytes = ?3 LIMIT 1",
        params![key, mtime_ns, size_bytes],
        |_r| Ok(()),
    )
    .is_ok()
}
