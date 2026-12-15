//! Pure-`BLOB` SQLite LRU store (`load_parse_cache_lru`, `save_parse_cache_diff_lru`)
//! backed by compact `MCB1` binary TLV encoding ([`super::parse_cache_bin::DbCacheEntry`]).

use crate::usage_ledger::now_unix_secs;
use maint_core::FastHashMap;
use maint_core::error::Result;
use maint_core::limits::{
    PARSE_CACHE_INITIAL_PREALLOC_CAP, PARSE_CACHE_MAX_ENTRIES, PARSE_CACHE_MIN_ENTRIES,
};
use rusqlite::{Connection, params};

use super::parse_cache_bin::DbCacheEntry;

/// Load parse cache entries directly from pure-BLOB `session_parse_cache` using zero-copy BLOB borrows.
pub fn load_parse_cache_lru(
    con: &Connection,
    max_entries: usize,
) -> Result<FastHashMap<String, DbCacheEntry>> {
    let cap = max_entries.clamp(PARSE_CACHE_MIN_ENTRIES, PARSE_CACHE_MAX_ENTRIES);
    let mut map = FastHashMap::with_capacity_and_hasher(
        cap.min(PARSE_CACHE_INITIAL_PREALLOC_CAP),
        Default::default(),
    );
    let limit = cap as i64;
    let mut stmt = con.prepare_cached(
        "SELECT cache_key, payload_bin FROM session_parse_cache ORDER BY last_access_epoch DESC LIMIT ?1",
    )?;
    let mut rows = stmt.query([limit])?;
    while let Some(row) = rows.next()? {
        let Ok(payload_bytes) = row.get_ref(1)?.as_blob() else {
            continue;
        };
        if let Some(val) = DbCacheEntry::decode_bin_v1(payload_bytes)
            && let Ok(key) = row.get::<_, String>(0)
        {
            map.insert(key, val);
        }
    }
    drop(rows);
    drop(stmt);
    crate::core::shrink_sqlite_connection_memory(con);
    Ok(map)
}

/// Persist only keys modified since `baseline` (if supplied) as compact `MCB1` BLOB rows.
pub fn save_parse_cache_diff_lru(
    con: &mut Connection,
    baseline: Option<&FastHashMap<String, DbCacheEntry>>,
    cache: &FastHashMap<String, DbCacheEntry>,
    max_entries: usize,
) -> Result<usize> {
    let now = now_unix_secs();
    let existing: Option<FastHashMap<String, Vec<u8>>> = if baseline.is_none() {
        let mut ex = FastHashMap::with_capacity_and_hasher(cache.len(), Default::default());
        let mut q = con.prepare_cached("SELECT cache_key, payload_bin FROM session_parse_cache")?;
        let rows = q.query_map([], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?))
        })?;
        for row in rows.flatten() {
            ex.insert(row.0, row.1);
        }
        Some(ex)
    } else {
        None
    };

    let tx = con.transaction()?;
    let mut written = 0usize;
    let mut scratch = Vec::with_capacity(256);
    {
        let mut stmt = tx.prepare_cached(
            "INSERT INTO session_parse_cache(cache_key, payload_bin, last_access_epoch)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(cache_key) DO UPDATE SET
                 payload_bin=excluded.payload_bin,
                 last_access_epoch=excluded.last_access_epoch",
        )?;
        for (k, v) in cache {
            if let Some(prev) = baseline
                && prev.get(k) == Some(v)
            {
                continue;
            }
            v.encode_bin_v1(&mut scratch);
            if existing
                .as_ref()
                .and_then(|ex| ex.get(k))
                .is_some_and(|old| old.as_slice() == scratch.as_slice())
            {
                continue;
            }
            if stmt.execute(params![k, scratch.as_slice(), now]).is_ok() {
                written += 1;
            }
        }
    }
    let cap = max_entries.clamp(PARSE_CACHE_MIN_ENTRIES, PARSE_CACHE_MAX_ENTRIES) as i64;
    if written > 0 {
        let total: i64 =
            tx.query_row("SELECT COUNT(*) FROM session_parse_cache", [], |r| r.get(0))?;
        if total > cap {
            let excess = total - cap;
            tx.execute(
                "DELETE FROM session_parse_cache WHERE cache_key IN (
                    SELECT cache_key FROM session_parse_cache ORDER BY last_access_epoch ASC LIMIT ?1
                )",
                [excess],
            )?;
        }
    }
    tx.commit()?;
    crate::core::shrink_sqlite_connection_memory(con);
    Ok(cache.len().min(cap as usize))
}

/// Persist changed parse cache entries atomically in SQLite as compact `MCB1` BLOB rows.
pub fn save_parse_cache_lru(
    con: &mut Connection,
    cache: &FastHashMap<String, DbCacheEntry>,
    max_entries: usize,
) -> Result<usize> {
    save_parse_cache_diff_lru(con, None, cache, max_entries)
}
