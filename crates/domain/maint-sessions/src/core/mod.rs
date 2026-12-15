pub mod digest;
pub mod redact;

pub use digest::{
    ChildSubagentRollupItem, DistilledDigest, DistilledTokens, EngineeringArtifacts,
    ExtractArtifactsInput, SubagentDescriptorMeta, WorkspaceNormCfg, decode_uri_or_path,
    extract_engineering_artifacts, infer_workspace_from_text_slices_with,
    infer_workspace_from_texts_with, normalize_to_repo_root_with, parse_ts_flex, parse_ts_i64,
    parse_ts_str, read_distilled_gz, sha1_hex, write_distilled_gz,
};
pub use redact::{
    CompactTurn, DISTILL_SCHEMA_VERSION, RawTurn, ToolCallSummary, compact_dialogue_turns,
    redact_secret_text, strip_boilerplate, strip_media_bloat, summarize_tool_call,
};

#[cfg(feature = "sqlite-sessions")]
pub const SQLITE_WAL_PRAGMAS: &str = "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA temp_store=MEMORY; PRAGMA cache_size=-8192; PRAGMA auto_vacuum=INCREMENTAL; PRAGMA journal_size_limit=8388608; PRAGMA wal_autocheckpoint=512;";

#[cfg(feature = "sqlite-sessions")]
pub const SQLITE_READONLY_PRAGMAS: &str =
    "PRAGMA query_only=ON; PRAGMA temp_store=MEMORY; PRAGMA cache_size=-2048;";

#[cfg(feature = "sqlite-sessions")]
/// Release unused SQLite page-cache memory back to the process allocator.
pub fn shrink_sqlite_connection_memory(con: &rusqlite::Connection) {
    let _ = con.execute_batch("PRAGMA shrink_memory;");
}

#[cfg(feature = "sqlite-sessions")]
/// Open an existing SQLite database in read-only, no-mutex mode with a bounded busy timeout and read cache pragmas.
pub fn open_readonly_sqlite(
    path: &std::path::Path,
    busy_timeout_ms: u64,
) -> std::result::Result<rusqlite::Connection, rusqlite::Error> {
    let flags =
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let con = rusqlite::Connection::open_with_flags(path, flags)?;
    let _ = con.busy_timeout(std::time::Duration::from_millis(busy_timeout_ms));
    let _ = con.execute_batch(SQLITE_READONLY_PRAGMAS);
    Ok(con)
}

#[cfg(feature = "sqlite-sessions")]
/// Query column names for a SQLite table via `PRAGMA table_info(...)` without panicking on missing/corrupt schemas.
pub fn sqlite_table_columns(
    con: &rusqlite::Connection,
    table: &str,
) -> maint_core::FastHashSet<String> {
    let mut cols = maint_core::FastHashSet::default();
    if let Ok(mut st) = con.prepare(&format!("PRAGMA table_info('{table}')"))
        && let Ok(rows) = st.query_map([], |r| r.get::<_, String>(1))
    {
        for c in rows.flatten() {
            cols.insert(c);
        }
    }
    cols
}

#[cfg(feature = "sqlite-sessions")]
/// Return `col` when present in `cols` or `fallback` literal for safe backward-compatible SQLite `SELECT` queries.
#[inline]
#[must_use]
pub fn col_or<'a>(
    cols: &maint_core::FastHashSet<String>,
    col: &'a str,
    fallback: &'a str,
) -> &'a str {
    if cols.contains(col) { col } else { fallback }
}

#[cfg(feature = "sqlite-sessions")]
/// Open or create a WAL-mode SQLite database with shared pragmas and bounded busy timeout.
pub fn open_wal_sqlite(
    path: &std::path::Path,
    busy_timeout_ms: u64,
) -> std::result::Result<rusqlite::Connection, rusqlite::Error> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
        && !parent.exists()
    {
        let _ = std::fs::create_dir_all(parent);
    }
    let flags = rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE
        | rusqlite::OpenFlags::SQLITE_OPEN_CREATE
        | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let con = rusqlite::Connection::open_with_flags(path, flags)?;
    let _ = con.busy_timeout(std::time::Duration::from_millis(busy_timeout_ms));
    con.execute_batch(SQLITE_WAL_PRAGMAS)?;
    Ok(con)
}
