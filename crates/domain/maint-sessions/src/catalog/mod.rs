//! Persistent SQLite FTS5 catalog, pure-`BLOB` binary TLV LRU parse cache (`MCB1`),
//! WOF skip ledger, and normalized Session IR (`sessions-ir.jsonl`) exporter.
//!
//! Modularized into `schema`, `parse_cache_bin`, `parse_cache_lru`, `wof_skip`,
//! `sessions_store`, and `fts_export` for AI-agent auditability.

pub mod fts_export;
pub mod parse_cache_bin;
pub mod parse_cache_lru;
mod parse_cache_wire;
pub mod schema;
pub mod sessions_store;
pub mod wof_skip;

/// Opaque SQLite catalog connection handle owned by `maint-sessions` so upper layers never import `rusqlite` directly.
pub type SessionsDbConn = rusqlite::Connection;

pub use fts_export::{
    NormalizedSessionIrRow, SessionSearchHit, backfill_missing_fts_from_distilled,
    export_normalized_ir_jsonl, fts_coverage_stats, sanitize_fts5_query, search_sessions_fts,
    upsert_digest_fts, upsert_digests_fts_batch,
};
pub use parse_cache_bin::{
    BrainWalkCacheEntry, CodexTokenCacheEntry, DbCacheEntry, DistillCacheEntry,
    PARSE_CACHE_BIN_MAGIC, StaticDirCacheEntry,
};
pub use parse_cache_lru::{load_parse_cache_lru, save_parse_cache_diff_lru, save_parse_cache_lru};
pub use schema::{
    SESSIONS_CATALOG_SCHEMA_VERSION, open_sessions_catalog, open_sessions_catalog_readonly,
    sessions_catalog_db_path,
};
pub use sessions_store::{
    ColdArchiveRecord, ColdSessionCandidateRow, SubagentCatalogSummaryRow,
    list_active_cold_candidates, list_cold_archives, mark_sessions_reclaimed,
    query_recent_subagent_sessions, resolve_session_source_paths, upsert_session_catalog_rows,
};
pub use wof_skip::{is_wof_skip_cached, record_wof_skip, record_wof_skips_batch};
