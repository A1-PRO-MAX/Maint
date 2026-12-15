pub mod brain;
pub mod collector;
pub mod protobuf_db;
#[doc(hidden)]
pub mod transcript_distill;

pub use collector::{AntigravityCollectCtx, collect_antigravity_family};
pub use protobuf_db::{
    AgentCandidates, AgentStats, CachedDirStats, STATIC_ASSET_DIRS, SessionIndexRow,
    cached_dir_stats, dir_stats_full, gateway_cache_matches_any,
    gateway_cache_matches_sqlite_session, gb_f, is_uuid_name, join_native_rel, mb_f,
    sha256_hex_str, stat_file_ntfs,
};
