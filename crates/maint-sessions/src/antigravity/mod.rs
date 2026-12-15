pub mod brain;
pub mod collector;
pub mod protobuf_db;
#[doc(hidden)]
pub mod transcript_distill;

pub use collector::{AntigravityCollectCtx, collect_antigravity_family};
pub use protobuf_db::{
    AgentCandidates, AgentStats, CachedDirStats, STATIC_ASSET_DIRS, SessionIndexRow,
    cached_dir_stats, dir_stats_full, gb_f, is_uuid_name, join_native_rel, magpie_gob_matches_any,
    magpie_gob_matches_sqlite_session, mb_f, sha256_hex_str, stat_file_ntfs,
};
