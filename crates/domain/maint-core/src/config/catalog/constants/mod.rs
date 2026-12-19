mod defaults;
mod files;

pub use defaults::*;
pub use files::*;

pub const ACTION_KIND_NONE: &str = "None";
pub const ACTION_KIND_QUARANTINE_CLEAN: &str = "QuarantineClean";
pub const ACTION_KIND_SEAL_COLD_ARCHIVE: &str = "SealColdArchive";
pub const ACTION_KIND_COMPACT_NTFS_PATHS: &str = "CompactNtfsPaths";
pub const ACTION_KIND_REMOVE_PATHS_SIDECAR: &str = "RemovePathsSidecar";
pub const ACTION_KIND_REMOVE_DIR: &str = "RemoveDir";
pub const ACTION_KIND_TRIM_SCCACHE_LRU: &str = "TrimSccacheLru";
pub const ACTION_KIND_CARGO_SWEEP: &str = "CargoSweep";
pub const ACTION_KIND_REFS_BLOCK_CLONE: &str = "RefsBlockClone";
pub const ACTION_KIND_NTFS_IMMUTABLE_HARDLINK: &str = "NtfsImmutableHardlink";
pub const ACTION_KIND_SPARSE_ZERO_PUNCH: &str = "SparseZeroPunch";
pub const ACTION_KIND_SQLITE_VACUUM: &str = "SqliteVacuum";
pub const ACTION_KIND_VHDX_COMPACT: &str = "VhdxCompact";
pub const ACTION_KIND_LZX_COMPRESS: &str = "LzxCompress";
pub const ACTION_KIND_XPRESS4K_COMPRESS: &str = "Xpress4kCompress";
pub const ACTION_KIND_REFS_CLONE_DEDUP: &str = "RefsCloneDedup";
pub const ACTION_KIND_NTFS_HARDLINK_DEDUP: &str = "NtfsHardlinkDedup";
pub const ACTION_KIND_GIT_MAINTAIN: &str = "GitMaintain";

pub const SESSION_ROLE_ROOT: &str = "root";
pub const SESSION_ROLE_SUBAGENT: &str = "subagent";

pub const RULE_SESSION_OLD_BIN: &str = "session.old_bin";
pub const RULE_SESSION_SCRATCH_TARGETS: &str = "session.scratch_targets";
pub const RULE_SESSION_TRANSCRIPT_FULL: &str = "session.transcript_full";
pub const RULE_SESSION_LOGS_CHUNKS: &str = "session.logs_chunks";
pub const RULE_SESSION_BRAIN_MEDIA: &str = "session.brain_media";
pub const RULE_SESSION_SYSGEN_SHARDS: &str = "session.sysgen_shards";
pub const RULE_SESSION_ELECTRON_CACHE: &str = "session.electron_cache";
pub const RULE_SESSION_ROLLOUT_LOGS: &str = "session.rollout_logs";
pub const RULE_SESSION_SUBAGENT_ARTIFACTS: &str = "session.subagent_artifacts";
pub const RULE_SESSION_BRAIN_SCRATCH: &str = "session.brain_scratch";
pub const RULE_SESSION_ORPHAN_WAL: &str = "session.orphan_wal";
pub const RULE_SESSION_SUBAGENT_COLD: &str = "session.subagent_cold";
pub const RULE_GATEWAY_REQUEST_ARCHIVE_PRUNE: &str = "gateway.request_archive_prune";
