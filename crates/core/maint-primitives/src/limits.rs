//! Centralized Layer 0 compile-time limits and algorithmic bounds SSOT.
//!
//! Eliminates scattered magic numeric literals across protocol, bus, storage, analytics,
//! and governance crates while enforcing mathematical invariants at compile time.

/// Maximum buffered SSE replay events kept in memory per loopback Open Bus instance.
pub const MAX_SSE_REPLAY_EVENTS: usize = 64;

/// Cross-process lock acquisition timeout (ms) for deduplicated boot snapshot writes.
pub const BOOT_SNAPSHOT_LOCK_TIMEOUT_MS: u32 = 1_500;

/// Boot timestamp deduplication clustering half-window (seconds).
pub const BOOT_SNAPSHOT_CLUSTER_WINDOW_SECS: i64 = 60;

/// Maximum merged boot telemetry sample counter stored per boot entry.
pub const BOOT_SNAPSHOT_MAX_SAMPLES: u64 = 30;

/// Maximum startup offender process labels retained per boot snapshot row.
pub const BOOT_SNAPSHOT_MAX_OFFENDERS: usize = 8;

/// Bounded character budget for compact MemCache agent summary JSON payloads.
pub const MEMCACHE_AGENT_SUMMARY_MAX_CHARS: usize = 3_800;

/// Default hourly attribution table row window rendered in MemCache Markdown reports.
pub const MEMCACHE_DEFAULT_HOURLY_ROWS: usize = 16;

/// Default top recent spike attribution cap in MemCache analytics/reports.
pub const MEMCACHE_DEFAULT_SPIKE_LIMIT: usize = 12;

/// Minimum allowed LRU capacity for `session_parse_cache`.
pub const PARSE_CACHE_MIN_ENTRIES: usize = 512;

/// Maximum allowed LRU capacity for `session_parse_cache`.
pub const PARSE_CACHE_MAX_ENTRIES: usize = 100_000;

/// Initial pre-allocation ceiling for `session_parse_cache` hash table.
pub const PARSE_CACHE_INITIAL_PREALLOC_CAP: usize = 8_192;

/// Default bounded LKG policy snapshot ring capacity in the binary governance gate.
pub const GOV_LKG_POLICY_HISTORY_CAP: usize = 8;

/// Default TTL (seconds) for cached host capability snapshots on read-only MCP queries.
pub const CAPABILITIES_CACHE_TTL_SECS: u64 = 5;

/// Target single-file maintainability line ceiling enforced for new/refactored modules.
pub const MAX_MAINTAINABLE_MODULE_LINES: usize = 450;

const _: () = assert!(MAX_SSE_REPLAY_EVENTS.is_power_of_two());
const _: () = assert!(BOOT_SNAPSHOT_LOCK_TIMEOUT_MS >= 100);
const _: () = assert!(BOOT_SNAPSHOT_CLUSTER_WINDOW_SECS > 0);
const _: () = assert!(BOOT_SNAPSHOT_MAX_OFFENDERS > 0 && BOOT_SNAPSHOT_MAX_SAMPLES > 0);
const _: () = assert!(PARSE_CACHE_MIN_ENTRIES < PARSE_CACHE_MAX_ENTRIES);
const _: () = assert!(PARSE_CACHE_INITIAL_PREALLOC_CAP <= PARSE_CACHE_MAX_ENTRIES);
const _: () = assert!(GOV_LKG_POLICY_HISTORY_CAP >= 2);
const _: () = assert!(MAX_MAINTAINABLE_MODULE_LINES >= 200);
