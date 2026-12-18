//! Single Source of Truth (SSOT) bounded operational limits, tier/severity/exit-code registries,
//! and governance ledger constants shared across all crates.

use crate::bounds::{BoundRangeF64, BoundRangeI64, BoundRangeU32, BoundRangeU64, BoundRangeUsize};
pub use crate::limits::{
    DEFAULT_KERNEL_PERMIT_TTL_SEC, DEFAULT_MEMORY_LEDGER_CAPACITY,
    GOV_LEDGER_BUFFERED_DEFAULT_MAX_RECEIPTS, GOV_LEDGER_BUFFERED_MAX_RECEIPTS_CAP,
    GOV_LEDGER_FLUSH_INTERVAL_MS_DEFAULT, GOV_LEDGER_FLUSH_INTERVAL_MS_MAX,
    GOV_LEDGER_LOCK_TIMEOUT_MS, GOV_PROFILE_ID_MAX_LEN, GOV_PROFILE_LKG_DEFAULT_GENERATIONS,
    IDEMPOTENCY_DEFAULT_CAPACITY, IDEMPOTENCY_MAX_CAPACITY, IDEMPOTENCY_MAX_PER_SESSION_CAP,
    IDEMPOTENCY_MIN_CAPACITY, MAX_DELEGATION_DEPTH, MAX_KERNEL_PERMIT_TTL_SEC,
};
pub use crate::strings::{
    ERROR_CODE_APPROVAL_REQUIRED, ERROR_CODE_CANCELLED, ERROR_CODE_DATABASE,
    ERROR_CODE_EXTERNAL_CMD, ERROR_CODE_INVALID_ARGS, ERROR_CODE_INVALID_CONFIG, ERROR_CODE_IO,
    ERROR_CODE_JSON, ERROR_CODE_LOCK_TIMEOUT, ERROR_CODE_METHOD_NOT_EXPOSED,
    ERROR_CODE_NOT_EXPOSED, ERROR_CODE_PROTECTED_PATH, ERROR_CODE_REGEX, ERROR_CODE_REQUIRES_ADMIN,
    ERROR_CODE_RESOURCE_NOT_FOUND, ERROR_CODE_RPC_INTERNAL, ERROR_CODE_RPC_INVALID_REQUEST,
    ERROR_CODE_RPC_METHOD_NOT_FOUND, ERROR_CODE_RPC_PARSE, ERROR_CODE_RUNTIME,
    ERROR_CODE_VERDICT_FAILED, ERROR_CODE_WIN32, EXIT_CODE_ATTENTION, EXIT_CODE_CANCELLED,
    EXIT_CODE_CRITICAL_OR_AUTH, EXIT_CODE_INVALID_ARGS, EXIT_CODE_OK, EXIT_CODE_RUNTIME_ERROR,
    RULE_TIER_T0_REPORT, RULE_TIER_T1_USER_AUTO_SAFE, RULE_TIER_T2_CONFIRM, RULE_TIER_T3_ELEVATED,
    SEVERITY_S0_INFO, SEVERITY_S1_LOW, SEVERITY_S2_MEDIUM, SEVERITY_S3_HIGH, SEVERITY_S4_CRITICAL,
    TIER_T0_READONLY, TIER_T1_USER_AUTO_SAFE, TIER_T2_USER_APPROVAL_GATED, TIER_T3_ELEVATED_BATCH,
};

// ── Cross-Crate Operational Bounds (eliminates 169+ duplicated .clamp() calls) ──────────────────

pub const LIMIT_API_ROWS: BoundRangeUsize = BoundRangeUsize::new(1, 500, 100);
pub const LIMIT_SSE_ROWS: BoundRangeUsize = BoundRangeUsize::new(1, 256, 64);
pub const LIMIT_CATALOG_ROWS: BoundRangeUsize = BoundRangeUsize::new(1, 200, 50);
pub const LIMIT_MCP_PAGE: BoundRangeUsize = BoundRangeUsize::new(1, 64, 32);
pub const LIMIT_PROBE_ITEMS: BoundRangeUsize = BoundRangeUsize::new(1, 50, 20);
pub const LIMIT_LOOKBACK_HOURS_30D: BoundRangeI64 = BoundRangeI64::new(1, 24 * 30, 24);
pub const LIMIT_LOOKBACK_HOURS_365D: BoundRangeI64 = BoundRangeI64::new(1, 24 * 365, 24 * 7);
pub const LIMIT_DIGEST_DAYS: BoundRangeF64 = BoundRangeF64::new(0.05, 3650.0, 7.0);
pub const LIMIT_TZ_OFFSET_MINUTES: BoundRangeI64 = BoundRangeI64::new(-720, 840, 0);
pub const LIMIT_SCAN_WORKERS: BoundRangeUsize = BoundRangeUsize::new(1, 8, 4);
pub const LIMIT_LKG_GENERATIONS: BoundRangeUsize = BoundRangeUsize::new(1, 16, 5);
pub const LIMIT_DEFENDER_CPU_PCT: BoundRangeU32 = BoundRangeU32::new(10, 50, 25);
pub const LIMIT_HTTP_PROBE_TIMEOUT_MS: BoundRangeU64 = BoundRangeU64::new(500, 60_000, 8_000);
pub const LIMIT_HTTP_MAX_RESPONSE_BYTES: BoundRangeUsize =
    BoundRangeUsize::new(4_096, 16 * 1024 * 1024, 2 * 1024 * 1024);

// ── Open Bus & MCP Transport Limits ─────────────────────────────────────────────────────────────

pub const BUS_MAX_HTTP_HDR_BYTES: usize = 16 * 1024;
pub const BUS_MAX_MCP_BODY_BYTES: usize = 256 * 1024;
pub const BUS_MAX_CONCURRENT_CONNS: usize = 32;
pub const BUS_MAX_SSE_CLIENTS: usize = 8;
pub const BUS_SSE_BATCH_LIMIT: usize = 64;
pub const BUS_SESSION_TTL_SEC: u64 = 1_800;
pub const MCP_TASK_MAX_RETAINED: usize = 32;
pub const MCP_TASK_MAX_WORKERS: usize = 4;
pub const LIMIT_MCP_TASK_TTL_MS: BoundRangeU64 = BoundRangeU64::new(5_000, 900_000, 300_000);

// ── Plan & Governance Kernel SSOT Constants ─────────────────────────────────────────────────────

pub const DEFAULT_PLAN_TTL_MINUTES: i64 = 30;
pub const DEFAULT_GOVERNANCE_PERMIT_TTL_SEC: i64 = 300;
pub const MAX_GOVERNANCE_LEDGER_ROWS: usize = 4_096;
pub const GOVERNANCE_LEDGER_SLACK: usize = 256;
pub const FILE_GOVERNANCE_DECISIONS_JSONL: &str = "governance-decisions.jsonl";
pub const DIR_CONFIG_LKG: &str = "config-lkg";
pub const DIR_GOVERNANCE_PROFILE_LKG: &str = "governance-profile-lkg";
pub const TARGET_ID_GOVERNANCE_PROFILE: &str = "governance-kernel-profile";
pub const DIR_TELEMETRY: &str = "telemetry";

pub const RANGE_GOV_PERMIT_TTL_SEC: BoundRangeI64 = BoundRangeI64::new(
    1,
    MAX_KERNEL_PERMIT_TTL_SEC,
    DEFAULT_GOVERNANCE_PERMIT_TTL_SEC,
);
pub const RANGE_GOV_LEDGER_MAX_ROWS: BoundRangeUsize =
    BoundRangeUsize::new(64, 65_536, MAX_GOVERNANCE_LEDGER_ROWS);
pub const RANGE_GOV_LEDGER_LOCK_TIMEOUT_MS: BoundRangeU32 =
    BoundRangeU32::new(100, 30_000, GOV_LEDGER_LOCK_TIMEOUT_MS);
pub const RANGE_GOV_PROFILE_LKG_GENS: BoundRangeUsize =
    BoundRangeUsize::new(2, 32, GOV_PROFILE_LKG_DEFAULT_GENERATIONS);
pub const RANGE_GOV_IDEMPOTENCY_CAP: BoundRangeUsize = BoundRangeUsize::new(
    IDEMPOTENCY_MIN_CAPACITY,
    IDEMPOTENCY_MAX_CAPACITY,
    IDEMPOTENCY_DEFAULT_CAPACITY,
);
pub const RANGE_GOV_IDEMPOTENCY_PER_SESSION: BoundRangeUsize = BoundRangeUsize::new(
    1,
    IDEMPOTENCY_MAX_PER_SESSION_CAP,
    IDEMPOTENCY_DEFAULT_CAPACITY / 4,
);
pub const RANGE_GOV_LEDGER_MAX_BUFFERED: BoundRangeUsize = BoundRangeUsize::new(
    1,
    GOV_LEDGER_BUFFERED_MAX_RECEIPTS_CAP,
    GOV_LEDGER_BUFFERED_DEFAULT_MAX_RECEIPTS,
);
pub const RANGE_GOV_LEDGER_FLUSH_INTERVAL_MS: BoundRangeU64 = BoundRangeU64::new(
    10,
    GOV_LEDGER_FLUSH_INTERVAL_MS_MAX,
    GOV_LEDGER_FLUSH_INTERVAL_MS_DEFAULT,
);
pub const RANGE_DAEMON_TASK_WATCH_INTERVAL_SEC: BoundRangeU64 = BoundRangeU64::new(15, 3_600, 60);
pub const RANGE_HTTP_CLIENT_SESSION_POOL_MAX: BoundRangeUsize = BoundRangeUsize::new(1, 64, 8);
pub const RANGE_TASK_RESTART_COOLDOWN_SEC: BoundRangeU64 = BoundRangeU64::new(30, 86_400, 120);

// ── Config Schema Bound Descriptors (SSOT for Default + resolved_* + validate) ──────────────────

pub const RANGE_TZ_STABILIZE_SEC: BoundRangeU64 = BoundRangeU64::new(1, 300, 12);
pub const RANGE_TZ_MIN_CONFIRM_HITS: BoundRangeU32 = BoundRangeU32::new(1, 10, 2);
pub const RANGE_TZ_CONFIRM_INTERVAL_SEC: BoundRangeU64 = BoundRangeU64::new(1, 120, 8);
pub const RANGE_TZ_FLAP_MAX_SWITCHES: BoundRangeU32 = BoundRangeU32::new(1, 20, 3);
pub const RANGE_TZ_FLAP_WINDOW_SEC: BoundRangeU64 = BoundRangeU64::new(15, 3600, 180);
pub const RANGE_TZ_FLAP_COOLDOWN_SEC: BoundRangeU64 = BoundRangeU64::new(15, 3600, 120);
pub const RANGE_DOH_PROBE_TIMEOUT_SEC: BoundRangeU64 = BoundRangeU64::new(2, 120, 12);
pub const RANGE_DOH_RETRY_DELAY_SEC: BoundRangeU64 = BoundRangeU64::new(1, 60, 5);
pub const RANGE_DOH_FAILOPEN_COOLDOWN_MIN: BoundRangeI64 = BoundRangeI64::new(1, 1440, 30);
pub const RANGE_GEOIP_TIMEOUT_MS: BoundRangeI64 = BoundRangeI64::new(500, 30_000, 3_500);
pub const RANGE_NET_PROBE_TIMEOUT_MS: BoundRangeU64 = BoundRangeU64::new(100, 15_000, 900);
pub const RANGE_SESSION_LC_INTERVAL_HOURS: BoundRangeF64 = BoundRangeF64::new(1.0, 168.0, 12.0);
pub const RANGE_SESSION_SEAL_MAX_ITEMS: BoundRangeUsize = BoundRangeUsize::new(1, 256, 24);
pub const RANGE_SESSION_SEAL_MAX_MB: BoundRangeF64 = BoundRangeF64::new(16.0, 8192.0, 512.0);
pub const RANGE_SESSION_L1_MAX_FILES: BoundRangeUsize = BoundRangeUsize::new(8, 8192, 512);
pub const RANGE_COMPANION_PROBE_TIMEOUT_MS: BoundRangeU64 = BoundRangeU64::new(300, 15_000, 3_000);
pub const RANGE_COMPANION_INTERVAL_SEC: BoundRangeU64 = BoundRangeU64::new(15, 3600, 120);
pub const RANGE_COMPANION_UNHEALTHY_THRESHOLD: BoundRangeU32 = BoundRangeU32::new(1, 20, 2);
pub const RANGE_COMPANION_COOLDOWN_SEC: BoundRangeU64 = BoundRangeU64::new(30, 86_400, 300);
