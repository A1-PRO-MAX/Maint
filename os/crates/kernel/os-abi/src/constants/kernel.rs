//! Core kernel object kinds, capability rights, approvals, limits, and bounded loop quanta.

/// Fast capability IPC call flags.
pub const RING0_FAST_IPC_FLAG_MUTATING: u16 = 1 << 0;
pub const RING0_FAST_IPC_FLAG_ALL: u16 = 0x0001;

/// Kernel object kinds (stable, never reused).
pub const RING0_OBJ_UNTYPED: u16 = 1;
pub const RING0_OBJ_CNODE: u16 = 2;
pub const RING0_OBJ_ENDPOINT: u16 = 3;
pub const RING0_OBJ_NOTIFICATION: u16 = 4;
pub const RING0_OBJ_REPLY: u16 = 5;
pub const RING0_OBJ_TCB: u16 = 6;
pub const RING0_OBJ_VSPACE: u16 = 7;
pub const RING0_OBJ_PAGE_TABLE: u16 = 8;
pub const RING0_OBJ_FRAME: u16 = 9;
pub const RING0_OBJ_ASID_POOL: u16 = 10;
pub const RING0_OBJ_BUDGET_CONTEXT: u16 = 11;
pub const RING0_OBJ_NAMESPACE: u16 = 12;
pub const RING0_OBJ_GOV_ADMIN: u16 = 13;
pub const RING0_OBJ_APPROVAL_EP: u16 = 14;
pub const RING0_OBJ_IRQ_CONTROL: u16 = 15;
pub const RING0_OBJ_IRQ_HANDLER: u16 = 16;
pub const RING0_OBJ_IOMMU_DOMAIN: u16 = 17;
pub const RING0_OBJ_IO_PAGE_TABLE: u16 = 18;
pub const RING0_OBJ_DEVICE: u16 = 19;
pub const RING0_OBJ_PLUMBER: u16 = 20;
pub const RING0_OBJ_AUDIT_RING: u16 = 21;
pub const RING0_OBJ_SHM_RING: u16 = 22;
pub const RING0_OBJ_DISPLAY_SURFACE: u16 = 23;
pub const RING0_OBJ_INPUT_QUEUE: u16 = 24;
pub const RING0_OBJ_KIND_MAX: u16 = 24;

/// Capability rights bits (`u32`).
pub const RING0_CAP_RIGHT_READ: u32 = 1 << 0;
pub const RING0_CAP_RIGHT_WRITE: u32 = 1 << 1;
pub const RING0_CAP_RIGHT_EXEC: u32 = 1 << 2;
pub const RING0_CAP_RIGHT_MAP: u32 = 1 << 3;
pub const RING0_CAP_RIGHT_GRANT: u32 = 1 << 4;
pub const RING0_CAP_RIGHT_GRANT_REPLY: u32 = 1 << 5;
pub const RING0_CAP_RIGHT_REVOKE: u32 = 1 << 6;
pub const RING0_CAP_RIGHT_DELETE: u32 = 1 << 7;
pub const RING0_CAP_RIGHT_CONFIGURE: u32 = 1 << 8;
pub const RING0_CAP_RIGHT_TRANSFER: u32 = 1 << 9;
pub const RING0_CAP_RIGHT_INVOKE: u32 = 1 << 10;
pub const RING0_CAP_RIGHT_SET_BADGE: u32 = 1 << 11;
pub const RING0_CAP_RIGHT_COPY: u32 = 1 << 12;
pub const RING0_CAP_RIGHT_ALL: u32 = 0x1FFF;

/// Capability slot flags.
pub const RING0_CAP_FLAG_LIVE: u16 = 1 << 0;
pub const RING0_CAP_FLAG_REVOKED: u16 = 1 << 1;
pub const RING0_CAP_FLAG_RETIRED: u16 = 1 << 2;
pub const RING0_CAP_FLAG_TRANSFERABLE: u16 = 1 << 3;
pub const RING0_CAP_FLAG_ALL: u16 = 0x000F;

/// Page permissions.
pub const RING0_PAGE_PERM_READ: u8 = 1 << 0;
pub const RING0_PAGE_PERM_WRITE: u8 = 1 << 1;
pub const RING0_PAGE_PERM_EXEC: u8 = 1 << 2;
pub const RING0_PAGE_PERM_DEVICE: u8 = 1 << 3;
pub const RING0_PAGE_PERM_UNCACHED: u8 = 1 << 4;
pub const RING0_PAGE_PERM_WRITE_COMBINE: u8 = 1 << 5;
pub const RING0_PAGE_PERM_ALL: u8 = 0x3F;

/// Exposure tiers (u8 wire encoding).
pub const RING0_TIER_T0_READ_ONLY: u8 = 0;
pub const RING0_TIER_T1_REVERSIBLE: u8 = 1;
pub const RING0_TIER_T2_ELEVATED: u8 = 2;
pub const RING0_TIER_MAX: u8 = 2;

/// Principal kinds (u8 wire encoding).
pub const RING0_PRINCIPAL_HUMAN_CLI: u8 = 0;
pub const RING0_PRINCIPAL_AI_AGENT: u8 = 1;
pub const RING0_PRINCIPAL_DAEMON_USER: u8 = 2;
pub const RING0_PRINCIPAL_DAEMON_SYS: u8 = 3;
pub const RING0_PRINCIPAL_KERNEL_SERVICE: u8 = 4;
pub const RING0_PRINCIPAL_USER_APP: u8 = 5;
pub const RING0_PRINCIPAL_AUTOMATION: u8 = 6;
pub const RING0_PRINCIPAL_MAX: u8 = 6;

/// Approval states (shared across ABI, TCB, and Ring 1 services).
pub const RING0_APPROVAL_PENDING: u8 = 0;
pub const RING0_APPROVAL_APPROVED: u8 = 1;
pub const RING0_APPROVAL_DENIED: u8 = 2;
pub const RING0_APPROVAL_EXPIRED: u8 = 3;
pub const RING0_APPROVAL_CANCELLED: u8 = 4;
pub const RING0_APPROVAL_CONSUMED: u8 = 5;

/// Approval response decisions.
pub const RING0_APPROVAL_DECISION_DENY: u8 = 0;
pub const RING0_APPROVAL_DECISION_APPROVE: u8 = 1;

/// Reserved high-range canonical TLV tags (`0xFF00..=0xFFFE`).
pub const RING0_TLV_TAG_TOOL_ID: u16 = 0xFF01;
pub const RING0_TLV_TAG_OP_MODE: u16 = 0xFF02;
pub const RING0_TLV_TAG_APPROVAL_ID: u16 = 0xFF03;

/// Typed execution mode values encoded under [`RING0_TLV_TAG_OP_MODE`].
pub const RING0_OP_MODE_EXECUTE: u8 = 0;
pub const RING0_OP_MODE_PREVIEW: u8 = 1;
pub const RING0_OP_MODE_QUERY_RECEIPT: u8 = 2;

/// Inline structured payload cap for `NativeRequestV2` / `NativeReplyV2` (bytes).
pub const RING0_NATIVE_INLINE_PAYLOAD_MAX: usize = 512;

/// Native bus frame flags.
pub const RING0_BUS_FLAG_CANCEL: u16 = 1 << 0;
pub const RING0_BUS_FLAG_APPROVAL_CHANNEL: u16 = 1 << 1;
pub const RING0_BUS_FLAG_ALL: u16 = 0x0003;

/// Static operation manifest flags.
pub const RING0_MANIFEST_READ_ONLY: u16 = 1 << 0;
pub const RING0_MANIFEST_DESTRUCTIVE: u16 = 1 << 1;
pub const RING0_MANIFEST_REQUIRES_ELICITATION: u16 = 1 << 2;
pub const RING0_MANIFEST_REQUIRES_GOV_ADMIN: u16 = 1 << 3;
pub const RING0_MANIFEST_ALLOWS_EMPTY_TARGETS: u16 = 1 << 4;
pub const RING0_MANIFEST_ALLOW_SUBPROCESSES: u16 = 1 << 5;
pub const RING0_MANIFEST_PUBLIC_DISCOVERY: u16 = 1 << 6;
pub const RING0_MANIFEST_FLAG_ALL: u16 = 0x007F;

/// SHM Ring v2 flags and frame kinds.
pub const RING0_SHM_SLOT_FLAG_BUS: u16 = 1 << 0;
pub const RING0_SHM_SLOT_FLAG_ALL: u16 = 0x0003;
pub const RING0_FRAME_KIND_BUS_V2: u16 = 4;
pub const RING0_FRAME_KIND_MAX: u16 = 8;
pub const RING0_SCHEMA_ID_NONE: u16 = 0;

/// Strict capacity and protocol limits.
pub const RING0_MAX_URI_BYTES: usize = 256;
pub const RING0_MAX_SCHEME_BYTES: usize = 32;
pub const RING0_MAX_AUTHORITY_BYTES: usize = 64;
pub const RING0_MAX_CANONICAL_ARGS_BYTES: usize = 2048;
pub const RING0_MAX_BUS_PAYLOAD_BYTES: usize = 4096;
pub const RING0_MAX_CAP_TRANSFER_SLOTS: u16 = 4;
pub const RING0_MAX_DMA_XFER_BYTES: u64 = 1 << 30;
pub const RING0_MAX_CNODE_DEPTH: u8 = 8;
pub const RING0_MAX_CDT_REVOKE_DEPTH: usize = 64;
pub const RING0_MAX_EPOCH_BITMAP_SLOTS: usize = 64;
pub const RING0_MAX_EPOCH_BITMAP_BYTES: usize = 8;
pub const RING0_MAX_OBJECTS: usize = 256;
pub const RING0_MAX_CAP_SLOTS: usize = 512;
pub const RING0_MAX_ENDPOINTS: usize = 32;
pub const RING0_MAX_NOTIFICATIONS: usize = 32;
pub const RING0_MAX_MOUNTS_PER_NS: usize = 64;
pub const RING0_MAX_APPROVALS: usize = 64;
pub const RING0_MAX_APPROVALS_PER_SESSION: usize = 4;
pub const RING0_MAX_APPROVAL_TTL_TICKS: u64 = 600;
pub const RING0_DEFAULT_APPROVAL_TTL_TICKS: u64 = 120;
pub const RING0_DEFAULT_APPROVAL_RETENTION_TICKS: u64 = 16;
pub const RING0_MIN_PERMIT_TTL_SECS: u64 = 1;
pub const RING0_APPROVAL_NONCE_BYTES: usize = 16;
pub const RING0_RESCUE_NONCE_BYTES: usize = 32;
pub const RING0_MAX_AUDIT_ENTRIES: usize = 256;
pub const RING0_MAX_LKG_SNAPSHOTS: usize = 8;
pub const RING0_MAX_PLUMB_HOPS: u8 = 8;
pub const RING0_MAX_PLUMB_ATTR_BYTES: usize = 64;
pub const RING0_MAX_POLICY_PREFIXES: usize = 8;
pub const RING0_MAX_POLICY_CEILINGS: usize = 8;
pub const RING0_MAX_POLICY_BINDINGS: usize = 6;
pub const RING0_POLICY_URI_BYTES: usize = 64;
pub const RING0_POLICY_ID_BYTES: usize = 64;
pub const RING0_POLICY_SCHEMA_VERSION: u32 = 2;
pub const RING0_MAX_CHAIN_TTL_SECS: i64 = 3600;
pub const RING0_MAX_DELEGATION_DEPTH: u8 = 8;
pub const RING0_MAX_BUDGET_DEPTH: u8 = 8;
pub const RING0_SHM_CACHE_LINE_BYTES: usize = 64;
pub const RING0_SHM_SLOT_HEADER_BYTES: usize = 32;
pub const RING0_SHM_HEADER_BYTES: usize = 192;
pub const RING0_MAX_SHM_SLOTS: usize = 64;
pub const RING0_MAX_SHM_PAYLOAD_BYTES: u32 = 1024;

/// Bounded per-tick execution quanta across all 5 system loops (prevents livelock & caps WCET).
pub const RING0_MAX_TICK_IRQ: usize = 16;
pub const RING0_MAX_TICK_SQE: usize = 64;
pub const RING0_MAX_TICK_REAP: usize = 8;
pub const RING0_MAX_TICK_SCRUB: usize = 8;
pub const RING0_MAX_PROCMGR_ACTIONS: usize = 16;
pub const RING0_MAX_DEVMGR_PROBES: usize = 16;
pub const RING0_MAX_GOV_ADMISSIONS: usize = 32;
pub const RING0_DRIVER_MAX_BATCH_SQE: usize = 32;
pub const RING0_DRIVER_DRAIN_DEADLINE_TICKS: u64 = 64;
pub const RING0_BLOCK_POLL_SPINS: u32 = 64;
pub const RING0_ACCEL_TDR_TIMEOUT_TICKS: u64 = 128;
pub const RING0_PROCMGR_WATCHDOG_MISS_LIMIT: u32 = 3;
pub const RING0_SELFCHECK_LOOP_TICKS: u32 = 8;
