//! Canonical `RING0_*` constants for ABI v2 (single strict version, no legacy aliases).

/// Strict ABI version (V1 compatibility was removed).
pub const RING0_ABI_VERSION: u16 = 2;

/// Magic headers (ASCII fourcc, little-endian).
pub const RING0_ABI_MAGIC: u32 = u32::from_le_bytes(*b"R0B2");
pub const RING0_BOOT_MAGIC: u32 = u32::from_le_bytes(*b"R0BT");
pub const RING0_FW_ATTEST_MAGIC: u32 = u32::from_le_bytes(*b"R0FW");
pub const RING0_HW_TOPO_MAGIC: u32 = u32::from_le_bytes(*b"R0HW");
pub const RING0_CAP_SLOT_MAGIC: u32 = u32::from_le_bytes(*b"R0CS");
pub const RING0_UNTYPED_MAGIC: u32 = u32::from_le_bytes(*b"R0UN");
pub const RING0_PAGE_GRANT_MAGIC: u32 = u32::from_le_bytes(*b"R0PG");
pub const RING0_DMA_SG_MAGIC: u32 = u32::from_le_bytes(*b"R0DM");
pub const RING0_IOMMU_MAP_MAGIC: u32 = u32::from_le_bytes(*b"R0IM");
pub const RING0_NVME_FDP_MAGIC: u32 = u32::from_le_bytes(*b"R0NF");
pub const RING0_NVME_QUEUE_MAGIC: u32 = u32::from_le_bytes(*b"R0NQ");
pub const RING0_GOV_REQ_MAGIC: u32 = u32::from_le_bytes(*b"R0GQ");
pub const RING0_GOV_VERDICT_MAGIC: u32 = u32::from_le_bytes(*b"R0GV");
pub const RING0_GOV_POLICY_MAGIC: u32 = u32::from_le_bytes(*b"R0GP");
pub const RING0_BUDGET_CTX_MAGIC: u32 = u32::from_le_bytes(*b"R0BC");
pub const RING0_MCP_BUS_MAGIC: u32 = u32::from_le_bytes(*b"MCM2");
pub const RING0_MCP_REPLY_MAGIC: u32 = u32::from_le_bytes(*b"MCR2");
pub const RING0_POLICY_DESC_MAGIC: u32 = u32::from_le_bytes(*b"R0PL");
pub const RING0_GLOBAL_OBJ_MAGIC: u32 = u32::from_le_bytes(*b"R0GO");
pub const RING0_DIAG_MAGIC: u32 = u32::from_le_bytes(*b"R0DG");
pub const RING0_FAULT_MAGIC: u32 = u32::from_le_bytes(*b"R0FL");
pub const RING0_AUDIT_RECEIPT_MAGIC: u32 = u32::from_le_bytes(*b"R0AU");
pub const RING0_SHM_RING_MAGIC: u32 = u32::from_le_bytes(*b"R0S2");
pub const RING0_SHM_PRODUCER_MAGIC: u32 = u32::from_le_bytes(*b"R0P2");
pub const RING0_SHM_CONSUMER_MAGIC: u32 = u32::from_le_bytes(*b"R0C2");
pub const RING0_SHM_CONFIG_MAGIC: u32 = u32::from_le_bytes(*b"R0K2");
pub const RING0_ENDPOINT_MAGIC: u32 = u32::from_le_bytes(*b"R0EP");
pub const RING0_NOTIFICATION_MAGIC: u32 = u32::from_le_bytes(*b"R0NT");
pub const RING0_IPC_BUFFER_MAGIC: u32 = u32::from_le_bytes(*b"R0IB");
pub const RING0_REPLY_MAGIC: u32 = u32::from_le_bytes(*b"R0RP");

/// Architecture IDs.
pub const RING0_ARCH_X86_64: u16 = 1;
pub const RING0_ARCH_AARCH64: u16 = 2;
pub const RING0_ARCH_RISCV64: u16 = 3;

/// Supported page shifts.
pub const RING0_PAGE_SHIFT_4K: u8 = 12;
pub const RING0_PAGE_SHIFT_64K: u8 = 16;
pub const RING0_PAGE_SHIFT_2M: u8 = 21;
pub const RING0_PAGE_SHIFT_1G: u8 = 30;

/// Memory map entry types.
pub const RING0_MEM_TYPE_USABLE: u8 = 1;
pub const RING0_MEM_TYPE_RESERVED: u8 = 2;
pub const RING0_MEM_TYPE_ACPI_RECLAIM: u8 = 3;
pub const RING0_MEM_TYPE_KERNEL_IMAGE: u8 = 4;
pub const RING0_MEM_TYPE_MMIO: u8 = 5;
pub const RING0_MEM_TYPE_FW_RESERVED: u8 = 6;

/// Boot / hardware / firmware flags.
pub const RING0_BOOT_FLAG_ZERO_PTY: u64 = 1 << 0;
pub const RING0_BOOT_FLAG_STRICT_ABI: u64 = 1 << 1;
pub const RING0_BOOT_FLAG_ZERO_ON_ALLOC: u64 = 1 << 2;
pub const RING0_BOOT_FLAG_ALL: u64 = 0x7;
pub const RING0_FW_ATTEST_FLAG_ALL: u32 = 0x7;
pub const RING0_HW_CAP_IOMMU: u32 = 1 << 0;
pub const RING0_HW_CAP_CXL: u32 = 1 << 1;
pub const RING0_HW_CAP_ZNS_FDP: u32 = 1 << 2;
pub const RING0_HW_CAP_ALL: u32 = 0x7;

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
pub const RING0_OBJ_KIND_MAX: u16 = 22;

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
pub const RING0_PAGE_PERM_ALL: u8 = 0x1F;

/// Exposure tiers (u8 wire encoding).
pub const RING0_TIER_T0_READ_ONLY: u8 = 0;
pub const RING0_TIER_T1_REVERSIBLE: u8 = 1;
pub const RING0_TIER_T2_ELEVATED: u8 = 2;
pub const RING0_TIER_MAX: u8 = 2;

/// Principal kinds (u8 wire encoding; must match governance-core ordering).
pub const RING0_PRINCIPAL_HUMAN_CLI: u8 = 0;
pub const RING0_PRINCIPAL_AI_AGENT_MCP: u8 = 1;
pub const RING0_PRINCIPAL_DAEMON_USER: u8 = 2;
pub const RING0_PRINCIPAL_DAEMON_SYS: u8 = 3;
pub const RING0_PRINCIPAL_KERNEL_SERVICE: u8 = 4;
pub const RING0_PRINCIPAL_MAX: u8 = 4;

/// Governance request flags: only safe request hints are accepted; security flags are
/// kernel-derived and any unknown bit is rejected.
pub const RING0_GOV_REQ_FLAG_READ_ONLY_PREVIEW: u16 = 1 << 0;
pub const RING0_GOV_REQ_FLAG_ALLOWED_MASK: u16 = RING0_GOV_REQ_FLAG_READ_ONLY_PREVIEW;

/// Verdict decisions.
pub const RING0_DECISION_DENY: u8 = 0;
pub const RING0_DECISION_ALLOW: u8 = 1;
pub const RING0_DECISION_APPROVAL_REQUIRED: u8 = 2;

/// Approval states.
pub const RING0_APPROVAL_PENDING: u8 = 0;
pub const RING0_APPROVAL_APPROVED: u8 = 1;
pub const RING0_APPROVAL_DENIED: u8 = 2;
pub const RING0_APPROVAL_EXPIRED: u8 = 3;
pub const RING0_APPROVAL_CANCELLED: u8 = 4;
pub const RING0_APPROVAL_CONSUMED: u8 = 5;

/// Approval response decisions (wire encoding in `ElicitationRespondPayloadV2::decision`).
pub const RING0_APPROVAL_DECISION_DENY: u8 = 0;
pub const RING0_APPROVAL_DECISION_APPROVE: u8 = 1;

/// Canonical service domain identifiers (non-zero, distinct per subsystem).
pub const RING0_DOMAIN_VFS: u16 = 1;
pub const RING0_DOMAIN_NS: u16 = 2;
pub const RING0_DOMAIN_GOV: u16 = 3;
pub const RING0_DOMAIN_PLUMBER: u16 = 4;
pub const RING0_DOMAIN_STORAGE: u16 = 5;

/// Canonical typed native operation IDs (`u32`, stable per domain).
pub const RING0_OP_VFS_READ: u32 = 0x0101;
pub const RING0_OP_VFS_STAT: u32 = 0x0102;
pub const RING0_OP_VFS_WRITE: u32 = 0x0103;
pub const RING0_OP_VFS_DELETE: u32 = 0x0104;
pub const RING0_OP_NS_STAT: u32 = 0x0201;
pub const RING0_OP_NS_RFORK: u32 = 0x0202;
pub const RING0_OP_NS_BIND: u32 = 0x0203;
pub const RING0_OP_NS_MOUNT: u32 = 0x0204;
pub const RING0_OP_NS_UNMOUNT: u32 = 0x0205;
pub const RING0_OP_GOV_INSPECT: u32 = 0x0301;
pub const RING0_OP_GOV_APPLY: u32 = 0x0302;
pub const RING0_OP_GOV_ROLLBACK: u32 = 0x0303;
pub const RING0_OP_GOV_BREAK_GLASS: u32 = 0x0304;
pub const RING0_OP_PLUMBER_PUBLISH: u32 = 0x0401;
pub const RING0_OP_PLUMBER_SUBSCRIBE: u32 = 0x0402;
pub const RING0_OP_STORAGE_LIST: u32 = 0x0501;
pub const RING0_OP_STORAGE_OPEN: u32 = 0x0502;
pub const RING0_OP_STORAGE_READ: u32 = 0x0503;
pub const RING0_OP_STORAGE_WRITE_NEW_VERSION: u32 = 0x0504;
pub const RING0_OP_STORAGE_RENAME: u32 = 0x0505;
pub const RING0_OP_STORAGE_SNAPSHOT: u32 = 0x0506;
pub const RING0_OP_STORAGE_DELETE: u32 = 0x0507;
pub const RING0_OP_STORAGE_POOL_INSPECT: u32 = 0x0510;
pub const RING0_OP_STORAGE_POOL_REBALANCE: u32 = 0x0511;
pub const RING0_OP_STORAGE_DISK_ATTACH: u32 = 0x0512;
pub const RING0_OP_STORAGE_DISK_OFFLINE: u32 = 0x0513;
pub const RING0_OP_STORAGE_DISK_FORMAT: u32 = 0x0514;
pub const RING0_OP_STORAGE_CACHE_PLAN: u32 = 0x0520;

/// Reserved high-range canonical TLV tags (`0xFF00..=0xFFFE`) for typed dispatch metadata.
pub const RING0_TLV_TAG_TOOL_ID: u16 = 0xFF01;
pub const RING0_TLV_TAG_OP_MODE: u16 = 0xFF02;
pub const RING0_TLV_TAG_APPROVAL_ID: u16 = 0xFF03;

/// Typed execution mode values encoded under [`RING0_TLV_TAG_OP_MODE`].
pub const RING0_OP_MODE_EXECUTE: u8 = 0;
pub const RING0_OP_MODE_PREVIEW: u8 = 1;
pub const RING0_OP_MODE_QUERY_RECEIPT: u8 = 2;

/// Inline control/structured payload cap for `NativeRequestV2` / `NativeReplyV2` (bytes).
pub const RING0_NATIVE_INLINE_PAYLOAD_MAX: usize = 512;

/// Policy commit kinds.
pub const RING0_POLICY_COMMIT_APPLY: u8 = 1;
pub const RING0_POLICY_COMMIT_ROLLBACK: u8 = 2;
pub const RING0_POLICY_COMMIT_BREAK_GLASS: u8 = 3;

/// MCP bus flags.
pub const RING0_MCP_BUS_FLAG_CANCEL: u16 = 1 << 0;
pub const RING0_MCP_BUS_FLAG_APPROVAL_CHANNEL: u16 = 1 << 1;
pub const RING0_MCP_BUS_FLAG_ALL: u16 = 0x0003;

/// Static tool manifest flags.
pub const RING0_MANIFEST_READ_ONLY: u16 = 1 << 0;
pub const RING0_MANIFEST_DESTRUCTIVE: u16 = 1 << 1;
pub const RING0_MANIFEST_REQUIRES_ELICITATION: u16 = 1 << 2;
pub const RING0_MANIFEST_REQUIRES_GOV_ADMIN: u16 = 1 << 3;
pub const RING0_MANIFEST_ALLOWS_EMPTY_TARGETS: u16 = 1 << 4;
pub const RING0_MANIFEST_ALLOW_SUBPROCESSES: u16 = 1 << 5;
pub const RING0_MANIFEST_FLAG_ALL: u16 = 0x003F;

/// SHM Ring v2 flags and frame kinds.
pub const RING0_SHM_SLOT_FLAG_MCP_BUS: u16 = 1 << 0;
pub const RING0_SHM_SLOT_FLAG_EVENT: u16 = 1 << 1;
pub const RING0_SHM_SLOT_FLAG_ALL: u16 = 0x0003;
pub const RING0_FRAME_KIND_GOV_REQ_V2: u16 = 1;
pub const RING0_FRAME_KIND_GOV_VERDICT_V2: u16 = 2;
pub const RING0_FRAME_KIND_GOV_POLICY_COMMIT_V2: u16 = 3;
pub const RING0_FRAME_KIND_MCP_BUS_V2: u16 = 4;
pub const RING0_FRAME_KIND_DIAG_V2: u16 = 5;
pub const RING0_FRAME_KIND_AUDIT_V2: u16 = 6;
pub const RING0_FRAME_KIND_TYPED_SQE_V2: u16 = 7;
pub const RING0_FRAME_KIND_TYPED_CQE_V2: u16 = 8;
pub const RING0_FRAME_KIND_MAX: u16 = 8;

/// MCP opcodes (`u16`, stable; grouped by subsystem).
pub const RING0_MCP_OP_PING: u16 = 0x0001;
pub const RING0_MCP_OP_INITIALIZE: u16 = 0x0002;
pub const RING0_MCP_OP_CAPABILITIES_QUERY: u16 = 0x0003;
pub const RING0_MCP_OP_TOOLS_LIST: u16 = 0x0004;
pub const RING0_MCP_OP_RESOURCES_LIST: u16 = 0x0005;
pub const RING0_MCP_OP_CAP_TRANSFER: u16 = 0x0010;
pub const RING0_MCP_OP_CAP_ATTENUATE: u16 = 0x0011;
pub const RING0_MCP_OP_CAP_REVOKE: u16 = 0x0012;
pub const RING0_MCP_OP_CAP_DELETE: u16 = 0x0013;
pub const RING0_MCP_OP_CAP_CLUNK: u16 = 0x0014;
pub const RING0_MCP_OP_UNTYPED_RETYPE: u16 = 0x0015;
pub const RING0_MCP_OP_UNTYPED_REVOKE: u16 = 0x0016;
pub const RING0_MCP_OP_VSPACE_MAP: u16 = 0x0017;
pub const RING0_MCP_OP_VSPACE_UNMAP: u16 = 0x0018;
pub const RING0_MCP_OP_ASID_ASSIGN: u16 = 0x0019;
pub const RING0_MCP_OP_IOMMU_MAP: u16 = 0x001A;
pub const RING0_MCP_OP_IOMMU_UNMAP: u16 = 0x001B;
pub const RING0_MCP_OP_IOMMU_INVALIDATE: u16 = 0x001C;
pub const RING0_MCP_OP_IRQ_GET: u16 = 0x001D;
pub const RING0_MCP_OP_IRQ_ACK: u16 = 0x001E;
pub const RING0_MCP_OP_SHM_ALLOC: u16 = 0x001F;
pub const RING0_MCP_OP_TOOLS_CALL: u16 = 0x0030;
pub const RING0_MCP_OP_RESOURCES_READ: u16 = 0x0031;
pub const RING0_MCP_OP_RESOURCES_WRITE_CTL: u16 = 0x0032;
pub const RING0_MCP_OP_RESOURCES_SUBSCRIBE: u16 = 0x0033;
pub const RING0_MCP_OP_RESOURCES_UNSUBSCRIBE: u16 = 0x0034;
pub const RING0_MCP_OP_PROGRESS_NOTIFY: u16 = 0x0035;
pub const RING0_MCP_OP_LIST_CHANGED_NOTIFY: u16 = 0x0036;
pub const RING0_MCP_OP_ELICITATION_CREATE_REQUEST: u16 = 0x0050;
pub const RING0_MCP_OP_ELICITATION_RESPOND: u16 = 0x0051;
pub const RING0_MCP_OP_POLICY_INSPECT: u16 = 0x0052;
pub const RING0_MCP_OP_POLICY_APPLY: u16 = 0x0053;
pub const RING0_MCP_OP_POLICY_ROLLBACK: u16 = 0x0054;
pub const RING0_MCP_OP_POLICY_ADMIN_BREAK_GLASS: u16 = 0x0055;
pub const RING0_MCP_OP_BUDGET_CHARGE: u16 = 0x0056;
pub const RING0_MCP_OP_NS_STAT: u16 = 0x0060;
pub const RING0_MCP_OP_NS_RFORK: u16 = 0x0061;
pub const RING0_MCP_OP_NS_BIND: u16 = 0x0062;
pub const RING0_MCP_OP_NS_MOUNT: u16 = 0x0063;
pub const RING0_MCP_OP_NS_UNMOUNT: u16 = 0x0064;
pub const RING0_MCP_OP_PLUMB_PUBLISH: u16 = 0x0065;
pub const RING0_MCP_OP_PLUMB_SUBSCRIBE: u16 = 0x0066;
pub const RING0_MCP_OP_DIAG_EMIT: u16 = 0x0070;
pub const RING0_MCP_OP_CANCEL_NOTIFY: u16 = 0x0071;
pub const RING0_MCP_OP_FAULT_REPORT: u16 = 0x0072;

/// No-tool schema id.
pub const RING0_SCHEMA_ID_NONE: u16 = 0;

/// Strict capacity and protocol limits.
pub const RING0_MAX_URI_BYTES: usize = 256;
pub const RING0_MAX_SCHEME_BYTES: usize = 32;
pub const RING0_MAX_AUTHORITY_BYTES: usize = 64;
pub const RING0_MAX_CANONICAL_ARGS_BYTES: usize = 2048;
pub const RING0_MAX_MCP_PAYLOAD_BYTES: usize = 4096;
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
pub const RING0_MAX_AUDIT_ENTRIES: usize = 256;
pub const RING0_MAX_LKG_SNAPSHOTS: usize = 8;
pub const RING0_MAX_PLUMBER_SUBSCRIBERS: usize = 16;
pub const RING0_MAX_PLUMBER_EVENTS: usize = 32;
pub const RING0_MAX_PLUMB_HOPS: u8 = 4;
pub const RING0_MAX_PLUMB_ATTR_BYTES: usize = 512;
pub const RING0_MAX_POLICY_PREFIXES: usize = 8;
pub const RING0_MAX_POLICY_CEILINGS: usize = 8;
pub const RING0_MAX_POLICY_BINDINGS: usize = 6;
pub const RING0_POLICY_URI_BYTES: usize = 64;
pub const RING0_POLICY_ID_BYTES: usize = 64;
pub const RING0_POLICY_SCHEMA_VERSION: u32 = 2;
pub const RING0_MAX_JSON_FRAME_BYTES: usize = 64 * 1024;
pub const RING0_JSON_MAX_DEPTH: usize = 16;
pub const RING0_JSON_MAX_CONTAINER_ITEMS: usize = 1024;
pub const RING0_JSON_MAX_STRING_BYTES: usize = 16 * 1024;
pub const RING0_MAX_CHAIN_TTL_SECS: i64 = 3600;
pub const RING0_MAX_DELEGATION_DEPTH: u8 = 8;
pub const RING0_MAX_BUDGET_DEPTH: u8 = 8;
pub const RING0_SHM_CACHE_LINE_BYTES: usize = 64;
pub const RING0_SHM_SLOT_HEADER_BYTES: usize = 32;
pub const RING0_SHM_HEADER_BYTES: usize = 192;
pub const RING0_MAX_SHM_SLOTS: usize = 64;
pub const RING0_MAX_SHM_PAYLOAD_BYTES: u32 = 1024;
