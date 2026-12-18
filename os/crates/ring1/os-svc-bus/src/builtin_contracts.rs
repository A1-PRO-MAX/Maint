//! Single-source-of-truth canonical Native OS IDL built-in operation contracts (`0` unsafe, `0` alloc).
//!
//! Shared identically by Ring 1 `IdlSchemaRegistry`, Ring 2 `os-console` (zero hardcoded command
//! tables inside `os-console`), AI agent constrained schemas, and offline `os-idl-gen` codegen.

use os_abi::constants::{
    RING0_CAP_RIGHT_CONFIGURE, RING0_CAP_RIGHT_INVOKE, RING0_CAP_RIGHT_READ, RING0_CAP_RIGHT_WRITE,
    RING0_DOMAIN_COMPOSITOR, RING0_DOMAIN_CONSOLE, RING0_DOMAIN_DEVMGR, RING0_DOMAIN_FIRMWARE,
    RING0_DOMAIN_GOV, RING0_DOMAIN_IDL_REGISTRY, RING0_DOMAIN_NS, RING0_DOMAIN_PROCMGR,
    RING0_DOMAIN_STORAGE, RING0_DOMAIN_USER_PROCMGR, RING0_IDL_CONTRACT_CANCELLABLE,
    RING0_IDL_CONTRACT_IDEMPOTENT, RING0_IDL_CONTRACT_REQUIRES_APPROVAL,
    RING0_IDL_CONTRACT_REVERSIBLE, RING0_IDL_CONTRACT_SUPPORTS_PREVIEW,
    RING0_IDL_EFFECT_DESTRUCTIVE, RING0_IDL_EFFECT_MUTATE_PERSISTENT,
    RING0_IDL_EFFECT_PRIVILEGED_POLICY, RING0_IDL_EFFECT_READ_ONLY,
    RING0_IDL_EFFECT_WRITE_EPHEMERAL, RING0_OP_COMPOSITOR_STATS, RING0_OP_CONSOLE_CLEAR,
    RING0_OP_CONSOLE_HELP, RING0_OP_CONSOLE_POWER_HALT, RING0_OP_CONSOLE_STATUS,
    RING0_OP_CONSOLE_THEME, RING0_OP_DEVMGR_PROBE, RING0_OP_DEVMGR_TREE,
    RING0_OP_FW_TELEMETRY_READ, RING0_OP_GOV_INSPECT, RING0_OP_IDL_SCHEMA_INSPECT,
    RING0_OP_IDL_SCHEMA_LIST, RING0_OP_NS_STAT, RING0_OP_PROCMGR_INSPECT,
    RING0_OP_PROCMGR_MEM_STATS, RING0_OP_PROCMGR_SCHED_STATS, RING0_OP_STORAGE_CACHE_PLAN,
    RING0_OP_STORAGE_DISK_FORMAT, RING0_OP_STORAGE_DISK_LIST, RING0_OP_STORAGE_GROWTH_QUERY,
    RING0_OP_STORAGE_POOL_INSPECT, RING0_OP_STORAGE_SNAPSHOT, RING0_OP_USER_JOB_CANCEL,
    RING0_OP_USER_JOBS_LIST, RING0_TIER_T0_READ_ONLY, RING0_TIER_T1_REVERSIBLE,
    RING0_TIER_T2_ELEVATED,
};
use os_abi::native_bus::NativeOpKind;

pub use crate::builtin_lookup::{
    build_builtin_idl_contract_at, lookup_builtin_hot, lookup_builtin_param,
    write_builtin_idl_contracts,
};

/// Total number of canonical built-in OS IDL operations (22 core + 2 Ring 2 user job ops).
pub const BUILTIN_IDL_COUNT: usize = 24;

/// Lightweight compile-time hot index entry (strictly lexicographically sorted by `name`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BuiltinContractHot {
    pub name: &'static str,
    pub summary: &'static str,
    pub domain_id: u16,
    pub operation_id: u32,
    pub op_kind: NativeOpKind,
    pub required_tier: u8,
    pub effect_bits: u32,
    pub contract_flags: u16,
    pub required_rights: u32,
}

const F_RO: u16 = RING0_IDL_CONTRACT_IDEMPOTENT | RING0_IDL_CONTRACT_SUPPORTS_PREVIEW;
const F_T1: u16 = RING0_IDL_CONTRACT_SUPPORTS_PREVIEW
    | RING0_IDL_CONTRACT_CANCELLABLE
    | RING0_IDL_CONTRACT_REVERSIBLE;
const F_T2: u16 = RING0_IDL_CONTRACT_SUPPORTS_PREVIEW | RING0_IDL_CONTRACT_REQUIRES_APPROVAL;

const fn ro(
    name: &'static str,
    summary: &'static str,
    domain_id: u16,
    operation_id: u32,
    op_kind: NativeOpKind,
) -> BuiltinContractHot {
    BuiltinContractHot {
        name,
        summary,
        domain_id,
        operation_id,
        op_kind,
        required_tier: RING0_TIER_T0_READ_ONLY,
        effect_bits: RING0_IDL_EFFECT_READ_ONLY,
        contract_flags: F_RO,
        required_rights: RING0_CAP_RIGHT_READ,
    }
}

/// Strictly lexicographically sorted SSOT built-in IDL operation table.
pub const BUILTIN_CONTRACTS_HOT: [BuiltinContractHot; BUILTIN_IDL_COUNT] = [
    ro(
        "compositor.stats",
        "Inspect DOD compositor direct-blit hits, layers, and occlusions",
        RING0_DOMAIN_COMPOSITOR,
        RING0_OP_COMPOSITOR_STATS,
        NativeOpKind::Read,
    ),
    BuiltinContractHot {
        name: "console.clear",
        summary: "Clear structured interactive console viewport",
        domain_id: RING0_DOMAIN_CONSOLE,
        operation_id: RING0_OP_CONSOLE_CLEAR,
        op_kind: NativeOpKind::Execute,
        required_tier: RING0_TIER_T0_READ_ONLY,
        effect_bits: RING0_IDL_EFFECT_WRITE_EPHEMERAL,
        contract_flags: RING0_IDL_CONTRACT_IDEMPOTENT,
        required_rights: RING0_CAP_RIGHT_INVOKE,
    },
    ro(
        "console.help",
        "List capability-scoped IDL operations and parameter schemas",
        RING0_DOMAIN_CONSOLE,
        RING0_OP_CONSOLE_HELP,
        NativeOpKind::Discover,
    ),
    BuiltinContractHot {
        name: "console.theme",
        summary: "Switch active fullscreen console theme preset at runtime",
        domain_id: RING0_DOMAIN_CONSOLE,
        operation_id: RING0_OP_CONSOLE_THEME,
        op_kind: NativeOpKind::Execute,
        required_tier: RING0_TIER_T0_READ_ONLY,
        effect_bits: RING0_IDL_EFFECT_WRITE_EPHEMERAL,
        contract_flags: RING0_IDL_CONTRACT_IDEMPOTENT,
        required_rights: RING0_CAP_RIGHT_INVOKE,
    },
    ro(
        "dev.list",
        "Snapshot sealed Ring 0 read-only hardware device inventory",
        RING0_DOMAIN_DEVMGR,
        RING0_OP_DEVMGR_PROBE,
        NativeOpKind::Read,
    ),
    ro(
        "dev.tree",
        "Inspect unified 5-class device manager driver binding topology",
        RING0_DOMAIN_DEVMGR,
        RING0_OP_DEVMGR_TREE,
        NativeOpKind::Read,
    ),
    ro(
        "disk.list",
        "Enumerate physical/virtual block disks, media profiles, and state",
        RING0_DOMAIN_STORAGE,
        RING0_OP_STORAGE_DISK_LIST,
        NativeOpKind::Read,
    ),
    ro(
        "fw.list",
        "Snapshot validated ACPI/SMBIOS/TPM2 firmware inventory nodes",
        RING0_DOMAIN_FIRMWARE,
        RING0_OP_FW_TELEMETRY_READ,
        NativeOpKind::Read,
    ),
    ro(
        "gov.policy.inspect",
        "Inspect active Ring 1 governance policy epoch and ceilings",
        RING0_DOMAIN_GOV,
        RING0_OP_GOV_INSPECT,
        NativeOpKind::Read,
    ),
    ro(
        "idl.inspect",
        "Inspect full machine-readable IDL contract and SHA-256",
        RING0_DOMAIN_IDL_REGISTRY,
        RING0_OP_IDL_SCHEMA_INSPECT,
        NativeOpKind::Read,
    ),
    ro(
        "idl.list",
        "Enumerate registered Native OS IDL schemas and fingerprints",
        RING0_DOMAIN_IDL_REGISTRY,
        RING0_OP_IDL_SCHEMA_LIST,
        NativeOpKind::Discover,
    ),
    BuiltinContractHot {
        name: "job.cancel",
        summary: "Cancel active Ring 2 user job or pipeline group in session",
        domain_id: RING0_DOMAIN_USER_PROCMGR,
        operation_id: RING0_OP_USER_JOB_CANCEL,
        op_kind: NativeOpKind::Execute,
        required_tier: RING0_TIER_T0_READ_ONLY,
        effect_bits: RING0_IDL_EFFECT_WRITE_EPHEMERAL,
        contract_flags: RING0_IDL_CONTRACT_IDEMPOTENT | RING0_IDL_CONTRACT_CANCELLABLE,
        required_rights: RING0_CAP_RIGHT_INVOKE,
    },
    ro(
        "jobs.list",
        "Inspect active Ring 2 user session jobs and pipeline groups",
        RING0_DOMAIN_USER_PROCMGR,
        RING0_OP_USER_JOBS_LIST,
        NativeOpKind::Read,
    ),
    ro(
        "mem.stats",
        "Inspect Ring 0 private/shared memory commit and slab stats",
        RING0_DOMAIN_PROCMGR,
        RING0_OP_PROCMGR_MEM_STATS,
        NativeOpKind::Read,
    ),
    ro(
        "ns.mounts.stat",
        "Inspect per-session namespace bindings and mount epoch",
        RING0_DOMAIN_NS,
        RING0_OP_NS_STAT,
        NativeOpKind::Read,
    ),
    BuiltinContractHot {
        name: "power.halt",
        summary: "Orderly Ring 0 quiesce and machine halt (T2 approval)",
        domain_id: RING0_DOMAIN_CONSOLE,
        operation_id: RING0_OP_CONSOLE_POWER_HALT,
        op_kind: NativeOpKind::Execute,
        required_tier: RING0_TIER_T2_ELEVATED,
        effect_bits: RING0_IDL_EFFECT_DESTRUCTIVE | RING0_IDL_EFFECT_PRIVILEGED_POLICY,
        contract_flags: F_T2,
        required_rights: RING0_CAP_RIGHT_CONFIGURE | RING0_CAP_RIGHT_INVOKE,
    },
    ro(
        "proc.list",
        "Inspect active Ring 1 services, isolated drivers, and health",
        RING0_DOMAIN_PROCMGR,
        RING0_OP_PROCMGR_INSPECT,
        NativeOpKind::Read,
    ),
    ro(
        "sched.stats",
        "Inspect Ring 0 CpuCoreScheduler and Ring 1 AsyncTaskScheduler",
        RING0_DOMAIN_PROCMGR,
        RING0_OP_PROCMGR_SCHED_STATS,
        NativeOpKind::Read,
    ),
    ro(
        "storage.cache.plan",
        "Preview bounded cache reclaim plan with TTL and byte budget",
        RING0_DOMAIN_STORAGE,
        RING0_OP_STORAGE_CACHE_PLAN,
        NativeOpKind::Preview,
    ),
    BuiltinContractHot {
        name: "storage.disk.format",
        summary: "Format target block device (T2 destructive; approval required)",
        domain_id: RING0_DOMAIN_STORAGE,
        operation_id: RING0_OP_STORAGE_DISK_FORMAT,
        op_kind: NativeOpKind::Execute,
        required_tier: RING0_TIER_T2_ELEVATED,
        effect_bits: RING0_IDL_EFFECT_MUTATE_PERSISTENT | RING0_IDL_EFFECT_DESTRUCTIVE,
        contract_flags: F_T2,
        required_rights: RING0_CAP_RIGHT_WRITE | RING0_CAP_RIGHT_CONFIGURE,
    },
    ro(
        "storage.growth",
        "Explain storage growth by domain, purpose, and retained refs",
        RING0_DOMAIN_STORAGE,
        RING0_OP_STORAGE_GROWTH_QUERY,
        NativeOpKind::Read,
    ),
    BuiltinContractHot {
        name: "storage.object.snapshot",
        summary: "Create immutable CoW versioned storage snapshot (T1)",
        domain_id: RING0_DOMAIN_STORAGE,
        operation_id: RING0_OP_STORAGE_SNAPSHOT,
        op_kind: NativeOpKind::Execute,
        required_tier: RING0_TIER_T1_REVERSIBLE,
        effect_bits: RING0_IDL_EFFECT_MUTATE_PERSISTENT,
        contract_flags: F_T1,
        required_rights: RING0_CAP_RIGHT_WRITE,
    },
    ro(
        "storage.pool.inspect",
        "Inspect storage pool health, quotas, and S0 commit epoch",
        RING0_DOMAIN_STORAGE,
        RING0_OP_STORAGE_POOL_INSPECT,
        NativeOpKind::Read,
    ),
    ro(
        "sys.status",
        "Display live kernel telemetry, memory commit, and CPU status",
        RING0_DOMAIN_CONSOLE,
        RING0_OP_CONSOLE_STATUS,
        NativeOpKind::Read,
    ),
];
