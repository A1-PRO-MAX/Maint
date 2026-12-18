//! Single-source-of-truth canonical Native OS IDL built-in operation contracts (`0` unsafe, `0` alloc).
//!
//! Shared identically by Ring 1 `IdlSchemaRegistry`, Ring 2 `os-console` (zero hardcoded command
//! tables inside `os-console`), AI agent constrained schemas, and offline `os-idl-gen` codegen.

use os_abi::constants::{
    DOMAIN_COMPOSITOR, DOMAIN_CONSOLE, DOMAIN_DEVMGR, DOMAIN_FIRMWARE, DOMAIN_GOV,
    DOMAIN_IDL_REGISTRY, DOMAIN_NS, DOMAIN_PROCMGR, DOMAIN_STORAGE, DOMAIN_USER_PROCMGR,
    IDL_CONTRACT_CANCELLABLE, IDL_CONTRACT_IDEMPOTENT, IDL_CONTRACT_REQUIRES_APPROVAL,
    IDL_CONTRACT_REVERSIBLE, IDL_CONTRACT_SUPPORTS_PREVIEW, IDL_EFFECT_DESTRUCTIVE,
    IDL_EFFECT_MUTATE_PERSISTENT, IDL_EFFECT_PRIVILEGED_POLICY, IDL_EFFECT_READ_ONLY,
    IDL_EFFECT_WRITE_EPHEMERAL, KERN_CAP_RIGHT_CONFIGURE, KERN_CAP_RIGHT_INVOKE,
    KERN_CAP_RIGHT_READ, KERN_CAP_RIGHT_WRITE, OP_COMPOSITOR_STATS, OP_CONSOLE_CLEAR,
    OP_CONSOLE_HELP, OP_CONSOLE_POWER_HALT, OP_CONSOLE_STATUS, OP_CONSOLE_THEME, OP_DEVMGR_PROBE,
    OP_DEVMGR_TREE, OP_FW_TELEMETRY_READ, OP_GOV_INSPECT, OP_IDL_SCHEMA_INSPECT,
    OP_IDL_SCHEMA_LIST, OP_NS_STAT, OP_NS_WORKSPACE_ACTIVATE, OP_PROCMGR_INSPECT,
    OP_PROCMGR_MEM_STATS, OP_PROCMGR_SCHED_STATS, OP_STORAGE_CACHE_PLAN, OP_STORAGE_DISK_FORMAT,
    OP_STORAGE_DISK_LIST, OP_STORAGE_GROWTH_QUERY, OP_STORAGE_MOUNT, OP_STORAGE_POOL_INSPECT,
    OP_STORAGE_SNAPSHOT, OP_STORAGE_UNMOUNT, OP_USER_JOB_CANCEL, OP_USER_JOBS_LIST,
    SVC_TIER_T0_READ_ONLY, SVC_TIER_T1_REVERSIBLE, SVC_TIER_T2_ELEVATED,
};
use os_abi::native_bus::NativeOpKind;

pub use crate::builtin_lookup::{
    build_builtin_idl_contract_at, lookup_builtin_hot, lookup_builtin_param,
    write_builtin_idl_contracts,
};

/// Total number of canonical built-in OS IDL operations (25 core + 2 Ring 2 user job ops).
pub const BUILTIN_IDL_COUNT: usize = 27;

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

const F_RO: u16 = IDL_CONTRACT_IDEMPOTENT | IDL_CONTRACT_SUPPORTS_PREVIEW;
const F_T1: u16 =
    IDL_CONTRACT_SUPPORTS_PREVIEW | IDL_CONTRACT_CANCELLABLE | IDL_CONTRACT_REVERSIBLE;
const F_T2: u16 = IDL_CONTRACT_SUPPORTS_PREVIEW | IDL_CONTRACT_REQUIRES_APPROVAL;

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
        required_tier: SVC_TIER_T0_READ_ONLY,
        effect_bits: IDL_EFFECT_READ_ONLY,
        contract_flags: F_RO,
        required_rights: KERN_CAP_RIGHT_READ,
    }
}

/// Strictly lexicographically sorted SSOT built-in IDL operation table.
pub const BUILTIN_CONTRACTS_HOT: [BuiltinContractHot; BUILTIN_IDL_COUNT] = [
    ro(
        "compositor.stats",
        "Inspect compositor direct-blit hits, layers, and occlusions",
        DOMAIN_COMPOSITOR,
        OP_COMPOSITOR_STATS,
        NativeOpKind::Read,
    ),
    BuiltinContractHot {
        name: "console.clear",
        summary: "Clear structured interactive console viewport",
        domain_id: DOMAIN_CONSOLE,
        operation_id: OP_CONSOLE_CLEAR,
        op_kind: NativeOpKind::Execute,
        required_tier: SVC_TIER_T0_READ_ONLY,
        effect_bits: IDL_EFFECT_WRITE_EPHEMERAL,
        contract_flags: IDL_CONTRACT_IDEMPOTENT,
        required_rights: KERN_CAP_RIGHT_INVOKE,
    },
    ro(
        "console.help",
        "List capability-scoped IDL operations and parameter schemas",
        DOMAIN_CONSOLE,
        OP_CONSOLE_HELP,
        NativeOpKind::Discover,
    ),
    BuiltinContractHot {
        name: "console.theme",
        summary: "Switch active fullscreen console theme preset at runtime",
        domain_id: DOMAIN_CONSOLE,
        operation_id: OP_CONSOLE_THEME,
        op_kind: NativeOpKind::Execute,
        required_tier: SVC_TIER_T0_READ_ONLY,
        effect_bits: IDL_EFFECT_WRITE_EPHEMERAL,
        contract_flags: IDL_CONTRACT_IDEMPOTENT,
        required_rights: KERN_CAP_RIGHT_INVOKE,
    },
    ro(
        "dev.list",
        "Snapshot sealed Ring 0 read-only hardware device inventory",
        DOMAIN_DEVMGR,
        OP_DEVMGR_PROBE,
        NativeOpKind::Read,
    ),
    ro(
        "dev.tree",
        "Inspect unified 5-class device manager driver binding topology",
        DOMAIN_DEVMGR,
        OP_DEVMGR_TREE,
        NativeOpKind::Read,
    ),
    ro(
        "disk.list",
        "Enumerate physical/virtual block disks, media profiles, and state",
        DOMAIN_STORAGE,
        OP_STORAGE_DISK_LIST,
        NativeOpKind::Read,
    ),
    ro(
        "fw.list",
        "Snapshot validated ACPI/SMBIOS/TPM2 firmware inventory nodes",
        DOMAIN_FIRMWARE,
        OP_FW_TELEMETRY_READ,
        NativeOpKind::Read,
    ),
    ro(
        "gov.policy.inspect",
        "Inspect active Ring 1 governance policy epoch and ceilings",
        DOMAIN_GOV,
        OP_GOV_INSPECT,
        NativeOpKind::Read,
    ),
    ro(
        "idl.inspect",
        "Inspect full machine-readable IDL contract and SHA-256",
        DOMAIN_IDL_REGISTRY,
        OP_IDL_SCHEMA_INSPECT,
        NativeOpKind::Read,
    ),
    ro(
        "idl.list",
        "Enumerate registered Native OS IDL schemas and fingerprints",
        DOMAIN_IDL_REGISTRY,
        OP_IDL_SCHEMA_LIST,
        NativeOpKind::Discover,
    ),
    BuiltinContractHot {
        name: "job.cancel",
        summary: "Cancel active Ring 2 user job or pipeline group in session",
        domain_id: DOMAIN_USER_PROCMGR,
        operation_id: OP_USER_JOB_CANCEL,
        op_kind: NativeOpKind::Execute,
        required_tier: SVC_TIER_T0_READ_ONLY,
        effect_bits: IDL_EFFECT_WRITE_EPHEMERAL,
        contract_flags: IDL_CONTRACT_IDEMPOTENT | IDL_CONTRACT_CANCELLABLE,
        required_rights: KERN_CAP_RIGHT_INVOKE,
    },
    ro(
        "jobs.list",
        "Inspect active Ring 2 user session jobs and pipeline groups",
        DOMAIN_USER_PROCMGR,
        OP_USER_JOBS_LIST,
        NativeOpKind::Read,
    ),
    ro(
        "mem.stats",
        "Inspect Ring 0 private/shared memory commit and slab stats",
        DOMAIN_PROCMGR,
        OP_PROCMGR_MEM_STATS,
        NativeOpKind::Read,
    ),
    ro(
        "ns.mounts.stat",
        "Inspect per-session namespace bindings and mount epoch",
        DOMAIN_NS,
        OP_NS_STAT,
        NativeOpKind::Read,
    ),
    BuiltinContractHot {
        name: "power.halt",
        summary: "Orderly Ring 0 quiesce and machine halt (T2 approval)",
        domain_id: DOMAIN_CONSOLE,
        operation_id: OP_CONSOLE_POWER_HALT,
        op_kind: NativeOpKind::Execute,
        required_tier: SVC_TIER_T2_ELEVATED,
        effect_bits: IDL_EFFECT_DESTRUCTIVE | IDL_EFFECT_PRIVILEGED_POLICY,
        contract_flags: F_T2,
        required_rights: KERN_CAP_RIGHT_CONFIGURE | KERN_CAP_RIGHT_INVOKE,
    },
    ro(
        "proc.list",
        "Inspect active Ring 1 services, isolated drivers, and health",
        DOMAIN_PROCMGR,
        OP_PROCMGR_INSPECT,
        NativeOpKind::Read,
    ),
    ro(
        "sched.stats",
        "Inspect Ring 0 CpuCoreScheduler and Ring 1 AsyncTaskScheduler",
        DOMAIN_PROCMGR,
        OP_PROCMGR_SCHED_STATS,
        NativeOpKind::Read,
    ),
    ro(
        "storage.cache.plan",
        "Preview bounded cache reclaim plan with TTL and byte budget",
        DOMAIN_STORAGE,
        OP_STORAGE_CACHE_PLAN,
        NativeOpKind::Preview,
    ),
    BuiltinContractHot {
        name: "storage.disk.format",
        summary: "Format target block device (T2 destructive; approval required)",
        domain_id: DOMAIN_STORAGE,
        operation_id: OP_STORAGE_DISK_FORMAT,
        op_kind: NativeOpKind::Execute,
        required_tier: SVC_TIER_T2_ELEVATED,
        effect_bits: IDL_EFFECT_MUTATE_PERSISTENT | IDL_EFFECT_DESTRUCTIVE,
        contract_flags: F_T2,
        required_rights: KERN_CAP_RIGHT_WRITE | KERN_CAP_RIGHT_CONFIGURE,
    },
    ro(
        "storage.growth",
        "Explain storage growth by domain, purpose, and retained refs",
        DOMAIN_STORAGE,
        OP_STORAGE_GROWTH_QUERY,
        NativeOpKind::Read,
    ),
    BuiltinContractHot {
        name: "storage.mount",
        summary: "Mount an online volume into the active session namespace (T1)",
        domain_id: DOMAIN_STORAGE,
        operation_id: OP_STORAGE_MOUNT,
        op_kind: NativeOpKind::Execute,
        required_tier: SVC_TIER_T1_REVERSIBLE,
        effect_bits: IDL_EFFECT_MUTATE_PERSISTENT,
        contract_flags: F_T1,
        required_rights: KERN_CAP_RIGHT_WRITE | KERN_CAP_RIGHT_CONFIGURE,
    },
    BuiltinContractHot {
        name: "storage.object.snapshot",
        summary: "Create immutable CoW versioned storage snapshot (T1)",
        domain_id: DOMAIN_STORAGE,
        operation_id: OP_STORAGE_SNAPSHOT,
        op_kind: NativeOpKind::Execute,
        required_tier: SVC_TIER_T1_REVERSIBLE,
        effect_bits: IDL_EFFECT_MUTATE_PERSISTENT,
        contract_flags: F_T1,
        required_rights: KERN_CAP_RIGHT_WRITE,
    },
    ro(
        "storage.pool.inspect",
        "Inspect storage pool health, quotas, and S0 commit epoch",
        DOMAIN_STORAGE,
        OP_STORAGE_POOL_INSPECT,
        NativeOpKind::Read,
    ),
    BuiltinContractHot {
        name: "storage.unmount",
        summary: "Unmount a mounted volume target from the active namespace (T1)",
        domain_id: DOMAIN_STORAGE,
        operation_id: OP_STORAGE_UNMOUNT,
        op_kind: NativeOpKind::Execute,
        required_tier: SVC_TIER_T1_REVERSIBLE,
        effect_bits: IDL_EFFECT_MUTATE_PERSISTENT,
        contract_flags: F_T1,
        required_rights: KERN_CAP_RIGHT_WRITE | KERN_CAP_RIGHT_CONFIGURE,
    },
    ro(
        "sys.status",
        "Display live kernel telemetry, memory commit, and CPU status",
        DOMAIN_CONSOLE,
        OP_CONSOLE_STATUS,
        NativeOpKind::Read,
    ),
    BuiltinContractHot {
        name: "workspace.activate",
        summary: "Resolve dependencies and activate a typed session workspace (T1)",
        domain_id: DOMAIN_NS,
        operation_id: OP_NS_WORKSPACE_ACTIVATE,
        op_kind: NativeOpKind::Execute,
        required_tier: SVC_TIER_T1_REVERSIBLE,
        effect_bits: IDL_EFFECT_WRITE_EPHEMERAL,
        contract_flags: F_T1,
        required_rights: KERN_CAP_RIGHT_INVOKE | KERN_CAP_RIGHT_CONFIGURE,
    },
];
