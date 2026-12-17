//! Single-source-of-truth canonical Native OS IDL built-in operation contracts (`0` unsafe, `0` alloc).
//!
//! Shared identically by Ring 1 `IdlSchemaRegistry`, Ring 2 `os-console` (zero hardcoded command
//! tables inside `os-console`), AI agent constrained schemas, and offline `os-idl-gen` codegen.

use os_abi::constants::{
    RING0_CAP_RIGHT_CONFIGURE, RING0_CAP_RIGHT_INVOKE, RING0_CAP_RIGHT_READ, RING0_CAP_RIGHT_WRITE,
    RING0_DOMAIN_CONSOLE, RING0_DOMAIN_DEVMGR, RING0_DOMAIN_FIRMWARE, RING0_DOMAIN_GOV,
    RING0_DOMAIN_IDL_REGISTRY, RING0_DOMAIN_NS, RING0_DOMAIN_PROCMGR, RING0_DOMAIN_STORAGE,
    RING0_IDL_CONTRACT_CANCELLABLE, RING0_IDL_CONTRACT_IDEMPOTENT,
    RING0_IDL_CONTRACT_REQUIRES_APPROVAL, RING0_IDL_CONTRACT_REVERSIBLE,
    RING0_IDL_CONTRACT_SUPPORTS_PREVIEW, RING0_IDL_EFFECT_DESTRUCTIVE,
    RING0_IDL_EFFECT_MUTATE_PERSISTENT, RING0_IDL_EFFECT_PRIVILEGED_POLICY,
    RING0_IDL_EFFECT_READ_ONLY, RING0_IDL_EFFECT_WRITE_EPHEMERAL, RING0_IDL_MAX_PARAMS,
    RING0_IDL_PARAM_HAS_BOUNDS, RING0_IDL_PARAM_REQUIRED, RING0_OBJ_DEVICE, RING0_OP_CONSOLE_CLEAR,
    RING0_OP_CONSOLE_HELP, RING0_OP_CONSOLE_POWER_HALT, RING0_OP_CONSOLE_STATUS,
    RING0_OP_DEVMGR_PROBE, RING0_OP_FW_TELEMETRY_READ, RING0_OP_GOV_INSPECT,
    RING0_OP_IDL_SCHEMA_INSPECT, RING0_OP_IDL_SCHEMA_LIST, RING0_OP_NS_STAT,
    RING0_OP_PROCMGR_INSPECT, RING0_OP_STORAGE_CACHE_PLAN, RING0_OP_STORAGE_DISK_FORMAT,
    RING0_OP_STORAGE_POOL_INSPECT, RING0_OP_STORAGE_SNAPSHOT, RING0_TIER_T0_READ_ONLY,
    RING0_TIER_T1_REVERSIBLE, RING0_TIER_T2_ELEVATED,
};
use os_abi::idl::{
    IdlEffectMask, IdlOpContractV2, IdlParamSpecV2, IdlPrimitiveType, copy_fixed_ascii,
};
use os_abi::native_bus::NativeOpKind;

/// Total number of canonical built-in OS IDL operations.
pub const BUILTIN_IDL_COUNT: usize = 15;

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

/// Strictly sorted SSOT built-in IDL operation table (used for O(log N) Eytzinger lookup).
pub const BUILTIN_CONTRACTS_HOT: [BuiltinContractHot; BUILTIN_IDL_COUNT] = [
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
    BuiltinContractHot {
        name: "console.help",
        summary: "List capability-scoped IDL operations and parameter schemas",
        domain_id: RING0_DOMAIN_CONSOLE,
        operation_id: RING0_OP_CONSOLE_HELP,
        op_kind: NativeOpKind::Discover,
        required_tier: RING0_TIER_T0_READ_ONLY,
        effect_bits: RING0_IDL_EFFECT_READ_ONLY,
        contract_flags: F_RO,
        required_rights: RING0_CAP_RIGHT_READ,
    },
    BuiltinContractHot {
        name: "dev.list",
        summary: "Snapshot sealed Ring 0 read-only hardware device inventory",
        domain_id: RING0_DOMAIN_DEVMGR,
        operation_id: RING0_OP_DEVMGR_PROBE,
        op_kind: NativeOpKind::Read,
        required_tier: RING0_TIER_T0_READ_ONLY,
        effect_bits: RING0_IDL_EFFECT_READ_ONLY,
        contract_flags: F_RO,
        required_rights: RING0_CAP_RIGHT_READ,
    },
    BuiltinContractHot {
        name: "fw.list",
        summary: "Snapshot validated ACPI/SMBIOS/TPM2 firmware inventory nodes",
        domain_id: RING0_DOMAIN_FIRMWARE,
        operation_id: RING0_OP_FW_TELEMETRY_READ,
        op_kind: NativeOpKind::Read,
        required_tier: RING0_TIER_T0_READ_ONLY,
        effect_bits: RING0_IDL_EFFECT_READ_ONLY,
        contract_flags: F_RO,
        required_rights: RING0_CAP_RIGHT_READ,
    },
    BuiltinContractHot {
        name: "gov.policy.inspect",
        summary: "Inspect active Ring 1 governance policy epoch and ceilings",
        domain_id: RING0_DOMAIN_GOV,
        operation_id: RING0_OP_GOV_INSPECT,
        op_kind: NativeOpKind::Read,
        required_tier: RING0_TIER_T0_READ_ONLY,
        effect_bits: RING0_IDL_EFFECT_READ_ONLY,
        contract_flags: F_RO,
        required_rights: RING0_CAP_RIGHT_READ,
    },
    BuiltinContractHot {
        name: "idl.inspect",
        summary: "Inspect full machine-readable IDL contract and SHA-256",
        domain_id: RING0_DOMAIN_IDL_REGISTRY,
        operation_id: RING0_OP_IDL_SCHEMA_INSPECT,
        op_kind: NativeOpKind::Read,
        required_tier: RING0_TIER_T0_READ_ONLY,
        effect_bits: RING0_IDL_EFFECT_READ_ONLY,
        contract_flags: F_RO,
        required_rights: RING0_CAP_RIGHT_READ,
    },
    BuiltinContractHot {
        name: "idl.list",
        summary: "Enumerate registered Native OS IDL schemas and fingerprints",
        domain_id: RING0_DOMAIN_IDL_REGISTRY,
        operation_id: RING0_OP_IDL_SCHEMA_LIST,
        op_kind: NativeOpKind::Discover,
        required_tier: RING0_TIER_T0_READ_ONLY,
        effect_bits: RING0_IDL_EFFECT_READ_ONLY,
        contract_flags: F_RO,
        required_rights: RING0_CAP_RIGHT_READ,
    },
    BuiltinContractHot {
        name: "ns.mounts.stat",
        summary: "Inspect per-session namespace bindings and mount epoch",
        domain_id: RING0_DOMAIN_NS,
        operation_id: RING0_OP_NS_STAT,
        op_kind: NativeOpKind::Read,
        required_tier: RING0_TIER_T0_READ_ONLY,
        effect_bits: RING0_IDL_EFFECT_READ_ONLY,
        contract_flags: F_RO,
        required_rights: RING0_CAP_RIGHT_READ,
    },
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
    BuiltinContractHot {
        name: "proc.list",
        summary: "Inspect active Ring 1 services, isolated drivers, and health",
        domain_id: RING0_DOMAIN_PROCMGR,
        operation_id: RING0_OP_PROCMGR_INSPECT,
        op_kind: NativeOpKind::Read,
        required_tier: RING0_TIER_T0_READ_ONLY,
        effect_bits: RING0_IDL_EFFECT_READ_ONLY,
        contract_flags: F_RO,
        required_rights: RING0_CAP_RIGHT_READ,
    },
    BuiltinContractHot {
        name: "storage.cache.plan",
        summary: "Preview bounded cache reclaim plan with TTL and byte budget",
        domain_id: RING0_DOMAIN_STORAGE,
        operation_id: RING0_OP_STORAGE_CACHE_PLAN,
        op_kind: NativeOpKind::Preview,
        required_tier: RING0_TIER_T0_READ_ONLY,
        effect_bits: RING0_IDL_EFFECT_READ_ONLY,
        contract_flags: F_RO,
        required_rights: RING0_CAP_RIGHT_READ,
    },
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
    BuiltinContractHot {
        name: "storage.pool.inspect",
        summary: "Inspect storage pool health, quotas, and S0 commit epoch",
        domain_id: RING0_DOMAIN_STORAGE,
        operation_id: RING0_OP_STORAGE_POOL_INSPECT,
        op_kind: NativeOpKind::Read,
        required_tier: RING0_TIER_T0_READ_ONLY,
        effect_bits: RING0_IDL_EFFECT_READ_ONLY,
        contract_flags: F_RO,
        required_rights: RING0_CAP_RIGHT_READ,
    },
    BuiltinContractHot {
        name: "sys.status",
        summary: "Display live kernel telemetry, memory commit, and CPU status",
        domain_id: RING0_DOMAIN_CONSOLE,
        operation_id: RING0_OP_CONSOLE_STATUS,
        op_kind: NativeOpKind::Read,
        required_tier: RING0_TIER_T0_READ_ONLY,
        effect_bits: RING0_IDL_EFFECT_READ_ONLY,
        contract_flags: F_RO,
        required_rights: RING0_CAP_RIGHT_READ,
    },
];

const fn const_bytes_lt(a: &[u8], b: &[u8]) -> bool {
    let min_len = if a.len() < b.len() { a.len() } else { b.len() };
    let mut i = 0usize;
    while i < min_len {
        if a[i] != b[i] {
            return a[i] < b[i];
        }
        i += 1;
    }
    a.len() < b.len()
}

#[inline(always)]
const fn builtin_verb_slot(b: &[u8]) -> usize {
    let len = b.len();
    if len == 0 {
        return 0;
    }
    let h = (len as u32).wrapping_mul(0x9E37_79B1)
        ^ (b[0] as u32).wrapping_mul(0x85EB_CA77)
        ^ (b[len - 1] as u32).wrapping_mul(0xC2B2_AE3D)
        ^ (b[len >> 1] as u32).wrapping_mul(0x27D4_EB2F)
        ^ (b[len >> 2] as u32).wrapping_mul(0x1656_67B1);
    ((h ^ (h >> 11) ^ (h >> 19)) as usize) & 63
}

const fn build_builtin_perfect_lut() -> [u8; 64] {
    let mut lut = [0xFFu8; 64];
    let mut i = 0usize;
    while i < BUILTIN_IDL_COUNT {
        let slot = builtin_verb_slot(BUILTIN_CONTRACTS_HOT[i].name.as_bytes());
        assert!(lut[slot] == 0xFF, "builtin verb perfect-hash collision");
        lut[slot] = i as u8;
        i += 1;
    }
    lut
}

const BUILTIN_PERFECT_LUT: [u8; 64] = build_builtin_perfect_lut();

const _: () = {
    let mut i = 1usize;
    while i < BUILTIN_IDL_COUNT {
        assert!(const_bytes_lt(
            BUILTIN_CONTRACTS_HOT[i - 1].name.as_bytes(),
            BUILTIN_CONTRACTS_HOT[i].name.as_bytes()
        ));
        i += 1;
    }
};

/// O(1) collision-free compile-time perfect-hash lookup over canonical SSOT built-in IDL verbs.
#[inline(always)]
#[must_use]
pub fn lookup_builtin_hot(verb: &[u8]) -> Option<&'static BuiltinContractHot> {
    if verb.is_empty() {
        return None;
    }
    let idx = usize::from(BUILTIN_PERFECT_LUT[builtin_verb_slot(verb)]);
    if idx < BUILTIN_IDL_COUNT {
        let spec = &BUILTIN_CONTRACTS_HOT[idx];
        if spec.name.as_bytes() == verb {
            return Some(spec);
        }
    }
    None
}

const fn param_spec(
    field_id: u16,
    name: &str,
    prim_type: IdlPrimitiveType,
    flags: u8,
    min_val: u64,
    max_val: u64,
) -> IdlParamSpecV2 {
    let (buf, len) = copy_fixed_ascii::<24>(name);
    IdlParamSpecV2 {
        field_id,
        prim_type,
        param_flags: flags,
        cap_object_kind: 0,
        max_inline_len: 32,
        required_cap_rights: 0,
        min_val,
        max_val,
        default_val: 0,
        name: buf,
        name_len: len,
    }
}

/// Materialize all 15 sealed [`IdlOpContractV2`] descriptors with complete parameter schemas and SHA-256.
#[must_use]
pub fn build_builtin_idl_contracts() -> [IdlOpContractV2; BUILTIN_IDL_COUNT] {
    let mut out = [IdlOpContractV2::empty(); BUILTIN_IDL_COUNT];
    let mut i = 0usize;
    while i < BUILTIN_IDL_COUNT {
        let h = &BUILTIN_CONTRACTS_HOT[i];
        let (name, name_len) = copy_fixed_ascii::<48>(h.name);
        let (summary, summary_len) = copy_fixed_ascii::<64>(h.summary);
        let mut params = [IdlParamSpecV2::empty(); RING0_IDL_MAX_PARAMS];
        let mut pcount = 0u8;
        match h.operation_id {
            RING0_OP_STORAGE_CACHE_PLAN => {
                params[0] = param_spec(
                    1,
                    "older-than",
                    IdlPrimitiveType::DurationSecs,
                    RING0_IDL_PARAM_HAS_BOUNDS,
                    1,
                    31_536_000,
                );
                params[1] = param_spec(
                    2,
                    "limit",
                    IdlPrimitiveType::ByteSize,
                    RING0_IDL_PARAM_HAS_BOUNDS,
                    4096,
                    1 << 40,
                );
                pcount = 2;
            }
            RING0_OP_STORAGE_DISK_FORMAT => {
                params[0] = param_spec(
                    1,
                    "device",
                    IdlPrimitiveType::U16,
                    RING0_IDL_PARAM_REQUIRED | RING0_IDL_PARAM_HAS_BOUNDS,
                    1,
                    1024,
                );
                params[1] = param_spec(2, "approval-id", IdlPrimitiveType::U64, 0, 1, u64::MAX);
                pcount = 2;
            }
            RING0_OP_STORAGE_SNAPSHOT | RING0_OP_STORAGE_POOL_INSPECT | RING0_OP_NS_STAT => {
                params[0] = param_spec(
                    1,
                    "device",
                    IdlPrimitiveType::U16,
                    RING0_IDL_PARAM_HAS_BOUNDS,
                    1,
                    1024,
                );
                pcount = 1;
            }
            RING0_OP_IDL_SCHEMA_INSPECT => {
                params[0] = param_spec(
                    1,
                    "name",
                    IdlPrimitiveType::BoundedUtf8,
                    RING0_IDL_PARAM_REQUIRED,
                    0,
                    48,
                );
                pcount = 1;
            }
            RING0_OP_CONSOLE_POWER_HALT => {
                params[0] = param_spec(1, "approval-id", IdlPrimitiveType::U64, 0, 1, u64::MAX);
                pcount = 1;
            }
            _ => {}
        }
        out[i] = IdlOpContractV2 {
            domain_id: h.domain_id,
            operation_id: h.operation_id,
            contract_version: 1,
            op_kind: h.op_kind,
            required_tier: h.required_tier,
            contract_flags: h.contract_flags,
            effect_mask: IdlEffectMask(h.effect_bits),
            required_cap_rights: h.required_rights,
            required_cap_kind: RING0_OBJ_DEVICE,
            max_args_bytes: 256,
            max_reply_bytes: 512,
            return_schema_id: 1,
            param_count: pcount,
            params,
            name,
            name_len,
            summary,
            summary_len,
            schema_sha256: [0; 32],
        }
        .sealed();
        i += 1;
    }
    out
}
