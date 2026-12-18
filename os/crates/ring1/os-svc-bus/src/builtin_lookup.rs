//! Compile-time O(1) perfect-hash verb lookup, SSOT parameter resolution, and contract materialization.

use os_abi::constants::{
    IDL_MAX_PARAMS, IDL_PARAM_HAS_BOUNDS, IDL_PARAM_REQUIRED, KERN_OBJ_DEVICE,
    OP_CONSOLE_POWER_HALT, OP_CONSOLE_THEME, OP_IDL_SCHEMA_INSPECT, OP_NS_STAT,
    OP_NS_WORKSPACE_ACTIVATE, OP_STORAGE_CACHE_PLAN, OP_STORAGE_DISK_FORMAT,
    OP_STORAGE_GROWTH_QUERY, OP_STORAGE_MOUNT, OP_STORAGE_POOL_INSPECT, OP_STORAGE_SNAPSHOT,
    OP_STORAGE_UNMOUNT, OP_USER_JOB_CANCEL,
};
use os_abi::idl::{
    IdlEffectMask, IdlOpContractV2, IdlParamSpecV2, IdlPrimitiveType, copy_fixed_ascii,
};

use crate::builtin_contracts::{BUILTIN_CONTRACTS_HOT, BUILTIN_IDL_COUNT, BuiltinContractHot};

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
const fn builtin_verb_slot_with_seed(b: &[u8], seed: u32) -> usize {
    let len = b.len();
    if len == 0 {
        return 0;
    }
    let h = seed
        ^ (len as u32).wrapping_mul(0x9E37_79B1)
        ^ (b[0] as u32).wrapping_mul(0x85EB_CA77)
        ^ (b[len - 1] as u32).wrapping_mul(0xC2B2_AE3D)
        ^ (b[len >> 1] as u32).wrapping_mul(0x27D4_EB2F)
        ^ (b[len >> 2] as u32).wrapping_mul(0x1656_67B1)
        ^ (b[len.saturating_sub(2)] as u32).wrapping_mul(0x045D_9F3B);
    let m = h.wrapping_mul(0x27D4_EB2D);
    ((m ^ (m >> 15)) as usize) & 127
}

const fn find_perfect_seed() -> u32 {
    let mut seed = 1u32;
    while seed < 4096 {
        let mut used = [false; 128];
        let mut ok = true;
        let mut i = 0usize;
        while i < BUILTIN_IDL_COUNT {
            let slot = builtin_verb_slot_with_seed(BUILTIN_CONTRACTS_HOT[i].name.as_bytes(), seed);
            if used[slot] {
                ok = false;
                break;
            }
            used[slot] = true;
            i += 1;
        }
        if ok {
            return seed;
        }
        seed += 1;
    }
    0
}

const BUILTIN_PERFECT_SEED: u32 = find_perfect_seed();

const fn build_builtin_perfect_lut(seed: u32) -> [u8; 128] {
    assert!(seed != 0, "no collision-free seed");
    let mut lut = [0xFFu8; 128];
    let mut i = 0usize;
    while i < BUILTIN_IDL_COUNT {
        let slot = builtin_verb_slot_with_seed(BUILTIN_CONTRACTS_HOT[i].name.as_bytes(), seed);
        assert!(lut[slot] == 0xFF, "builtin verb perfect-hash collision");
        lut[slot] = i as u8;
        i += 1;
    }
    lut
}

const BUILTIN_PERFECT_LUT: [u8; 128] = build_builtin_perfect_lut(BUILTIN_PERFECT_SEED);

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
    let idx =
        usize::from(BUILTIN_PERFECT_LUT[builtin_verb_slot_with_seed(verb, BUILTIN_PERFECT_SEED)]);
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

/// O(1) SSOT parameter schema lookup for fast-path typed parsing (eliminates dual flag tables in Ring 2).
#[inline(always)]
#[must_use]
pub const fn lookup_builtin_param(
    operation_id: u32,
    flag_name: &[u8],
) -> Option<(u8, IdlPrimitiveType)> {
    match (operation_id, flag_name) {
        (OP_STORAGE_CACHE_PLAN, b"older-than") => Some((0, IdlPrimitiveType::DurationSecs)),
        (OP_STORAGE_CACHE_PLAN, b"limit") => Some((1, IdlPrimitiveType::ByteSize)),
        (
            OP_STORAGE_DISK_FORMAT | OP_STORAGE_SNAPSHOT | OP_STORAGE_POOL_INSPECT | OP_NS_STAT,
            b"device",
        ) => Some((2, IdlPrimitiveType::U16)),
        (OP_STORAGE_DISK_FORMAT | OP_CONSOLE_POWER_HALT, b"approval-id") => {
            Some((3, IdlPrimitiveType::U64))
        }
        (OP_STORAGE_GROWTH_QUERY, b"window") => Some((4, IdlPrimitiveType::DurationSecs)),
        (OP_IDL_SCHEMA_INSPECT | OP_CONSOLE_THEME | OP_NS_WORKSPACE_ACTIVATE, b"name") => {
            Some((5, IdlPrimitiveType::BoundedUtf8))
        }
        (OP_USER_JOB_CANCEL, b"job-id") => Some((6, IdlPrimitiveType::U64)),
        (OP_STORAGE_MOUNT, b"volume-id") => Some((7, IdlPrimitiveType::U16)),
        (OP_STORAGE_MOUNT | OP_STORAGE_UNMOUNT, b"target") => {
            Some((8, IdlPrimitiveType::BoundedUtf8))
        }
        (OP_STORAGE_MOUNT, b"mode") => Some((9, IdlPrimitiveType::BoundedUtf8)),
        _ => None,
    }
}

/// Materialize a single sealed [`IdlOpContractV2`] at index `i` (O(1) stack footprint, 0 temp array).
#[must_use]
pub fn build_builtin_idl_contract_at(i: usize) -> Option<IdlOpContractV2> {
    if i >= BUILTIN_IDL_COUNT {
        return None;
    }
    let h = &BUILTIN_CONTRACTS_HOT[i];
    let (name, name_len) = copy_fixed_ascii::<48>(h.name);
    let (summary, summary_len) = copy_fixed_ascii::<64>(h.summary);
    let mut params = [IdlParamSpecV2::empty(); IDL_MAX_PARAMS];
    let mut pcount = 0u8;
    match h.operation_id {
        OP_STORAGE_CACHE_PLAN => {
            params[0] = param_spec(
                1,
                "older-than",
                IdlPrimitiveType::DurationSecs,
                IDL_PARAM_HAS_BOUNDS,
                1,
                31_536_000,
            );
            params[1] = param_spec(
                2,
                "limit",
                IdlPrimitiveType::ByteSize,
                IDL_PARAM_HAS_BOUNDS,
                4096,
                1 << 40,
            );
            pcount = 2;
        }
        OP_STORAGE_DISK_FORMAT => {
            params[0] = param_spec(
                1,
                "device",
                IdlPrimitiveType::U16,
                IDL_PARAM_REQUIRED | IDL_PARAM_HAS_BOUNDS,
                1,
                1024,
            );
            params[1] = param_spec(2, "approval-id", IdlPrimitiveType::U64, 0, 1, u64::MAX);
            pcount = 2;
        }
        OP_STORAGE_SNAPSHOT | OP_STORAGE_POOL_INSPECT | OP_NS_STAT => {
            params[0] = param_spec(
                1,
                "device",
                IdlPrimitiveType::U16,
                IDL_PARAM_HAS_BOUNDS,
                1,
                1024,
            );
            pcount = 1;
        }
        OP_STORAGE_GROWTH_QUERY => {
            params[0] = param_spec(
                1,
                "window",
                IdlPrimitiveType::DurationSecs,
                IDL_PARAM_HAS_BOUNDS,
                3600,
                31_536_000,
            );
            pcount = 1;
        }
        OP_IDL_SCHEMA_INSPECT | OP_CONSOLE_THEME | OP_NS_WORKSPACE_ACTIVATE => {
            params[0] = param_spec(
                1,
                "name",
                IdlPrimitiveType::BoundedUtf8,
                IDL_PARAM_REQUIRED,
                0,
                48,
            );
            pcount = 1;
        }
        OP_STORAGE_MOUNT => {
            params[0] = param_spec(
                1,
                "volume-id",
                IdlPrimitiveType::U16,
                IDL_PARAM_REQUIRED | IDL_PARAM_HAS_BOUNDS,
                1,
                1024,
            );
            params[1] = param_spec(
                2,
                "target",
                IdlPrimitiveType::BoundedUtf8,
                IDL_PARAM_REQUIRED,
                0,
                48,
            );
            params[2] = param_spec(3, "mode", IdlPrimitiveType::BoundedUtf8, 0, 0, 16);
            pcount = 3;
        }
        OP_STORAGE_UNMOUNT => {
            params[0] = param_spec(
                1,
                "target",
                IdlPrimitiveType::BoundedUtf8,
                IDL_PARAM_REQUIRED,
                0,
                48,
            );
            pcount = 1;
        }
        OP_CONSOLE_POWER_HALT => {
            params[0] = param_spec(1, "approval-id", IdlPrimitiveType::U64, 0, 1, u64::MAX);
            pcount = 1;
        }
        OP_USER_JOB_CANCEL => {
            params[0] = param_spec(
                1,
                "job-id",
                IdlPrimitiveType::U64,
                IDL_PARAM_REQUIRED | IDL_PARAM_HAS_BOUNDS,
                1,
                u64::MAX,
            );
            pcount = 1;
        }
        _ => {}
    }
    Some(
        IdlOpContractV2 {
            domain_id: h.domain_id,
            operation_id: h.operation_id,
            contract_version: 1,
            op_kind: h.op_kind,
            required_tier: h.required_tier,
            contract_flags: h.contract_flags,
            effect_mask: IdlEffectMask(h.effect_bits),
            required_cap_rights: h.required_rights,
            required_cap_kind: KERN_OBJ_DEVICE,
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
        .sealed(),
    )
}

/// Write all sealed built-in [`IdlOpContractV2`] descriptors into `out` (zero large stack array).
pub fn write_builtin_idl_contracts(out: &mut [IdlOpContractV2]) -> usize {
    let limit = BUILTIN_IDL_COUNT.min(out.len());
    let mut i = 0usize;
    while i < limit {
        if let Some(c) = build_builtin_idl_contract_at(i) {
            out[i] = c;
        }
        i += 1;
    }
    limit
}
