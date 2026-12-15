//! Shard 3 Kani symbolic proofs: `maint-remediate/dedup`, Plan 9 wire, and `maint-rustos-abi` (7 proofs).

use maint_remediate::dedup::{
    EdgeCacheRecord, build_edge_bucket_bounds, for_each_merged_edge_record, parse_mded06_edge_cache,
};

#[kani::proof]
#[kani::unwind(260)]
fn kani_edge_bucket_bounds_monotonic_and_complete() {
    let mut recs = [EdgeCacheRecord {
        path_hash128: [0u8; 16],
        len: 0,
        mtime_ft: 0,
        edge_blake3: [0u8; 32],
    }; 2];
    let b0: u8 = kani::any();
    let b1: u8 = kani::any();
    kani::assume(b0 <= b1);
    recs[0].path_hash128[0] = b0;
    recs[1].path_hash128[0] = b1;

    let bounds = build_edge_bucket_bounds(&recs);
    assert!(bounds[0] == 0);
    assert!(bounds[256] == 2);
    let idx: usize = kani::any();
    kani::assume(idx < 256);
    assert!(bounds[idx] <= bounds[idx + 1]);
}

#[kani::proof]
#[kani::unwind(6)]
fn kani_merged_edge_record_sorted_unique_updates_precedence() {
    let k_e0: u8 = kani::any();
    let k_e1: u8 = kani::any();
    let k_u0: u8 = kani::any();
    let k_u1: u8 = kani::any();
    kani::assume(k_e0 < k_e1 && k_u0 < k_u1);

    let make = |k: u8, tag: u64| EdgeCacheRecord {
        path_hash128: [k, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        len: tag,
        mtime_ft: 0,
        edge_blake3: [0u8; 32],
    };
    let existing = [make(k_e0, 1), make(k_e1, 1)];
    let updates = [make(k_u0, 2), make(k_u1, 2)];

    let mut out_keys = [0u8; 4];
    let mut out_tags = [0u64; 4];
    let mut count = 0usize;
    for_each_merged_edge_record(&existing, &updates, |r| {
        out_keys[count] = r.path_hash128[0];
        out_tags[count] = r.len;
        count += 1;
    });

    assert!((2..=4).contains(&count));
    for i in 1..count {
        assert!(out_keys[i - 1] < out_keys[i]);
    }
    for i in 0..count {
        if out_keys[i] == k_u0 || out_keys[i] == k_u1 {
            assert!(out_tags[i] == 2);
        }
    }
}

/// Proof #27: `NamespaceMountTable` canonical URI traversal guard + `rfork` monotonic attenuation.
#[kani::proof]
#[kani::unwind(9)]
fn kani_namespace_mount_table_traversal_guard_and_rfork_attenuation() {
    use mcp_kernel_wire::{
        ForkNamespaceMode, MountBinding, MountFlags, MountOrder, NamespaceMountTable,
        canonicalize_kernel_uri,
    };

    let case: u8 = kani::any();
    kani::assume(case < 7);
    if case < 5 {
        let bad_uri = match case {
            0 => "a://..",
            1 => "a\\b",
            2 => "a\0b",
            3 => "a://x//y",
            _ => "bad",
        };
        assert!(canonicalize_kernel_uri(bad_uri).is_err());
        return;
    }

    let mut parent = NamespaceMountTable::new_restricted();
    assert!(
        parent
            .bind(MountBinding {
                mount_prefix: String::from("a://p"),
                provider_domain: String::new(),
                target_root: String::new(),
                order: MountOrder::Replace,
                flags: MountFlags::ALL,
                cap_id: None,
            })
            .is_ok()
    );

    if case == 5 {
        let child_empty = parent.rfork(&ForkNamespaceMode::CloneEmpty);
        assert!(child_empty.resolve("a://p", MountFlags::READ).is_err());
        core::mem::forget(child_empty);
    } else {
        let child_ro = parent.rfork(&ForkNamespaceMode::CloneAttenuated {
            allowed_prefixes: vec![String::from("a://p")],
            max_flags: MountFlags::READ,
        });
        let try_write: bool = kani::any();
        let req_flags = if try_write {
            MountFlags::WRITE_CTL
        } else {
            MountFlags::READ
        };
        let res = child_ro.resolve("a://p", req_flags);
        assert!(res.is_ok() == !try_write);
        core::mem::forget(child_ro);
    }
    core::mem::forget(parent);
}

/// Proof #28: `CapTable` revoke/clunk parent->child cascade + `u32::MAX` permanent zero-ABA retirement.
#[kani::proof]
#[kani::unwind(4)]
fn kani_cap_table_revoke_cascade_and_u32_max_zero_aba() {
    use maint_rustos_abi::CAP_KIND_FID_9P;
    use mcp_kernel_wire::{CAP_RIGHT_ALL, CAP_RIGHT_READ, CapTable, CapTableError};

    let mut tbl = CapTable::with_capacity(2);
    if let Ok(root) = tbl.mint_root(0x1000, 64, CAP_RIGHT_ALL, 1, 1, CAP_KIND_FID_9P, "") {
        if let Ok(child) = tbl.walk(&root, CAP_RIGHT_READ, None) {
            assert!(child.rights == CAP_RIGHT_READ);
            // Exhaust root generation at u32::MAX before clunking root: proves BOTH
            // parent->child cascade revocation AND permanent zero-ABA retirement in one table.
            if let Ok(maxed_root) = tbl.set_slot_generation_for_exhaustion_check(root.id, u32::MAX)
            {
                assert!(tbl.clunk(maxed_root.id) == Ok(2));
                assert!(
                    tbl.validate(&maxed_root, CAP_RIGHT_READ)
                        == Err(CapTableError::RetiredExhausted)
                );
                assert!(tbl.validate(&child, CAP_RIGHT_READ) == Err(CapTableError::Revoked));
            }
        }
    }
    core::mem::forget(tbl);
}

fn kani_stub_fmt_format(_args: core::fmt::Arguments<'_>) -> String {
    String::new()
}

fn kani_stub_args_sha256(_action_name: &str, _canonical_args: &str) -> String {
    String::from("h2")
}

fn kani_stub_receipt_hash(_r: &maint_governance_core::KernelDecisionReceipt) -> String {
    String::from("h1")
}

/// Proof #29: `McpPlumberRouter` rule determinism & `MAX_PLUMB_HOPS` storm rejection.
#[kani::proof]
#[kani::unwind(4)]
#[kani::stub(std::fmt::format, kani_stub_fmt_format)]
#[kani::stub(maint_governance_core::canonical_args_sha256, kani_stub_args_sha256)]
#[kani::stub(
    maint_governance_core::pdp::compute_kernel_receipt_hash,
    kani_stub_receipt_hash
)]
fn kani_mcp_plumber_determinism_and_hop_limit_storm_guard() {
    use maint_governance_core::{
        BlastRadiusBudget, ExposureTier, KernelPolicyDenial, KernelPolicyPort,
        MemoryGovernanceLedger, StaticClock,
    };
    use mcp_kernel_wire::{
        MAX_PLUMB_HOPS, McpPlumberRouter, PlumbError, PlumbMessage, PlumbRule, ResourcePayload,
    };
    use std::collections::BTreeMap;

    struct DenyAllPolicy;
    impl KernelPolicyPort for DenyAllPolicy {
        fn policy_fingerprint(&self) -> String {
            String::new()
        }
        fn require_mutation_safelist(&self) -> Result<(), KernelPolicyDenial> {
            Err(KernelPolicyDenial::SafelistMissing(String::new()))
        }
        fn check_target_allowed(
            &self,
            _uri: &str,
            _destructive: bool,
        ) -> Result<(), KernelPolicyDenial> {
            Err(KernelPolicyDenial::ProtectedTarget { uri: String::new() })
        }
    }

    // 1. Symbolic rule-matching determinism (zero heap allocs for unused String fields).
    let match_evt: bool = kani::any();
    let rule = PlumbRule {
        rule_id: String::new(),
        src_domain_glob: String::from("m*"),
        event_type: String::from("e"),
        target_domain: String::new(),
        target_tool_or_ctl: String::new(),
        required_tier: ExposureTier::T1Reversible,
        max_budget: BlastRadiusBudget::zero_pty_bounded(1, 64, 1),
    };
    let hop: u8 = kani::any();
    kani::assume((MAX_PLUMB_HOPS..=MAX_PLUMB_HOPS + 4).contains(&hop));
    let storm = PlumbMessage {
        msg_id: 1,
        hop_count: hop,
        src_domain: String::from("m1"),
        dst_port: String::new(),
        event_type: String::from(if match_evt { "e" } else { "x" }),
        schema_uri: String::new(),
        attrs: BTreeMap::new(),
        payload: ResourcePayload::Text(String::new()),
    };
    assert!(rule.matches(&storm) == match_evt);

    // 2. Symbolic hop-cap storm guard: every `hop >= MAX_PLUMB_HOPS` fails closed immediately.
    let mut plumber = McpPlumberRouter::new();
    let clock = StaticClock(1000);
    let ledger = MemoryGovernanceLedger::new();
    assert!(matches!(
        plumber.route(&storm, &DenyAllPolicy, &ledger, &clock),
        Err(PlumbError::HopLimitExceeded { .. })
    ));
}

/// Proof #32: `MDED06` malformed header / `count=u64::MAX` / truncated payload zero-overflow & empty fallback.
#[kani::proof]
#[kani::unwind(8)]
fn kani_mded06_parse_malformed_header_zero_overflow() {
    let mut header = [0u8; 22];
    header[..6].copy_from_slice(b"MDED06");
    let bad_count: u64 = kani::any();
    let flip_magic: bool = kani::any();
    if flip_magic {
        header[0] ^= 0xFF;
    }
    header[6..14].copy_from_slice(&bad_count.to_le_bytes());
    let len: usize = kani::any();
    kani::assume(len <= header.len());
    kani::assume(flip_magic || len < 22 || bad_count > 0);

    let idx = parse_mded06_edge_cache(&header[..len]);
    assert!(idx.records.is_empty());
}

/// Proof #34: `ObjectMetaV1 <-> ZnsObjectZoneHintV1` lossless round-trip & `maint-rustos-abi` wire/CRC integrity.
#[kani::proof]
#[kani::unwind(10)]
fn kani_object_meta_v1_zns_abi_roundtrip_and_crc_integrity() {
    use maint_data_core::{ObjectMetaV1, ObjectMutability, ReplicaTier, ZnsPlacementHint};
    use maint_rustos_abi::{
        MEM_TIER_LOCAL_DRAM, PAGE_PERM_NOEXEC, PAGE_PERM_READ, PageGrantDescV1,
        ZnsObjectZoneHintV1, crc32c_abi,
    };

    let mut_idx: u8 = kani::any();
    kani::assume(mut_idx < 3);
    let mutability = match mut_idx {
        0 => ObjectMutability::ImmutableCas,
        1 => ObjectMutability::AppendOnlyLog,
        _ => ObjectMutability::EphemeralScratch,
    };
    let tier_idx: u8 = kani::any();
    kani::assume(tier_idx < 2);
    let tier = match tier_idx {
        0 => ReplicaTier::R1Single,
        _ => ReplicaTier::R2Dual,
    };
    let owner: u64 = kani::any();
    let schema_id: u32 = kani::any();
    kani::assume(owner != 0 && schema_id != 0);
    let created: u64 = kani::any();
    let ttl: u64 = kani::any();
    kani::assume(ttl == 0 || ttl >= created);
    let gen_epoch: u64 = kani::any();
    let byte_len: u64 = kani::any();
    let oid = [0xABu8; 32];
    let handle = ObjectMetaV1::recommended_placement_handle(tier, mutability, ttl > 0);

    let meta = ObjectMetaV1 {
        blake3_oid: oid,
        owner_principal_hash: owner,
        schema_id,
        byte_len,
        created_epoch_secs: created,
        ttl_epoch_secs: ttl,
        gen_epoch,
        placement: ZnsPlacementHint {
            placement_handle: handle,
            replica_tier: tier,
            mutability,
        },
    };
    let abi_hint = meta.to_zns_zone_hint();
    assert!(abi_hint.is_valid());
    let wire = abi_hint.to_le_bytes();
    let decoded = ZnsObjectZoneHintV1::from_le_bytes(&wire);
    assert!(decoded == abi_hint);
    let roundtrip = ObjectMetaV1::from_zns_zone_hint(&decoded, oid, byte_len, created);
    assert!(roundtrip.is_some());
    if let Some(r) = roundtrip {
        assert!(r.owner_principal_hash == meta.owner_principal_hash);
        assert!(r.schema_id == meta.schema_id);
        assert!(r.byte_len == meta.byte_len);
        assert!(r.created_epoch_secs == meta.created_epoch_secs);
        assert!(r.ttl_epoch_secs == meta.ttl_epoch_secs);
        assert!(r.gen_epoch == meta.gen_epoch);
        assert!(r.placement == meta.placement);
        assert!(r.blake3_oid[0] == oid[0] && r.blake3_oid[31] == oid[31]);
    }

    // PageGrantDescV1 fixed-width little-endian ABI roundtrip.
    let grant = PageGrantDescV1 {
        grant_id: kani::any(),
        cap_id: kani::any(),
        phys_or_iova_base: 0x4000,
        byte_len: 0x2000,
        generation: kani::any(),
        perm_flags: PAGE_PERM_READ | PAGE_PERM_NOEXEC,
        mpk_or_mte_tag: 0,
        page_shift: 12,
        mem_tier: MEM_TIER_LOCAL_DRAM,
        owner_domain_id: 1,
        expires_epoch_secs: 2_000_000_000,
        grant_crc32c: kani::any(),
        reserved: 0,
    };
    let g_bytes = grant.to_le_bytes();
    let g_dec = PageGrantDescV1::from_le_bytes(&g_bytes);
    assert!(g_dec.grant_id == grant.grant_id);
    assert!(g_dec.cap_id == grant.cap_id);
    assert!(g_dec.generation == grant.generation);
    assert!(g_dec.grant_crc32c == grant.grant_crc32c);
    assert!(g_dec.perm_flags == grant.perm_flags);

    // `crc32c_abi` detects any single-bit flip in a 2-byte symbolic ABI slice.
    let buf: [u8; 2] = kani::any();
    let flip_idx: usize = kani::any();
    let flip_bit: u8 = kani::any();
    kani::assume(flip_idx < 2 && flip_bit < 8);
    let mut corrupted = buf;
    corrupted[flip_idx] ^= 1u8 << flip_bit;
    assert!(crc32c_abi(&buf) != crc32c_abi(&corrupted));
}
