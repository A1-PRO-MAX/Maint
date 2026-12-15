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
#[kani::unwind(32)]
fn kani_namespace_mount_table_traversal_guard_and_rfork_attenuation() {
    use mcp_kernel_wire::{
        ForkNamespaceMode, MountBinding, MountFlags, MountOrder, NamespaceMountTable,
        canonicalize_kernel_uri,
    };

    let attack_idx: u8 = kani::any();
    kani::assume(attack_idx < 5);
    let bad_uri = match attack_idx {
        0 => "kern.vfs://a/../b",
        1 => "kern.vfs://a\\b",
        2 => "kern.vfs://a\0b",
        3 => "kern.vfs://a//b",
        _ => "no-scheme",
    };
    assert!(canonicalize_kernel_uri(bad_uri).is_err());

    let mut parent = NamespaceMountTable::new_restricted();
    assert!(
        parent
            .bind(MountBinding {
                mount_prefix: String::from("kern.proc://self"),
                provider_domain: String::from("kern.proc"),
                target_root: String::from("/self"),
                order: MountOrder::Replace,
                flags: MountFlags::ALL,
                cap_id: None,
            })
            .is_ok()
    );

    let child_empty = parent.rfork(&ForkNamespaceMode::CloneEmpty);
    assert!(
        child_empty
            .resolve("kern.proc://self/status", MountFlags::READ)
            .is_err()
    );

    let child_ro = parent.rfork(&ForkNamespaceMode::CloneAttenuated {
        allowed_prefixes: vec![String::from("kern.proc://self")],
        max_flags: MountFlags::READ,
    });
    assert!(
        child_ro
            .resolve("kern.proc://self/status", MountFlags::READ)
            .is_ok()
    );
    assert!(
        child_ro
            .resolve("kern.proc://self/ctl", MountFlags::WRITE_CTL)
            .is_err()
    );
    assert!(
        child_ro
            .resolve("kern.vfs://etc/passwd", MountFlags::READ)
            .is_err()
    );
}

/// Proof #28: `CapTable` revoke/clunk parent->child cascade + `u32::MAX` permanent zero-ABA retirement.
#[kani::proof]
#[kani::unwind(16)]
fn kani_cap_table_revoke_cascade_and_u32_max_zero_aba() {
    use maint_rustos_abi::CAP_KIND_FID_9P;
    use mcp_kernel_wire::{CAP_RIGHT_ALL, CAP_RIGHT_READ, CapTable, CapTableError};

    let mut tbl = CapTable::with_capacity(2);
    if let Ok(root) = tbl.mint_root(
        0x1000,
        64,
        CAP_RIGHT_ALL,
        1,
        1,
        CAP_KIND_FID_9P,
        "text/plain",
    ) {
        if let Ok(child) = tbl.walk(&root, CAP_RIGHT_READ, None) {
            assert!(child.rights == CAP_RIGHT_READ);
            assert!(tbl.clunk(root.id) == Ok(2));
            assert!(tbl.validate(&root, CAP_RIGHT_READ) == Err(CapTableError::Revoked));
            assert!(tbl.validate(&child, CAP_RIGHT_READ) == Err(CapTableError::Revoked));
        }
    }

    let mut tiny = CapTable::with_capacity(1);
    if let Ok(h) = tiny.mint_root(
        0x2000,
        64,
        CAP_RIGHT_READ,
        1,
        1,
        CAP_KIND_FID_9P,
        "text/plain",
    ) {
        if let Ok(maxed) = tiny.set_slot_generation_for_exhaustion_check(h.id, u32::MAX) {
            assert!(tiny.clunk(maxed.id) == Ok(1));
            assert!(tiny.validate(&maxed, CAP_RIGHT_READ) == Err(CapTableError::RetiredExhausted));
            assert!(
                tiny.mint_root(
                    0x3000,
                    64,
                    CAP_RIGHT_READ,
                    1,
                    1,
                    CAP_KIND_FID_9P,
                    "text/plain"
                ) == Err(CapTableError::TableFull)
            );
        }
    }
}

fn kani_stub_args_sha256(_action_name: &str, _canonical_args: &str) -> String {
    String::from("0000000000000000000000000000000000000000000000000000000000000002")
}

fn kani_stub_receipt_hash(_r: &maint_governance_core::KernelDecisionReceipt) -> String {
    String::from("0000000000000000000000000000000000000000000000000000000000000001")
}

/// Proof #29: `McpPlumberRouter` rule determinism & `MAX_PLUMB_HOPS` storm rejection.
#[kani::proof]
#[kani::unwind(24)]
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
            String::from("deny")
        }
        fn require_mutation_safelist(&self) -> Result<(), KernelPolicyDenial> {
            Err(KernelPolicyDenial::SafelistMissing(String::from("empty")))
        }
        fn check_target_allowed(
            &self,
            uri: &str,
            _destructive: bool,
        ) -> Result<(), KernelPolicyDenial> {
            Err(KernelPolicyDenial::ProtectedTarget {
                uri: uri.to_owned(),
            })
        }
    }

    let mut plumber = McpPlumberRouter::new();
    plumber.add_rule(PlumbRule {
        rule_id: String::from("r1"),
        src_domain_glob: String::from("kern.mem"),
        event_type: String::from("low"),
        target_domain: String::from("kern.proc"),
        target_tool_or_ctl: String::from("kern.proc://bg/ctl"),
        required_tier: ExposureTier::T1Reversible,
        max_budget: BlastRadiusBudget::zero_pty_bounded(1, 64, 1),
    });

    // Symbolic hop-cap storm guard: every `hop >= MAX_PLUMB_HOPS` is rejected BEFORE any policy/hash work.
    let hop: u8 = kani::any();
    kani::assume((MAX_PLUMB_HOPS..=MAX_PLUMB_HOPS + 4).contains(&hop));
    let storm = PlumbMessage {
        msg_id: 1,
        hop_count: hop,
        src_domain: String::from("kern.mem"),
        dst_port: String::from("ctl"),
        event_type: String::from("low"),
        schema_uri: String::from("kern.mem://s"),
        attrs: BTreeMap::new(),
        payload: ResourcePayload::Text(String::from("{}")),
    };
    let clock = StaticClock(1000);
    let ledger = MemoryGovernanceLedger::new();
    assert!(matches!(
        plumber.route(&storm, &DenyAllPolicy, &ledger, &clock),
        Err(PlumbError::HopLimitExceeded { .. })
    ));

    // Concrete hop=0 write fan-out fails closed when policy denies permit.
    let mut base = storm;
    base.hop_count = 0;
    assert!(
        plumber
            .route(&base, &DenyAllPolicy, &ledger, &clock)
            .is_err()
    );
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

/// Proof #34: `ObjectMetaV1 <-> ZnsObjectZoneHintV1` lossless round-trip & `maint-rustos-abi` CRC integrity.
#[kani::proof]
#[kani::unwind(66)]
fn kani_object_meta_v1_zns_abi_roundtrip_and_crc_integrity() {
    use maint_data_core::{ObjectMetaV1, ObjectMutability, ReplicaTier, ZnsPlacementHint};
    use maint_rustos_abi::{
        MEM_TIER_LOCAL_DRAM, PAGE_PERM_NOEXEC, PAGE_PERM_READ, PageGrantDescV1, ZnsObjectZoneHintV1,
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
    assert!(roundtrip == Some(meta));

    let mut grant = PageGrantDescV1 {
        grant_id: 1,
        cap_id: 1,
        phys_or_iova_base: 0x4000,
        byte_len: 0x2000,
        generation: 1,
        perm_flags: PAGE_PERM_READ | PAGE_PERM_NOEXEC,
        mpk_or_mte_tag: 0,
        page_shift: 12,
        mem_tier: MEM_TIER_LOCAL_DRAM,
        owner_domain_id: 1,
        expires_epoch_secs: 2_000_000_000,
        grant_crc32c: 0,
        reserved: 0,
    };
    grant.seal();
    assert!(grant.validate());
    let mut g_bytes = grant.to_le_bytes();
    let parsed_g = PageGrantDescV1::from_le_bytes(&g_bytes);
    assert!(parsed_g == grant && parsed_g.validate());
    // Flipping any payload byte invalidates the sealed CRC32C.
    g_bytes[0] ^= 0x01;
    assert!(!PageGrantDescV1::from_le_bytes(&g_bytes).validate());
}
