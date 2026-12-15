//! Shard 3 Kani symbolic proofs: `maint-remediate/dedup`, Plan 9 wire, and `maint-ring0-abi` (7 proofs).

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
    use maint_ring0_wire::{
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

/// Proof #28: `CapTable` intrusive CDT revoke/clunk parent->child cascade + `u32::MAX` permanent zero-ABA retirement.
#[kani::proof]
#[kani::unwind(4)]
fn kani_cap_table_revoke_cascade_and_u32_max_zero_aba() {
    use maint_ring0_abi::CAP_KIND_FID_9P;
    use maint_ring0_wire::{CAP_RIGHT_ALL, CAP_RIGHT_READ, CapTable, CapTableError};

    let mut tbl = CapTable::with_initial_generation(2, u32::MAX);
    if let Ok(root) = tbl.mint_root(0x1000, 64, CAP_RIGHT_ALL, 1, 1, CAP_KIND_FID_9P, "") {
        if let Ok(child) = tbl.walk(&root, CAP_RIGHT_READ, None) {
            assert!(child.rights == CAP_RIGHT_READ);
            assert!(tbl.clunk(root.id) == Ok(2));
            assert!(tbl.validate(&root, CAP_RIGHT_READ) == Err(CapTableError::RetiredExhausted));
            assert!(tbl.validate(&child, CAP_RIGHT_READ) == Err(CapTableError::Revoked));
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
    use maint_ring0_wire::{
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
        destructive: false,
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
    assert!(idx.is_empty());
}

/// Proof #34: `ObjectMetaV1 <-> ZnsObjectZoneHintV1` lossless round-trip & `maint-ring0-abi` wire/CRC integrity.
#[kani::proof]
#[kani::unwind(10)]
fn kani_object_meta_v1_zns_abi_roundtrip_and_crc_integrity() {
    use maint_data_core::{ObjectMetaV1, ObjectMutability, ReplicaTier, ZnsPlacementHint};
    use maint_ring0_abi::{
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

/// Proof #36: `PageGrantDescV1::validate` rejects physical address wraparound, unknown perm bits, and non-zero reserved.
#[kani::proof]
fn kani_page_grant_rejects_phys_overflow_and_nonzero_reserved() {
    use maint_ring0_abi::{MEM_TIER_LOCAL_DRAM, PAGE_PERM_ALL, PAGE_PERM_READ, PageGrantDescV1};

    let base: u64 = kani::any();
    let len: u64 = kani::any();
    let perm: u32 = kani::any();
    let reserved: u32 = kani::any();
    let mut g = PageGrantDescV1 {
        grant_id: 1,
        cap_id: 1,
        phys_or_iova_base: base,
        byte_len: len,
        generation: 1,
        perm_flags: perm,
        mpk_or_mte_tag: 0,
        page_shift: 12,
        mem_tier: MEM_TIER_LOCAL_DRAM,
        owner_domain_id: 1,
        expires_epoch_secs: 100,
        grant_crc32c: 0,
        reserved,
    };
    g.seal();
    if base.checked_add(len).is_none()
        || reserved != 0
        || (perm & !PAGE_PERM_ALL) != 0
        || (perm & PAGE_PERM_READ) == 0 && perm == 0
    {
        if base.checked_add(len).is_none() || reserved != 0 || (perm & !PAGE_PERM_ALL) != 0 {
            assert!(!g.validate());
        }
    }
}

/// Proof #37: `GovRequestDescV1`, `GovVerdictDescV1`, and `GovPolicyCommitDescV1` wire round-trip & CRC seal.
#[kani::proof]
fn kani_gov_request_and_verdict_abi_roundtrip_and_crc_tamper() {
    use maint_ring0_abi::{
        BlastRadiusBudgetV1, GOV_POLICY_MAGIC, GOV_REQ_MAGIC, GOV_VERDICT_MAGIC,
        GovPolicyCommitDescV1, GovRequestDescV1, GovVerdictDescV1, RUSTOS_ABI_VERSION_V1,
    };

    let mut req = GovRequestDescV1 {
        magic: GOV_REQ_MAGIC,
        abi_version: RUSTOS_ABI_VERSION_V1,
        op_code: kani::any(),
        domain_id: kani::any(),
        required_tier: 1,
        session_max_tier: 2,
        principal_kind: 1,
        req_flags: 0,
        req_seq: kani::any(),
        session_id_hash: kani::any(),
        principal_id_hash: kani::any(),
        target_cap_id: 0,
        target_cap_gen: 0,
        estimated_targets: 1,
        estimated_bytes: 64,
        estimated_deletes: 0,
        requested_subprocesses: 0,
        precondition_etag_hash: 0,
        actual_etag_hash: 0,
        args_sha256: [0u8; 32],
        idempotency_key: [0u8; 16],
        budget: BlastRadiusBudgetV1 {
            max_targets: 4,
            max_bytes: 4096,
            max_deletes: 2,
            max_subprocesses: 0,
            flags: 0,
        },
        target_uri_hash: 1,
        header_crc32c: 0,
        reserved: 0,
        pad_tail: 0,
    };
    req.seal();
    assert!(req.validate());
    let raw = req.to_le_bytes();
    assert!(GovRequestDescV1::from_le_bytes(&raw) == req);

    let mut verd = GovVerdictDescV1 {
        magic: GOV_VERDICT_MAGIC,
        abi_version: RUSTOS_ABI_VERSION_V1,
        error_code: kani::any(),
        policy_epoch: kani::any(),
        receipt_seq: kani::any(),
        permit_cap_id: kani::any(),
        permit_expires_tick: kani::any(),
        receipt_hash_head: [0u8; 16],
        verdict_crc32c: 0,
        reserved: 0,
    };
    verd.seal();
    assert!(verd.validate());
    assert!(GovVerdictDescV1::from_le_bytes(&verd.to_le_bytes()) == verd);

    let mut commit = GovPolicyCommitDescV1 {
        magic: GOV_POLICY_MAGIC,
        abi_version: RUSTOS_ABI_VERSION_V1,
        flags: 0,
        policy_epoch: kani::any(),
        committed_tick: kani::any(),
        policy_sha256: [0x11; 32],
        commit_crc32c: 0,
        reserved: 0,
    };
    commit.seal();
    assert!(commit.validate());
    assert!(GovPolicyCommitDescV1::from_le_bytes(&commit.to_le_bytes()) == commit);
}

/// Proof #38: `CapTable::verify_cap_live` strictly returns `false` after `clunk` on parent or child.
#[kani::proof]
#[kani::unwind(4)]
fn kani_cap_table_intrusive_cdt_liveness_check() {
    use maint_governance_core::CapRevocationCheckPort;
    use maint_ring0_abi::CAP_KIND_FID_9P;
    use maint_ring0_wire::{CAP_RIGHT_ALL, CAP_RIGHT_READ, CapTable};

    let mut tbl = CapTable::with_capacity(2);
    if let Ok(root) = tbl.mint_root(0x2000, 64, CAP_RIGHT_ALL, 1, 1, CAP_KIND_FID_9P, "") {
        if let Ok(child) = tbl.walk(&root, CAP_RIGHT_READ, None) {
            assert!(tbl.verify_cap_live(child.id, child.generation, CAP_RIGHT_READ));
            let _ = tbl.clunk(root.id);
            assert!(!tbl.verify_cap_live(child.id, child.generation, CAP_RIGHT_READ));
        }
    }
    core::mem::forget(tbl);
}

/// Proof #39: `ByteSliceShmRing` enforces strict slot stride bounds and rejects RingFull without overflow.
#[kani::proof]
#[kani::unwind(4)]
fn kani_shm_ring_header_crc_and_bounds_never_panic() {
    use maint_ring0_abi::FRAME_KIND_GOV_VERDICT_V1;
    use maint_ring0_wire::{ByteSliceShmRing, ShmRingError};

    let mut buf = [0u8; 2 * 64];
    if let Ok(mut ring) = ByteSliceShmRing::init(&mut buf, 2, 64) {
        let payload = [0x5Au8; 8];
        assert!(
            ring.try_push_frame(FRAME_KIND_GOV_VERDICT_V1, 0, &payload)
                .is_ok()
        );
        assert!(
            ring.try_push_frame(FRAME_KIND_GOV_VERDICT_V1, 0, &payload)
                .is_ok()
        );
        assert!(
            ring.try_push_frame(FRAME_KIND_GOV_VERDICT_V1, 0, &payload)
                == Err(ShmRingError::RingFull)
        );
        let mut out = [0u8; 16];
        let popped = ring.try_pop_frame_into(&mut out);
        assert!(matches!(popped, Ok(Some((_, 8)))));
        assert!(out[0] == 0x5A && out[7] == 0x5A);
    }
}

/// Proof #43: `NamespaceMountTable::subsumes_binding` prevents flag amplification or prefix escape.
#[kani::proof]
#[kani::unwind(6)]
fn kani_namespace_subsumes_binding_prevents_flag_or_prefix_escalation() {
    use maint_ring0_wire::{MountBinding, MountFlags, MountOrder, NamespaceMountTable};

    let mut ns = NamespaceMountTable::new_restricted();
    assert!(
        ns.bind(MountBinding {
            mount_prefix: String::from("a://p"),
            provider_domain: String::from("d1"),
            target_root: String::from("/"),
            order: MountOrder::Replace,
            flags: MountFlags::READ,
            cap_id: None,
        })
        .is_ok()
    );
    let escalate_flags: bool = kani::any();
    let cand = MountBinding {
        mount_prefix: String::from("a://p/sub"),
        provider_domain: String::from("d1"),
        target_root: String::from("/sub"),
        order: MountOrder::Replace,
        flags: if escalate_flags {
            MountFlags::READ.union(MountFlags::WRITE_CTL)
        } else {
            MountFlags::READ
        },
        cap_id: None,
    };
    assert!(ns.subsumes_binding(&cand.mount_prefix, cand.flags) == !escalate_flags);
    core::mem::forget(ns);
}

/// Proof #53: Non-POSIX `GlobalObjectRefV1`, `StructuredDiagFrameV1`, `HwTopologyDescV1`, and `FirmwareAttestDescV1` ABI seal/validate/roundtrip.
#[kani::proof]
#[kani::unwind(8)]
fn kani_hw_topology_and_firmware_attest_abi_roundtrip() {
    use maint_ring0_abi::{
        ARCH_X86_64, BOOT_SEC_SECURE_BOOT, CLOCK_FLAG_INVARIANT_TSC, DIAG_SEV_INFO,
        FW_ATTEST_MAGIC, FW_KIND_UEFI_2_10, FirmwareAttestDescV1, GLOBAL_OBJ_REF_MAGIC,
        GlobalObjectRefV1, HW_TOPO_MAGIC, HwTopologyDescV1, IOMMU_MODE_INTEL_VTD, ISA_X86_SSE42,
        MEM_ENC_NONE, OBJ_KIND_9P_CTL, OBJ_RIGHT_READ, RUSTOS_ABI_VERSION_V1, STRUCT_DIAG_MAGIC,
        StructuredDiagFrameV1,
    };

    let mut obj = GlobalObjectRefV1 {
        magic: GLOBAL_OBJ_REF_MAGIC,
        abi_version: RUSTOS_ABI_VERSION_V1,
        object_kind: OBJ_KIND_9P_CTL,
        namespace_epoch: kani::any(),
        domain_id: kani::any(),
        cap_id: 1,
        cap_generation: 1,
        access_rights: OBJ_RIGHT_READ,
        reserved_0: 0,
        object_uri_hash: kani::any(),
        byte_offset: 0,
        byte_len: kani::any(),
        ref_crc32c: 0,
        reserved_1: 0,
    };
    obj.seal();
    assert!(obj.validate());
    assert!(GlobalObjectRefV1::from_le_bytes(&obj.to_le_bytes()) == obj);

    let mut diag = StructuredDiagFrameV1 {
        magic: STRUCT_DIAG_MAGIC,
        abi_version: RUSTOS_ABI_VERSION_V1,
        op_code: kani::any(),
        error_code: kani::any(),
        severity: DIAG_SEV_INFO,
        reserved_0: 0,
        domain_id: kani::any(),
        monotonic_tick: kani::any(),
        trace_id_hash: kani::any(),
        payload_cap_id: kani::any(),
        inline_kv_hash: kani::any(),
        seq: kani::any(),
        diag_crc32c: 0,
        reserved_1: 0,
    };
    diag.seal();
    assert!(diag.validate());
    assert!(StructuredDiagFrameV1::from_le_bytes(&diag.to_le_bytes()) == diag);

    let mut topo = HwTopologyDescV1 {
        magic: HW_TOPO_MAGIC,
        abi_version: RUSTOS_ABI_VERSION_V1,
        arch_id: ARCH_X86_64,
        numa_node_count: 1,
        logical_cpu_count: 8,
        l1d_line_bytes: 64,
        l2_line_bytes: 64,
        l3_line_bytes: 64,
        iommu_mode: IOMMU_MODE_INTEL_VTD,
        mem_enc_mode: MEM_ENC_NONE,
        clock_flags: CLOCK_FLAG_INVARIANT_TSC,
        isa_feature_mask: ISA_X86_SSE42,
        tsc_or_cntvct_hz: kani::any(),
        phys_ram_bytes: kani::any(),
        cxl_pool_bytes: 0,
        vendor_sig: *b"GenuineIntel\0\0\0\0",
        reserved: [0u8; 48],
        topo_crc32c: 0,
        reserved_tail: 0,
    };
    topo.seal();
    assert!(topo.validate());
    assert!(HwTopologyDescV1::from_le_bytes(&topo.to_le_bytes()) == topo);

    let mut fw = FirmwareAttestDescV1 {
        magic: FW_ATTEST_MAGIC,
        abi_version: RUSTOS_ABI_VERSION_V1,
        firmware_kind: FW_KIND_UEFI_2_10,
        boot_security_flags: BOOT_SEC_SECURE_BOOT,
        acpi_or_dtb_len: 4096,
        acpi_rsdp_or_dtb_phys: kani::any(),
        smbios_board_hash: kani::any(),
        tpm2_pcr_root: [0xA5; 32],
        reserved: [0u8; 56],
        attest_crc32c: 0,
        reserved_tail: 0,
    };
    fw.seal();
    assert!(fw.validate());
    assert!(FirmwareAttestDescV1::from_le_bytes(&fw.to_le_bytes()) == fw);
}

/// Proof #54: `DmaSgEntryV1` IOMMU page alignment & non-overflow + `NvmeFdpZoneDescV1` seal/validate invariants.
#[kani::proof]
fn kani_dma_sg_and_nvme_fdp_alignment_no_overflow() {
    use maint_ring0_abi::{
        DMA_DIR_TO_DEVICE, DmaSgEntryV1, MUTABILITY_APPEND_ONLY_LOG, NvmeFdpZoneDescV1,
        REPLICA_TIER_R2_DUAL, ZnsObjectZoneHintV1,
    };

    let aligned_pages: u64 = kani::any();
    kani::assume(aligned_pages < 0x000F_FFFF);
    let len_pages: u32 = kani::any();
    kani::assume((1..=16).contains(&len_pages));
    let mut dma = DmaSgEntryV1 {
        iova_addr: aligned_pages << 12,
        cap_id: 1,
        byte_len: len_pages << 12,
        iommu_domain_id: kani::any(),
        pcie_bdf: kani::any(),
        page_shift: 12,
        dma_dir_flags: DMA_DIR_TO_DEVICE,
        entry_crc32c: 0,
    };
    dma.seal();
    assert!(dma.validate());
    assert!(DmaSgEntryV1::from_le_bytes(&dma.to_le_bytes()) == dma);
    // Unaligned address MUST fail closed.
    dma.iova_addr |= 1;
    dma.seal();
    assert!(!dma.validate());

    let hint = ZnsObjectZoneHintV1 {
        owner_principal_hash: 1,
        ttl_epoch_secs: kani::any(),
        gen_epoch: 1,
        placement_handle: kani::any(),
        replica_tier: REPLICA_TIER_R2_DUAL,
        mutability: MUTABILITY_APPEND_ONLY_LOG,
        schema_id: 1,
    };
    let slba: u64 = kani::any();
    let cap: u64 = kani::any();
    kani::assume(cap > 0 && slba.checked_add(cap).is_some());
    let fdp = NvmeFdpZoneDescV1::from_zone_hint(hint, 0, slba, cap);
    assert!(fdp.validate());
    assert!(NvmeFdpZoneDescV1::from_le_bytes(&fdp.to_le_bytes()) == fdp);
}

/// Proof #58: Non-POSIX `TypedIoSqe` / `TypedIoCqe` layout bounds and `MFR1` frame truncation safety.
#[kani::proof]
#[kani::unwind(16)]
fn kani_compact_frame_tlv_bounds_and_truncation_safety() {
    use maint_core::{TypedIoCqe, TypedIoSqe};
    use maint_data_core::{decode_framed_records_recovering, encode_framed_record_raw};

    assert!(core::mem::size_of::<TypedIoSqe>() == 48);
    assert!(core::mem::size_of::<TypedIoCqe>() == 24);

    let payload: [u8; 4] = kani::any();
    if let Some(raw) = encode_framed_record_raw(2, 0, &payload) {
        let cut: usize = kani::any();
        kani::assume(cut < raw.len());
        let res = decode_framed_records_recovering(&raw[..cut]);
        assert!(res.records.is_empty());
        assert!(res.valid_prefix_bytes == 0);
    }
}
