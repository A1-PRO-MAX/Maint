//! External ABI layout, CRC32C tamper-detection, overflow rejection, and serialization contract tests for `maint-ring0-abi`.

use maint_ring0_abi::{
    ARCH_X86_64, BlastRadiusBudgetV1, CAP_FLAG_LIVE, CAP_FLAG_REVOKED, CAP_KIND_PAGE_GRANT,
    CapSlotDescV1, FRAME_KIND_GOV_REQ_V1, GOV_FLAG_APPROVE, GOV_FLAG_ENFORCE_ZERO_PTY,
    GOV_POLICY_MAGIC, GOV_REQ_MAGIC, GOV_VERDICT_MAGIC, GovPolicyCommitDescV1, GovRequestDescV1,
    GovVerdictDescV1, HW_CAP_CXL, HW_CAP_IOMMU, HW_CAP_ZNS_FDP, KernelBootInfoV1,
    MEM_TIER_CXL_POOL, MUTABILITY_IMMUTABLE_CAS, PAGE_PERM_CXL_COHERENT, PAGE_PERM_NOEXEC,
    PAGE_PERM_READ, POLICY_COMMIT_FAIL_CLOSED_LEDGER, POLICY_COMMIT_ZERO_PTY, PageGrantDescV1,
    QOS_LATENCY_CRITICAL, REPLICA_TIER_R2_DUAL, RUSTOS_ABI_MAGIC, RUSTOS_ABI_VERSION_V1,
    ShmFrameSlotHeaderV1, ShmRingConsumerLineV1, ShmRingHeaderV1, ShmRingProducerLineV1,
    WAIT_HINT_UMWAIT_TPAUSE, ZnsObjectZoneHintV1, crc32c_abi,
};

#[test]
fn abi_sizes_and_cache_line_alignments_match_specification() {
    assert_eq!(core::mem::size_of::<KernelBootInfoV1>(), 128);
    assert_eq!(core::mem::size_of::<ShmRingProducerLineV1>(), 64);
    assert_eq!(core::mem::align_of::<ShmRingProducerLineV1>(), 64);
    assert_eq!(core::mem::size_of::<ShmRingConsumerLineV1>(), 64);
    assert_eq!(core::mem::align_of::<ShmRingConsumerLineV1>(), 64);
    assert_eq!(core::mem::size_of::<ShmRingHeaderV1>(), 128);
    assert_eq!(core::mem::align_of::<ShmRingHeaderV1>(), 64);
    assert_eq!(core::mem::size_of::<ShmFrameSlotHeaderV1>(), 16);
    assert_eq!(core::mem::size_of::<CapSlotDescV1>(), 64);
    assert_eq!(core::mem::size_of::<PageGrantDescV1>(), 64);
    assert_eq!(core::mem::size_of::<ZnsObjectZoneHintV1>(), 32);
    assert_eq!(core::mem::size_of::<BlastRadiusBudgetV1>(), 32);
    assert_eq!(core::mem::size_of::<GovRequestDescV1>(), 192);
    assert_eq!(core::mem::size_of::<GovVerdictDescV1>(), 64);
    assert_eq!(core::mem::size_of::<GovPolicyCommitDescV1>(), 64);
    assert_eq!(crc32c_abi(b"123456789"), 0xE306_9283);
}

#[test]
fn boot_info_cap_slot_page_grant_and_zns_hint_roundtrip_and_detect_tampering() {
    let mut boot = KernelBootInfoV1 {
        magic: RUSTOS_ABI_MAGIC,
        abi_version: RUSTOS_ABI_VERSION_V1,
        arch_id: ARCH_X86_64,
        page_shift: 12,
        hw_caps_flags: HW_CAP_IOMMU | HW_CAP_ZNS_FDP | HW_CAP_CXL,
        reserved_0: 0,
        mem_map_entries: 16,
        mem_map_phys_addr: 0x1000_0000,
        hhdm_offset: 0xFFFF_8000_0000_0000,
        acpi_or_dtb_phys: 0x000E_0000,
        root_cap_table_phys: 0x2000_0000,
        root_cap_slot_count: 1024,
        boot_ring_count: 4,
        boot_epoch_secs: 1_796_800_000,
        entropy_seed: [0xA5; 32],
        kernel_cmd_ring_phys: 0x2100_0000,
        kernel_cmd_ring_len: 65_536,
        reserved_1: 0,
        boot_flags: 1,
        header_crc32c: 0,
        reserved_2: 0,
    };
    boot.seal();
    assert!(boot.validate());
    let encoded = boot.to_le_bytes();
    assert_eq!(KernelBootInfoV1::from_le_bytes(&encoded), boot);

    let mut tampered = encoded;
    tampered[64] ^= 0x01;
    assert!(!KernelBootInfoV1::from_le_bytes(&tampered).validate());

    // BUG-7: non-zero reserved field must fail strict ABI validation.
    let mut bad_res = boot;
    bad_res.reserved_1 = 1;
    bad_res.seal();
    assert!(!bad_res.validate());

    let mut cap = CapSlotDescV1 {
        cap_id: 7,
        parent_cap_id: 1,
        object_ref: 0xDEAD_BEEF_0000,
        len_bytes: 4096,
        generation: 3,
        rights_mask: 0x0F,
        owner_domain_id: 2,
        revocation_epoch: 1,
        cap_kind: CAP_KIND_PAGE_GRANT,
        flags: CAP_FLAG_LIVE,
        parent_generation: 2,
        slot_crc32c: 0,
        pad: 0,
    };
    cap.seal();
    assert!(cap.validate());
    assert!(cap.is_live());
    assert_eq!(CapSlotDescV1::from_le_bytes(&cap.to_le_bytes()), cap);
    cap.flags |= CAP_FLAG_REVOKED;
    assert!(!cap.is_live());

    let mut grant = PageGrantDescV1 {
        grant_id: 42,
        cap_id: 7,
        phys_or_iova_base: 0x4000_0000,
        byte_len: 8192,
        generation: 3,
        perm_flags: PAGE_PERM_READ | PAGE_PERM_NOEXEC | PAGE_PERM_CXL_COHERENT,
        mpk_or_mte_tag: 5,
        page_shift: 12,
        mem_tier: MEM_TIER_CXL_POOL,
        owner_domain_id: 2,
        expires_epoch_secs: 1_796_900_000,
        grant_crc32c: 0,
        reserved: 0,
    };
    grant.seal();
    assert!(grant.validate());
    assert_eq!(PageGrantDescV1::from_le_bytes(&grant.to_le_bytes()), grant);

    // BUG-7 regression: physical address wraparound overflow MUST be rejected!
    let mut wrap_grant = grant;
    wrap_grant.phys_or_iova_base = u64::MAX - 4095;
    wrap_grant.byte_len = 8192;
    wrap_grant.seal();
    assert!(!wrap_grant.validate());

    grant.phys_or_iova_base += 1; // unaligned
    grant.seal();
    assert!(!grant.validate());

    let hint = ZnsObjectZoneHintV1 {
        owner_principal_hash: 0x1122_3344_5566_7788,
        ttl_epoch_secs: 0,
        gen_epoch: 9,
        placement_handle: 0x0200,
        replica_tier: REPLICA_TIER_R2_DUAL,
        mutability: MUTABILITY_IMMUTABLE_CAS,
        schema_id: 1,
    };
    assert!(hint.is_valid());
    assert_eq!(
        ZnsObjectZoneHintV1::from_le_bytes(&hint.to_le_bytes()),
        hint
    );

    let mut prod =
        ShmRingProducerLineV1::new(64, 4096, WAIT_HINT_UMWAIT_TPAUSE, QOS_LATENCY_CRITICAL);
    prod.prod_seq = 10;
    let ring = ShmRingHeaderV1 {
        producer: prod,
        consumer: ShmRingConsumerLineV1 {
            cons_seq: 6,
            overrun_count: 0,
            crc_error_count: 0,
            last_heartbeat_tick: 1234,
            reserved: [0u8; 32],
        },
    };
    assert!(ring.producer.is_valid());
    assert_eq!(ring.occupied_slots(), 4);

    let slot_hdr = ShmFrameSlotHeaderV1 {
        seq: 1,
        payload_len: 192,
        flags: 0,
        frame_kind: FRAME_KIND_GOV_REQ_V1,
    };
    assert!(slot_hdr.is_valid(256));
    assert!(!slot_hdr.is_valid(192));
    assert_eq!(
        ShmFrameSlotHeaderV1::from_le_bytes(&slot_hdr.to_le_bytes()),
        slot_hdr
    );
}

#[test]
fn ring0_governance_abi_descriptors_roundtrip_and_reject_tamper() {
    let mut req = GovRequestDescV1 {
        magic: GOV_REQ_MAGIC,
        abi_version: RUSTOS_ABI_VERSION_V1,
        op_code: 7,
        domain_id: 2,
        required_tier: 1,
        session_max_tier: 1,
        principal_kind: 1,
        req_flags: GOV_FLAG_APPROVE | GOV_FLAG_ENFORCE_ZERO_PTY,
        req_seq: 99,
        session_id_hash: 0x1111,
        principal_id_hash: 0x2222,
        target_cap_id: 3,
        target_cap_gen: 1,
        estimated_targets: 1,
        estimated_bytes: 4096,
        estimated_deletes: 0,
        requested_subprocesses: 0,
        precondition_etag_hash: 0xAAAA,
        actual_etag_hash: 0xAAAA,
        args_sha256: [0x55; 32],
        idempotency_key: [0x33; 16],
        budget: BlastRadiusBudgetV1 {
            max_targets: 8,
            max_bytes: 65_536,
            max_deletes: 2,
            max_subprocesses: 0,
            flags: 0,
        },
        target_uri_hash: 0x7777,
        header_crc32c: 0,
        reserved: 0,
        pad_tail: 0,
    };
    req.seal();
    assert!(req.validate());
    let req_bytes = req.to_le_bytes();
    assert_eq!(GovRequestDescV1::from_le_bytes(&req_bytes), req);
    let mut bad_req = req_bytes;
    bad_req[12] ^= 1;
    assert!(!GovRequestDescV1::from_le_bytes(&bad_req).validate());

    let mut verdict = GovVerdictDescV1 {
        magic: GOV_VERDICT_MAGIC,
        abi_version: RUSTOS_ABI_VERSION_V1,
        error_code: 0,
        policy_epoch: 5,
        receipt_seq: 42,
        permit_cap_id: 11,
        permit_expires_tick: 1_800_000_000,
        receipt_hash_head: [0xAB; 16],
        verdict_crc32c: 0,
        reserved: 0,
    };
    verdict.seal();
    assert!(verdict.validate());
    assert_eq!(
        GovVerdictDescV1::from_le_bytes(&verdict.to_le_bytes()),
        verdict
    );

    let mut commit = GovPolicyCommitDescV1 {
        magic: GOV_POLICY_MAGIC,
        abi_version: RUSTOS_ABI_VERSION_V1,
        flags: POLICY_COMMIT_ZERO_PTY | POLICY_COMMIT_FAIL_CLOSED_LEDGER,
        policy_epoch: 6,
        activated_tick: 1_800_000_123,
        policy_sha256: [0xCD; 32],
        commit_crc32c: 0,
        reserved: 0,
    };
    commit.seal();
    assert!(commit.validate());
    assert_eq!(
        GovPolicyCommitDescV1::from_le_bytes(&commit.to_le_bytes()),
        commit
    );
}
