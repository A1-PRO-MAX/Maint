//! External ABI layout, CRC32C tamper-detection, and serialization contract tests for `maint-rustos-abi`.

use maint_rustos_abi::{
    ARCH_X86_64, CAP_FLAG_LIVE, CAP_FLAG_REVOKED, CAP_KIND_PAGE_GRANT, CapSlotDescV1, HW_CAP_CXL,
    HW_CAP_IOMMU, HW_CAP_ZNS_FDP, KernelBootInfoV1, MEM_TIER_CXL_POOL, MUTABILITY_IMMUTABLE_CAS,
    PAGE_PERM_CXL_COHERENT, PAGE_PERM_NOEXEC, PAGE_PERM_READ, PageGrantDescV1,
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
    // Castagnoli standard check vector: CRC32C("123456789") == 0xE306_9283.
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
        reserved: 0,
        slot_crc32c: 0,
        pad: 0,
    };
    cap.seal();
    assert!(cap.verify_crc());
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

    let ring = ShmRingHeaderV1 {
        producer: ShmRingProducerLineV1 {
            prod_seq: 10,
            capacity_pow2: 64,
            slot_stride_bytes: 4096,
            notify_wait_hint: WAIT_HINT_UMWAIT_TPAUSE,
            qos_class: QOS_LATENCY_CRITICAL,
            reserved: [0u8; 43],
        },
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
}
