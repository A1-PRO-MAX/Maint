//! Strict ABI v2 layout, round-trip, and CRC/tamper contract tests.

use os_abi::*;

fn sample_policy() -> Option<StaticPolicyDescV2> {
    let mut p = StaticPolicyDescV2::zeroed();
    p.profile_id_len = 12;
    p.profile_id[..12].copy_from_slice(b"strict-ring0");
    p.protected_count = 1;
    let uri = CanonicalUriV2::from_raw("kern.gov://policy").ok()?;
    p.protected_uri_prefixes[0] = StaticUriPrefixV2::from_canonical(&uri).ok()?;
    p.allowed_count = 1;
    let ctl = CanonicalUriV2::from_raw("kern.gov://policy/ctl").ok()?;
    p.allowed_mutation_prefixes[0] = StaticUriPrefixV2::from_canonical(&ctl).ok()?;
    p.ceiling_count = 1;
    p.ceilings[0] = PrincipalCeilingV2 {
        kind: RING0_PRINCIPAL_AI_AGENT,
        max_tier: RING0_TIER_T2_ELEVATED,
        require_elicitation_for_t2: 1,
        allow_subprocesses: 0,
        max_targets: 4,
        max_bytes: 4096,
        max_deletes: 1,
        max_subprocesses: 0,
        reserved: 0,
    };
    p.binding_count = 1;
    let prov = CanonicalUriV2::from_raw("kern.gov://").ok()?;
    p.bindings[0] = StaticNamespaceBindingV2 {
        mount_prefix: StaticUriPrefixV2::from_canonical(&uri).ok()?,
        provider_scheme: StaticUriPrefixV2::from_canonical(&prov).ok()?,
        target_root: StaticUriPrefixV2::empty(),
        read_only: 0,
        flags: 0,
        reserved: 0,
    };
    p.seal();
    Some(p)
}

#[test]
fn v2_descriptor_sizes_and_alignments_are_locked() {
    assert_eq!(core::mem::size_of::<MemoryMapEntryV2>(), 48);
    assert_eq!(core::mem::size_of::<BootRingTableV2>(), 32);
    assert_eq!(core::mem::size_of::<BootCNodeDescV2>(), 32);
    assert_eq!(core::mem::size_of::<FirmwareAttestV2>(), 128);
    assert_eq!(core::mem::size_of::<HwTopologyDescV2>(), 64);
    assert_eq!(core::mem::size_of::<KernelBootInfoV2>(), 192);
    assert_eq!(core::mem::align_of::<KernelBootInfoV2>(), 8);

    assert_eq!(core::mem::size_of::<CapSlotDescV2>(), 128);
    assert_eq!(core::mem::size_of::<UntypedDescV2>(), 64);
    assert_eq!(core::mem::size_of::<PageGrantDescV2>(), 128);
    assert_eq!(core::mem::size_of::<DmaSgEntryV2>(), 64);
    assert_eq!(core::mem::size_of::<IommuMapDescV2>(), 64);
    assert_eq!(core::mem::size_of::<NvmeFdpZoneDescV2>(), 64);
    assert_eq!(core::mem::size_of::<NvmeQueueCapDescV2>(), 64);
    assert_eq!(core::mem::size_of::<ZnsObjectZoneHintV2>(), 32);

    assert_eq!(core::mem::size_of::<BudgetContextDescV2>(), 128);
    assert_eq!(core::mem::size_of::<NativeRequestV2>(), 896);
    assert_eq!(core::mem::size_of::<NativeReplyV2>(), 576);

    assert_eq!(core::mem::size_of::<BusFrameHeaderV2>(), 64);
    assert_eq!(core::mem::size_of::<OperationManifestV2>(), 64);
    assert_eq!(core::mem::align_of::<OperationManifestV2>(), 8);
    assert_eq!(core::mem::size_of::<CapTransferDescV2>(), 32);
    assert_eq!(core::mem::size_of::<BusReplyHeaderV2>(), 64);
    assert_eq!(core::mem::size_of::<ElicitationRespondPayloadV2>(), 184);

    assert_eq!(core::mem::size_of::<ShmRingHeaderV2>(), 192);
    assert_eq!(core::mem::align_of::<ShmRingHeaderV2>(), 64);
    assert_eq!(core::mem::size_of::<ShmFrameSlotHeaderV2>(), 32);

    assert_eq!(core::mem::size_of::<GlobalObjectRefV2>(), 64);
    assert_eq!(core::mem::size_of::<DiagFrameV2>(), 64);
    assert_eq!(core::mem::size_of::<EndpointDescV2>(), 64);
    assert_eq!(core::mem::size_of::<NotificationDescV2>(), 64);
    assert_eq!(core::mem::size_of::<ReplyDescV2>(), 64);
    assert_eq!(core::mem::size_of::<IpcBufferDescV2>(), 64);
    assert_eq!(core::mem::size_of::<FaultFrameV2>(), 64);

    assert_eq!(core::mem::size_of::<StaticUriPrefixV2>(), 66);
    assert_eq!(core::mem::size_of::<PrincipalCeilingV2>(), 40);
    assert_eq!(core::mem::size_of::<StaticNamespaceBindingV2>(), 202);
    assert_eq!(
        core::mem::size_of::<StaticPolicyDescV2>(),
        RING0_POLICY_DESC_BYTES
    );
}

#[test]
fn static_policy_roundtrip_and_validation() {
    let p_opt = sample_policy();
    assert!(p_opt.is_some());
    let Some(policy) = p_opt else {
        return;
    };
    assert_eq!(policy.validate(), Ok(()));
    let bytes = policy.to_le_bytes();
    let decoded = StaticPolicyDescV2::from_le_bytes(&bytes);
    assert_eq!(decoded, policy);
    assert_eq!(decoded.validate(), Ok(()));
    assert_eq!(policy.compute_policy_sha256(), policy.policy_sha256);
}

#[test]
fn mcp_bus_header_crc_tamper_is_rejected() {
    let hdr = BusFrameHeaderV2 {
        magic: RING0_BUS_FRAME_MAGIC,
        abi_version: RING0_ABI_VERSION,
        opcode: RING0_BUS_OP_PING,
        flags: 0,
        schema_id: RING0_SCHEMA_ID_NONE,
        domain_id: 1,
        reserved0: 0,
        session_badge: 7,
        request_id: 9,
        policy_epoch: 1,
        budget_epoch: 1,
        payload_len: 4,
        cap_slots_count: 0,
        reserved1: 0,
        payload_crc32c: crc32c_abi(b"ping"),
        header_crc32c: 0,
    };
    assert_eq!(hdr.validate_header(), Err(KernelErrorCode::InvalidCrc));
    let mut bytes = hdr.to_le_bytes();
    let parsed = BusFrameHeaderV2::from_le_bytes(&bytes);
    assert_eq!(parsed.validate_header(), Ok(()));
    bytes[16] ^= 0x01;
    let tampered = BusFrameHeaderV2::from_le_bytes(&bytes);
    assert_eq!(tampered.validate_header(), Err(KernelErrorCode::InvalidCrc));
}

#[test]
fn capability_and_dma_roundtrip() {
    let cap = CapSlotDescV2 {
        magic: RING0_CAP_SLOT_MAGIC,
        abi_version: RING0_ABI_VERSION,
        cap_kind: RING0_OBJ_FRAME,
        cap_id: 1,
        generation: 1,
        owner_domain_id: 1,
        rights_mask: RING0_CAP_RIGHT_READ | RING0_CAP_RIGHT_MAP,
        flags: RING0_CAP_FLAG_LIVE,
        reserved0: 0,
        parent_cap_id: 0,
        parent_generation: 0,
        reserved1: 0,
        revocation_epoch: 1,
        object_ref: 42,
        len_bytes: 4096,
        badge: 5,
        uri_sha256_prefix: 0,
        reserved2: [0u8; 44],
        slot_crc32c: 0,
    };
    let bytes = cap.to_le_bytes();
    let decoded = CapSlotDescV2::from_le_bytes(&bytes);
    assert_eq!(decoded.validate(), Ok(()));
    assert!(decoded.is_live());

    let dma = DmaSgEntryV2 {
        magic: RING0_DMA_SG_MAGIC,
        abi_version: RING0_ABI_VERSION,
        flags: 0,
        iommu_domain_cap_id: 1,
        iommu_domain_cap_generation: 1,
        frame_cap_id: 2,
        frame_cap_generation: 1,
        iova: 0x1000,
        byte_len: 4096,
        pcie_bdf: 0x0100,
        reserved0: 0,
        perms: RING0_PAGE_PERM_READ,
        direction: 0,
        reserved1: [0; 2],
        reserved2: 0,
        crc32c: 0,
        reserved3: 0,
    };
    let bytes = dma.to_le_bytes();
    let decoded = DmaSgEntryV2::from_le_bytes(&bytes);
    assert_eq!(decoded.validate(), Ok(()));
}

#[test]
fn budget_context_and_native_request_roundtrip() {
    let mut b = BudgetContextDescV2 {
        magic: RING0_BUDGET_CTX_MAGIC,
        abi_version: RING0_ABI_VERSION,
        flags: 0,
        id: 1,
        generation: 1,
        owner_domain_id: u32::from(RING0_DOMAIN_STORAGE),
        parent_id: 0,
        parent_generation: 0,
        reserved0: 0,
        epoch: 1,
        max_targets: 16,
        max_bytes: 8192,
        max_deletes: 2,
        max_subprocesses: 0,
        reserved1: 0,
        time_quota_ticks: 600,
        consumed_targets: 1,
        consumed_bytes: 64,
        consumed_deletes: 0,
        consumed_subprocesses: 0,
        reserved2: 0,
        reserved3: 0,
        crc32c: 0,
        reserved4: 0,
    };
    let bytes = b.to_le_bytes();
    b = BudgetContextDescV2::from_le_bytes(&bytes);
    assert_eq!(b.validate(), Ok(()));

    let mut nvme_bad = NvmeFdpZoneDescV2 {
        magic: RING0_NVME_FDP_MAGIC,
        abi_version: RING0_ABI_VERSION,
        flags: 0,
        nsid: 1,
        zone_id: 1,
        zone_size_bytes: 4096,
        block_size_bytes: 4096,
        placement_handle: 1,
        reclaim_group_id: 1,
        capacity_blocks: u64::MAX,
        reserved0: 0,
        reserved1: 0,
        crc32c: 0,
        reserved2: 0,
    };
    let nvme_bytes = nvme_bad.to_le_bytes();
    nvme_bad = NvmeFdpZoneDescV2::from_le_bytes(&nvme_bytes);
    assert_eq!(nvme_bad.validate(), Err(KernelErrorCode::InvalidLength));
}

#[test]
fn boot_and_shm_header_validate() {
    let mmap0 = MemoryMapEntryV2 {
        base_phys: 0x1000,
        len_bytes: 0x10000,
        mem_type: RING0_MEM_TYPE_USABLE,
        flags: 0,
        reserved0: 0,
        entry_crc32c: 0,
        reserved1: [0; 24],
    };
    let mmap = MemoryMapEntryV2::from_le_bytes(&mmap0.to_le_bytes());
    assert_eq!(mmap.validate(), Ok(()));

    let ring0 = BootRingTableV2 {
        ring_table_phys: 0x2000,
        ring_count: 2,
        slot_bytes: 64,
        flags: 0,
        reserved0: 0,
        crc32c: 0,
        reserved_pad0: 0,
        reserved1: 0,
    };
    let ring = BootRingTableV2::from_le_bytes(&ring0.to_le_bytes());
    assert_eq!(ring.validate(), Ok(()));

    let cnode0 = BootCNodeDescV2 {
        root_cnode_phys: 0x3000,
        radix_bits: 5,
        guard_bits: 0,
        reserved0: 0,
        slot_count: 32,
        flags: 0,
        reserved1: 0,
        crc32c: 0,
        reserved2: 0,
    };
    let cnode = BootCNodeDescV2::from_le_bytes(&cnode0.to_le_bytes());
    assert_eq!(cnode.validate(), Ok(()));

    let shm = ShmRingHeaderV2::new(4, 256, 1024);
    assert_eq!(shm.validate(), Ok(()));
    let slot = ShmFrameSlotHeaderV2 {
        seq: 1,
        payload_len: 64,
        payload_crc32c: crc32c_abi(b"payload"),
        flags: RING0_SHM_SLOT_FLAG_BUS,
        frame_kind: RING0_FRAME_KIND_BUS_V2,
        reserved0: 0,
        reserved1: 0,
    };
    assert_eq!(slot.validate(256), Ok(()));
}
