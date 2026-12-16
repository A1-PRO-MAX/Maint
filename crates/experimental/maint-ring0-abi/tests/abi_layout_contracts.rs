//! Strict ABI v2 layout, round-trip, and CRC/tamper contract tests.

use maint_ring0_abi::*;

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
        kind: RING0_PRINCIPAL_AI_AGENT_MCP,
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

    assert_eq!(core::mem::size_of::<GovRequestDescV2>(), 256);
    assert_eq!(core::mem::size_of::<GovVerdictDescV2>(), 128);
    assert_eq!(core::mem::size_of::<GovPolicyCommitDescV2>(), 224);
    assert_eq!(core::mem::size_of::<BudgetContextDescV2>(), 128);
    assert_eq!(core::mem::size_of::<BlastRadiusBudgetV2>(), 32);

    assert_eq!(core::mem::size_of::<McpBusHeaderV2>(), 64);
    assert_eq!(core::mem::size_of::<McpToolManifestV2>(), 64);
    assert_eq!(core::mem::align_of::<McpToolManifestV2>(), 8);
    assert_eq!(core::mem::size_of::<CapTransferDescV2>(), 32);
    assert_eq!(core::mem::size_of::<McpReplyHeaderV2>(), 64);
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
    let hdr = McpBusHeaderV2 {
        magic: RING0_MCP_BUS_MAGIC,
        abi_version: RING0_ABI_VERSION,
        opcode: RING0_MCP_OP_PING,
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
    let parsed = McpBusHeaderV2::from_le_bytes(&bytes);
    assert_eq!(parsed.validate_header(), Ok(()));
    bytes[16] ^= 0x01;
    let tampered = McpBusHeaderV2::from_le_bytes(&bytes);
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
fn gov_verdict_and_policy_commit_roundtrip() {
    let verdict = GovVerdictDescV2 {
        magic: RING0_GOV_VERDICT_MAGIC,
        abi_version: RING0_ABI_VERSION,
        error_code: 0,
        decision: RING0_DECISION_ALLOW,
        reserved0: 0,
        flags: 0,
        domain_id: 1,
        manifest_id: 1,
        receipt_seq: 1,
        policy_epoch: 1,
        session_badge: 1,
        permit_cap_id: 10,
        permit_cap_gen: 1,
        ttl_ticks: 60,
        permit_token_nonce: [1u8; 16],
        policy_sha256_prefix: [2u8; 16],
        args_sha256_prefix: [3u8; 16],
        uri_sha256_prefix: [4u8; 16],
        crc32c: 0,
        reserved1: 0,
    };
    let bytes = verdict.to_le_bytes();
    let decoded = GovVerdictDescV2::from_le_bytes(&bytes);
    assert_eq!(decoded.validate(), Ok(()));

    let commit = GovPolicyCommitDescV2 {
        magic: RING0_GOV_POLICY_MAGIC,
        abi_version: RING0_ABI_VERSION,
        commit_kind: RING0_POLICY_COMMIT_APPLY,
        enforce_zero_pty: 1,
        fail_closed_ledger: 1,
        reserved0: [0; 3],
        reserved_pad0: 0,
        policy_epoch: 2,
        prev_epoch: 1,
        actor_badge: 1,
        admin_cap_id: 1,
        admin_cap_generation: 1,
        approval_id: 3,
        profile_sha256: [1u8; 32],
        prev_policy_sha256: [2u8; 32],
        args_sha256: [3u8; 32],
        issued_tick: 10,
        expires_tick: 100,
        receipt_seq: 2,
        reserved1: 0,
        reserved2: [0; 36],
        crc32c: 0,
    };
    let bytes = commit.to_le_bytes();
    let decoded = GovPolicyCommitDescV2::from_le_bytes(&bytes);
    assert_eq!(decoded.validate(), Ok(()));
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
        flags: RING0_SHM_SLOT_FLAG_MCP_BUS,
        frame_kind: RING0_FRAME_KIND_MCP_BUS_V2,
        reserved0: 0,
        reserved1: 0,
    };
    assert_eq!(slot.validate(256), Ok(()));
}
