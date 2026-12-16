//! Independent Native Ring 0 <-> Ring 1 <-> Ring 2 end-to-end tests (ZERO MCP or JSON-RPC
//! dependency — proves removing MCP Bridge leaves the native OS completely functional!).
//!
//! Covers approved plan Trace 1 (native closed loop + reply-drop recovery + idempotent query)
//! and Trace 2 (post-approval cap revocation, service restart generation/cursor invalidation).

use maint_ring0_abi::arch_port::{
    ArchPort, AsidPoolId, FrameId, IommuDomainId, PagePerms, VSpaceId,
};
use maint_ring0_abi::boot::{BootRingTableV2, MemoryMapEntryV2};
use maint_ring0_abi::boot_info::KernelBootInfoV2;
use maint_ring0_abi::codec::crc32c_abi;
use maint_ring0_abi::constants::{
    RING0_ABI_VERSION, RING0_ARCH_X86_64, RING0_BOOT_FLAG_STRICT_ABI, RING0_BOOT_FLAG_ZERO_PTY,
    RING0_BOOT_MAGIC, RING0_CAP_FLAG_LIVE, RING0_CAP_RIGHT_CONFIGURE, RING0_CAP_RIGHT_DELETE,
    RING0_CAP_RIGHT_READ, RING0_CAP_RIGHT_WRITE, RING0_DOMAIN_STORAGE, RING0_MANIFEST_DESTRUCTIVE,
    RING0_MANIFEST_READ_ONLY, RING0_MANIFEST_REQUIRES_ELICITATION, RING0_NATIVE_INLINE_PAYLOAD_MAX,
    RING0_OBJ_DEVICE, RING0_OP_STORAGE_LIST, RING0_OP_STORAGE_WRITE_NEW_VERSION,
    RING0_PAGE_SHIFT_4K, RING0_PRINCIPAL_AI_AGENT_MCP, RING0_PRINCIPAL_DAEMON_USER,
    RING0_PRINCIPAL_HUMAN_CLI, RING0_TIER_MAX, RING0_TIER_T0_READ_ONLY, RING0_TIER_T2_ELEVATED,
};
use maint_ring0_abi::error::KernelErrorCode;
use maint_ring0_abi::mcp_bus::McpToolManifestV2;
use maint_ring0_abi::mcp_payload::encode_args_tlv_v2;
use maint_ring0_abi::native_bus::{
    ApprovalAuthority, FrontendKind, NativeCapRef, NativeOpKind, NativeOperationSpec,
    NativePrincipalRole, NativeRequestV2, ObjectId, ObjectVersion, OperationPhase,
};
use maint_ring0_abi::policy::{PrincipalCeilingV2, StaticNamespaceBindingV2, StaticUriPrefixV2};
use maint_ring0_abi::policy_desc::StaticPolicyDescV2;
use maint_ring0_abi::port::Ring0ClientPort;
use maint_ring0_abi::uri::CanonicalUriV2;
use maint_ring0_tcb::KernelState;
use maint_ring0_tcb::cspace::{CapEntry, NO_CAP};
use maint_ring0_tcb::endpoint_ctx::{EndpointRole, RegisteredEndpoint};
use maint_ring0_tcb::mcp_dispatch::args_sha256;
use maint_ring1_services::approval_proxy::{ApprovalPromptView, ApprovalProxyQueue};
use maint_ring1_services::catalog::{ServiceCatalog, ServiceState};
use maint_ring1_services::user_iface::{HandleBinding, Ring2Session};

#[derive(Debug, Default)]
struct TestArch;

impl ArchPort for TestArch {
    type Error = KernelErrorCode;
    fn zero_frame(&mut self, _frame: FrameId) -> Result<(), Self::Error> {
        Ok(())
    }
    fn map_frame(
        &mut self,
        _vspace: VSpaceId,
        _vaddr: u64,
        _frame: FrameId,
        _page_shift: u8,
        _perms: PagePerms,
    ) -> Result<(), Self::Error> {
        Ok(())
    }
    fn unmap_range(
        &mut self,
        _vspace: VSpaceId,
        _vaddr: u64,
        _len: u64,
    ) -> Result<(), Self::Error> {
        Ok(())
    }
    fn tlb_invalidate_range(
        &mut self,
        _vspace: VSpaceId,
        _asid: u16,
        _vaddr: u64,
        _len: u64,
    ) -> Result<(), Self::Error> {
        Ok(())
    }
    fn asid_assign(&mut self, _vspace: VSpaceId, _pool: AsidPoolId) -> Result<u16, Self::Error> {
        Ok(1)
    }
    fn iommu_map(
        &mut self,
        _domain: IommuDomainId,
        _iova: u64,
        _frame: FrameId,
        _len: u64,
        _perms: PagePerms,
    ) -> Result<(), Self::Error> {
        Err(KernelErrorCode::Unsupported)
    }
    fn iommu_unmap(
        &mut self,
        _domain: IommuDomainId,
        _iova: u64,
        _len: u64,
    ) -> Result<(), Self::Error> {
        Err(KernelErrorCode::Unsupported)
    }
    fn iommu_invalidate(&mut self, _domain: IommuDomainId) -> Result<(), Self::Error> {
        Err(KernelErrorCode::Unsupported)
    }
    fn irq_mask(&mut self, _irq: u16) -> Result<(), Self::Error> {
        Ok(())
    }
    fn irq_ack(&mut self, _irq: u16) -> Result<(), Self::Error> {
        Ok(())
    }
    fn smp_fence_acquire(&mut self) {}
    fn smp_fence_release(&mut self) {}
    fn ipi_send(&mut self, _target_cpu: u16) {}
    fn fill_random(&mut self, out: &mut [u8]) -> Result<(), Self::Error> {
        for (i, b) in out.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(41).wrapping_add(7);
        }
        if let Some(first) = out.first_mut() {
            *first |= 1;
        }
        Ok(())
    }
    fn zeroize_secret(&mut self, bytes: &mut [u8]) {
        bytes.fill(0);
    }
    fn monotonic_ticks(&mut self) -> u64 {
        1
    }
}

fn prefix(raw: &str) -> StaticUriPrefixV2 {
    match CanonicalUriV2::from_raw(raw).and_then(|c| StaticUriPrefixV2::from_canonical(&c)) {
        Ok(p) => p,
        Err(_) => StaticUriPrefixV2::empty(),
    }
}

fn make_manifest(domain_id: u16, tool_id: u32, tier: u8, flags: u16) -> McpToolManifestV2 {
    let mut m = McpToolManifestV2 {
        tool_id,
        domain_id,
        required_tier: tier,
        reserved0: 0,
        manifest_flags: flags,
        max_args_bytes: 512,
        max_cap_slots: 2,
        reserved1: [0; 3],
        schema_sha256: [0x22; 32],
        name_sha256_prefix: [1, 2, 3, 4, 5, 6, 7, 8],
        reserved2: 0,
        manifest_crc32c: 0,
    };
    let raw = m.to_le_bytes();
    m.manifest_crc32c = crc32c_abi(&raw[..60]);
    m
}

fn make_op_spec(
    domain_id: u16,
    operation_id: u32,
    tier: u8,
    flags: u16,
    rights: u32,
    name: &str,
) -> NativeOperationSpec {
    let mut buf = [0u8; 48];
    let n = name.len().min(48);
    buf[..n].copy_from_slice(&name.as_bytes()[..n]);
    NativeOperationSpec {
        domain_id,
        operation_id,
        required_tier: tier,
        manifest_flags: flags,
        required_cap_rights: rights,
        required_cap_kind: RING0_OBJ_DEVICE,
        supports_preview: true,
        idempotent: true,
        max_args_bytes: 512,
        schema_sha256: [0x22; 32],
        name: buf,
        name_len: n as u8,
    }
}

fn build_kernel() -> KernelState<TestArch, 32, 32, 8> {
    let mut desc = StaticPolicyDescV2::zeroed();
    desc.enforce_zero_pty = 1;
    desc.fail_closed_ledger = 1;
    desc.default_permit_ttl_secs = 60;
    desc.max_delegation_depth = 2;
    desc.max_budget_depth = 2;
    let pid = b"ring1_native";
    desc.profile_id[..pid.len()].copy_from_slice(pid);
    desc.profile_id_len = pid.len() as u16;
    desc.protected_count = 1;
    desc.protected_uri_prefixes[0] = prefix("kern.storage://system");
    desc.allowed_count = 1;
    desc.allowed_mutation_prefixes[0] = prefix("kern.storage://pool");
    desc.ceiling_count = 3;
    for (idx, kind) in [
        RING0_PRINCIPAL_AI_AGENT_MCP,
        RING0_PRINCIPAL_HUMAN_CLI,
        RING0_PRINCIPAL_DAEMON_USER,
    ]
    .into_iter()
    .enumerate()
    {
        desc.ceilings[idx] = PrincipalCeilingV2 {
            kind,
            max_tier: RING0_TIER_MAX,
            require_elicitation_for_t2: 1,
            allow_subprocesses: 0,
            max_targets: 16,
            max_bytes: 8192,
            max_deletes: 8,
            max_subprocesses: 0,
            reserved: 0,
        };
    }
    desc.binding_count = 1;
    desc.bindings[0] = StaticNamespaceBindingV2 {
        mount_prefix: prefix("kern.storage://pool"),
        provider_scheme: prefix("kern.storage://"),
        target_root: prefix("kern.storage://pool"),
        read_only: 0,
        flags: 0,
        reserved: 0,
    };
    let mut boot = KernelBootInfoV2 {
        magic: RING0_BOOT_MAGIC,
        abi_version: RING0_ABI_VERSION,
        arch_id: RING0_ARCH_X86_64,
        page_shift: RING0_PAGE_SHIFT_4K,
        hw_caps_flags: 0,
        reserved0: 0,
        mem_map_entries: 1,
        mem_map_phys_addr: 0x1000,
        boot_ring_table_phys: 0x2000,
        root_cnode_phys: 0x3000,
        hhdm_offset: 0xFFFF_8000_0000_0000,
        acpi_or_dtb_phys: 0x4000,
        boot_epoch_secs: 1_000,
        boot_flags: RING0_BOOT_FLAG_ZERO_PTY | RING0_BOOT_FLAG_STRICT_ABI,
        firmware_attest_phys: 0x5000,
        hw_topology_phys: 0x6000,
        root_cnode_slot_count: 16,
        root_cnode_radix_bits: 4,
        root_cnode_guard_bits: 0,
        boot_ring_count: 1,
        entropy_seed: [0x33; 32],
        mem_map_entry_size: core::mem::size_of::<MemoryMapEntryV2>() as u16,
        boot_ring_entry_size: core::mem::size_of::<BootRingTableV2>() as u16,
        reserved1: 0,
        kernel_cmd_ring_phys: 0x7000,
        kernel_cmd_ring_len: 64,
        reserved2: 0,
        reserved3: [0; 32],
        header_crc32c: 0,
        reserved4: 0,
    };
    let raw = boot.to_le_bytes();
    boot.header_crc32c = crc32c_abi(&raw[..184]);
    static MANIFESTS: std::sync::OnceLock<[McpToolManifestV2; 2]> = std::sync::OnceLock::new();
    let manifests: &'static [McpToolManifestV2] = MANIFESTS
        .get_or_init(|| {
            [
                make_manifest(
                    RING0_DOMAIN_STORAGE,
                    RING0_OP_STORAGE_LIST,
                    RING0_TIER_T0_READ_ONLY,
                    RING0_MANIFEST_READ_ONLY,
                ),
                make_manifest(
                    RING0_DOMAIN_STORAGE,
                    RING0_OP_STORAGE_WRITE_NEW_VERSION,
                    RING0_TIER_T2_ELEVATED,
                    RING0_MANIFEST_DESTRUCTIVE | RING0_MANIFEST_REQUIRES_ELICITATION,
                ),
            ]
        })
        .as_slice();
    match KernelState::from_boot_info(&boot, desc, manifests, TestArch, 9001) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("kernel boot failed: {e:?}");
            std::process::exit(101);
        }
    }
}

#[test]
fn trace1_native_ring0_ring1_ring2_closed_loop_with_reply_drop_recovery() {
    let mut kernel = build_kernel();
    let mut catalog: ServiceCatalog<4> = ServiceCatalog::new();
    let full_rights = RING0_CAP_RIGHT_READ
        | RING0_CAP_RIGHT_WRITE
        | RING0_CAP_RIGHT_DELETE
        | RING0_CAP_RIGHT_CONFIGURE;
    let ops = [
        make_op_spec(
            RING0_DOMAIN_STORAGE,
            RING0_OP_STORAGE_LIST,
            RING0_TIER_T0_READ_ONLY,
            RING0_MANIFEST_READ_ONLY,
            RING0_CAP_RIGHT_READ,
            "storage.object.list",
        ),
        make_op_spec(
            RING0_DOMAIN_STORAGE,
            RING0_OP_STORAGE_WRITE_NEW_VERSION,
            RING0_TIER_T2_ELEVATED,
            RING0_MANIFEST_DESTRUCTIVE | RING0_MANIFEST_REQUIRES_ELICITATION,
            full_rights,
            "storage.object.write",
        ),
    ];
    let svc_gen = match catalog.register_service(RING0_DOMAIN_STORAGE, 1, &ops) {
        Ok(g) => g,
        Err(e) => {
            eprintln!("register_service failed: {e:?}");
            std::process::exit(101);
        }
    };
    assert!(
        catalog
            .set_state(RING0_DOMAIN_STORAGE, 1, ServiceState::Ready)
            .is_ok()
    );

    // Register an ordinary Human Console caller (ApprovalAuthority::None!) in Ring 0 & Ring 2.
    let Ok(human_ep) = kernel.register_endpoint(RegisteredEndpoint {
        session_badge: 101,
        owner_domain_id: 1,
        role: EndpointRole::Caller,
        principal_role: NativePrincipalRole::Human,
        frontend: FrontendKind::TypedConsole,
        approval_authority: ApprovalAuthority::None,
    }) else {
        std::process::exit(101);
    };
    let Ok(mut session) = Ring2Session::<8>::new_caller(
        101,
        1,
        NativePrincipalRole::Human,
        FrontendKind::TypedConsole,
    ) else {
        std::process::exit(101);
    };
    assert!(!session.can_approve());

    // Capability-filtered discovery: T0 read-only caller sees ONLY list, not T2 write!
    let mut page = [ops[0]; 4];
    let Ok((cnt_t0, _)) = catalog.discover(
        101,
        RING0_TIER_T0_READ_ONLY,
        RING0_CAP_RIGHT_READ,
        None,
        &mut page,
    ) else {
        std::process::exit(101);
    };
    assert_eq!(cnt_t0, 1);
    assert_eq!(page[0].operation_id, RING0_OP_STORAGE_LIST);

    // Install root capability & open Ring 2 local handle.
    let Ok(cap) = kernel.install_root_cap(CapEntry {
        cap_id: NO_CAP,
        generation: 0,
        kind: RING0_OBJ_DEVICE,
        owner_domain_id: 1,
        rights: full_rights,
        flags: RING0_CAP_FLAG_LIVE,
        badge: 101,
        object_ref: 0xAA,
        parent_cap_id: NO_CAP,
        parent_generation: 0,
        revocation_epoch: 1,
        uri_sha256_prefix: 0,
    }) else {
        std::process::exit(101);
    };
    let Ok(target_uri) = CanonicalUriV2::from_raw("kern.storage://pool/doc42") else {
        std::process::exit(101);
    };
    let Ok(local_handle) = session.open_handle(HandleBinding {
        domain_id: RING0_DOMAIN_STORAGE,
        service_generation: svc_gen,
        object_id: ObjectId(42),
        version: ObjectVersion(17),
        uri: target_uri,
        rights: full_rights,
        cap_slot: cap.cap_id,
        cap_generation: cap.generation,
        is_subscription: false,
        pending_events: 0,
        max_backlog: 0,
        dropped_events: 0,
    }) else {
        std::process::exit(101);
    };
    assert!(session.resolve_handle(local_handle, svc_gen).is_ok());

    // Build typed NativeRequestV2 (no JSON, no MCP).
    let mut args_tlv = [0u8; RING0_NATIVE_INLINE_PAYLOAD_MAX];
    let Ok(args_len) = encode_args_tlv_v2(&[(1, b"v18-content")], &mut args_tlv) else {
        std::process::exit(101);
    };
    let mut caps = [NativeCapRef::default(); 4];
    caps[0] = NativeCapRef {
        slot: cap.cap_id,
        generation: cap.generation,
        rights_mask: full_rights,
        object_kind: RING0_OBJ_DEVICE,
    };
    let mut req = NativeRequestV2 {
        domain_id: RING0_DOMAIN_STORAGE,
        operation_id: RING0_OP_STORAGE_WRITE_NEW_VERSION,
        op_kind: NativeOpKind::Preview,
        request_id: 1,
        policy_epoch: 1,
        budget_epoch: 0,
        idempotency_key: 7777,
        expected_version: 17,
        approval_id: 0,
        target_uri,
        cap_count: 1,
        caps,
        args_len: args_len as u16,
        args_tlv,
    };

    // 1. Preview succeeds with ZERO side effects and ZERO budget charge.
    let mut object_version = 17u64;
    let mut commit_count = 0u32;
    let preview_reply = kernel.invoke_native_with_commit(human_ep, &req, |_| {
        commit_count += 1;
        Ok((17, 18, [0; 16], 0))
    });
    assert!(preview_reply.is_ok());
    if let Ok(r) = preview_reply {
        assert_eq!(r.phase, OperationPhase::Previewed);
    }
    assert_eq!(commit_count, 0);
    assert_eq!(kernel.budget().consumed_targets, 0);

    // 2. Execute without approval fails closed (`ApprovalRequired`).
    req.op_kind = NativeOpKind::Execute;
    assert_eq!(
        kernel.invoke_native_with_commit(human_ep, &req, |_| Ok((17, 18, [0; 16], 0))),
        Err(KernelErrorCode::ApprovalRequired)
    );

    // 3. Request approval -> ordinary poll_event gets NOTHING; dedicated Approver answers 184B payload.
    let args_hash = args_sha256(&args_tlv[..args_len]);
    let uri_hash = target_uri.sha256();
    let Ok(aid) = kernel.request_approval(
        30,
        101,
        RING0_DOMAIN_STORAGE,
        RING0_OP_STORAGE_WRITE_NEW_VERSION,
        [9; 32],
        args_hash,
        uri_hash,
        1,
    ) else {
        std::process::exit(101);
    };
    let mut ev = [0u8; 64];
    assert_eq!(kernel.poll_event(&mut ev), Ok(None));
    let Some(approver) = kernel.approver_handle() else {
        std::process::exit(101);
    };
    assert_eq!(
        kernel.poll_approval_event(human_ep, &mut ev),
        Err(KernelErrorCode::PermissionDenied)
    );
    assert_eq!(kernel.poll_approval_event(approver, &mut ev), Ok(Some(16)));
    let Ok(rec) = kernel.approval_record(approver, aid).copied() else {
        std::process::exit(101);
    };
    let mut proxy: ApprovalProxyQueue<4> = ApprovalProxyQueue::new();
    assert_eq!(
        proxy.enqueue(ApprovalPromptView::new(
            aid,
            1,
            101,
            RING0_DOMAIN_STORAGE,
            RING0_OP_STORAGE_WRITE_NEW_VERSION,
            uri_hash,
            args_hash,
            kernel.policy().sha256(),
            rec.nonce(),
        )),
        Ok(())
    );
    // Ordinary caller authority (`None`) cannot mint an approval decision!
    assert_eq!(
        proxy.decide(ApprovalAuthority::None, aid, true),
        Err(KernelErrorCode::PermissionDenied)
    );
    let Ok(sealed_resp) = proxy.decide(ApprovalAuthority::HumanSupervisor, aid, true) else {
        std::process::exit(101);
    };
    // Ordinary human caller endpoint cannot submit approval response to Ring 0!
    assert_eq!(
        kernel.approval_respond_payload(human_ep, &sealed_resp),
        Err(KernelErrorCode::PermissionDenied)
    );
    assert_eq!(
        kernel.approval_respond_payload(approver, &sealed_resp),
        Ok(())
    );

    // 4. Execute commits version 17 -> 18; simulate dropped reply (caller didn't confirm delivery).
    req.approval_id = aid;
    let Ok(exec_reply) = kernel.invoke_native_with_commit(human_ep, &req, |_permit| {
        commit_count += 1;
        let before = object_version;
        object_version += 1;
        Ok((before, object_version, [0xEE; 16], 8))
    }) else {
        std::process::exit(101);
    };
    assert_eq!(exec_reply.phase, OperationPhase::Applied);
    assert_eq!(exec_reply.version_before, 17);
    assert_eq!(exec_reply.version_after, 18);
    assert!(!exec_reply.delivery_confirmed);
    assert_eq!(commit_count, 1);

    // 5. Caller recovers from dropped reply via QueryReceipt WITHOUT re-executing!
    let query_req = NativeRequestV2 {
        op_kind: NativeOpKind::QueryReceipt,
        request_id: 2,
        ..req
    };
    let Ok(queried) = kernel.invoke_native_with_commit(human_ep, &query_req, |_| {
        commit_count += 1;
        Ok((0, 0, [0; 16], 0))
    }) else {
        std::process::exit(101);
    };
    assert_eq!(queried.phase, OperationPhase::Applied);
    assert_eq!(queried.version_before, 17);
    assert_eq!(queried.version_after, 18);
    assert_eq!(queried.receipt_seq, exec_reply.receipt_seq);
    assert_eq!(commit_count, 1);

    // 6. Idempotent retry returns cached receipt with zero re-execution; altered args conflict!
    let Ok(replay) = kernel.invoke_native_with_commit(human_ep, &req, |_| {
        commit_count += 1;
        Ok((0, 0, [0; 16], 0))
    }) else {
        std::process::exit(101);
    };
    assert_eq!(replay.version_after, 18);
    assert_eq!(commit_count, 1);
    let mut bad_args = [0u8; RING0_NATIVE_INLINE_PAYLOAD_MAX];
    let Ok(bad_len) = encode_args_tlv_v2(&[(1, b"tampered")], &mut bad_args) else {
        std::process::exit(101);
    };
    let conflict_req = NativeRequestV2 {
        args_tlv: bad_args,
        args_len: bad_len as u16,
        ..req
    };
    assert_eq!(
        kernel.invoke_native_with_commit(human_ep, &conflict_req, |_| Ok((0, 0, [0; 16], 0))),
        Err(KernelErrorCode::ApprovalConflict)
    );
}

#[test]
fn trace2_post_approval_cap_revoke_and_service_restart_invalidation() {
    let mut kernel = build_kernel();
    let mut catalog: ServiceCatalog<4> = ServiceCatalog::new();
    let full_rights = RING0_CAP_RIGHT_READ
        | RING0_CAP_RIGHT_WRITE
        | RING0_CAP_RIGHT_DELETE
        | RING0_CAP_RIGHT_CONFIGURE;
    let ops = [
        make_op_spec(
            RING0_DOMAIN_STORAGE,
            RING0_OP_STORAGE_LIST,
            RING0_TIER_T0_READ_ONLY,
            RING0_MANIFEST_READ_ONLY,
            RING0_CAP_RIGHT_READ,
            "storage.object.list",
        ),
        make_op_spec(
            RING0_DOMAIN_STORAGE,
            RING0_OP_STORAGE_WRITE_NEW_VERSION,
            RING0_TIER_T2_ELEVATED,
            RING0_MANIFEST_DESTRUCTIVE | RING0_MANIFEST_REQUIRES_ELICITATION,
            full_rights,
            "storage.object.write",
        ),
    ];
    let Ok(svc_gen1) = catalog.register_service(RING0_DOMAIN_STORAGE, 1, &ops) else {
        std::process::exit(101);
    };
    assert!(
        catalog
            .set_state(RING0_DOMAIN_STORAGE, 1, ServiceState::Ready)
            .is_ok()
    );

    let Ok(agent_ep) = kernel.register_endpoint(RegisteredEndpoint {
        session_badge: 202,
        owner_domain_id: 1,
        role: EndpointRole::Caller,
        principal_role: NativePrincipalRole::AiAgent,
        frontend: FrontendKind::AgentRuntime,
        approval_authority: ApprovalAuthority::None,
    }) else {
        std::process::exit(101);
    };
    let Ok(mut session) = Ring2Session::<8>::new_caller(
        202,
        1,
        NativePrincipalRole::AiAgent,
        FrontendKind::AgentRuntime,
    ) else {
        std::process::exit(101);
    };
    let Ok(cap) = kernel.install_root_cap(CapEntry {
        cap_id: NO_CAP,
        generation: 0,
        kind: RING0_OBJ_DEVICE,
        owner_domain_id: 1,
        rights: full_rights,
        flags: RING0_CAP_FLAG_LIVE,
        badge: 202,
        object_ref: 0xBB,
        parent_cap_id: NO_CAP,
        parent_generation: 0,
        revocation_epoch: 1,
        uri_sha256_prefix: 0,
    }) else {
        std::process::exit(101);
    };
    let Ok(uri) = CanonicalUriV2::from_raw("kern.storage://pool/doc99") else {
        std::process::exit(101);
    };
    let Ok(h) = session.open_handle(HandleBinding {
        domain_id: RING0_DOMAIN_STORAGE,
        service_generation: svc_gen1,
        object_id: ObjectId(99),
        version: ObjectVersion(1),
        uri,
        rights: full_rights,
        cap_slot: cap.cap_id,
        cap_generation: cap.generation,
        is_subscription: false,
        pending_events: 0,
        max_backlog: 0,
        dropped_events: 0,
    }) else {
        std::process::exit(101);
    };
    // Paginate with 1-item page to grab an epoch-bound DiscoveryCursor.
    let mut one = [ops[0]; 1];
    let Ok((_, Some(cursor))) = catalog.discover(202, RING0_TIER_MAX, full_rights, None, &mut one)
    else {
        std::process::exit(101);
    };
    // Cross-session cursor reuse fails closed!
    assert_eq!(
        catalog.discover(999, RING0_TIER_MAX, full_rights, Some(cursor), &mut one),
        Err(KernelErrorCode::OwnerMismatch)
    );

    // Approve operation, then REVOKE capability before execution!
    let mut args_tlv = [0u8; RING0_NATIVE_INLINE_PAYLOAD_MAX];
    let Ok(args_len) = encode_args_tlv_v2(&[(1, b"del")], &mut args_tlv) else {
        std::process::exit(101);
    };
    let Ok(aid) = kernel.request_approval(
        30,
        202,
        RING0_DOMAIN_STORAGE,
        RING0_OP_STORAGE_WRITE_NEW_VERSION,
        [8; 32],
        args_sha256(&args_tlv[..args_len]),
        uri.sha256(),
        1,
    ) else {
        std::process::exit(101);
    };
    assert!(
        kernel
            .approval_respond_via_endpoint(9001, true, aid, true)
            .is_ok()
    );
    assert!(
        kernel
            .cspace_mut()
            .revoke(cap.cap_id, cap.generation, 1)
            .is_ok()
    );
    assert_eq!(session.on_cap_revoked(cap.cap_id, cap.generation), 1);
    assert_eq!(
        session.resolve_handle(h, svc_gen1),
        Err(KernelErrorCode::InvalidGeneration)
    );

    let mut caps = [NativeCapRef::default(); 4];
    caps[0] = NativeCapRef {
        slot: cap.cap_id,
        generation: cap.generation,
        rights_mask: full_rights,
        object_kind: RING0_OBJ_DEVICE,
    };
    let req = NativeRequestV2 {
        domain_id: RING0_DOMAIN_STORAGE,
        operation_id: RING0_OP_STORAGE_WRITE_NEW_VERSION,
        op_kind: NativeOpKind::Execute,
        request_id: 10,
        policy_epoch: 1,
        budget_epoch: 0,
        idempotency_key: 8888,
        expected_version: 1,
        approval_id: aid,
        target_uri: uri,
        cap_count: 1,
        caps,
        args_len: args_len as u16,
        args_tlv,
    };
    // Even with an Approved record, revoked capability MUST fail closed with zero side effects!
    let mut ran = false;
    assert_eq!(
        kernel.invoke_native_with_commit(agent_ep, &req, |_| {
            ran = true;
            Ok((1, 2, [0; 16], 0))
        }),
        Err(KernelErrorCode::InvalidGeneration)
    );
    assert!(!ran);

    // Service restart bumps generation + catalog_epoch -> stale cursor fails closed!
    let Ok((svc_gen2, _)) = catalog.restart_service(RING0_DOMAIN_STORAGE, 1) else {
        std::process::exit(101);
    };
    assert!(svc_gen2 > svc_gen1);
    assert_eq!(
        catalog.discover(202, RING0_TIER_MAX, full_rights, Some(cursor), &mut one),
        Err(KernelErrorCode::StalePolicyEpoch)
    );
}

#[test]
fn plan_d1_unmapped_principals_and_c1_mutating_idempotency_and_unknown_phase() {
    let mut kernel = build_kernel();
    let full_rights = RING0_CAP_RIGHT_READ
        | RING0_CAP_RIGHT_WRITE
        | RING0_CAP_RIGHT_DELETE
        | RING0_CAP_RIGHT_CONFIGURE;
    let Ok(cap) = kernel.install_root_cap(CapEntry {
        cap_id: NO_CAP,
        generation: 0,
        kind: RING0_OBJ_DEVICE,
        owner_domain_id: 1,
        rights: full_rights,
        flags: RING0_CAP_FLAG_LIVE,
        badge: 303,
        object_ref: 0xCC,
        parent_cap_id: NO_CAP,
        parent_generation: 0,
        revocation_epoch: 1,
        uri_sha256_prefix: 0,
    }) else {
        std::process::exit(101);
    };
    let Ok(uri) = CanonicalUriV2::from_raw("kern.storage://pool/doc_indet") else {
        std::process::exit(101);
    };
    let mut caps = [NativeCapRef::default(); 4];
    caps[0] = NativeCapRef {
        slot: cap.cap_id,
        generation: cap.generation,
        rights_mask: full_rights,
        object_kind: RING0_OBJ_DEVICE,
    };
    let mut args_tlv = [0u8; RING0_NATIVE_INLINE_PAYLOAD_MAX];
    let Ok(args_len) = encode_args_tlv_v2(&[(1, b"indet")], &mut args_tlv) else {
        std::process::exit(101);
    };

    // 1. Plan D.1 #1: UserApp & Automation must fail closed with PrincipalDenied (no silent aliasing).
    let Ok(app_ep) = kernel.register_endpoint(RegisteredEndpoint {
        session_badge: 303,
        owner_domain_id: 1,
        role: EndpointRole::Caller,
        principal_role: NativePrincipalRole::UserApp,
        frontend: FrontendKind::AppRuntime,
        approval_authority: ApprovalAuthority::None,
    }) else {
        std::process::exit(101);
    };
    let read_req = NativeRequestV2 {
        domain_id: RING0_DOMAIN_STORAGE,
        operation_id: RING0_OP_STORAGE_LIST,
        op_kind: NativeOpKind::Read,
        request_id: 1,
        policy_epoch: 1,
        budget_epoch: 0,
        idempotency_key: 0,
        expected_version: 1,
        approval_id: 0,
        target_uri: uri,
        cap_count: 1,
        caps,
        args_len: args_len as u16,
        args_tlv,
    };
    assert_eq!(
        kernel.invoke_native_with_commit(app_ep, &read_req, |_| Ok((1, 1, [0; 16], 0))),
        Err(KernelErrorCode::PrincipalDenied)
    );

    // 2. Plan C.1 #4: Mutating Execute with idempotency_key == 0 MUST be rejected!
    let Ok(human_ep) = kernel.register_endpoint(RegisteredEndpoint {
        session_badge: 304,
        owner_domain_id: 1,
        role: EndpointRole::Caller,
        principal_role: NativePrincipalRole::Human,
        frontend: FrontendKind::TypedConsole,
        approval_authority: ApprovalAuthority::None,
    }) else {
        std::process::exit(101);
    };
    let zero_key_mut = NativeRequestV2 {
        domain_id: RING0_DOMAIN_STORAGE,
        operation_id: RING0_OP_STORAGE_WRITE_NEW_VERSION,
        op_kind: NativeOpKind::Execute,
        request_id: 2,
        policy_epoch: 1,
        budget_epoch: 0,
        idempotency_key: 0,
        expected_version: 1,
        approval_id: 0,
        target_uri: uri,
        cap_count: 1,
        caps,
        args_len: args_len as u16,
        args_tlv,
    };
    assert_eq!(
        kernel.invoke_native_with_commit(human_ep, &zero_key_mut, |_| Ok((1, 2, [0; 16], 0))),
        Err(KernelErrorCode::InvalidField)
    );

    // 3. Plan C.1 #4: Indeterminate commit (`Suspended`) records `OperationPhase::Unknown` and
    // blocks automatic re-execution on retry!
    let Ok(aid) = kernel.request_approval(
        30,
        304,
        RING0_DOMAIN_STORAGE,
        RING0_OP_STORAGE_WRITE_NEW_VERSION,
        [5; 32],
        args_sha256(&args_tlv[..args_len]),
        uri.sha256(),
        1,
    ) else {
        std::process::exit(101);
    };
    assert!(
        kernel
            .approval_respond_via_endpoint(9001, true, aid, true)
            .is_ok()
    );
    let mut_req = NativeRequestV2 {
        idempotency_key: 4242,
        approval_id: aid,
        ..zero_key_mut
    };
    let mut commits = 0u32;
    assert_eq!(
        kernel.invoke_native_with_commit(human_ep, &mut_req, |_| {
            commits += 1;
            Err(KernelErrorCode::Suspended)
        }),
        Err(KernelErrorCode::Suspended)
    );
    assert_eq!(commits, 1);
    let q_req = NativeRequestV2 {
        op_kind: NativeOpKind::QueryReceipt,
        request_id: 3,
        ..mut_req
    };
    let Ok(queried) = kernel.invoke_native_with_commit(human_ep, &q_req, |_| {
        commits += 1;
        Ok((0, 0, [0; 16], 0))
    }) else {
        std::process::exit(101);
    };
    assert_eq!(queried.phase, OperationPhase::Unknown);
    assert_eq!(queried.phase.mutated_state(), None);
    // Retrying the same key returns the Unknown receipt WITHOUT executing commit_fn again!
    let Ok(replayed) = kernel.invoke_native_with_commit(human_ep, &mut_req, |_| {
        commits += 1;
        Ok((0, 0, [0; 16], 0))
    }) else {
        std::process::exit(101);
    };
    assert_eq!(replayed.phase, OperationPhase::Unknown);
    assert_eq!(commits, 1);
}
