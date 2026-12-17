//! Host contract tests for `os-kernel` closed 8-primitive syscall dispatcher.

use os_abi::arch_port::{ArchPort, AsidPoolId, FrameId, IommuDomainId, PagePerms, VSpaceId};
use os_abi::boot::{BootRingTableV2, MemoryMapEntryV2};
use os_abi::boot_info::KernelBootInfoV2;
use os_abi::codec::crc32c_abi;
use os_abi::constants::{
    RING0_ABI_VERSION, RING0_ARCH_X86_64, RING0_BOOT_FLAG_STRICT_ABI, RING0_BOOT_FLAG_ZERO_PTY,
    RING0_BOOT_MAGIC, RING0_CAP_FLAG_LIVE, RING0_CAP_RIGHT_READ, RING0_DOMAIN_STORAGE,
    RING0_FAST_IPC_MAGIC, RING0_MANIFEST_READ_ONLY, RING0_OBJ_DEVICE, RING0_OP_STORAGE_READ,
    RING0_PAGE_SHIFT_4K, RING0_PRINCIPAL_AI_AGENT_MCP, RING0_PRINCIPAL_HUMAN_CLI, RING0_TIER_MAX,
    RING0_TIER_T0_READ_ONLY,
};
use os_abi::error::KernelErrorCode;
use os_abi::fast_ipc::FastIpcCapCallV2;
use os_abi::mcp_bus::McpToolManifestV2;
use os_abi::native_bus::{ApprovalAuthority, FrontendKind, NativePrincipalRole};
use os_abi::policy::{PrincipalCeilingV2, StaticNamespaceBindingV2, StaticUriPrefixV2};
use os_abi::policy_desc::StaticPolicyDescV2;
use os_abi::rescue_port::{RescueFrameV2, RescueOpcode};
use os_abi::uri::CanonicalUriV2;
use os_kernel::{ClosedSyscallOp, KernelSyscallArgs, KernelSyscallResult, dispatch_closed_syscall};
use os_tcb::KernelState;
use os_tcb::cspace::{CapEntry, NO_CAP};
use os_tcb::endpoint_ctx::{EndpointRole, RegisteredEndpoint};

#[derive(Debug, Default)]
struct KernelTestArch;

impl ArchPort for KernelTestArch {
    type Error = KernelErrorCode;
    fn zero_frame(&mut self, _f: FrameId) -> Result<(), Self::Error> {
        Ok(())
    }
    fn map_frame(
        &mut self,
        _v: VSpaceId,
        _va: u64,
        _f: FrameId,
        _s: u8,
        _p: PagePerms,
    ) -> Result<(), Self::Error> {
        Ok(())
    }
    fn unmap_range(&mut self, _v: VSpaceId, _va: u64, _l: u64) -> Result<(), Self::Error> {
        Ok(())
    }
    fn tlb_invalidate_range(
        &mut self,
        _v: VSpaceId,
        _a: u16,
        _va: u64,
        _l: u64,
    ) -> Result<(), Self::Error> {
        Ok(())
    }
    fn asid_assign(&mut self, _v: VSpaceId, _p: AsidPoolId) -> Result<u16, Self::Error> {
        Ok(1)
    }
    fn iommu_map(
        &mut self,
        _d: IommuDomainId,
        _i: u64,
        _f: FrameId,
        _l: u64,
        _p: PagePerms,
    ) -> Result<(), Self::Error> {
        Ok(())
    }
    fn iommu_unmap(&mut self, _d: IommuDomainId, _i: u64, _l: u64) -> Result<(), Self::Error> {
        Ok(())
    }
    fn iommu_invalidate(&mut self, _d: IommuDomainId) -> Result<(), Self::Error> {
        Ok(())
    }
    fn irq_mask(&mut self, _irq: u16) -> Result<(), Self::Error> {
        Ok(())
    }
    fn irq_ack(&mut self, _irq: u16) -> Result<(), Self::Error> {
        Ok(())
    }
    fn smp_fence_acquire(&mut self) {}
    fn smp_fence_release(&mut self) {}
    fn ipi_send(&mut self, _cpu: u16) {}
    fn fill_random(&mut self, out: &mut [u8]) -> Result<(), Self::Error> {
        for (i, b) in out.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(41).wrapping_add(13);
        }
        Ok(())
    }
    fn zeroize_secret(&mut self, bytes: &mut [u8]) {
        bytes.fill(0);
    }
    fn monotonic_ticks(&mut self) -> u64 {
        1
    }
    fn audit_root_extend(&mut self, _root: &[u8; 32]) -> Result<(), Self::Error> {
        Ok(())
    }
}

fn prefix(raw: &str) -> StaticUriPrefixV2 {
    CanonicalUriV2::from_raw(raw)
        .and_then(|c| StaticUriPrefixV2::from_canonical(&c))
        .unwrap_or_else(|_| StaticUriPrefixV2::empty())
}

#[test]
fn closed_8_primitive_syscall_dispatch_end_to_end() {
    assert_eq!(
        ClosedSyscallOp::from_u64(1),
        Some(ClosedSyscallOp::CapInvokeFast)
    );
    assert_eq!(
        ClosedSyscallOp::from_u64(8),
        Some(ClosedSyscallOp::RescueProbe)
    );
    assert_eq!(ClosedSyscallOp::from_u64(0), None);
    assert_eq!(ClosedSyscallOp::from_u64(9), None);

    let mut desc = StaticPolicyDescV2::zeroed();
    desc.profile_id[..6].copy_from_slice(b"kernel");
    desc.profile_id_len = 6;
    desc.protected_count = 1;
    desc.protected_uri_prefixes[0] = prefix("kern.storage://system");
    desc.allowed_count = 1;
    desc.allowed_mutation_prefixes[0] = prefix("kern.storage://pool");
    desc.binding_count = 1;
    desc.bindings[0] = StaticNamespaceBindingV2 {
        mount_prefix: prefix("kern.storage://pool"),
        provider_scheme: prefix("kern.storage://"),
        target_root: prefix("kern.storage://pool"),
        read_only: 0,
        flags: 0,
        reserved: 0,
    };
    desc.ceiling_count = 2;
    for (idx, kind) in [RING0_PRINCIPAL_AI_AGENT_MCP, RING0_PRINCIPAL_HUMAN_CLI]
        .into_iter()
        .enumerate()
    {
        desc.ceilings[idx] = PrincipalCeilingV2 {
            kind,
            max_tier: RING0_TIER_MAX,
            require_elicitation_for_t2: 1,
            allow_subprocesses: 0,
            max_targets: 100,
            max_bytes: 65536,
            max_deletes: 10,
            max_subprocesses: 0,
            reserved: 0,
        };
    }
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
        boot_epoch_secs: 555,
        boot_flags: RING0_BOOT_FLAG_ZERO_PTY | RING0_BOOT_FLAG_STRICT_ABI,
        firmware_attest_phys: 0x5000,
        hw_topology_phys: 0x6000,
        root_cnode_slot_count: 16,
        root_cnode_radix_bits: 4,
        root_cnode_guard_bits: 0,
        boot_ring_count: 1,
        entropy_seed: [0x29; 32],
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
    static MANIFESTS: std::sync::OnceLock<[McpToolManifestV2; 1]> = std::sync::OnceLock::new();
    let manifests = MANIFESTS.get_or_init(|| {
        let mut m = McpToolManifestV2 {
            tool_id: RING0_OP_STORAGE_READ,
            domain_id: RING0_DOMAIN_STORAGE,
            required_tier: RING0_TIER_T0_READ_ONLY,
            reserved0: 0,
            manifest_flags: RING0_MANIFEST_READ_ONLY,
            max_args_bytes: 512,
            max_cap_slots: 2,
            reserved1: [0; 3],
            schema_sha256: [0x11; 32],
            name_sha256_prefix: [1; 8],
            reserved2: 0,
            manifest_crc32c: 0,
        };
        let b = m.to_le_bytes();
        m.manifest_crc32c = crc32c_abi(&b[..60]);
        [m]
    });

    let Ok(mut state) = KernelState::<KernelTestArch, 16, 16, 8>::from_boot_info(
        &boot,
        desc,
        manifests,
        KernelTestArch,
        9001,
    ) else {
        std::process::exit(101);
    };
    let Ok(ep) = state.register_endpoint(RegisteredEndpoint {
        session_badge: 55,
        owner_domain_id: 1,
        role: EndpointRole::Caller,
        principal_role: NativePrincipalRole::Human,
        frontend: FrontendKind::TypedConsole,
        approval_authority: ApprovalAuthority::None,
    }) else {
        std::process::exit(101);
    };
    let Ok(cap) = state.install_root_cap(CapEntry {
        cap_id: NO_CAP,
        generation: 0,
        kind: RING0_OBJ_DEVICE,
        owner_domain_id: 1,
        rights: RING0_CAP_RIGHT_READ,
        flags: RING0_CAP_FLAG_LIVE,
        badge: 55,
        object_ref: 0xBEEF,
        parent_cap_id: NO_CAP,
        parent_generation: 0,
        revocation_epoch: 1,
        uri_sha256_prefix: 0,
    }) else {
        std::process::exit(101);
    };
    let call = FastIpcCapCallV2 {
        magic: RING0_FAST_IPC_MAGIC,
        abi_version: RING0_ABI_VERSION,
        flags: 0,
        cap_slot: cap.cap_id,
        cap_generation: cap.generation,
        required_rights: RING0_CAP_RIGHT_READ,
        domain_id: RING0_DOMAIN_STORAGE,
        object_kind: RING0_OBJ_DEVICE,
        operation_id: RING0_OP_STORAGE_READ,
        budget_charge_bytes: 0,
        request_id: 1,
        words: [0; 3],
    };
    let res = dispatch_closed_syscall(&mut state, ep, KernelSyscallArgs::CapInvokeFast(&call));
    assert!(matches!(res, Ok(KernelSyscallResult::FastReply(r)) if r.words == [0xBEEF, 55]));
    assert_eq!(
        dispatch_closed_syscall(&mut state, ep, KernelSyscallArgs::ClockRead),
        Ok(KernelSyscallResult::Ticks(555))
    );
    let probe = RescueFrameV2::empty(1, RescueOpcode::InspectHealth);
    assert_eq!(
        dispatch_closed_syscall(&mut state, ep, KernelSyscallArgs::RescueProbe(&probe)),
        Ok(KernelSyscallResult::RescueOk(RescueOpcode::ReplyOk))
    );
    let stop = RescueFrameV2::empty(2, RescueOpcode::StopService);
    assert_eq!(
        dispatch_closed_syscall(&mut state, ep, KernelSyscallArgs::RescueProbe(&stop)),
        Err(KernelErrorCode::PermissionDenied)
    );
    assert_eq!(
        dispatch_closed_syscall(
            &mut state,
            ep,
            KernelSyscallArgs::CapRevoke {
                slot: cap.cap_id,
                generation: cap.generation,
            }
        ),
        Ok(KernelSyscallResult::Count(1))
    );
}
