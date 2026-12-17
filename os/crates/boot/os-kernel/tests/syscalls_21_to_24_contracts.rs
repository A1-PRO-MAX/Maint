#![allow(clippy::panic_in_result_fn)]
//! Contract tests for closed syscalls 21..=24 (`SurfaceCommitOp`, `InputQueueOp`,
//! `IdlChannelCall`, `UserWaitNotify`) including focus-generation anti-stale-Enter enforcement.

use os_abi::arch_port::{ArchPort, AsidPoolId, FrameId, IommuDomainId, PagePerms, VSpaceId};
use os_abi::boot::{BootRingTableV2, MemoryMapEntryV2};
use os_abi::boot_info::KernelBootInfoV2;
use os_abi::bus_frame::OperationManifestV2;
use os_abi::codec::crc32c_abi;
use os_abi::constants::{
    RING0_ABI_VERSION, RING0_ARCH_X86_64, RING0_BOOT_FLAG_STRICT_ABI, RING0_BOOT_FLAG_ZERO_PTY,
    RING0_BOOT_MAGIC, RING0_CAP_FLAG_LIVE, RING0_CAP_RIGHT_INVOKE, RING0_CAP_RIGHT_READ,
    RING0_CAP_RIGHT_WRITE, RING0_DOMAIN_CONSOLE, RING0_DOMAIN_DISPLAY, RING0_DOMAIN_INPUT,
    RING0_DOMAIN_STORAGE, RING0_FB_BASE_VA, RING0_FB_FLAG_PAT_WC_MAPPED,
    RING0_IDL_MSG_FLAG_REQUEST, RING0_INPUT_FLAG_PS2_LEGACY, RING0_KEY_ENTER,
    RING0_MANIFEST_READ_ONLY, RING0_OBJ_DISPLAY_SURFACE, RING0_OBJ_INPUT_QUEUE,
    RING0_OBJ_NOTIFICATION, RING0_OP_STORAGE_POOL_INSPECT, RING0_OP_STORAGE_READ,
    RING0_PAGE_SHIFT_4K, RING0_PIXEL_FMT_BGRX8888, RING0_PRINCIPAL_AI_AGENT,
    RING0_PRINCIPAL_HUMAN_CLI, RING0_TIER_MAX, RING0_TIER_T0_READ_ONLY,
};
use os_abi::display_abi::{DirtyRectV2, DisplaySurfaceGrantV2, SurfaceCommitReqV2};
use os_abi::error::KernelErrorCode;
use os_abi::idl::{IdlMessageHeaderV2, IdlPrimitiveType, IdlWireWriter};
use os_abi::input_abi::{InputQueueGrantV2, KeyActionV2, KeyCodeV2, KeyEventV2, KeyModifiersV2};
use os_abi::native_bus::{ApprovalAuthority, FrontendKind, NativeCapRef, NativePrincipalRole};
use os_abi::policy::{PrincipalCeilingV2, StaticNamespaceBindingV2, StaticUriPrefixV2};
use os_abi::policy_desc::StaticPolicyDescV2;
use os_kernel::{
    InputQueueAction, KernelSyscallArgs, KernelSyscallResult, SurfaceCommitAction,
    dispatch_closed_syscall, dispatch_surface_input_syscall,
};
use os_tcb::KernelState;
use os_tcb::cspace::{CapEntry, NO_CAP};
use os_tcb::endpoint_ctx::{EndpointRole, RegisteredEndpoint};
use os_tcb::objects::{DisplaySurfaceTable, InputFocusRouter};

fn prefix(s: &str) -> StaticUriPrefixV2 {
    let mut bytes = [0u8; 64];
    let n = s.len().min(64);
    bytes[..n].copy_from_slice(&s.as_bytes()[..n]);
    StaticUriPrefixV2 {
        len: n as u16,
        bytes,
    }
}

#[derive(Debug, Default)]
struct TestArch;

impl ArchPort for TestArch {
    type Error = KernelErrorCode;
    fn zero_frame(&mut self, _: FrameId) -> Result<(), Self::Error> {
        Ok(())
    }
    fn map_frame(
        &mut self,
        _: VSpaceId,
        _: u64,
        _: FrameId,
        _: u8,
        _: PagePerms,
    ) -> Result<(), Self::Error> {
        Ok(())
    }
    fn unmap_range(&mut self, _: VSpaceId, _: u64, _: u64) -> Result<(), Self::Error> {
        Ok(())
    }
    fn tlb_invalidate_range(
        &mut self,
        _: VSpaceId,
        _: u16,
        _: u64,
        _: u64,
    ) -> Result<(), Self::Error> {
        Ok(())
    }
    fn asid_assign(&mut self, _: VSpaceId, _: AsidPoolId) -> Result<u16, Self::Error> {
        Ok(1)
    }
    fn iommu_map(
        &mut self,
        _: IommuDomainId,
        _: u64,
        _: FrameId,
        _: u64,
        _: PagePerms,
    ) -> Result<(), Self::Error> {
        Ok(())
    }
    fn iommu_unmap(&mut self, _: IommuDomainId, _: u64, _: u64) -> Result<(), Self::Error> {
        Ok(())
    }
    fn iommu_invalidate(&mut self, _: IommuDomainId) -> Result<(), Self::Error> {
        Ok(())
    }
    fn irq_mask(&mut self, _: u16) -> Result<(), Self::Error> {
        Ok(())
    }
    fn irq_ack(&mut self, _: u16) -> Result<(), Self::Error> {
        Ok(())
    }
    fn smp_fence_acquire(&mut self) {}
    fn smp_fence_release(&mut self) {}
    fn ipi_send(&mut self, _: u16) {}
    fn fill_random(&mut self, out: &mut [u8]) -> Result<(), Self::Error> {
        for (i, b) in out.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(37).wrapping_add(11);
        }
        Ok(())
    }
    fn zeroize_secret(&mut self, bytes: &mut [u8]) {
        bytes.fill(0);
    }
    fn monotonic_ticks(&mut self) -> u64 {
        10
    }
    fn audit_root_extend(&mut self, _: &[u8; 32]) -> Result<(), Self::Error> {
        Ok(())
    }
}

fn boot_state() -> Result<KernelState<TestArch, 32, 32, 8>, KernelErrorCode> {
    let mut desc = StaticPolicyDescV2::zeroed();
    desc.profile_id[..4].copy_from_slice(b"test");
    desc.profile_id_len = 4;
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
    for (idx, kind) in [RING0_PRINCIPAL_AI_AGENT, RING0_PRINCIPAL_HUMAN_CLI]
        .into_iter()
        .enumerate()
    {
        desc.ceilings[idx] = PrincipalCeilingV2 {
            kind,
            max_tier: RING0_TIER_MAX,
            require_elicitation_for_t2: 1,
            allow_subprocesses: 0,
            max_targets: 64,
            max_bytes: 65536,
            max_deletes: 8,
            max_subprocesses: 0,
            reserved: 0,
        };
    }
    let boot = KernelBootInfoV2 {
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
        acpi_or_dtb_phys: 0,
        boot_epoch_secs: 1,
        boot_flags: RING0_BOOT_FLAG_ZERO_PTY | RING0_BOOT_FLAG_STRICT_ABI,
        firmware_attest_phys: 0x4000,
        hw_topology_phys: 0x5000,
        root_cnode_slot_count: 32,
        root_cnode_radix_bits: 5,
        root_cnode_guard_bits: 0,
        boot_ring_count: 1,
        entropy_seed: [
            0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE,
            0xF0, 0x0F, 0x13, 0x27, 0x3B, 0x4F, 0x53, 0x67, 0x7B, 0x8F, 0x91, 0xA5, 0xB9, 0xCD,
            0xE1, 0xF5, 0x09, 0x1D,
        ],
        mem_map_entry_size: core::mem::size_of::<MemoryMapEntryV2>() as u16,
        boot_ring_entry_size: core::mem::size_of::<BootRingTableV2>() as u16,
        reserved1: 0,
        kernel_cmd_ring_phys: 0,
        kernel_cmd_ring_len: 0,
        reserved2: 0,
        framebuffer_desc_phys: 0,
        init_bundle_phys: 0,
        init_bundle_len: 0,
        reserved3_tail: [0; 12],
        header_crc32c: 0,
        reserved4: 0,
    }
    .seal_const();
    static MANIFESTS: std::sync::OnceLock<[OperationManifestV2; 1]> = std::sync::OnceLock::new();
    let manifests = MANIFESTS.get_or_init(|| {
        let mut m = OperationManifestV2 {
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
    KernelState::from_boot_info(&boot, desc, manifests, TestArch, 1)
}

fn cap_entry(kind: u16, owner: u32, rights: u32, obj_ref: u64, badge: u64) -> CapEntry {
    CapEntry {
        cap_id: NO_CAP,
        generation: 0,
        kind,
        owner_domain_id: owner,
        rights,
        flags: RING0_CAP_FLAG_LIVE,
        badge,
        object_ref: obj_ref,
        parent_cap_id: NO_CAP,
        parent_generation: 0,
        uri_sha256_prefix: 0,
        revocation_epoch: 0,
    }
}

#[test]
fn syscalls_21_to_24_enforce_caps_focus_gen_and_idl_handles() -> Result<(), KernelErrorCode> {
    let mut state = boot_state()?;
    let caller = state.register_endpoint(RegisteredEndpoint {
        owner_domain_id: u32::from(RING0_DOMAIN_CONSOLE),
        session_badge: 0x100,
        principal_role: NativePrincipalRole::Human,
        frontend: FrontendKind::TypedConsole,
        role: EndpointRole::Caller,
        approval_authority: ApprovalAuthority::None,
    })?;

    let surf_cap = state.install_root_cap(cap_entry(
        RING0_OBJ_DISPLAY_SURFACE,
        u32::from(RING0_DOMAIN_DISPLAY),
        RING0_CAP_RIGHT_WRITE | RING0_CAP_RIGHT_INVOKE,
        RING0_FB_BASE_VA,
        1,
    ))?;
    let inp_cap = state.install_root_cap(cap_entry(
        RING0_OBJ_INPUT_QUEUE,
        u32::from(RING0_DOMAIN_CONSOLE),
        RING0_CAP_RIGHT_READ | RING0_CAP_RIGHT_INVOKE,
        1,
        2,
    ))?;
    let notif_cap = state.install_root_cap(cap_entry(
        RING0_OBJ_NOTIFICATION,
        u32::from(RING0_DOMAIN_CONSOLE),
        RING0_CAP_RIGHT_READ,
        1,
        0xCAFE,
    ))?;

    // 21 = SurfaceCommitOp
    let mut surfaces: DisplaySurfaceTable<4> = DisplaySurfaceTable::new();
    let mut input: InputFocusRouter<64> = InputFocusRouter::new();
    let grant = DisplaySurfaceGrantV2 {
        magic: 0,
        abi_version: 0,
        pixel_format: RING0_PIXEL_FMT_BGRX8888,
        owner_domain_id: u32::from(RING0_DOMAIN_DISPLAY),
        surface_cap_slot: surf_cap.cap_id,
        surface_cap_gen: surf_cap.generation,
        revocation_epoch: 1,
        width: 1024,
        height: 768,
        stride_pixels: 1024,
        flags: RING0_FB_FLAG_PAT_WC_MAPPED,
        reserved0: 0,
        fb_virt_base: RING0_FB_BASE_VA,
        fb_size_bytes: 1024 * 768 * 4,
        reserved1: 0,
        crc32c: 0,
    }
    .seal();
    let _ = dispatch_surface_input_syscall(
        &state,
        &mut surfaces,
        &mut input,
        KernelSyscallArgs::SurfaceCommitOp(SurfaceCommitAction::BindSurface(&grant)),
    )?;
    let mut rects = [DirtyRectV2::default(); 16];
    rects[0] = DirtyRectV2 {
        x: 0,
        y: 0,
        width: 128,
        height: 16,
    };
    let req = SurfaceCommitReqV2 {
        surface_cap_slot: surf_cap.cap_id,
        surface_cap_gen: surf_cap.generation,
        frame_seq: 1,
        rect_count: 1,
        rects,
    };
    let res = dispatch_surface_input_syscall(
        &state,
        &mut surfaces,
        &mut input,
        KernelSyscallArgs::SurfaceCommitOp(SurfaceCommitAction::CommitRects {
            caller_domain_id: u32::from(RING0_DOMAIN_DISPLAY),
            req: &req,
        }),
    )?;
    assert_eq!(
        res,
        KernelSyscallResult::SurfaceCommitted {
            valid_rects: 1,
            fb_virt_base: RING0_FB_BASE_VA,
        }
    );

    // 22 = InputQueueOp: verify stale Enter is flushed on Approval Modal focus switch!
    let igrant = InputQueueGrantV2 {
        magic: 0,
        abi_version: 0,
        flags: RING0_INPUT_FLAG_PS2_LEGACY,
        owner_domain_id: u32::from(RING0_DOMAIN_INPUT),
        queue_cap_slot: inp_cap.cap_id,
        queue_cap_gen: inp_cap.generation,
        revocation_epoch: 1,
        device_uid: 1,
        irq_line: 1,
        ring_capacity: 64,
        focus_generation: 1,
        reserved0: [0; 2],
        reserved1: 0,
        crc32c: 0,
    }
    .seal();
    let _ = dispatch_surface_input_syscall(
        &state,
        &mut surfaces,
        &mut input,
        KernelSyscallArgs::InputQueueOp(InputQueueAction::BindQueue {
            grant: &igrant,
            initial_focus_domain: u32::from(RING0_DOMAIN_CONSOLE),
        }),
    )?;
    input.push_event(KeyEventV2::new(
        KeyCodeV2(RING0_KEY_ENTER),
        KeyActionV2::Press,
        KeyModifiersV2(0),
        b'\n' as u32,
        1,
        100,
    ))?;
    let modal_res = dispatch_surface_input_syscall(
        &state,
        &mut surfaces,
        &mut input,
        KernelSyscallArgs::InputQueueOp(InputQueueAction::SwitchFocus {
            new_domain_id: u32::from(RING0_DOMAIN_CONSOLE),
            is_approval_modal: true,
        }),
    )?;
    assert_eq!(modal_res, KernelSyscallResult::Count(2));
    let mut polled = [KeyEventV2::empty(); 4];
    let poll_res = dispatch_surface_input_syscall(
        &state,
        &mut surfaces,
        &mut input,
        KernelSyscallArgs::InputQueueOp(InputQueueAction::PollEvents {
            caller_domain_id: u32::from(RING0_DOMAIN_CONSOLE),
            queue_cap_slot: inp_cap.cap_id,
            queue_cap_gen: inp_cap.generation,
            out: &mut polled,
        }),
    )?;
    assert_eq!(
        poll_res,
        KernelSyscallResult::InputPolled {
            events_drained: 0,
            focus_generation: 2,
        }
    );

    // 23 = IdlChannelCall with out-of-band verified capability handle.
    let mut wire = [0u8; 128];
    let mut writer = IdlWireWriter::new(&mut wire);
    let cap_ref = NativeCapRef {
        slot: notif_cap.cap_id,
        generation: notif_cap.generation,
        rights_mask: RING0_CAP_RIGHT_READ,
        object_kind: RING0_OBJ_NOTIFICATION,
    };
    writer.write_scalar(1, IdlPrimitiveType::U64, 42)?;
    writer.write_cap_handle(2, cap_ref)?;
    let plen = writer.bytes_written();
    let handles = [writer.handles()[0]];
    let hdr = IdlMessageHeaderV2 {
        magic: 0,
        abi_version: 0,
        flags: RING0_IDL_MSG_FLAG_REQUEST,
        domain_id: RING0_DOMAIN_STORAGE,
        payload_len: plen as u16,
        operation_id: RING0_OP_STORAGE_POOL_INSPECT,
        schema_fingerprint: 0x1122_3344_5566_7788,
        handle_count: 1,
        depth: 1,
        reserved0: 0,
        crc32c: 0,
    }
    .seal();
    let idl_res = dispatch_closed_syscall(
        &mut state,
        caller,
        KernelSyscallArgs::IdlChannelCall {
            header: &hdr,
            payload: &wire[..plen],
            handles: &handles,
        },
    )?;
    assert_eq!(
        idl_res,
        KernelSyscallResult::IdlValidated {
            domain_id: RING0_DOMAIN_STORAGE,
            operation_id: RING0_OP_STORAGE_POOL_INSPECT,
            field_count: 2,
            handle_count: 1,
        }
    );

    // Foreign handle forgery in IDL channel fails closed!
    let forged = [NativeCapRef {
        slot: surf_cap.cap_id,
        generation: surf_cap.generation,
        rights_mask: RING0_CAP_RIGHT_WRITE,
        object_kind: RING0_OBJ_DISPLAY_SURFACE,
    }];
    assert_eq!(
        dispatch_closed_syscall(
            &mut state,
            caller,
            KernelSyscallArgs::IdlChannelCall {
                header: &hdr,
                payload: &wire[..plen],
                handles: &forged,
            },
        ),
        Err(KernelErrorCode::OwnerMismatch)
    );

    // 24 = UserWaitNotify
    let wait_res = dispatch_closed_syscall(
        &mut state,
        caller,
        KernelSyscallArgs::UserWaitNotify {
            notif_cap_slot: notif_cap.cap_id,
            notif_cap_gen: notif_cap.generation,
            deadline_ticks: 100,
        },
    )?;
    assert_eq!(
        wait_res,
        KernelSyscallResult::NotifyReady {
            badge_bits: 0xCAFE,
            timed_out: false,
        }
    );
    Ok(())
}
