//! Ring0 TCB contract tests: cspace/CDT, untyped, IPC, objects, namespace, plumber.

use maint_ring0_abi::arch_port::{
    ArchPort, AsidPoolId, FrameId, IommuDomainId, PagePerms, VSpaceId,
};
use maint_ring0_abi::cap_obj::rights_mask_allowed_for_kind;
use maint_ring0_abi::constants::{RING0_CAP_FLAG_LIVE, RING0_OBJ_UNTYPED, RING0_PAGE_PERM_READ};
use maint_ring0_abi::error::KernelErrorCode;
use maint_ring0_abi::ipc::MsgTagV2;
use maint_ring0_abi::shm_ring::{RING0_SHM_STATE_QUARANTINED, ShmRingHeaderV2};
use maint_ring0_abi::uri::CanonicalUriV2;
use maint_ring0_tcb::cspace::{CapEntry, CapSpace, EpochBitmap, NO_CAP};
use maint_ring0_tcb::ipc::endpoint::MessageV2;
use maint_ring0_tcb::ipc::{Endpoint, FaultEndpoint, IpcBuffer, Notification, ReplyObject};
use maint_ring0_tcb::namespace::{
    NS_PERM_CONFIGURE, NS_PERM_READ, NS_PERM_REVOKE, NS_PERM_WRITE, NamespaceTable,
};
use maint_ring0_tcb::objects::shm::ShmRingBinding;
use maint_ring0_tcb::objects::{BudgetContext, IommuDomain, IrqCapability, VSpace};
use maint_ring0_tcb::plumber::{PlumberDispatch, PlumberRouter, validate_attrs};
use maint_ring0_tcb::untyped::UntypedRegion;

fn fail_msg(msg: &str) -> ! {
    eprintln!("{msg}");
    std::process::exit(101);
}

#[derive(Debug, Default)]
struct MockArch {
    fail_map: bool,
    fail_tlb: bool,
    fail_iommu_inv: bool,
    fail_random: bool,
    unmap_calls: usize,
    random_counter: u64,
}

impl ArchPort for MockArch {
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
        if self.fail_map {
            Err(KernelErrorCode::InternalCorruption)
        } else {
            Ok(())
        }
    }

    fn unmap_range(
        &mut self,
        _vspace: VSpaceId,
        _vaddr: u64,
        _len: u64,
    ) -> Result<(), Self::Error> {
        self.unmap_calls += 1;
        Ok(())
    }

    fn tlb_invalidate_range(
        &mut self,
        _vspace: VSpaceId,
        _asid: u16,
        _vaddr: u64,
        _len: u64,
    ) -> Result<(), Self::Error> {
        if self.fail_tlb {
            Err(KernelErrorCode::InternalCorruption)
        } else {
            Ok(())
        }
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
        Ok(())
    }

    fn iommu_unmap(
        &mut self,
        _domain: IommuDomainId,
        _iova: u64,
        _len: u64,
    ) -> Result<(), Self::Error> {
        Ok(())
    }

    fn iommu_invalidate(&mut self, _domain: IommuDomainId) -> Result<(), Self::Error> {
        if self.fail_iommu_inv {
            Err(KernelErrorCode::InternalCorruption)
        } else {
            Ok(())
        }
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
    fn zeroize_secret(&mut self, bytes: &mut [u8]) {
        for b in bytes {
            *b = 0;
        }
    }
    fn monotonic_ticks(&mut self) -> u64 {
        1
    }

    fn fill_random(&mut self, out: &mut [u8]) -> Result<(), Self::Error> {
        if self.fail_random {
            return Err(KernelErrorCode::EntropyUnavailable);
        }
        self.random_counter = self.random_counter.wrapping_add(1);
        let mut state =
            self.random_counter.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 0xA5A5_5A5A_1234_5678;
        for byte in out {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            *byte = (state & 0xFF) as u8;
        }
        Ok(())
    }
}

fn root_cap(kind: u16, rights: u32, object_ref: u64) -> CapEntry {
    CapEntry {
        cap_id: NO_CAP,
        generation: 0,
        kind,
        owner_domain_id: 1,
        rights,
        flags: RING0_CAP_FLAG_LIVE,
        badge: 11,
        object_ref,
        parent_cap_id: NO_CAP,
        parent_generation: 0,
        revocation_epoch: 1,
        uri_sha256_prefix: 0,
    }
}

#[test]
fn cspace_mint_narrowing_cascade_revoke_and_zero_aba_retirement() {
    let Some(all) = rights_mask_allowed_for_kind(RING0_OBJ_UNTYPED) else {
        return;
    };
    let mut cs: CapSpace<16> = CapSpace::new();
    let Ok(root) = cs.install_root(root_cap(RING0_OBJ_UNTYPED, all, 0x1000)) else {
        fail_msg("root install failed");
    };
    // Minting wider rights must fail closed.
    assert_eq!(
        cs.mint(root.cap_id, root.generation, all | 1, 2),
        Err(KernelErrorCode::InvalidRights)
    );
    let Ok(child) = cs.mint(root.cap_id, root.generation, all, 2) else {
        fail_msg("mint failed");
    };
    let Ok(grand) = cs.mint(child.cap_id, child.generation, all, 3) else {
        fail_msg("grandchild mint failed");
    };
    assert!(cs.verify_cap_live(grand.cap_id, grand.generation, all));
    let revoked = cs.revoke(child.cap_id, child.generation, 1);
    assert_eq!(revoked, Ok(2), "child + grandchild revoked");
    assert!(!cs.verify_cap_live(grand.cap_id, grand.generation, all));
    assert!(!cs.verify_cap_live(child.cap_id, child.generation, all));
    assert!(cs.verify_cap_live(root.cap_id, root.generation, all));

    // 64-epoch bitmap: 64 distinct epochs accepted, the 65th fails closed.
    let mut bitmap = EpochBitmap::new();
    for epoch in 0..64u64 {
        assert_eq!(bitmap.mark(epoch), Ok(()));
    }
    assert_eq!(bitmap.mark(64), Err(KernelErrorCode::EpochBitmapFull));
    assert!(bitmap.contains(63));
}

#[test]
fn untyped_retype_conservation_and_overflow_fail_closed() {
    let mut region = UntypedRegion {
        region_id: 1,
        owner_domain_id: 1,
        base_offset: 0,
        size_bytes: 4 * 4096,
        free_offset: 0,
        revocation_epoch: 1,
        cap_id: 1,
        cap_generation: 1,
    };
    let first = region.retype(4096, 4096);
    assert_eq!(first, Ok((0, 4096)));
    let _ = region.retype(4096, 4096);
    let _ = region.retype(4096, 4096);
    let _ = region.retype(4096, 4096);
    assert_eq!(
        region.retype(4096, 4096),
        Err(KernelErrorCode::QuotaExceeded)
    );
    assert!(region.is_conserved());
    assert_eq!(region.retype(0, 4096), Err(KernelErrorCode::InvalidField));
    assert_eq!(region.retype(4096, 3), Err(KernelErrorCode::InvalidField));
}

#[test]
fn ipc_endpoint_stamps_badge_and_bounds_notifications_replies_faults() {
    let tag = MsgTagV2::new(7, 2, 0, 0);
    let ep_result: Result<Endpoint<2>, _> = Endpoint::new(1, 1, 1, 2, 99);
    let Ok(mut ep) = ep_result else {
        fail_msg("endpoint construction failed");
    };
    let mut msg = MessageV2 {
        tag,
        sender_badge: 12345,
        ..MessageV2::default()
    };
    msg.words[0] = 42;
    assert_eq!(ep.send(777, msg), Ok(()));
    assert_eq!(ep.send(777, msg), Ok(()));
    assert_eq!(ep.send(777, msg), Err(KernelErrorCode::BackpressureFull));
    let Ok(received) = ep.recv() else {
        fail_msg("recv failed");
    };
    assert_eq!(received.sender_badge, 777);
    assert_eq!(received.words[0], 42);

    // Notification: mask-only signal + one-shot wait_clear.
    let note_result = Notification::new(2, 1, 1, 1, 0b1011);
    let Ok(mut note) = note_result else {
        fail_msg("notification construction failed");
    };
    assert_eq!(note.signal(0b0100), Err(KernelErrorCode::InvalidField));
    assert_eq!(note.signal(0b0011), Ok(0b0011));
    assert_eq!(note.wait_clear(0b0001), Ok(0b0001));
    assert_eq!(note.poll(), 0b0010);

    // Reply: one-shot consumption.
    let reply_result = ReplyObject::new(3, 1, 1, 55, 100);
    let Ok(mut reply) = reply_result else {
        fail_msg("reply construction failed");
    };
    assert_eq!(reply.reply_once(50), Ok(55));
    assert_eq!(reply.reply_once(51), Err(KernelErrorCode::ReplyConsumed));

    // Fault endpoint bounded ring preserves frames.
    let mut faults: FaultEndpoint<2> = FaultEndpoint::new(9);
    let frame = maint_ring0_abi::ipc::FaultFrameV2 {
        magic: maint_ring0_abi::constants::RING0_FAULT_MAGIC,
        abi_version: maint_ring0_abi::constants::RING0_ABI_VERSION,
        fault_code: 7,
        faulting_tcb_id: 0,
        reserved0: 0,
        flags: 0,
        faulting_badge: 3,
        addr_or_detail_hash: 0,
        policy_epoch: 1,
        reserved1: [0; 20],
        crc32c: 0,
    };
    assert_eq!(faults.report(frame), Ok(()));
    assert_eq!(faults.report(frame), Ok(()));
    assert_eq!(faults.report(frame), Err(KernelErrorCode::BackpressureFull));
    let Some(taken) = faults.take() else {
        fail_msg("fault frame missing");
    };
    assert_eq!(taken.faulting_tcb_id, 9);
}

#[test]
fn ipc_buffer_word_bounds() {
    let buf_result = IpcBuffer::<8>::new(1, 1, 1, 16, 0x1000);
    let Ok(mut buf) = buf_result else {
        fail_msg("ipc buffer construction failed");
    };
    assert_eq!(buf.write_words(&[1, 2]), Ok(2));
    assert_eq!(buf.read_words(), &[1, 2]);
    assert_eq!(
        buf.write_words(&[1, 2, 3]),
        Err(KernelErrorCode::BufferTooSmall)
    );
}

#[test]
fn budget_zero_pty_checked_charging_and_child_derivation() {
    let mut ctx = BudgetContext {
        id: 1,
        generation: 1,
        owner_domain_id: 1,
        parent_id: 0,
        parent_generation: 0,
        epoch: 0,
        max_targets: 2,
        max_bytes: 1024,
        max_deletes: 1,
        max_subprocesses: 0,
        consumed_targets: 0,
        consumed_bytes: 0,
        consumed_deletes: 0,
        consumed_subprocesses: 0,
        revoked: false,
    };
    assert_eq!(
        ctx.charge(1, 100, 0, 1),
        Err(KernelErrorCode::PermissionDenied)
    );
    assert_eq!(ctx.charge(2, 512, 1, 0), Ok(()));
    assert_eq!(
        ctx.charge(1, 0, 0, 0),
        Err(KernelErrorCode::BudgetExhausted)
    );
    assert_eq!(
        ctx.charge(0, 513, 0, 0),
        Err(KernelErrorCode::BudgetExhausted)
    );
    let child = ctx.derive_child(2, 1, 3, 1024, 0);
    assert_eq!(child.err(), Some(KernelErrorCode::BudgetExhausted));
    let Ok(child) = ctx.derive_child(2, 1, 0, 512, 0) else {
        fail_msg("valid child derive failed");
    };
    assert_eq!(child.parent_id, 1);
    ctx.revoke();
    assert_eq!(
        ctx.charge(0, 0, 0, 0),
        Err(KernelErrorCode::BudgetContextRevoked)
    );
}

#[test]
fn vspace_wx_arch_failure_and_tlb_failure_are_conservative() {
    let mut vspace: VSpace<MockArch, 4> = VSpace::new(VSpaceId(1), MockArch::default());
    let wx = PagePerms(
        maint_ring0_abi::constants::RING0_PAGE_PERM_READ
            | maint_ring0_abi::constants::RING0_PAGE_PERM_WRITE
            | maint_ring0_abi::constants::RING0_PAGE_PERM_EXEC,
    );
    assert_eq!(
        vspace.map_page(0x1000, FrameId(1), 12, wx, 1, 1),
        Err(KernelErrorCode::PermissionDenied)
    );
    let ro = PagePerms(RING0_PAGE_PERM_READ);
    assert_eq!(vspace.map_page(0x1000, FrameId(1), 12, ro, 1, 1), Ok(()));
    assert_eq!(
        vspace.map_page(0x1000, FrameId(2), 12, ro, 2, 1),
        Err(KernelErrorCode::InvalidField)
    );
    assert_eq!(vspace.live_mappings(), 1);
    // TLB shootdown failure transitions to UnmappedPendingFlush: not live, blocks remap,
    // and retry flushes TLB without re-calling arch.unmap_range.
    vspace.arch_mut().fail_tlb = true;
    assert_eq!(
        vspace.unmap_page(0x1000),
        Err(KernelErrorCode::InternalCorruption)
    );
    assert_eq!(vspace.live_mappings(), 0);
    assert_eq!(vspace.pending_flush_mappings(), 1);
    assert!(vspace.lookup(0x1000).is_none());
    assert_eq!(
        vspace.map_page(0x1000, FrameId(9), 12, ro, 9, 1),
        Err(KernelErrorCode::InvalidField)
    );
    let unmaps_before_retry = vspace.arch().unmap_calls;
    vspace.arch_mut().fail_tlb = false;
    assert_eq!(vspace.unmap_page(0x1000), Ok(4096));
    assert_eq!(vspace.arch().unmap_calls, unmaps_before_retry);
    assert_eq!(vspace.live_mappings(), 0);
    assert_eq!(vspace.pending_flush_mappings(), 0);

    // Batch unmap_all_report preserves UnmappedPendingFlush on TLB failure until retry succeeds.
    assert_eq!(vspace.map_page(0x3000, FrameId(4), 12, ro, 4, 1), Ok(()));
    assert_eq!(vspace.map_page(0x4000, FrameId(5), 12, ro, 5, 1), Ok(()));
    vspace.arch_mut().fail_tlb = true;
    let partial = vspace.unmap_all_report();
    assert_eq!(partial.completed, 0);
    assert_eq!(partial.pending_flush, 2);
    assert_eq!(vspace.pending_flush_mappings(), 2);
    assert_eq!(
        vspace.map_page(0x3000, FrameId(6), 12, ro, 6, 1),
        Err(KernelErrorCode::InvalidField)
    );
    vspace.arch_mut().fail_tlb = false;
    let done = vspace.unmap_all_report();
    assert_eq!(done.completed, 2);
    assert_eq!(done.pending_flush, 0);
    assert_eq!(vspace.pending_flush_mappings(), 0);
    // Arch map failure must not claim success.
    vspace.arch_mut().fail_map = true;
    assert_eq!(
        vspace.map_page(0x2000, FrameId(3), 12, ro, 3, 1),
        Err(KernelErrorCode::InternalCorruption)
    );
    assert_eq!(vspace.live_mappings(), 0);

    // IOMMU domain rejects malformed descriptor fail-closed.
    let mut iommu: IommuDomain<MockArch, 4> =
        IommuDomain::new(IommuDomainId(1), 1, MockArch::default());
    let bad_desc = maint_ring0_abi::dma_nvme::IommuMapDescV2 {
        magic: 0,
        abi_version: 0,
        flags: 0,
        domain_cap_id: 0,
        domain_cap_generation: 0,
        frame_cap_id: 0,
        frame_cap_generation: 0,
        iova: 0,
        len: 0,
        pcie_bdf: 0,
        reserved0: 0,
        perms: 0,
        reserved1: [0; 3],
        reserved2: 0,
        crc32c: 0,
        reserved3: 0,
    };
    assert!(iommu.map(&bad_desc).is_err());
    // IOMMU quarantine_report keeps UnmappedPendingFlush and blocks IOVA reuse on IOTLB failure.
    let mut good_desc = maint_ring0_abi::dma_nvme::IommuMapDescV2 {
        magic: maint_ring0_abi::constants::RING0_IOMMU_MAP_MAGIC,
        abi_version: maint_ring0_abi::constants::RING0_ABI_VERSION,
        flags: 0,
        domain_cap_id: 1,
        domain_cap_generation: 1,
        frame_cap_id: 2,
        frame_cap_generation: 1,
        iova: 0x1000,
        len: 4096,
        pcie_bdf: 0x0001,
        reserved0: 0,
        perms: RING0_PAGE_PERM_READ,
        reserved1: [0; 3],
        reserved2: 0,
        crc32c: 0,
        reserved3: 0,
    };
    good_desc = maint_ring0_abi::dma_nvme::IommuMapDescV2::from_le_bytes(&good_desc.to_le_bytes());
    assert_eq!(iommu.map(&good_desc), Ok(()));
    iommu.arch_mut().fail_iommu_inv = true;
    let q1 = iommu.quarantine_report();
    assert_eq!(q1.completed, 0);
    assert_eq!(q1.pending_flush, 1);
    assert_eq!(iommu.live_mappings(), 0);
    assert_eq!(iommu.pending_flush_mappings(), 1);
    assert_eq!(
        iommu.map(&good_desc),
        Err(KernelErrorCode::PermissionDenied)
    );
    iommu.arch_mut().fail_iommu_inv = false;
    let q2 = iommu.quarantine_report();
    assert_eq!(q2.completed, 1);
    assert_eq!(iommu.pending_flush_mappings(), 0);

    // W3 Thunderclap defense: sub-page IOVA/len rejected & PCIe ACS group isolation enforced.
    let mut subpage_desc = good_desc;
    subpage_desc.iova = 0x1080;
    subpage_desc =
        maint_ring0_abi::dma_nvme::IommuMapDescV2::from_le_bytes(&subpage_desc.to_le_bytes());
    assert_eq!(iommu.map(&subpage_desc), Err(KernelErrorCode::InvalidField));
    assert_eq!(iommu.bind_acs_group(0), Err(KernelErrorCode::InvalidField));
    assert_eq!(iommu.map_with_acs_group(&good_desc, 7), Ok(()));
    assert_eq!(iommu.acs_group_id(), 7);
    // Unauthenticated `map` and conflicting ACS group 8 both fail closed.
    let mut second_desc = good_desc;
    second_desc.iova = 0x2000;
    second_desc =
        maint_ring0_abi::dma_nvme::IommuMapDescV2::from_le_bytes(&second_desc.to_le_bytes());
    assert_eq!(
        iommu.map(&second_desc),
        Err(KernelErrorCode::PermissionDenied)
    );
    assert_eq!(
        iommu.map_with_acs_group(&second_desc, 8),
        Err(KernelErrorCode::PermissionDenied)
    );
    assert_eq!(iommu.map_with_acs_group(&second_desc, 7), Ok(()));

    // W3 SMP TLB shootdown quorum: slot stays UnmappedPendingFlush until every active CPU acks.
    let mut smp_vs: VSpace<MockArch, 4> = VSpace::new(VSpaceId(9), MockArch::default());
    assert_eq!(
        smp_vs.set_active_cpu_mask(0),
        Err(KernelErrorCode::InvalidField)
    );
    assert_eq!(smp_vs.set_active_cpu_mask(0b111), Ok(()));
    assert_eq!(smp_vs.map_page(0x4000, FrameId(4), 12, ro, 4, 1), Ok(()));
    assert_eq!(smp_vs.unmap_page(0x4000), Ok(4096));
    assert_eq!(smp_vs.live_mappings(), 0);
    assert_eq!(smp_vs.pending_flush_mappings(), 1);
    // Reuse blocked while CPUs 1 & 2 have not acked.
    assert_eq!(
        smp_vs.map_page(0x4000, FrameId(5), 12, ro, 5, 1),
        Err(KernelErrorCode::InvalidField)
    );
    assert_eq!(smp_vs.ack_tlb_flush(0x4000, 1), Ok(false));
    assert_eq!(smp_vs.pending_flush_mappings(), 1);
    assert_eq!(smp_vs.ack_tlb_flush(0x4000, 2), Ok(true));
    assert_eq!(smp_vs.pending_flush_mappings(), 0);
    assert_eq!(smp_vs.map_page(0x4000, FrameId(5), 12, ro, 5, 1), Ok(()));

    // IRQ capability requires valid line and drives mask/ack.
    let mut irq: IrqCapability<MockArch> = match IrqCapability::new(0, 1, 1, MockArch::default()) {
        Ok(_) => fail_msg("irq 0 must be rejected"),
        Err(e) => {
            assert_eq!(e, KernelErrorCode::InvalidField);
            match IrqCapability::new(5, 1, 1, MockArch::default()) {
                Ok(v) => v,
                Err(_) => fail_msg("valid irq rejected"),
            }
        }
    };
    assert_eq!(irq.unmask(), Ok(()));
    assert!(!irq.masked);
    assert_eq!(irq.mask(), Ok(()));
    assert!(irq.masked);
}

#[test]
fn namespace_bind_lookup_rfork_revoke_and_redacted_stat() {
    let Ok(prefix) = CanonicalUriV2::from_raw("kern.vfs://workspace") else {
        fail_msg("uri parse failed");
    };
    let Ok(prefix_v) = maint_ring0_abi::policy::StaticUriPrefixV2::from_canonical(&prefix) else {
        fail_msg("prefix conversion failed");
    };
    let Ok(boot) = CanonicalUriV2::from_raw("kern.vfs://boot") else {
        fail_msg("uri parse failed");
    };
    let Ok(boot_v) = maint_ring0_abi::policy::StaticUriPrefixV2::from_canonical(&boot) else {
        fail_msg("prefix conversion failed");
    };
    let mut ns: NamespaceTable<4> = NamespaceTable::new(1, 1);
    let perms = NS_PERM_READ | NS_PERM_WRITE | NS_PERM_CONFIGURE;
    assert_eq!(ns.bind(&prefix_v, 10, 5, 1, 1, perms), Ok(()));
    assert_eq!(
        ns.bind(&boot_v, 11, 6, 1, 1, NS_PERM_READ | NS_PERM_CONFIGURE),
        Ok(())
    );
    let Ok(target) = CanonicalUriV2::from_raw("kern.vfs://workspace/sub/a.log") else {
        fail_msg("uri parse failed");
    };
    assert_eq!(ns.lookup(&target).map(|m| m.provider_domain_id), Some(10));
    let stat = ns.stat();
    assert_eq!(stat.mount_count, 2);
    assert!(stat.redacted);
    // rfork intersection: child cannot regain WRITE when mask excludes it.
    let Ok(child_ns) = ns.rfork(2, 2, NS_PERM_READ | NS_PERM_CONFIGURE | NS_PERM_REVOKE) else {
        fail_msg("rfork failed");
    };
    let Some(mount) = child_ns.lookup(&target) else {
        fail_msg("child mount missing");
    };
    assert_eq!(mount.perms & NS_PERM_WRITE, 0);
    assert_eq!(mount.perms & NS_PERM_READ, NS_PERM_READ);
    // Capability revocation linkage removes mounts bound to that cap.
    assert_eq!(ns.on_cap_revoked(5, 1), 1);
    assert!(ns.lookup(&target).is_none());

    // P0-8: rfork deny-shadowing — deeper read-only mount MUST NOT fall back to wider writable mount!
    let Ok(secret_uri) = CanonicalUriV2::from_raw("kern.vfs://workspace/secret") else {
        fail_msg("uri parse failed");
    };
    let Ok(secret_p) = maint_ring0_abi::policy::StaticUriPrefixV2::from_canonical(&secret_uri)
    else {
        fail_msg("prefix conversion failed");
    };
    let Ok(secret_file) = CanonicalUriV2::from_raw("kern.vfs://workspace/secret/key") else {
        fail_msg("uri parse failed");
    };
    let mut ns2: NamespaceTable<4> = NamespaceTable::new(10, 1);
    assert_eq!(
        ns2.bind(
            &prefix_v,
            10,
            5,
            1,
            1,
            NS_PERM_READ | NS_PERM_WRITE | NS_PERM_CONFIGURE
        ),
        Ok(())
    );
    assert_eq!(
        ns2.bind(&secret_p, 10, 7, 1, 1, NS_PERM_READ | NS_PERM_CONFIGURE),
        Ok(())
    );
    // rfork keeping ONLY WRITE drops WRITE from /workspace/secret -> perms == 0 deny-shadow!
    let Ok(write_only_child) = ns2.rfork(11, 2, NS_PERM_WRITE) else {
        fail_msg("rfork failed");
    };
    assert!(write_only_child.lookup(&target).is_some());
    assert!(
        write_only_child.lookup(&secret_file).is_none(),
        "rfork must preserve deny-shadow and never fall back to wider writable parent mount"
    );
    assert!(
        write_only_child
            .lookup_raw(&secret_file)
            .is_some_and(|m| m.is_deny_shadow())
    );

    // P0-8: ReplyTable enforces global one-shot consumption even when ReplyHandle is copied.
    let mut replies: maint_ring0_tcb::ipc::ReplyTable<2> = maint_ring0_tcb::ipc::ReplyTable::new();
    let Ok(h1) = replies.mint(1, 555, 100) else {
        fail_msg("reply mint failed");
    };
    let h1_copy = h1;
    assert_eq!(
        replies.reply_once(h1, 2, 50),
        Err(KernelErrorCode::OwnerMismatch)
    );
    assert_eq!(replies.reply_once(h1, 1, 50), Ok(555));
    assert_eq!(
        replies.reply_once(h1_copy, 1, 50),
        Err(KernelErrorCode::ReplyConsumed)
    );
}

#[test]
fn plumber_badge_hop_limit_tlv_and_no_auto_approval() {
    let attrs = [0x01, 0x00, 0x02, 0x00, 0xAA, 0xBB];
    assert_eq!(validate_attrs(&attrs), Ok(1));
    assert_eq!(
        validate_attrs(&[0x00, 0x00, 0x01, 0x00, 0xFF]),
        Err(KernelErrorCode::InvalidField)
    );
    assert_eq!(
        validate_attrs(&[0x01, 0x00, 0x05, 0x00, 0xAA]),
        Err(KernelErrorCode::InvalidLength)
    );
    let mut router: PlumberRouter<4, 2> = PlumberRouter::new();
    assert_eq!(
        router.add_rule(1, 10, 20, 7, 0),
        Err(KernelErrorCode::InvalidField)
    );
    assert_eq!(router.add_rule(1, 10, 20, 7, 2), Ok(()));
    let dispatch = PlumberDispatch {
        event_kind: 7,
        requires_approval: false,
        destructive: false,
        hops_so_far: 0,
    };
    assert_eq!(
        router.dispatch(1, 11, 0, &attrs, &dispatch),
        Err(KernelErrorCode::IdentityMismatch)
    );
    assert_eq!(router.dispatch(1, 10, 55, &attrs, &dispatch), Ok(1));
    let approval = PlumberDispatch {
        requires_approval: true,
        ..dispatch
    };
    assert_eq!(
        router.dispatch(1, 10, 55, &attrs, &approval),
        Err(KernelErrorCode::ApprovalRequired)
    );
    let too_far = PlumberDispatch {
        hops_so_far: 2,
        ..dispatch
    };
    assert_eq!(
        router.dispatch(1, 10, 55, &attrs, &too_far),
        Err(KernelErrorCode::Overrun)
    );
    assert_eq!(router.pop_event().map(|e| e.sender_badge), Some(55));
    assert_eq!(router.pop_event(), None);
}

#[test]
fn shm_binding_validates_and_quarantines() {
    let header = ShmRingHeaderV2::new(4, 128, 256);
    let binding = ShmRingBinding::bind(header, 1, 10, 11);
    assert!(binding.is_ok());
    let Ok(mut binding) = binding else {
        fail_msg("bind failed");
    };
    assert!(binding.is_ready());
    binding.quarantine(2, 1);
    assert_eq!(binding.state, RING0_SHM_STATE_QUARANTINED);
    assert!(!binding.on_cap_revoked_gen(10, 99));
    assert!(binding.on_cap_revoked_gen(10, 1));
    assert!(binding.is_closed());
    // CLOSED is strictly terminal: quarantine and recover can never resurrect a closed ring!
    binding.quarantine(3, 2);
    assert!(binding.is_closed());
    assert_eq!(binding.recover(), Err(KernelErrorCode::CapRetired));
    let _ = maint_ring0_abi::constants::RING0_OBJ_ENDPOINT;
}
