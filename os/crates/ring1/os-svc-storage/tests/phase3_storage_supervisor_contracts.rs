//! Phase 3 integration contracts: Supervisor El Jefe `gen++`, CPL3 IOMMU driver domains,
//! S0 ping-pong power-loss recovery, G2 shared-extent net GC, and B3 idempotent outbox.

use os_abi::arch_port::IommuDomainId;
use os_abi::codec::crc32c_abi;
use os_abi::constants::{RING0_ABI_VERSION, RING0_FAULT_MAGIC, RING0_SERVICE_CHANNEL_MAGIC};
use os_abi::device_abi::DriverClassId;
use os_abi::error::KernelErrorCode;
use os_abi::ipc::FaultFrameV2;
use os_abi::service_channel::{ServiceChannelDescV2, ServiceStateV2};
use os_abi::thread_abi::TaskPlacementClass;
use os_svc_bus::ServiceSupervisor;
use os_svc_storage::{
    DriverBlockIoReq, IsolatedDriverDomain, ObjectPurposeClass, ObjectWriteCap, OutboxState,
    PutObjectReq, S0SuperblockV2, StorageEngine,
};

fn make_fault(code: u16) -> FaultFrameV2 {
    let mut f = FaultFrameV2 {
        magic: RING0_FAULT_MAGIC,
        abi_version: RING0_ABI_VERSION,
        fault_code: code,
        faulting_tcb_id: 7,
        reserved0: 0,
        flags: 0,
        faulting_badge: 99,
        addr_or_detail_hash: 0xDEAD,
        policy_epoch: 1,
        reserved1: [0; 20],
        crc32c: 0,
    };
    let wire = f.to_le_bytes();
    f.crc32c = crc32c_abi(&wire[..60]);
    f
}

#[test]
fn supervisor_el_jefe_gen_bump_and_crash_loop_quarantine() {
    let mut sup: ServiceSupervisor<8> = ServiceSupervisor::new();
    let Ok(r1) = sup.register_service(10, 100) else {
        std::process::exit(101);
    };
    assert_eq!(r1.restart_generation, 1);
    assert!(sup.is_live(10, 1));

    let chan = ServiceChannelDescV2 {
        magic: RING0_SERVICE_CHANNEL_MAGIC,
        abi_version: RING0_ABI_VERSION,
        flags: 0,
        service_id: 10,
        domain_id: 100,
        generation: 1,
        endpoint_gen: 1,
        preauth_lane_gen: 1,
        sq_shm_region_id: 1,
        cq_shm_region_id: 2,
        endpoint_slot: 1,
        preauth_lane_id: 0,
        fixed_buf_base_slot: 0,
        fixed_buf_count: 2,
        placement_class: TaskPlacementClass::BackgroundMaintenance as u8,
        state: ServiceStateV2::Running as u8,
        reserved0: 0,
        reserved1: [0; 3],
        crc32c: 0,
    }
    .seal();
    assert_eq!(sup.bind_channel(r1.handle, chan), Ok(()));

    let fault = make_fault(14);
    let Ok(r2) = sup.handle_fault(10, &fault) else {
        std::process::exit(101);
    };
    assert_eq!(r2.restart_generation, 2);
    assert!(!sup.is_live(10, 1));
    assert!(sup.is_live(10, 2));
    assert_eq!(sup.revocation_epoch(), 2);

    let _ = sup.handle_fault(10, &fault);
    let Ok(r4) = sup.handle_fault(10, &fault) else {
        std::process::exit(101);
    };
    assert_eq!(r4.state, ServiceStateV2::Quarantined);
    assert!(!sup.is_live(10, r4.restart_generation));
}

#[test]
fn cpl3_iommu_driver_domains_reject_unmapped_dma_and_revoked_windows() {
    let Ok(mut drv) =
        IsolatedDriverDomain::new(DriverClassId::BLOCK, 1, IommuDomainId(3), 4096, 1024)
    else {
        std::process::exit(101);
    };
    assert_eq!(drv.grant_dma_window(0x10_0000, 8192, true), Ok(()));
    let ok_req = DriverBlockIoReq {
        lba: 0,
        block_count: 2,
        dma_iova: 0x10_0000,
        len_bytes: 8192,
        is_write: false,
        fua_flush: true,
    };
    assert_eq!(drv.submit_block_io(&ok_req), Ok(1));
    assert_eq!(drv.stats(), (1, 1));

    // Unmapped DMA target fails closed.
    let bad_req = DriverBlockIoReq {
        dma_iova: 0x20_0000,
        ..ok_req
    };
    assert_eq!(
        drv.submit_block_io(&bad_req),
        Err(KernelErrorCode::PermissionDenied)
    );
    // Revoking DMA window immediately blocks subsequent I/O.
    assert_eq!(drv.revoke_dma_window(0x10_0000), Ok(()));
    assert_eq!(
        drv.submit_block_io(&ok_req),
        Err(KernelErrorCode::PermissionDenied)
    );
}

#[test]
fn s0_superblock_power_loss_g2_shared_extent_gc_and_b3_outbox_idempotency() {
    let mut eng = StorageEngine::new();
    let user_cap = ObjectWriteCap {
        cap_id: 1,
        owner_principal_hash: 0x1111,
        purpose: ObjectPurposeClass::UserData,
        quota_bytes: 1_000_000,
        allow_delete: true,
    };
    let other_cap = ObjectWriteCap {
        owner_principal_hash: 0x2222,
        ..user_cap
    };
    // Object 1 has 2 exclusive extents (4096 + 8192 = 12288B).
    let req1 = PutObjectReq {
        object_id: 1,
        idempotency_key: 9001,
        blake3_oid: [1; 32],
        new_extent_sizes: &[4096, 8192],
        shared_extent_ids: &[],
        now_epoch_secs: 100,
    };
    let Ok(out1) = eng.put_object(&user_cap, &req1) else {
        std::process::exit(101);
    };
    assert_eq!(out1.state, OutboxState::CommittedDurable);
    // B3 idempotency replay returns identical receipt without allocating extra extents.
    assert_eq!(eng.put_object(&user_cap, &req1), Ok(out1));
    assert_eq!(eng.live_physical_bytes(), 12288);

    // Object 2 CoW-clones extent #2 (8192B shared) + adds 2048B exclusive.
    let shared_ext = eng.object_extents(1).map(|e| e[1]).unwrap_or(0);
    let req2 = PutObjectReq {
        object_id: 2,
        idempotency_key: 9002,
        blake3_oid: [2; 32],
        new_extent_sizes: &[2048],
        shared_extent_ids: &[shared_ext],
        now_epoch_secs: 101,
    };
    assert!(eng.put_object(&user_cap, &req2).is_ok());
    assert_eq!(eng.live_physical_bytes(), 14336);

    // Cross-owner delete fails closed with OwnerMismatch.
    assert_eq!(
        eng.delete_object(&other_cap, 1),
        Err(KernelErrorCode::OwnerMismatch)
    );

    // G2 honest net GC: deleting Object 1 unlinks 12288B logical, frees ONLY 4096B exclusive,
    // and retains 8192B still referenced by Object 2.
    let Ok(gc) = eng.delete_object(&user_cap, 1) else {
        std::process::exit(101);
    };
    assert_eq!(gc.logical_bytes_unlinked, 12288);
    assert_eq!(gc.physical_bytes_freed, 4096);
    assert_eq!(gc.shared_bytes_retained, 8192);
    assert_eq!(gc.extents_freed, 1);
    assert_eq!(eng.live_physical_bytes(), 10240);

    // S0 power-loss recovery: tearing the newer superblock slot recovers cleanly from the intact slot.
    let (slot_a, slot_b) = eng.superblock_slots();
    let Ok(latest) = S0SuperblockV2::recover_latest(slot_a, slot_b) else {
        std::process::exit(101);
    };
    let mut torn_a = *slot_a;
    torn_a[10] ^= 0xFF;
    let recovered = S0SuperblockV2::recover_latest(&torn_a, slot_b);
    assert!(recovered.is_ok());
    assert!(latest.gen_epoch >= recovered.map_or(0, |r| r.gen_epoch));
}
