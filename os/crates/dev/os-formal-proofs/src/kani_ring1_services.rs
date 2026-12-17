//! Ring 1 native services & lock-free Rigtorp SPSC shadow cursor Kani proof shard:
//! SPSC shadow wraparound monotonicity, R2 distinct fault domains + capacity conservation,
//! StoragePurposeCap anti-misclassification, chained CoW commit-log tamper detection, and
//! Ring 2 console shell-metacharacter / duplicate-flag rejection.

use maint_primitives::ring_cursor::SpscRingCursor;
use os_abi::error::KernelErrorCode;
use os_abi::native_bus::{ObjectId, ObjectVersion};
use os_ring1_services::console::{
    ConsoleParseErrorKind, parse_typed_command, scan_forbidden_chars,
};
use os_ring1_services::storage_contract::{StoragePurpose, StoragePurposeCap};
use os_ring1_services::storage_pool::{
    DeviceKind, NativeStoragePool, PowerCutPoint, StorageClass, StorageCommitSpec,
};

#[kani::proof]
#[kani::unwind(12)]
fn kani_spsc_shadow_cursor_wraparound_monotonicity() {
    let offset: usize = kani::any();
    kani::assume(offset <= 4);
    let start = usize::MAX.wrapping_sub(offset);
    let cursor = SpscRingCursor::<4>::from_raw(start, start);
    let mut cached_tail = start;
    let mut cached_head = start;
    let push_n: usize = kani::any();
    kani::assume(push_n >= 1 && push_n <= 4);

    if let Some((h0, granted)) = cursor.try_reserve_push_batch_cached(&mut cached_tail, push_n) {
        assert_eq!(h0, start);
        assert_eq!(granted, push_n);
        cursor.commit_push_n(h0, granted);
        assert_eq!(cursor.len(), push_n);
        for step in 0..push_n {
            let popped = cursor.try_reserve_pop_cached(&mut cached_head);
            assert!(popped.is_some());
            if let Some((seq, slot)) = popped {
                assert_eq!(seq, start.wrapping_add(step));
                assert!(slot < 4);
                cursor.commit_pop(seq);
            }
        }
        assert!(cursor.is_empty());
        assert_eq!(cursor.try_reserve_pop_cached(&mut cached_head), None);
    }
}

/// Zero-loop deterministic CRC stub for structural storage pool Kani harnesses (real CRC32C
/// bit-identity is proven separately in `kani_primitives_data`).
fn stub_storage_crc32c_update(crc_in: u32, bytes: &[u8]) -> u32 {
    let mut h = crc_in ^ (bytes.len() as u32).wrapping_mul(0x9E37_79B9);
    macro_rules! mix_at {
        ($off:expr) => {
            if let Some(&b) = bytes.get($off) {
                h = h.rotate_left(5) ^ u32::from(b).wrapping_mul(0x85EB_CA6B);
            }
        };
    }
    mix_at!(0);
    mix_at!(8);
    mix_at!(16);
    mix_at!(40);
    mix_at!(48);
    mix_at!(80);
    mix_at!(94);
    mix_at!(96);
    mix_at!(100);
    mix_at!(104);
    mix_at!(108);
    if let Some(&last) = bytes.last() {
        h = h.rotate_left(7) ^ u32::from(last);
    }
    h
}

fn stub_storage_crc32c_abi(bytes: &[u8]) -> u32 {
    stub_storage_crc32c_update(0, bytes)
}

#[kani::proof]
#[kani::unwind(20)]
#[kani::stub(os_abi::codec::crc32c_abi, stub_storage_crc32c_abi)]
#[kani::stub(os_abi::codec::crc32c_update, stub_storage_crc32c_update)]
fn kani_storage_r2_distinct_fault_domains_and_capacity_conservation() {
    let c1: u64 = kani::any();
    let c2: u64 = kani::any();
    let c3: u64 = kani::any();
    kani::assume(c1 >= 10 && c1 <= 500);
    kani::assume(c2 >= 10 && c2 <= 500);
    kani::assume(c3 >= 10 && c3 <= 500);

    let mut pool: NativeStoragePool<3, 4, 4> = NativeStoragePool::new();
    assert_eq!(
        pool.attach_device(1, 10, DeviceKind::ConventionalNvme, c1),
        Ok(())
    );
    assert_eq!(
        pool.attach_device(2, 20, DeviceKind::ConventionalNvme, c2),
        Ok(())
    );
    assert_eq!(
        pool.attach_device(3, 30, DeviceKind::ConventionalNvme, c3),
        Ok(())
    );
    let sum = pool.capacity_summary();
    assert_eq!(sum.total_online_blocks, c1 + c2 + c3);
    assert_eq!(sum.online_fault_domains, 3);
    assert_eq!(
        sum.r2_dual_capacity_blocks * 2 + sum.r1_single_capacity_blocks,
        sum.total_online_blocks
    );
    let max_dom = c1.max(c2).max(c3);
    assert!(sum.r2_dual_capacity_blocks <= sum.total_online_blocks - max_dom);

    let committed = pool.commit_object_version(
        1,
        ObjectId(1),
        ObjectVersion(0),
        StorageClass::R2Dual,
        [0x42; 32],
        4,
    );
    assert!(committed.is_ok());
    if let Some(obj) = pool.get_object(ObjectId(1)) {
        assert_ne!(obj.primary_device, 0);
        assert_ne!(obj.replica_device, 0);
        assert_ne!(obj.primary_device, obj.replica_device);
    }
}

#[kani::proof]
#[kani::unwind(8)]
fn kani_storage_purpose_cap_anti_misclassification() {
    let purpose_idx: u8 = kani::any();
    kani::assume(purpose_idx >= 1 && purpose_idx <= 9);
    let purpose = match purpose_idx {
        1 => StoragePurpose::Cache,
        2 => StoragePurpose::Scratch,
        3 => StoragePurpose::State,
        4 => StoragePurpose::UserData,
        5 => StoragePurpose::Log,
        6 => StoragePurpose::Artifact,
        7 => StoragePurpose::Model,
        8 => StoragePurpose::Ledger,
        _ => StoragePurpose::Device,
    };
    let class = if kani::any() {
        StorageClass::R1Single
    } else {
        StorageClass::R2Dual
    };
    let reclaimable: bool = kani::any();
    let res = StoragePurposeCap::new(purpose, class, 100, 10, reclaimable, 1);

    if purpose.requires_r1_single() && class == StorageClass::R2Dual {
        assert_eq!(res, Err(KernelErrorCode::PermissionDenied));
    }
    if purpose.requires_r2_dual() && (class == StorageClass::R1Single || reclaimable) {
        assert_eq!(res, Err(KernelErrorCode::PermissionDenied));
    }
    if class == StorageClass::R2Dual && reclaimable {
        assert_eq!(res, Err(KernelErrorCode::PermissionDenied));
    }
    if let Ok(cap) = res {
        let wrong_class = if cap.allowed_class == StorageClass::R1Single {
            StorageClass::R2Dual
        } else {
            StorageClass::R1Single
        };
        assert_eq!(
            cap.validate_write(wrong_class, 1, 0, Some(10)),
            Err(KernelErrorCode::PermissionDenied)
        );
        assert_eq!(
            cap.validate_write(cap.allowed_class, 50, 60, Some(10)),
            Err(KernelErrorCode::QuotaExceeded)
        );
    }
}

#[kani::proof]
#[kani::unwind(20)]
#[kani::stub(os_abi::codec::crc32c_abi, stub_storage_crc32c_abi)]
#[kani::stub(os_abi::codec::crc32c_update, stub_storage_crc32c_update)]
fn kani_storage_commit_chain_detects_misdirected_sector() {
    let fault_kind: u8 = kani::any();
    kani::assume(fault_kind < 3);
    let cut = match fault_kind {
        0 => PowerCutPoint::TornCommitLogTail,
        1 => PowerCutPoint::MisdirectedLogSlot,
        _ => PowerCutPoint::CrossPoolSectorSwap,
    };

    let mut pool: NativeStoragePool<2, 4, 4> = NativeStoragePool::new();
    assert_eq!(
        pool.attach_device(1, 10, DeviceKind::ConventionalNvme, 100),
        Ok(())
    );
    assert_eq!(
        pool.commit_object(StorageCommitSpec {
            writer_epoch: 1,
            object_id: ObjectId(1),
            expected_version: ObjectVersion(0),
            storage_class: StorageClass::R1Single,
            content_hash: [0x11; 32],
            size_blocks: 2,
            ttl_expires_tick: 50,
            reclaimable: true,
            fdp_ruh_id: 1,
        }),
        Ok((ObjectVersion(0), ObjectVersion(1)))
    );
    assert_eq!(
        pool.commit_object_with_fault(
            StorageCommitSpec {
                writer_epoch: 1,
                object_id: ObjectId(2),
                expected_version: ObjectVersion(0),
                storage_class: StorageClass::R1Single,
                content_hash: [0x22; 32],
                size_blocks: 2,
                ttl_expires_tick: 0,
                reclaimable: false,
                fdp_ruh_id: 0,
            },
            Some(cut),
        ),
        Err(KernelErrorCode::Suspended)
    );
    assert_eq!(pool.recover_after_power_loss(), Ok(1));
    assert!(pool.get_object(ObjectId(1)).is_some());
    assert!(pool.get_object(ObjectId(2)).is_none());
    // Missing trusted clock MUST NEVER reclaim R1 objects.
    assert_eq!(pool.reclaim_expired_r1(None), Ok(0));
    assert!(pool.get_object(ObjectId(1)).is_some());
}

fn stub_unused_flag_parser(_raw: &str) -> Option<u64> {
    None
}

#[kani::proof]
#[kani::unwind(40)]
#[kani::stub(
    os_ring1_services::console::parse_duration_secs,
    stub_unused_flag_parser
)]
#[kani::stub(os_ring1_services::console::parse_byte_size, stub_unused_flag_parser)]
fn kani_console_shell_metachar_and_dup_flag_zero_dispatch() {
    const CASES: [&str; 7] = [
        "g.p |", "g.p ;", "g.p &", "g.p `", "g.p >", "g.p <", "g.p $",
    ];
    let idx: usize = kani::any();
    kani::assume(idx < CASES.len());
    let scan_err = scan_forbidden_chars(CASES[idx]);
    assert!(scan_err.is_err());
    if let Err(e) = scan_err {
        assert_eq!(e.kind, ConsoleParseErrorKind::ShellMetacharForbidden);
    }
    let meta = parse_typed_command("g.p |");
    assert!(meta.is_err());
    if let Err(e) = meta {
        assert_eq!(e.kind, ConsoleParseErrorKind::ShellMetacharForbidden);
    }
    let dup = parse_typed_command("ns.mounts.stat --device 1 --device 2");
    assert!(dup.is_err());
    if let Err(e) = dup {
        assert_eq!(e.kind, ConsoleParseErrorKind::DuplicateFlag);
    }
}

fn stub_ring1_sha256(bytes: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut acc = (bytes.len() as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    if let Some(&b0) = bytes.first() {
        acc ^= u64::from(b0);
    }
    if let Some(&bl) = bytes.last() {
        acc = acc.rotate_left(11) ^ u64::from(bl);
    }
    out[0..8].copy_from_slice(&acc.to_le_bytes());
    out[8..16].copy_from_slice(&acc.rotate_left(17).to_le_bytes());
    out[16..24].copy_from_slice(&acc.rotate_left(31).to_le_bytes());
    out[24..32].copy_from_slice(&acc.rotate_left(47).to_le_bytes());
    out
}

#[kani::proof]
#[kani::unwind(36)]
// ALLOW_REASON: SHA-256 NIST vectors are verified independently; isolate RFC 6962 tree structural & monotonic seq proof from 64-round compression unrolling.
#[kani::stub(os_abi::crypto::sha256, stub_ring1_sha256)]
fn kani_ring1_audit_sealer_rfc6962_monotonic_v2() {
    use os_abi::arch_port::ArchStub;
    use os_abi::audit::MacAuditEntry;
    use os_ring1_services::audit_seal::AuditBatchSealer;

    let mut sealer = AuditBatchSealer::new();
    let mut e1 = MacAuditEntry::default();
    e1.seq = 1;
    e1.mac = [0x11; 16];
    let mut e2 = MacAuditEntry::default();
    e2.seq = 2;
    e2.prev_mac = e1.mac;
    e2.mac = [0x22; 16];
    let res = sealer.seal_batch::<ArchStub>(&[e1, e2], None);
    assert!(res.is_ok());
    assert_eq!(sealer.merkle_size(), 2);
    assert_eq!(sealer.last_sealed_seq(), 2);

    // Non-monotonic seq or broken prev_mac fails closed with zero state mutation.
    let pre_root = sealer.merkle_root();
    let mut bad = e2;
    bad.seq = 2;
    bad.prev_mac = [0xFF; 16];
    assert_eq!(
        sealer.seal_batch::<ArchStub>(&[bad], None),
        Err(KernelErrorCode::InternalCorruption)
    );
    assert_eq!(sealer.merkle_size(), 2);
    assert_eq!(sealer.last_sealed_seq(), 2);
    assert_eq!(sealer.merkle_root(), pre_root);

    // Partial-batch failure on item 2 leaves staged frontier uncommitted.
    let mut e3 = MacAuditEntry::default();
    e3.seq = 3;
    e3.prev_mac = e2.mac;
    e3.mac = [0x33; 16];
    let mut e4_bad = MacAuditEntry::default();
    e4_bad.seq = 4;
    e4_bad.prev_mac = [0xEE; 16];
    assert_eq!(
        sealer.seal_batch::<ArchStub>(&[e3, e4_bad], None),
        Err(KernelErrorCode::InternalCorruption)
    );
    assert_eq!(sealer.merkle_size(), 2);
    assert_eq!(sealer.last_sealed_seq(), 2);
    assert_eq!(sealer.merkle_root(), pre_root);
}
