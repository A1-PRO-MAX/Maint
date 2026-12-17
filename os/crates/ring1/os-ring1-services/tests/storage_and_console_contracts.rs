//! Contracts for Ring 2 Typed Command Console, Typed Acyclic Operation Graph, Native Asymmetric
//! Storage Pool (power loss + disk reconnect + ZNS/FDP), File/Disk Manager separation, and FAT.

use os_abi::constants::{
    RING0_CAP_RIGHT_READ, RING0_DOMAIN_STORAGE, RING0_MANIFEST_READ_ONLY, RING0_OBJ_DEVICE,
    RING0_OP_STORAGE_CACHE_PLAN, RING0_OP_STORAGE_DISK_FORMAT, RING0_TIER_T0_READ_ONLY,
    RING0_TIER_T2_ELEVATED,
};
use os_abi::error::KernelErrorCode;
use os_abi::native_bus::{NativeOpKind, NativeOperationSpec, ObjectId, ObjectVersion};
use os_ring1_services::catalog::{ServiceCatalog, ServiceState};
use os_ring1_services::console::{
    ConsoleHistory, ConsoleParseErrorKind, complete_command_prefix, escape_control_chars,
    parse_typed_command,
};
use os_ring1_services::graph::{TypedGraphEdge, TypedGraphNode, TypedOpGraph};
use os_ring1_services::storage_pool::{
    DeviceKind, NativeStoragePool, PowerCutPoint, StorageClass, StorageCommitSpec,
};
use os_ring1_services::storage_views::{
    LegacyFatVolume, STORAGE_CAP_CONTENT_READ, STORAGE_CAP_CONTENT_WRITE,
    STORAGE_CAP_DESTRUCTIVE_FORMAT, STORAGE_CAP_POOL_ADMIN, STORAGE_CAP_POOL_INSPECT,
    STORAGE_CAP_SNAPSHOT, StorageControlBus,
};

#[test]
fn trace3_and_4_typed_console_grammar_completion_redaction_and_dag() {
    // 1. Finite typed grammar parses duration + IEC byte sizes cleanly.
    let parsed = parse_typed_command("storage.cache.plan --older-than 30d --limit 10GiB");
    assert!(parsed.is_ok());
    if let Ok(cmd) = parsed {
        assert_eq!(cmd.domain_id, RING0_DOMAIN_STORAGE);
        assert_eq!(cmd.operation_id, RING0_OP_STORAGE_CACHE_PLAN);
        assert_eq!(cmd.op_kind, NativeOpKind::Preview);
        assert_eq!(cmd.older_than_secs, Some(2_592_000));
        assert_eq!(cmd.limit_bytes, Some(10_737_418_240));
    }

    // 2. Shell metacharacters and control chars rejected locally with exact spans (zero dispatch).
    for bad in [
        "storage.cache.plan | sh",
        "storage.cache.plan; rm -rf /",
        "storage.cache.plan $(whoami)",
        "storage.cache.plan > out.txt",
        "storage.cache.plan `id`",
    ] {
        let err = parse_typed_command(bad);
        assert!(
            matches!(
                err,
                Err(e) if e.kind == ConsoleParseErrorKind::ShellMetacharForbidden && e.len == 1
            ),
            "must reject shell syntax in {bad:?}"
        );
    }
    let ctrl_err = parse_typed_command("storage.cache.plan\x1b[31m");
    assert!(matches!(
        ctrl_err,
        Err(e) if e.kind == ConsoleParseErrorKind::ControlCharForbidden
    ));

    // 3. Control-character escaping for display safety + redacted bounded history.
    let mut escaped = [0u8; 64];
    let Ok(elen) = escape_control_chars(b"ok\x1b[31m\n", &mut escaped) else {
        std::process::exit(101);
    };
    assert_eq!(&escaped[..elen], b"ok\\x1B[31m\\x0A");
    let mut hist: ConsoleHistory<2> = ConsoleHistory::new();
    hist.record_redacted_head("storage.cache.plan");
    hist.record_redacted_head("gov.policy.inspect");
    hist.record_redacted_head("ns.mounts.stat");
    assert_eq!(hist.len(), 2);
    assert_eq!(hist.get(0), Some("gov.policy.inspect"));
    assert_eq!(hist.get(1), Some("ns.mounts.stat"));

    // 4. Capability-scoped Tab completion hides privileged format op from T0 caller.
    let mut catalog: ServiceCatalog<2> = ServiceCatalog::new();
    let mut n1 = [0u8; 48];
    n1[..18].copy_from_slice(b"storage.cache.plan");
    let mut n2 = [0u8; 48];
    n2[..19].copy_from_slice(b"storage.disk.format");
    let specs = [
        NativeOperationSpec {
            domain_id: RING0_DOMAIN_STORAGE,
            operation_id: RING0_OP_STORAGE_CACHE_PLAN,
            required_tier: RING0_TIER_T0_READ_ONLY,
            manifest_flags: RING0_MANIFEST_READ_ONLY,
            required_cap_rights: RING0_CAP_RIGHT_READ,
            required_cap_kind: RING0_OBJ_DEVICE,
            supports_preview: true,
            idempotent: true,
            max_args_bytes: 256,
            schema_sha256: [1; 32],
            name: n1,
            name_len: 18,
        },
        NativeOperationSpec {
            domain_id: RING0_DOMAIN_STORAGE,
            operation_id: RING0_OP_STORAGE_DISK_FORMAT,
            required_tier: RING0_TIER_T2_ELEVATED,
            manifest_flags: 0,
            required_cap_rights: RING0_CAP_RIGHT_READ | (1 << 1),
            required_cap_kind: RING0_OBJ_DEVICE,
            supports_preview: true,
            idempotent: false,
            max_args_bytes: 256,
            schema_sha256: [2; 32],
            name: n2,
            name_len: 19,
        },
    ];
    assert!(
        catalog
            .register_service(RING0_DOMAIN_STORAGE, 1, &specs)
            .is_ok()
    );
    assert!(
        catalog
            .set_state(RING0_DOMAIN_STORAGE, 1, ServiceState::Ready)
            .is_ok()
    );
    let mut out = [specs[0]; 4];
    let Ok(m_t0) = complete_command_prefix(
        "storage.",
        &catalog,
        55,
        RING0_TIER_T0_READ_ONLY,
        RING0_CAP_RIGHT_READ,
        &mut out,
    ) else {
        std::process::exit(101);
    };
    assert_eq!(m_t0, 1);
    assert_eq!(out[0].name_str(), "storage.cache.plan");

    // 5. Typed Acyclic Operation Graph: valid DAG, schema mismatch, cycle, budget, revoke cascade.
    let mut graph: TypedOpGraph<4, 4> = TypedOpGraph::new();
    let node1 = TypedGraphNode {
        node_id: 1,
        domain_id: RING0_DOMAIN_STORAGE,
        operation_id: RING0_OP_STORAGE_CACHE_PLAN,
        input_schema_id: 10,
        output_schema_id: 20,
        budget_targets: 1,
        budget_bytes: 128,
        cap_slot: 5,
        cap_generation: 1,
        cancelled: false,
    };
    let node2 = TypedGraphNode {
        node_id: 2,
        domain_id: RING0_DOMAIN_STORAGE,
        operation_id: RING0_OP_STORAGE_CACHE_PLAN,
        input_schema_id: 20,
        output_schema_id: 30,
        budget_targets: 1,
        budget_bytes: 256,
        cap_slot: 6,
        cap_generation: 1,
        cancelled: false,
    };
    assert!(graph.add_node(node1).is_ok());
    assert!(graph.add_node(node2).is_ok());
    assert!(
        graph
            .add_edge(TypedGraphEdge {
                from_node: 1,
                to_node: 2,
                channel_schema_id: 20,
                max_queue_depth: 4,
            })
            .is_ok()
    );
    let mut order = [0u16; 4];
    assert_eq!(graph.validate_and_order(4, 1024, &mut order), Ok(2));
    assert_eq!(&order[..2], &[1, 2]);
    assert_eq!(
        graph.validate_and_order(1, 1024, &mut order),
        Err(KernelErrorCode::BudgetExhausted)
    );
    // Cycle detection fails closed.
    let mut cyclic = graph.clone();
    assert!(
        cyclic
            .add_edge(TypedGraphEdge {
                from_node: 2,
                to_node: 1,
                channel_schema_id: 10,
                max_queue_depth: 4,
            })
            .is_ok()
    );
    assert_eq!(
        cyclic.validate_and_order(4, 1024, &mut order),
        Err(KernelErrorCode::ProtocolError)
    );
    // Revoking cap on node 1 cascades cancellation to node 2.
    assert_eq!(graph.on_cap_revoked(5, 1), 2);
    assert_eq!(
        graph.validate_and_order(4, 1024, &mut order),
        Err(KernelErrorCode::InvalidRequest)
    );
}

#[test]
fn trace8_and_9_asymmetric_pool_power_loss_reconnect_zns_fdp_views_and_fat() {
    let mut pool: NativeStoragePool<4, 8, 16> = NativeStoragePool::new();
    // 1. Single fault domain: R2Dual MUST fail closed (never downgrade to single copy).
    assert!(
        pool.attach_device(1, 10, DeviceKind::ConventionalNvme, 1000)
            .is_ok()
    );
    let cap1 = pool.capacity_summary();
    assert_eq!(cap1.r2_dual_capacity_blocks, 0);
    assert_eq!(cap1.r1_single_capacity_blocks, 1000);
    assert_eq!(
        pool.commit_object_version(
            1,
            ObjectId(1),
            ObjectVersion(0),
            StorageClass::R2Dual,
            [1; 32],
            10,
        ),
        Err(KernelErrorCode::Unsupported)
    );

    // 2. Asymmetric 2 fault domains (1000 + 512): exact 512 R2Dual + 488 R1Single!
    assert!(pool.attach_device(2, 20, DeviceKind::ZnsZone, 512).is_ok());
    let cap2 = pool.capacity_summary();
    assert_eq!(cap2.online_fault_domains, 2);
    assert_eq!(cap2.r2_dual_capacity_blocks, 512);
    assert_eq!(cap2.r1_single_capacity_blocks, 488);

    // 3. ZNS vs FDP separation: ZNS rejects random overwrite; FDP accepts placement hint.
    assert!(pool.write_device_extent(2, 0, 8, None).is_ok());
    assert_eq!(
        pool.write_device_extent(2, 0, 4, None),
        Err(KernelErrorCode::InvalidRequest)
    );
    assert!(
        pool.attach_device(3, 30, DeviceKind::FdpHinted, 256)
            .is_ok()
    );
    assert!(pool.write_device_extent(3, 16, 4, Some(7)).is_ok());

    // 4. CoW commit + all power-loss cut-points + writer-epoch fencing.
    assert_eq!(
        pool.commit_object_version(
            1,
            ObjectId(7),
            ObjectVersion(0),
            StorageClass::R2Dual,
            [0xAA; 32],
            8,
        ),
        Ok((ObjectVersion(0), ObjectVersion(1)))
    );
    // Cut before commit log: object stays at v1.
    assert_eq!(
        pool.commit_object_with_fault(
            StorageCommitSpec {
                writer_epoch: 1,
                object_id: ObjectId(7),
                expected_version: ObjectVersion(1),
                storage_class: StorageClass::R2Dual,
                content_hash: [0xBB; 32],
                size_blocks: 8,
                ttl_expires_tick: 0,
                reclaimable: false,
                fdp_ruh_id: 0,
            },
            Some(PowerCutPoint::AfterDataBeforeCommitLog)
        ),
        Err(KernelErrorCode::Suspended)
    );
    assert_eq!(
        pool.get_object(ObjectId(7)).map(|o| o.version),
        Some(ObjectVersion(1))
    );
    // Torn commit log tail: discarded cleanly by recovery.
    assert_eq!(
        pool.commit_object_with_fault(
            StorageCommitSpec {
                writer_epoch: 1,
                object_id: ObjectId(7),
                expected_version: ObjectVersion(1),
                storage_class: StorageClass::R2Dual,
                content_hash: [0xCC; 32],
                size_blocks: 8,
                ttl_expires_tick: 0,
                reclaimable: false,
                fdp_ruh_id: 0,
            },
            Some(PowerCutPoint::TornCommitLogTail)
        ),
        Err(KernelErrorCode::Suspended)
    );
    assert_eq!(pool.recover_after_power_loss(), Ok(1));
    assert_eq!(
        pool.get_object(ObjectId(7)).map(|o| o.version),
        Some(ObjectVersion(1))
    );
    // Cut after commit log before metadata: recovery replays committed v2!
    assert_eq!(
        pool.commit_object_with_fault(
            StorageCommitSpec {
                writer_epoch: 1,
                object_id: ObjectId(7),
                expected_version: ObjectVersion(1),
                storage_class: StorageClass::R2Dual,
                content_hash: [0xDD; 32],
                size_blocks: 8,
                ttl_expires_tick: 0,
                reclaimable: false,
                fdp_ruh_id: 0,
            },
            Some(PowerCutPoint::AfterCommitLogBeforeMetadata)
        ),
        Err(KernelErrorCode::Suspended)
    );
    assert_eq!(
        pool.get_object(ObjectId(7)).map(|o| o.version),
        Some(ObjectVersion(1))
    );
    assert_eq!(pool.recover_after_power_loss(), Ok(2));
    assert_eq!(
        pool.get_object(ObjectId(7)).map(|o| o.version),
        Some(ObjectVersion(2))
    );
    // Writer-epoch fencing rejects stale epoch!
    assert_eq!(pool.fence_writer_epoch(), Ok(2));
    assert_eq!(
        pool.commit_object_version(
            1,
            ObjectId(7),
            ObjectVersion(2),
            StorageClass::R2Dual,
            [0xEE; 32],
            8,
        ),
        Err(KernelErrorCode::StalePolicyEpoch)
    );

    // 5. Disconnect & reconnect: gen_epoch bump + dirty-bitmap delta resync!
    assert!(pool.offline_device(2).is_ok());
    assert!(pool.capacity_summary().degraded);
    assert!(pool.mark_offline_dirty_extent(2, 9).is_ok());
    let Ok(report) = pool.reconnect_device(2, 1) else {
        std::process::exit(101);
    };
    assert!(report.stale_detected);
    assert_eq!(report.new_gen_epoch, 2);
    assert!(report.resynced_extents >= 2);
    assert!(!pool.capacity_summary().degraded);

    // 6. File Manager vs Disk Manager capability separation over unified Ring 1 bus.
    let file_caps = STORAGE_CAP_CONTENT_READ | STORAGE_CAP_CONTENT_WRITE | STORAGE_CAP_SNAPSHOT;
    assert!(StorageControlBus::file_read_meta(&pool, file_caps, ObjectId(7)).is_ok());
    assert_eq!(
        StorageControlBus::file_snapshot(&mut pool, file_caps, ObjectId(7)),
        Ok(1)
    );
    assert_eq!(
        StorageControlBus::disk_pool_inspect(&pool, file_caps),
        Err(KernelErrorCode::PermissionDenied)
    );
    assert_eq!(
        StorageControlBus::disk_format(&mut pool, file_caps, Some(1), 2),
        Err(KernelErrorCode::PermissionDenied)
    );
    let admin_caps =
        STORAGE_CAP_POOL_INSPECT | STORAGE_CAP_POOL_ADMIN | STORAGE_CAP_DESTRUCTIVE_FORMAT;
    assert!(StorageControlBus::disk_pool_inspect(&pool, admin_caps).is_ok());
    assert_eq!(
        StorageControlBus::disk_format(&mut pool, admin_caps, None, 2),
        Err(KernelErrorCode::ApprovalRequired)
    );
    assert!(StorageControlBus::disk_format(&mut pool, admin_caps, Some(55), 2).is_ok());

    // 7. Read-only Legacy FAT projection: honest caps, traversal/write denied, malformed isolated.
    let bad_bpb = [0u8; 512];
    assert_eq!(
        LegacyFatVolume::mount_readonly(&bad_bpb),
        Err(KernelErrorCode::InvalidMagic)
    );
    let mut bpb = [0u8; 512];
    bpb[11..13].copy_from_slice(&512u16.to_le_bytes());
    bpb[13] = 8;
    bpb[16] = 2;
    bpb[19..21].copy_from_slice(&2048u16.to_le_bytes());
    bpb[43..54].copy_from_slice(b"BACKUP_FAT ");
    bpb[510] = 0x55;
    bpb[511] = 0xAA;
    let Ok(fat) = LegacyFatVolume::mount_readonly(&bpb) else {
        std::process::exit(101);
    };
    let caps = fat.capabilities();
    assert!(caps.read_only && !caps.supports_cas_versions && !caps.supports_snapshots);
    assert!(fat.validate_projected_path("docs/readme.txt").is_ok());
    assert_eq!(
        fat.validate_projected_path("../secret.txt"),
        Err(KernelErrorCode::InvalidUri)
    );
    assert_eq!(
        fat.write_denied("docs/readme.txt"),
        Err(KernelErrorCode::PermissionDenied)
    );

    // 8. Plan E.1 console hardening: duplicate flag, oversized line, and history session/epoch clear.
    let dup = parse_typed_command("storage.cache.plan --limit 1GiB --limit 2GiB");
    assert_eq!(
        dup.err().map(|e| e.kind),
        Some(ConsoleParseErrorKind::DuplicateFlag)
    );
    let long_line = format!("storage.cache.plan {}", "a".repeat(260));
    assert_eq!(
        parse_typed_command(&long_line).err().map(|e| e.kind),
        Some(ConsoleParseErrorKind::LineTooLong)
    );
    let mut hist: ConsoleHistory<4> = ConsoleHistory::new();
    assert!(hist.sync_context(101, 1));
    hist.record_redacted_head("storage.cache.plan");
    assert_eq!(hist.len(), 1);
    assert!(!hist.sync_context(101, 1));
    assert_eq!(hist.len(), 1);
    // Principal switch clears history immediately.
    assert!(hist.sync_context(202, 1));
    assert!(hist.is_empty());
    hist.record_redacted_head("gov.policy.inspect");
    // Catalog epoch change clears history immediately.
    assert!(hist.sync_context(202, 2));
    assert!(hist.is_empty());
}

#[test]
fn dod_hot_cold_soa_sizes_eytzinger_lookup_and_bitsets() {
    use core::mem::size_of;
    use os_abi::constants::{
        RING0_CAP_RIGHT_READ, RING0_DOMAIN_GOV, RING0_DOMAIN_NS, RING0_DOMAIN_STORAGE,
        RING0_OP_GOV_INSPECT, RING0_OP_NS_STAT, RING0_OP_STORAGE_CACHE_PLAN,
        RING0_OP_STORAGE_DISK_FORMAT, RING0_OP_STORAGE_POOL_INSPECT, RING0_OP_STORAGE_SNAPSHOT,
        RING0_TIER_T0_READ_ONLY,
    };
    use os_abi::native_bus::{FrontendKind, NativePrincipalRole, ObjectId, ObjectVersion};
    use os_abi::uri::CanonicalUriV2;
    use os_ring1_services::catalog::{OpHotEntry, ServiceHotEntry};
    use os_ring1_services::user_iface::{HandleBinding, HandleHotSlot, Ring2Session};

    assert!(size_of::<ServiceHotEntry>() <= 16);
    assert!(size_of::<OpHotEntry>() <= 16);
    assert!(size_of::<HandleHotSlot>() <= 24);

    // Every verb in the Eytzinger binary tree resolves accurately.
    for (verb, dom, op) in [
        ("gov.policy.inspect", RING0_DOMAIN_GOV, RING0_OP_GOV_INSPECT),
        ("ns.mounts.stat", RING0_DOMAIN_NS, RING0_OP_NS_STAT),
        (
            "storage.cache.plan",
            RING0_DOMAIN_STORAGE,
            RING0_OP_STORAGE_CACHE_PLAN,
        ),
        (
            "storage.disk.format",
            RING0_DOMAIN_STORAGE,
            RING0_OP_STORAGE_DISK_FORMAT,
        ),
        (
            "storage.object.snapshot",
            RING0_DOMAIN_STORAGE,
            RING0_OP_STORAGE_SNAPSHOT,
        ),
        (
            "storage.pool.inspect",
            RING0_DOMAIN_STORAGE,
            RING0_OP_STORAGE_POOL_INSPECT,
        ),
    ] {
        let parsed = parse_typed_command(verb);
        assert!(parsed.is_ok(), "failed to parse {verb}");
        if let Ok(cmd) = parsed {
            assert_eq!(cmd.domain_id, dom);
            assert_eq!(cmd.operation_id, op);
        }
    }

    // Ring2Session hot u64 bitmask tracks live handles accurately across open/clunk/revoke.
    let mut sess: Ring2Session<8> =
        Ring2Session::new_caller(7, 1, NativePrincipalRole::Human, FrontendKind::TypedConsole)
            .ok()
            .unwrap_or_else(|| std::process::exit(101));
    let Ok(uri) = CanonicalUriV2::from_raw("kern.vfs://workspace/a.log") else {
        std::process::exit(101);
    };
    let h1 = sess
        .open_handle(HandleBinding {
            domain_id: RING0_DOMAIN_STORAGE,
            service_generation: 1,
            object_id: ObjectId(1),
            version: ObjectVersion(1),
            uri,
            rights: RING0_CAP_RIGHT_READ,
            cap_slot: 1,
            cap_generation: 1,
            is_subscription: false,
            pending_events: 0,
            max_backlog: 4,
            dropped_events: 0,
        })
        .ok();
    assert!(h1.is_some());
    assert_eq!(sess.live_handle_count(), 1);
    assert_eq!(sess.live_bitset_lo(), 0b1);
    if let Some(h) = h1 {
        assert!(sess.clunk_handle(h).is_ok());
    }
    assert_eq!(sess.live_handle_count(), 0);
    assert_eq!(sess.live_bitset_lo(), 0);

    let _ = (RING0_TIER_T0_READ_ONLY, ServiceCatalog::<4>::new());
}

#[test]
fn plumber_badge_hop_limit_tlv_and_no_auto_approval() {
    use os_ring1_services::plumber::{PlumberDispatch, PlumberRouter, validate_attrs};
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
