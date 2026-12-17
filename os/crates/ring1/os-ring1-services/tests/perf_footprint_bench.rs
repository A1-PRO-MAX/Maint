//! Reproducible `--release` performance & memory-footprint benchmark harness for Ring 0/1.
//!
//! Run with:
//! `cargo test --release --locked -p os-ring1-services --test perf_footprint_bench -- --ignored --nocapture`

use core::hint::black_box;
use core::mem::size_of;
use std::time::Instant;

use os_abi::Ring0ClientPort;
use os_abi::arch_port::{ArchPort, AsidPoolId, FrameId, IommuDomainId, PagePerms, VSpaceId};
use os_abi::boot::{BootRingTableV2, MemoryMapEntryV2};
use os_abi::boot_info::KernelBootInfoV2;
use os_abi::codec::{crc32c_abi, crc32c_update};
use os_abi::constants::{
    RING0_ABI_VERSION, RING0_ARCH_X86_64, RING0_BOOT_FLAG_STRICT_ABI, RING0_BOOT_FLAG_ZERO_PTY,
    RING0_BOOT_MAGIC, RING0_CAP_FLAG_LIVE, RING0_CAP_RIGHT_READ, RING0_CAP_RIGHT_WRITE,
    RING0_DOMAIN_STORAGE, RING0_FAST_IPC_FLAG_MUTATING, RING0_FAST_IPC_MAGIC,
    RING0_MANIFEST_READ_ONLY, RING0_MCP_BUS_MAGIC, RING0_MCP_OP_TOOLS_CALL,
    RING0_NATIVE_INLINE_PAYLOAD_MAX, RING0_OBJ_DEVICE, RING0_OP_MODE_EXECUTE,
    RING0_OP_STORAGE_LIST, RING0_PAGE_SHIFT_4K, RING0_PRINCIPAL_AI_AGENT_MCP,
    RING0_PRINCIPAL_HUMAN_CLI, RING0_TIER_MAX, RING0_TIER_T0_READ_ONLY, RING0_TLV_TAG_OP_MODE,
    RING0_TLV_TAG_TOOL_ID,
};
use os_abi::crypto::{domain_hash, sha256};
use os_abi::error::KernelErrorCode;
use os_abi::mcp_bus::{McpBusHeaderV2, McpToolManifestV2};
use os_abi::mcp_payload::{ActionPayloadViewV2, ElicitationRespondPayloadV2, encode_args_tlv_v2};
use os_abi::mcp_reply::{CapTransferDescV2, McpReplyHeaderV2};
use os_abi::native_bus::{
    ApprovalAuthority, FrontendKind, NativeCapRef, NativeOpKind, NativeOperationSpec,
    NativePrincipalRole, NativeReplyV2, NativeRequestV2,
};
use os_abi::policy::{PrincipalCeilingV2, StaticNamespaceBindingV2, StaticUriPrefixV2};
use os_abi::policy_desc::StaticPolicyDescV2;
use os_abi::uri::CanonicalUriV2;
use os_ring1_services::audit_seal::MerkleFrontier;
use os_ring1_services::catalog::{ServiceCatalog, ServiceState};
use os_ring1_services::console::{complete_command_prefix, parse_typed_command};
use os_ring1_services::storage_pool::{DeviceKind, NativeStoragePool};
use os_ring1_services::user_iface::Ring2Session;
use os_tcb::KernelState;
use os_tcb::bus_frame::{ReplyFrameMeta, encode_reply, parse_frame};
use os_tcb::cspace::{CapEntry, NO_CAP};
use os_tcb::endpoint_ctx::{EndpointRole, RegisteredEndpoint};
use os_tcb::governance::approval::{ApprovalQueue, ApprovalRecord};
use os_tcb::governance::gate::KernelPermitV2;
use os_tcb::governance::receipt::{ReceiptEntry, ReceiptTable};
use os_tcb::governance::{AuditEntry, AuditRing};

#[derive(Debug, Default)]
struct BenchArch;

impl ArchPort for BenchArch {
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
        Err(KernelErrorCode::Unsupported)
    }
    fn iommu_unmap(&mut self, _d: IommuDomainId, _i: u64, _l: u64) -> Result<(), Self::Error> {
        Err(KernelErrorCode::Unsupported)
    }
    fn iommu_invalidate(&mut self, _d: IommuDomainId) -> Result<(), Self::Error> {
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
    fn ipi_send(&mut self, _cpu: u16) {}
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
        1
    }

    fn audit_root_extend(&mut self, _root_digest: &[u8; 32]) -> Result<(), Self::Error> {
        Ok(())
    }
}

fn bench_median_ns(label: &str, iters: u64, mut f: impl FnMut()) {
    // Warmup
    for _ in 0..(iters / 10).max(64) {
        f();
    }
    let mut samples = [0.0f64; 5];
    for sample in &mut samples {
        let t0 = Instant::now();
        for _ in 0..iters {
            f();
        }
        let elapsed_ns = t0.elapsed().as_nanos() as f64;
        *sample = elapsed_ns / (iters as f64);
    }
    samples.sort_by(f64::total_cmp);
    eprintln!("BENCH {:<44} median={:>9.2} ns/op", label, samples[2]);
}

fn prefix(raw: &str) -> StaticUriPrefixV2 {
    CanonicalUriV2::from_raw(raw)
        .and_then(|c| StaticUriPrefixV2::from_canonical(&c))
        .unwrap_or_else(|_| StaticUriPrefixV2::empty())
}

fn make_manifest(domain_id: u16, tool_id: u32) -> McpToolManifestV2 {
    let mut m = McpToolManifestV2 {
        tool_id,
        domain_id,
        required_tier: RING0_TIER_T0_READ_ONLY,
        reserved0: 0,
        manifest_flags: RING0_MANIFEST_READ_ONLY,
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

fn build_bench_kernel() -> KernelState<BenchArch, 64, 32, 16> {
    let mut desc = StaticPolicyDescV2::zeroed();
    desc.enforce_zero_pty = 1;
    desc.fail_closed_ledger = 1;
    desc.default_permit_ttl_secs = 60;
    desc.max_delegation_depth = 2;
    desc.max_budget_depth = 2;
    let pid = b"ring0_bench";
    desc.profile_id[..pid.len()].copy_from_slice(pid);
    desc.profile_id_len = pid.len() as u16;
    desc.protected_count = 1;
    desc.protected_uri_prefixes[0] = prefix("kern.storage://system");
    desc.allowed_count = 1;
    desc.allowed_mutation_prefixes[0] = prefix("kern.storage://pool");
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
            max_targets: 100_000_000,
            max_bytes: 1_000_000_000,
            max_deletes: 10_000,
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
        mem_map_entry_size: size_of::<MemoryMapEntryV2>() as u16,
        boot_ring_entry_size: size_of::<BootRingTableV2>() as u16,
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
    static MANIFESTS: std::sync::OnceLock<Vec<McpToolManifestV2>> = std::sync::OnceLock::new();
    let manifests: &'static [McpToolManifestV2] = MANIFESTS
        .get_or_init(|| {
            let mut list = Vec::with_capacity(8);
            for i in 0..8u32 {
                list.push(make_manifest(
                    RING0_DOMAIN_STORAGE,
                    RING0_OP_STORAGE_LIST + i,
                ));
            }
            list
        })
        .as_slice();
    match KernelState::from_boot_info(&boot, desc, manifests, BenchArch, 9001) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("bench kernel boot failed: {e:?}");
            std::process::exit(101);
        }
    }
}

#[test]
fn footprint_budgets_stay_bounded() {
    assert_eq!(size_of::<McpBusHeaderV2>(), 64);
    assert_eq!(size_of::<McpReplyHeaderV2>(), 64);
    assert_eq!(size_of::<CapTransferDescV2>(), 32);
    assert_eq!(size_of::<ElicitationRespondPayloadV2>(), 184);
    assert_eq!(size_of::<os_abi::shm_ring::ShmRingHeaderV2>(), 192);
    assert!(size_of::<CanonicalUriV2>() <= 264);
    assert!(size_of::<NativeRequestV2>() <= 1024);
    assert!(size_of::<NativeReplyV2>() <= 640);
    assert!(size_of::<os_tcb::cspace::Cdt<64>>() <= 1536);
    assert!(size_of::<os_tcb::cspace::CNode<64>>() <= 8192);
    assert!(size_of::<os_tcb::governance::static_policy::PolicyState>() <= 3072);
    assert!(size_of::<KernelState<BenchArch, 64, 32, 16>>() <= 32 * 1024);
    assert!(size_of::<NativeStoragePool<8, 32, 32>>() <= 8192);
}

#[test]
#[ignore = "run explicitly with --release -- --ignored --nocapture"]
fn ring0_and_ring1_perf_baseline() {
    eprintln!("=== FOOTPRINTS (bytes) ===");
    eprintln!(
        "CanonicalUriV2            = {}",
        size_of::<CanonicalUriV2>()
    );
    eprintln!(
        "NativeRequestV2           = {}",
        size_of::<NativeRequestV2>()
    );
    eprintln!("NativeReplyV2             = {}", size_of::<NativeReplyV2>());
    eprintln!(
        "NativeOperationSpec       = {}",
        size_of::<NativeOperationSpec>()
    );
    eprintln!(
        "KernelPermitV2            = {}",
        size_of::<KernelPermitV2>()
    );
    eprintln!(
        "ApprovalRecord            = {}",
        size_of::<ApprovalRecord>()
    );
    eprintln!(
        "ApprovalQueue<16>         = {}",
        size_of::<ApprovalQueue<16>>()
    );
    eprintln!("ReceiptEntry              = {}", size_of::<ReceiptEntry>());
    eprintln!(
        "ReceiptTable<32>          = {}",
        size_of::<ReceiptTable<32>>()
    );
    eprintln!("AuditEntry                = {}", size_of::<AuditEntry>());
    eprintln!(
        "MerkleFrontier            = {}",
        size_of::<MerkleFrontier>()
    );
    eprintln!("AuditRing<32>             = {}", size_of::<AuditRing<32>>());
    eprintln!(
        "KernelState<64,32,16>     = {}",
        size_of::<KernelState<BenchArch, 64, 32, 16>>()
    );
    eprintln!(
        "ServiceCatalog<8>         = {}",
        size_of::<ServiceCatalog<8>>()
    );
    eprintln!(
        "Ring2Session<16>          = {}",
        size_of::<Ring2Session<16>>()
    );
    eprintln!(
        "NativeStoragePool<8,32,32>= {}",
        size_of::<NativeStoragePool<8, 32, 32>>()
    );

    eprintln!("\n=== HOT-PATH BENCHMARKS (--release) ===");
    let buf64 = [0xA5u8; 64];
    let buf512 = [0x5Au8; 512];
    let buf4k = [0x3Cu8; 4096];
    bench_median_ns("crc32c_abi (64B)", 200_000, || {
        let _ = black_box(crc32c_abi(black_box(&buf64)));
    });
    bench_median_ns("crc32c_abi (512B)", 100_000, || {
        let _ = black_box(crc32c_abi(black_box(&buf512)));
    });
    bench_median_ns("crc32c_abi (4096B)", 25_000, || {
        let _ = black_box(crc32c_abi(black_box(&buf4k)));
    });
    bench_median_ns("sha256 (64B)", 50_000, || {
        let _ = black_box(sha256(black_box(&buf64)));
    });
    bench_median_ns("sha256 (512B)", 20_000, || {
        let _ = black_box(sha256(black_box(&buf512)));
    });
    let uri_raw = "kern.storage://pool/alpha/beta/gamma/doc42";
    bench_median_ns("domain_hash(RING0_URI_V2, 42B)", 50_000, || {
        let _ = black_box(domain_hash(b"RING0_URI_V2", black_box(uri_raw.as_bytes())));
    });
    bench_median_ns("CanonicalUriV2::from_raw", 100_000, || {
        let _ = black_box(CanonicalUriV2::from_raw(black_box(uri_raw)));
    });
    bench_median_ns("CanonicalUriV2::from_canonical_bytes", 100_000, || {
        let _ = black_box(CanonicalUriV2::from_canonical_bytes(black_box(
            uri_raw.as_bytes(),
        )));
    });

    // Build realistic T0 bus request frame (64B hdr + action payload + 1 cap desc)
    let mut kernel = build_bench_kernel();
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
    let Ok(cap) = kernel.install_root_cap(CapEntry {
        cap_id: NO_CAP,
        generation: 0,
        kind: RING0_OBJ_DEVICE,
        owner_domain_id: 1,
        rights: RING0_CAP_RIGHT_READ | RING0_CAP_RIGHT_WRITE,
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
    let Ok(uri) = CanonicalUriV2::from_raw(uri_raw) else {
        std::process::exit(101);
    };
    let mut tlv = [0u8; 64];
    let tool_bytes = (RING0_OP_STORAGE_LIST + 7).to_le_bytes();
    let mode_bytes = [RING0_OP_MODE_EXECUTE];
    let Ok(tlv_len) = encode_args_tlv_v2(
        &[
            (1, b"arg-val-12345"),
            (RING0_TLV_TAG_TOOL_ID, &tool_bytes),
            (RING0_TLV_TAG_OP_MODE, &mode_bytes),
        ],
        &mut tlv,
    ) else {
        std::process::exit(101);
    };
    let view = ActionPayloadViewV2 {
        uri,
        pre_etag_hash: 17,
        idempotency_key: 0,
        args_tlv: &tlv[..tlv_len],
    };
    let mut payload_buf = [0u8; 160];
    let Ok(payload_len) = view.encode_into(&mut payload_buf) else {
        std::process::exit(101);
    };
    let cap_desc = CapTransferDescV2 {
        src_cspace_slot: cap.cap_id,
        src_generation: cap.generation,
        dst_cspace_slot: 1,
        rights_mask: RING0_CAP_RIGHT_READ,
        badge: 101,
        object_kind: RING0_OBJ_DEVICE,
        flags: RING0_CAP_FLAG_LIVE,
        transfer_crc32c: 0,
    };
    let cap_bytes = cap_desc.to_le_bytes();
    let mut frame = Vec::with_capacity(64 + payload_len + 32);
    let hdr = McpBusHeaderV2 {
        magic: RING0_MCP_BUS_MAGIC,
        abi_version: RING0_ABI_VERSION,
        opcode: RING0_MCP_OP_TOOLS_CALL,
        flags: 0,
        schema_id: 0,
        domain_id: RING0_DOMAIN_STORAGE,
        reserved0: 0,
        session_badge: 101,
        request_id: 1,
        policy_epoch: 1,
        budget_epoch: 0,
        payload_len: payload_len as u32,
        cap_slots_count: 1,
        reserved1: 0,
        payload_crc32c: crc32c_update(crc32c_abi(&payload_buf[..payload_len]), &cap_bytes),
        header_crc32c: 0,
    };
    frame.extend_from_slice(&hdr.to_le_bytes());
    frame.extend_from_slice(&payload_buf[..payload_len]);
    frame.extend_from_slice(&cap_bytes);

    bench_median_ns("tcb::parse_frame (192B + 1 cap)", 100_000, || {
        let _ = black_box(parse_frame(black_box(&frame)));
    });
    let mut reply_buf = [0u8; 128];
    let body16 = [0x11u8; 16];
    let empty_caps: [CapTransferDescV2; 0] = [];
    let reply_meta = ReplyFrameMeta {
        status_code: 0,
        flags: 0,
        domain_id: RING0_DOMAIN_STORAGE,
        schema_id: 0,
        request_id: 1,
        policy_epoch: 1,
        receipt_seq: 1,
        audit_chain_prefix: 0xAABBCCDD,
    };
    bench_median_ns("tcb::encode_reply (64B + 16B)", 100_000, || {
        let _ = black_box(encode_reply(
            &reply_meta,
            black_box(&body16),
            &empty_caps,
            &mut reply_buf,
        ));
    });
    let mut drain_buf = [AuditEntry::default(); 32];
    kernel.budget_mut().max_targets = u64::MAX / 2;
    kernel.budget_mut().max_bytes = u64::MAX / 2;
    let mut invoke_ok = 0u64;
    let mut invoke_err = 0u64;
    bench_median_ns("KernelState::invoke (T0 bus syscall)", 20_000, || {
        if !kernel.audit().can_append()
            && let Some(lease) = kernel.borrow_audit_batch(&mut drain_buf)
        {
            let _ = kernel.ack_audit_batch(lease.first_seq, lease.last_seq);
        }
        if kernel.invoke(black_box(&frame), &mut reply_buf).is_ok() {
            invoke_ok += 1;
        } else {
            invoke_err += 1;
        }
    });
    eprintln!("  -> invoke counts: ok={invoke_ok}, err={invoke_err}");

    let fast_read_call = os_abi::FastIpcCapCallV2 {
        magic: RING0_FAST_IPC_MAGIC,
        abi_version: RING0_ABI_VERSION,
        flags: 0,
        cap_slot: cap.cap_id,
        cap_generation: cap.generation,
        required_rights: RING0_CAP_RIGHT_READ,
        domain_id: RING0_DOMAIN_STORAGE,
        object_kind: RING0_OBJ_DEVICE,
        operation_id: RING0_OP_STORAGE_LIST,
        budget_charge_bytes: 0,
        request_id: 1,
        words: [1, 2, 3],
    };
    let mut path0_ok = 0u64;
    let mut path0_err = 0u64;
    bench_median_ns("Path0::invoke_fast_cap_call (0-hash read)", 100_000, || {
        if kernel
            .invoke_fast_cap_call(human_ep, black_box(&fast_read_call), |e| {
                Ok([e.object_ref, 1])
            })
            .is_ok()
        {
            path0_ok += 1;
        } else {
            path0_err += 1;
        }
    });
    eprintln!("  -> path0 counts: ok={path0_ok}, err={path0_err}");

    let fast_write_call = os_abi::FastIpcCapCallV2 {
        flags: RING0_FAST_IPC_FLAG_MUTATING,
        required_rights: RING0_CAP_RIGHT_WRITE,
        budget_charge_bytes: 0,
        ..fast_read_call
    };
    let mut path1_ok = 0u64;
    let mut path1_err = 0u64;
    kernel.budget_mut().max_targets = u64::MAX / 2;
    bench_median_ns("Path1::invoke_fast_cap_call (1x SipHash)", 50_000, || {
        if !kernel.audit().can_append()
            && let Some(lease) = kernel.borrow_audit_batch(&mut drain_buf)
        {
            let _ = kernel.ack_audit_batch(lease.first_seq, lease.last_seq);
        }
        if kernel
            .invoke_fast_cap_call(human_ep, black_box(&fast_write_call), |e| {
                Ok([e.object_ref, 2])
            })
            .is_ok()
        {
            path1_ok += 1;
        } else {
            path1_err += 1;
        }
    });
    eprintln!("  -> path1 counts: ok={path1_ok}, err={path1_err}");

    let mut native_args = [0u8; RING0_NATIVE_INLINE_PAYLOAD_MAX];
    let Ok(n_len) = encode_args_tlv_v2(&[(1, b"arg-val-12345")], &mut native_args) else {
        std::process::exit(101);
    };
    let mut caps = [NativeCapRef::default(); 4];
    caps[0] = NativeCapRef {
        slot: cap.cap_id,
        generation: cap.generation,
        rights_mask: RING0_CAP_RIGHT_READ,
        object_kind: RING0_OBJ_DEVICE,
    };
    let native_req = NativeRequestV2 {
        domain_id: RING0_DOMAIN_STORAGE,
        operation_id: RING0_OP_STORAGE_LIST + 7,
        op_kind: NativeOpKind::Read,
        request_id: 1,
        policy_epoch: 1,
        budget_epoch: 0,
        idempotency_key: 0,
        expected_version: 17,
        approval_id: 0,
        target_uri: uri,
        cap_count: 1,
        caps,
        args_len: n_len as u16,
        args_tlv: native_args,
    };
    let mut native_ok = 0u64;
    let mut native_err = 0u64;
    bench_median_ns("KernelState::invoke_native (T0 read)", 20_000, || {
        if !kernel.audit().can_append()
            && let Some(lease) = kernel.borrow_audit_batch(&mut drain_buf)
        {
            let _ = kernel.ack_audit_batch(lease.first_seq, lease.last_seq);
        }
        if kernel
            .invoke_native_with_commit(human_ep, black_box(&native_req), |_| {
                Ok((17, 17, [0; 16], 0))
            })
            .is_ok()
        {
            native_ok += 1;
        } else {
            native_err += 1;
        }
    });
    eprintln!("  -> invoke_native counts: ok={native_ok}, err={native_err}");

    let mut ring: AuditRing<32> = AuditRing::new([0x55; 32]);
    let mut batch = [AuditEntry::default(); 32];
    bench_median_ns("AuditRing::append (Option-B keyed MAC)", 20_000, || {
        if !ring.can_append()
            && let Some(lease) = ring.borrow_batch(&mut batch)
        {
            let _ = black_box(ring.ack_batch(lease.first_seq, lease.last_seq));
        }
        let _ = black_box(ring.append(1, 0x0501, 1, 0, 1, [1; 16], [2; 16]));
    });
    bench_median_ns("AuditRing::verify_chain (32 entries)", 5_000, || {
        let _ = black_box(ring.verify_chain());
    });

    let cmd = "storage.cache.plan --older-than 30d --limit 10GiB";
    bench_median_ns("console::parse_typed_command", 100_000, || {
        let _ = black_box(parse_typed_command(black_box(cmd)));
    });
    let mut cat: ServiceCatalog<4> = ServiceCatalog::new();
    let mut name_buf = [0u8; 48];
    name_buf[..18].copy_from_slice(b"storage.cache.plan");
    let spec = NativeOperationSpec {
        domain_id: RING0_DOMAIN_STORAGE,
        operation_id: RING0_OP_STORAGE_LIST,
        required_tier: RING0_TIER_T0_READ_ONLY,
        manifest_flags: RING0_MANIFEST_READ_ONLY,
        required_cap_rights: RING0_CAP_RIGHT_READ,
        required_cap_kind: RING0_OBJ_DEVICE,
        supports_preview: true,
        idempotent: true,
        max_args_bytes: 512,
        schema_sha256: [0x22; 32],
        name: name_buf,
        name_len: 18,
    };
    let _ = cat.register_service(RING0_DOMAIN_STORAGE, 1, &[spec]);
    let _ = cat.set_state(RING0_DOMAIN_STORAGE, 1, ServiceState::Ready);
    let mut comp_out = [spec; 4];
    bench_median_ns("console::complete_command_prefix", 100_000, || {
        let _ = black_box(complete_command_prefix(
            "storage.",
            &cat,
            101,
            RING0_TIER_MAX,
            RING0_CAP_RIGHT_READ,
            &mut comp_out,
        ));
    });

    let mut pool: NativeStoragePool<8, 32, 32> = NativeStoragePool::new();
    let _ = pool.attach_device(1, 1, DeviceKind::ConventionalNvme, 1000);
    let _ = pool.attach_device(2, 2, DeviceKind::ConventionalNvme, 512);
    let _ = pool.attach_device(3, 3, DeviceKind::ZnsZone, 2000);
    bench_median_ns("NativeStoragePool::capacity_summary", 100_000, || {
        let _ = black_box(pool.capacity_summary());
    });

    // W1/W2 BEFORE baselines: CapSpace::revoke (32 descendants), NamespaceTable::lookup (32 mounts),
    // PolicyState::ceiling_for, and ShmRingHeaderV2 64-slot acquire+publish cycle.
    bench_median_ns("CapSpace::revoke (32 descendants)", 10_000, || {
        let mut cs: os_tcb::cspace::CapSpace<64, 64> = os_tcb::cspace::CapSpace::new();
        let Ok(root) = cs.install_root(CapEntry {
            cap_id: NO_CAP,
            generation: 0,
            kind: RING0_OBJ_DEVICE,
            owner_domain_id: 1,
            rights: RING0_CAP_RIGHT_READ,
            flags: RING0_CAP_FLAG_LIVE,
            badge: 1,
            object_ref: 1,
            parent_cap_id: NO_CAP,
            parent_generation: 0,
            revocation_epoch: 1,
            uri_sha256_prefix: 0,
        }) else {
            return;
        };
        let mut parent = root;
        for i in 0..32u64 {
            if let Ok(child) = cs.mint(parent.cap_id, parent.generation, RING0_CAP_RIGHT_READ, i)
                && i % 4 == 0
            {
                parent = child;
            }
        }
        let _ = black_box(cs.revoke(root.cap_id, root.generation, 2));
    });

    let mut ns: os_tcb::namespace::NamespaceTable<32> =
        os_tcb::namespace::NamespaceTable::new(1, 1);
    for i in 0..24u32 {
        let raw = format!("kern.storage://pool/dir{i:02}");
        let p = prefix(&raw);
        let _ = ns.bind(
            &p,
            1,
            i + 1,
            1,
            1,
            os_tcb::namespace::NS_PERM_READ | os_tcb::namespace::NS_PERM_CONFIGURE,
        );
    }
    let deep_p = prefix("kern.storage://pool/dir23/sub/leaf");
    let _ = ns.bind(
        &deep_p,
        1,
        30,
        1,
        1,
        os_tcb::namespace::NS_PERM_READ | os_tcb::namespace::NS_PERM_CONFIGURE,
    );
    let Ok(ns_probe) = CanonicalUriV2::from_raw("kern.storage://pool/dir23/sub/leaf/item") else {
        std::process::exit(101);
    };
    bench_median_ns("NamespaceTable::lookup (25 mounts)", 100_000, || {
        let _ = black_box(ns.lookup(black_box(&ns_probe)));
    });
    bench_median_ns("PolicyState::ceiling_for", 500_000, || {
        let _ = black_box(
            kernel
                .policy()
                .ceiling_for(black_box(RING0_PRINCIPAL_HUMAN_CLI)),
        );
    });
    let shm = os_abi::shm_ring::ShmRingHeaderV2::new(64, 128, 4096);
    let mut seq = 0u64;
    bench_median_ns("ShmRingHeaderV2 64-msg cycle (1T uncached)", 20_000, || {
        for _ in 0..64 {
            let _ = black_box(shm.observe_consumer_tail());
            seq = seq.wrapping_add(1);
            shm.publish_head(seq);
        }
        for _ in 0..64 {
            let _ = black_box(shm.observe_head());
            shm.publish_tail(seq);
        }
    });
    let shm_cached = os_abi::shm_ring::ShmRingHeaderV2::new(64, 128, 4096);
    bench_median_ns(
        "ShmRingHeaderV2 64-msg cycle (1T shadow-cached)",
        20_000,
        || {
            for _ in 0..64 {
                if let Some((s, slot)) = black_box(shm_cached.try_acquire_produce_slot()) {
                    let _ = black_box(slot);
                    shm_cached.publish_head(s.wrapping_add(1));
                }
            }
            for _ in 0..64 {
                if let Some((s, slot)) = black_box(shm_cached.try_acquire_consume_slot()) {
                    let _ = black_box(slot);
                    shm_cached.publish_tail(s.wrapping_add(1));
                }
            }
        },
    );
    // Cross-core 2-thread SPSC contention benchmark comparing uncached Acquire vs Rigtorp
    // shadow-cached cursors on `SpscRingCursor<64>` and `ShmRingHeaderV2`.
    let bench_2t = |use_cached: bool| -> f64 {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicU64, Ordering};
        let ring = Arc::new(os_abi::shm_ring::ShmRingHeaderV2::new(64, 128, 4096));
        let slots: Arc<[AtomicU64; 64]> = Arc::new(std::array::from_fn(|_| AtomicU64::new(0)));
        const TOTAL_MSGS: u64 = 500_000;
        let r_cons = Arc::clone(&ring);
        let s_cons = Arc::clone(&slots);
        let t0 = Instant::now();
        let cons = std::thread::spawn(move || {
            let mut got = 0u64;
            let mut acc = 0u64;
            if use_cached {
                while got < TOTAL_MSGS {
                    if let Some((s, slot)) = r_cons.try_acquire_consume_slot() {
                        acc = acc.wrapping_add(s_cons[slot].load(Ordering::Relaxed));
                        r_cons.publish_tail(s.wrapping_add(1));
                        got += 1;
                    } else {
                        std::hint::spin_loop();
                    }
                }
            } else {
                while got < TOTAL_MSGS {
                    if r_cons.observe_head() > got {
                        let slot = (got as usize) & 63;
                        acc = acc.wrapping_add(s_cons[slot].load(Ordering::Relaxed));
                        got += 1;
                        r_cons.publish_tail(got);
                    } else {
                        std::hint::spin_loop();
                    }
                }
            }
            black_box(acc);
        });
        let mut sent = 0u64;
        if use_cached {
            while sent < TOTAL_MSGS {
                if let Some((s, slot)) = ring.try_acquire_produce_slot() {
                    slots[slot].store(s, Ordering::Relaxed);
                    ring.publish_head(s.wrapping_add(1));
                    sent += 1;
                } else {
                    std::hint::spin_loop();
                }
            }
        } else {
            while sent < TOTAL_MSGS {
                let tail = ring.observe_consumer_tail();
                if sent.wrapping_sub(tail) < 64 {
                    let slot = (sent as usize) & 63;
                    slots[slot].store(sent, Ordering::Relaxed);
                    sent += 1;
                    ring.publish_head(sent);
                } else {
                    std::hint::spin_loop();
                }
            }
        }
        let _ = cons.join();
        t0.elapsed().as_nanos() as f64 / TOTAL_MSGS as f64
    };
    let mut u_samples = [0.0f64; 5];
    let mut c_samples = [0.0f64; 5];
    for i in 0..5 {
        u_samples[i] = bench_2t(false);
        c_samples[i] = bench_2t(true);
    }
    u_samples.sort_by(|a, b| a.total_cmp(b));
    c_samples.sort_by(|a, b| a.total_cmp(b));
    eprintln!(
        "BENCH {:48} median={:8.2} ns/msg",
        "ShmRingHeaderV2 2-thread SPSC (uncached)", u_samples[2]
    );
    eprintln!(
        "BENCH {:48} median={:8.2} ns/msg",
        "ShmRingHeaderV2 2-thread SPSC (Rigtorp cached)", c_samples[2]
    );

    // Direct ShmRingHeaderV2 shadow-cached batch cycle (64 msgs/op, 1 Release per batch).
    let spsc = os_abi::shm_ring::ShmRingHeaderV2::new(64, 128, 4096);
    bench_median_ns("ShmRingHeaderV2 shadow-batch 64-msg cycle", 50_000, || {
        if let Some((start, n)) = spsc.try_acquire_produce_batch(64) {
            black_box(n);
            spsc.publish_head(start.wrapping_add(n));
        }
        if let Some((start, n)) = spsc.try_acquire_consume_batch(64) {
            black_box(n);
            spsc.publish_tail(start.wrapping_add(n));
        }
    });
    bench_median_ns("NativeStoragePool::commit_object_version", 50_000, || {
        let mut p: NativeStoragePool<4, 8, 8> = NativeStoragePool::new();
        let _ = p.attach_device(1, 1, DeviceKind::ConventionalNvme, 1000);
        let _ = p.attach_device(2, 2, DeviceKind::ConventionalNvme, 1000);
        let _ = black_box(p.commit_object_version(
            1,
            os_abi::native_bus::ObjectId(1),
            os_abi::native_bus::ObjectVersion(0),
            os_ring1_services::storage_pool::StorageClass::R2Dual,
            [0x42; 32],
            4,
        ));
    });
}
