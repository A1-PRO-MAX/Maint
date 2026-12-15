//! Zero-JSON Ring 0 <-> Ring 1 binary governance gate, ByteSliceShmRing, seL4 CDT revocation,
//! and namespace escalation regression E2E tests.

use maint_governance_core::{
    ExposureTier, GovernanceErrorCode, GovernanceKernelProfileV1, GovernancePresetId,
    MemoryGovernanceLedger, StaticClock,
};
use maint_ring0_abi::{
    BlastRadiusBudgetV1, CAP_KIND_FID_9P, FRAME_KIND_GOV_REQ_V1, FRAME_KIND_GOV_VERDICT_V1,
    GOV_FLAG_APPROVE, GOV_FLAG_DESTRUCTIVE, GOV_FLAG_ENFORCE_ZERO_PTY, GOV_FLAG_SESSION_APPROVED,
    GOV_REQ_MAGIC, GovRequestDescV1, GovVerdictDescV1, POLICY_COMMIT_ROLLBACK,
    RUSTOS_ABI_VERSION_V1,
};
use maint_ring0_wire::{
    ByteSliceShmRing, CAP_RIGHT_ALL, GovernanceControlDomainProvider, KernelMcpRouter,
    KernelWireFrame, MountBinding, MountFlags, MountOrder, NamespaceMountTable,
    Ring0GovernanceGate, SessionCapabilities, ShmRingError,
};
use serde_json::json;

#[test]
fn shm_ring_and_ring0_binary_governance_gate_full_cycle() {
    let mut ring_mem = vec![0u8; 4 * 256];
    let ring = ByteSliceShmRing::init(&mut ring_mem, 4, 256);
    assert!(ring.is_ok());
    let Ok(mut shm) = ring else {
        return;
    };

    let mut gate = Ring0GovernanceGate::from_preset(GovernancePresetId::Ring0Microkernel, 32);
    let ledger = MemoryGovernanceLedger::with_capacity(64);
    let clock = StaticClock(2_000);

    // Mint a Ring 0 capability handle for workspace writes.
    let cap = gate
        .cap_table_mut()
        .mint_root(
            0xABCD,
            4096,
            CAP_RIGHT_ALL,
            1,
            1,
            CAP_KIND_FID_9P,
            "application/octet-stream",
        )
        .ok();
    let Some(cap) = cap else {
        assert!(cap.is_some());
        return;
    };

    let mut req = GovRequestDescV1 {
        magic: GOV_REQ_MAGIC,
        abi_version: RUSTOS_ABI_VERSION_V1,
        op_code: 1,
        domain_id: 1,
        required_tier: 1,
        session_max_tier: 1,
        principal_kind: 1, // AiAgentMcp
        req_flags: GOV_FLAG_APPROVE | GOV_FLAG_SESSION_APPROVED | GOV_FLAG_ENFORCE_ZERO_PTY,
        req_seq: 1,
        session_id_hash: 0x1010,
        principal_id_hash: 0x2020,
        target_cap_id: cap.id,
        target_cap_gen: cap.generation,
        estimated_targets: 1,
        estimated_bytes: 1024,
        estimated_deletes: 0,
        requested_subprocesses: 0,
        precondition_etag_hash: 0x9999,
        actual_etag_hash: 0x9999,
        args_sha256: [0x44; 32],
        idempotency_key: [0x22; 16],
        budget: BlastRadiusBudgetV1 {
            max_targets: 8,
            max_bytes: 65_536,
            max_deletes: 4,
            max_subprocesses: 0,
            flags: 0,
        },
        target_uri_hash: 0x7777,
        header_crc32c: 0,
        reserved: 0,
        pad_tail: 0,
    };
    req.seal();

    // Push binary request into zero-copy SHM ring -> pop -> evaluate -> push verdict.
    assert!(
        shm.try_push_frame(FRAME_KIND_GOV_REQ_V1, 0, &req.to_le_bytes())
            .is_ok()
    );
    let mut rx_buf = [0u8; 240];
    let popped = shm.try_pop_frame_into(&mut rx_buf);
    assert!(matches!(popped, Ok(Some((hdr, 192))) if hdr.frame_kind == FRAME_KIND_GOV_REQ_V1));
    let mut req_arr = [0u8; 192];
    req_arr.copy_from_slice(&rx_buf[..192]);
    let decoded_req = GovRequestDescV1::from_le_bytes(&req_arr);
    let verdict = gate.evaluate_binary_request(
        &decoded_req,
        Some("kern.vfs://workspace/a.txt"),
        &ledger,
        &clock,
    );
    assert!(verdict.validate());
    assert_eq!(verdict.error_code, GovernanceErrorCode::Ok.as_u16());
    assert_ne!(verdict.permit_cap_id, 0);

    assert!(
        shm.try_push_frame(FRAME_KIND_GOV_VERDICT_V1, 0, &verdict.to_le_bytes())
            .is_ok()
    );
    let popped_v = shm.try_pop_frame_into(&mut rx_buf);
    assert!(matches!(popped_v, Ok(Some((hdr, 64))) if hdr.frame_kind == FRAME_KIND_GOV_VERDICT_V1));
    let mut v_arr = [0u8; 64];
    v_arr.copy_from_slice(&rx_buf[..64]);
    assert_eq!(GovVerdictDescV1::from_le_bytes(&v_arr), verdict);

    // Protected target fails deterministically with ProtectedTarget code.
    let protected_v = gate.evaluate_binary_request(
        &decoded_req,
        Some("kern://boot/kernel.elf"),
        &ledger,
        &clock,
    );
    assert_eq!(
        protected_v.error_code,
        GovernanceErrorCode::ProtectedTarget.as_u16()
    );

    // Zero-PTY subprocess request fails deterministically with ZeroPtySubprocessDenied.
    let mut sub_req = req;
    sub_req.requested_subprocesses = 1;
    sub_req.seal();
    let sub_v = gate.evaluate_binary_request(
        &sub_req,
        Some("kern.vfs://workspace/a.txt"),
        &ledger,
        &clock,
    );
    assert_eq!(
        sub_v.error_code,
        GovernanceErrorCode::ZeroPtySubprocessDenied.as_u16()
    );

    // Clunking bound Ring 0 CapHandle immediately causes PermitCapRevoked!
    assert_eq!(gate.cap_table_mut().clunk(cap.id), Ok(1));
    let revoked_v = gate.evaluate_binary_request(
        &decoded_req,
        Some("kern.vfs://workspace/a.txt"),
        &ledger,
        &clock,
    );
    assert_eq!(
        revoked_v.error_code,
        GovernanceErrorCode::PermitCapRevoked.as_u16()
    );

    // Destructive op with empty target URI fails closed with EmptyTargetScope.
    let mut empty_destr = req;
    empty_destr.target_cap_id = 0;
    empty_destr.req_flags |= GOV_FLAG_DESTRUCTIVE;
    empty_destr.seal();
    let empty_v = gate.evaluate_binary_request(&empty_destr, None, &ledger, &clock);
    assert_eq!(
        empty_v.error_code,
        GovernanceErrorCode::EmptyTargetScope.as_u16()
    );

    // Atomic policy profile upgrade + LKG rollback emits sealed GovPolicyCommitDescV1.
    let sandbox = GovernanceKernelProfileV1::from_preset(GovernancePresetId::AgentSandbox);
    let commit = gate.apply_profile(&sandbox, 2_010);
    assert!(commit.is_ok());
    if let Ok(c) = commit {
        assert!(c.validate());
        assert_eq!(c.policy_epoch, 2);
        assert_eq!(c.flags & POLICY_COMMIT_ROLLBACK, 0);
    }
    let rb = gate.rollback_lkg(2_020);
    assert!(rb.is_some_and(|c| c.validate()
        && c.policy_epoch == 3
        && (c.flags & POLICY_COMMIT_ROLLBACK) != 0));

    // SHM ring backpressure enforces RingFull at capacity 4.
    for _ in 0..4 {
        assert!(
            shm.try_push_frame(FRAME_KIND_GOV_VERDICT_V1, 0, &verdict.to_le_bytes())
                .is_ok()
        );
    }
    assert_eq!(
        shm.try_push_frame(FRAME_KIND_GOV_VERDICT_V1, 0, &verdict.to_le_bytes()),
        Err(ShmRingError::RingFull)
    );
}

#[test]
fn namespace_bind_escalation_is_blocked_for_restricted_sessions() {
    let clock = StaticClock(2_000);
    let ledger = MemoryGovernanceLedger::new();
    let profile = GovernanceKernelProfileV1::from_preset(GovernancePresetId::Ring0Microkernel);
    let compiled = maint_governance_core::GovernancePolicyCompiler::compile(&profile, 1).ok();
    let Some(policy) = compiled else {
        return;
    };
    let mut router = KernelMcpRouter::new("RustOS-Guard", "0.1.0");
    let mut ns = NamespaceMountTable::new_restricted();
    assert!(
        ns.bind(MountBinding {
            mount_prefix: "kern.ns://".to_owned(),
            provider_domain: "kern.ns".to_owned(),
            target_root: "/".to_owned(),
            order: MountOrder::Replace,
            flags: MountFlags::READ.union(MountFlags::EXEC_TOOL),
            cap_id: None,
        })
        .is_ok()
    );
    let mut session = SessionCapabilities {
        session_id: "sandbox-1".to_owned(),
        max_tier: ExposureTier::T1Reversible,
        session_approved: true,
        namespace: ns,
        ..Default::default()
    };
    // BUG-3b regression: attempting to bind unmounted `kern.proc://` without CAP_RIGHT_MAP MUST fail!
    let resp = router.handle_frame(
        KernelWireFrame::Request {
            id: "esc-1".to_owned(),
            method: "tools/call".to_owned(),
            params: json!({
                "name": "ns.bind",
                "arguments": {
                    "mountPrefix": "kern.proc://",
                    "providerDomain": "kern.proc",
                    "flags": MountFlags::ALL.bits(),
                    "dryRun": false,
                    "approve": true
                }
            }),
        },
        &mut session,
        &policy,
        &ledger,
        &clock,
    );
    assert!(matches!(
        &resp[0],
        KernelWireFrame::Response { error: Some(e), .. } if e.code == -32001
    ));
}

#[test]
fn kern_gov_control_file_and_tools_reconfigure_ring1_policy_atomically() {
    let clock = StaticClock(3_000);
    let ledger = MemoryGovernanceLedger::new();
    let profile = GovernanceKernelProfileV1::from_preset(GovernancePresetId::Ring0Microkernel);
    let Some(policy) = maint_governance_core::GovernancePolicyCompiler::compile(&profile, 1).ok()
    else {
        return;
    };
    let mut router = KernelMcpRouter::new("RustOS-GovCtl", "0.1.0");
    router.register_provider(Box::new(GovernanceControlDomainProvider::from_preset(
        GovernancePresetId::Ring0Microkernel,
        16,
    )));
    let mut session = SessionCapabilities::privileged_bootstrap("gov-ctl-sess");
    session.max_tier = ExposureTier::T1Reversible;

    // 1. Read `kern.gov://policy/status`
    let status_resp = router.handle_frame(
        KernelWireFrame::Request {
            id: "g-1".to_owned(),
            method: "resources/read".to_owned(),
            params: json!({ "uri": "kern.gov://policy/status" }),
        },
        &mut session,
        &policy,
        &ledger,
        &clock,
    );
    assert!(matches!(
        &status_resp[0],
        KernelWireFrame::Response {
            result: Some(_),
            error: None,
            ..
        }
    ));

    // 2. Write `preset=agent_sandbox` to `kern.gov://policy/ctl`
    let ctl_resp = router.handle_frame(
        KernelWireFrame::Request {
            id: "g-2".to_owned(),
            method: "resources/write_ctl".to_owned(),
            params: json!({
                "uri": "kern.gov://policy/ctl",
                "payload": "preset=agent_sandbox",
                "dryRun": false,
                "approve": true
            }),
        },
        &mut session,
        &policy,
        &ledger,
        &clock,
    );
    assert!(matches!(
        &ctl_resp[0],
        KernelWireFrame::Response { result: Some(r), error: None, .. }
            if r.pointer("/structuredContent/policyEpoch").and_then(serde_json::Value::as_u64) == Some(2)
    ));

    // 3. Rollback via `kern.gov://policy/ctl`
    let rb_resp = router.handle_frame(
        KernelWireFrame::Request {
            id: "g-3".to_owned(),
            method: "resources/write_ctl".to_owned(),
            params: json!({
                "uri": "kern.gov://policy/ctl",
                "payload": "rollback",
                "dryRun": false,
                "approve": true
            }),
        },
        &mut session,
        &policy,
        &ledger,
        &clock,
    );
    assert!(matches!(
        &rb_resp[0],
        KernelWireFrame::Response { result: Some(r), error: None, .. }
            if r.pointer("/structuredContent/policyEpoch").and_then(serde_json::Value::as_u64) == Some(3)
    ));
}
