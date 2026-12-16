//! Shard 2 Kani symbolic proofs (v4.0): `maint-governance-core` gates + `maint-ring0-wire-proto`
//! strict JSON/JSON-RPC/MCP/approval/CRC contracts.

use maint_governance_core::{
    ApprovalFlags, ExposureTier, check_dry_run_plan_gate, check_mutation_approval_gate,
    uri_within_prefix,
};
use maint_ring0_abi::codec::crc32c_abi;
use maint_ring0_abi::constants::{RING0_ABI_VERSION, RING0_MCP_REPLY_MAGIC};
use maint_ring0_abi::mcp_reply::McpReplyHeaderV2;
use maint_ring0_mcp_bridge::{RESERVED_DOMAINS, split_tool_name};
use maint_ring0_wire_proto::{
    ApprovalDecisionKind, ApprovalDecisionV2, ApprovalRequestV2, CancelId, JsonRpcId, ProtoError,
    decode_mcp_bus_reply,
};

#[kani::proof]
#[kani::unwind(16)]
fn kani_kernel_approval_and_dry_run_gate_partition() {
    let tier_bits: u8 = kani::any();
    kani::assume(tier_bits <= 2);
    let tier = match tier_bits {
        0 => ExposureTier::T0ReadOnly,
        1 => ExposureTier::T1Reversible,
        _ => ExposureTier::T2Elevated,
    };
    let req = ApprovalFlags {
        dry_run: kani::any(),
        approve: kani::any(),
    };
    let session = ApprovalFlags {
        dry_run: kani::any(),
        approve: kani::any(),
    };
    let execute = check_mutation_approval_gate(tier, req, session);
    let plan_only = check_dry_run_plan_gate(tier, req, session);
    if matches!(tier, ExposureTier::T0ReadOnly) {
        assert!(execute);
        assert!(!plan_only);
    } else {
        assert!(!(execute && plan_only));
        assert!(plan_only == (req.dry_run || session.dry_run));
        assert!(execute == (!req.dry_run && req.approve && !session.dry_run && session.approve));
    }
}

#[kani::proof]
#[kani::unwind(64)]
fn kani_uri_prefix_containment_boundary() {
    assert!(uri_within_prefix(
        "kern.vfs://workspace",
        "kern.vfs://workspace"
    ));
    assert!(uri_within_prefix(
        "kern.vfs://workspace",
        "kern.vfs://workspace/sub/a.log"
    ));
    assert!(!uri_within_prefix(
        "kern.vfs://workspace",
        "kern.vfs://workspace-evil/x"
    ));
    assert!(!uri_within_prefix("", "kern.vfs://workspace"));
    assert!(!uri_within_prefix("kern.vfs://workspace", ""));
    assert!(uri_within_prefix("kern.vfs://", "kern.vfs://workspace/a"));
    assert!(!uri_within_prefix(
        "kern.vfs://workspace",
        "kern.vfs://system"
    ));
}

#[kani::proof]
#[kani::unwind(24)]
fn kani_approval_nonce_health_v2() {
    let mut request = ApprovalRequestV2 {
        approval_id: 1,
        session_badge: 42,
        domain_id: 1,
        manifest_id: 48,
        tool_name: "vfs.clean".to_owned(),
        target_uri: "kern.vfs://workspace/a.log".to_owned(),
        principal_id_hash: [1; 32],
        args_sha256: [2; 32],
        uri_sha256: [3; 32],
        policy_epoch: 1,
        budget_ctx_id: 1,
        budget_ctx_gen: 1,
        issued_tick: 1_000,
        expires_tick: 1_010,
        nonce: [0u8; 16],
    };
    assert!(request.validate().is_err());
    request.nonce = [0x5A; 16];
    assert!(request.validate().is_err());
    request.nonce = [0u8; 16];
    request.nonce[1] = 1;
    assert!(request.validate().is_ok());
}

#[kani::proof]
#[kani::unwind(72)]
fn kani_approval_request_codec_roundtrip_concrete_v2() {
    let request = ApprovalRequestV2 {
        approval_id: 1,
        session_badge: 42,
        domain_id: 1,
        manifest_id: 48,
        tool_name: "vfs.clean".to_owned(),
        target_uri: "kern.vfs://workspace/a.log".to_owned(),
        principal_id_hash: [1; 32],
        args_sha256: [2; 32],
        uri_sha256: [3; 32],
        policy_epoch: 1,
        budget_ctx_id: 1,
        budget_ctx_gen: 1,
        issued_tick: 1_000,
        expires_tick: 1_010,
        nonce: [0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    };
    assert!(request.validate().is_ok());
    let json = request.to_json();
    assert_eq!(ApprovalRequestV2::from_json(&json), Ok(request));
}

#[kani::proof]
#[kani::unwind(32)]
fn kani_approval_decision_codec_v2() {
    let kind_idx: u8 = kani::any();
    kani::assume(kind_idx < 3);
    let kind = match kind_idx {
        0 => ApprovalDecisionKind::Approve,
        1 => ApprovalDecisionKind::Deny,
        _ => ApprovalDecisionKind::Cancel,
    };
    assert_eq!(ApprovalDecisionKind::from_token(kind.as_token()), Ok(kind));
    let decision = ApprovalDecisionV2 {
        approval_id: 7,
        decision: kind,
        decision_tick: 1_005,
        approver_badge: 9,
    };
    assert!(decision.validate().is_ok());
    let json = decision.to_json();
    assert_eq!(ApprovalDecisionV2::from_json(&json), Ok(decision));

    let invalid_id = ApprovalDecisionV2 {
        approval_id: 0,
        decision: ApprovalDecisionKind::Approve,
        decision_tick: 1_005,
        approver_badge: 9,
    };
    assert!(invalid_id.validate().is_err());
    let invalid_badge = ApprovalDecisionV2 {
        approval_id: 7,
        decision: ApprovalDecisionKind::Approve,
        decision_tick: 1_005,
        approver_badge: 0,
    };
    assert!(invalid_badge.validate().is_err());
}

#[kani::proof]
#[kani::unwind(64)]
fn kani_jsonrpc_cancel_id_type_isolation() {
    let numeric: i64 = kani::any();
    let cancel = CancelId::Number(numeric);
    let rpc = JsonRpcId::Number(numeric);
    assert!(matches!(
        cancel,
        CancelId::Number(n) if n == numeric
    ));
    assert!(matches!(
        rpc,
        JsonRpcId::Number(n) if n == numeric
    ));
    // A numeric cancellation id never matches a string id.
    let is_string_cancel = matches!(cancel, CancelId::String(_));
    assert!(!is_string_cancel);
    let s = CancelId::String("req-1".to_owned());
    assert!(matches!(s, CancelId::String(ref v) if v == "req-1"));
}

#[kani::proof]
#[kani::unwind(12)]
fn kani_mcp_reply_crc_detects_single_bit_flip_v2() {
    let payload = [0xAAu8, 0xBB, 0xCC, 0xDD];
    let mut header = McpReplyHeaderV2 {
        magic: RING0_MCP_REPLY_MAGIC,
        abi_version: RING0_ABI_VERSION,
        status_code: 0,
        flags: 0,
        schema_id: 0,
        domain_id: 1,
        cap_slots_count: 0,
        request_id: 7,
        policy_epoch: 1,
        receipt_seq: 1,
        payload_len: payload.len() as u32,
        reserved0: 0,
        reserved1: 0,
        payload_crc32c: crc32c_abi(&payload),
        audit_chain_prefix: 0,
        header_crc32c: 0,
        reserved2: 0,
    };
    let base = header.to_le_bytes();
    header.header_crc32c = crc32c_abi(&base[..56]);
    let hdr_bytes = header.to_le_bytes();
    let mut frame = [0u8; 68];
    frame[..64].copy_from_slice(&hdr_bytes);
    frame[64..].copy_from_slice(&payload);
    assert!(decode_mcp_bus_reply(&frame).is_ok());

    // 1. Any single-bit flip (all 8 bit positions) across every header field class
    // (magic, abi_version, flags, request_id, policy_epoch, receipt_seq, payload_len,
    // payload_crc32c, header_crc32c, reserved2) fails strict header validation.
    let bit_in_byte: u8 = kani::any();
    kani::assume(bit_in_byte < 8);
    let mask = 1u8 << bit_in_byte;
    for byte_off in [0usize, 4, 8, 16, 24, 32, 40, 48, 56, 60] {
        let mut bad_hdr = hdr_bytes;
        bad_hdr[byte_off] ^= mask;
        assert!(McpReplyHeaderV2::parse_and_validate(&bad_hdr).is_err());
    }

    // 2. Any single-bit flip in the 4-byte payload (all 32 bits) fails decode_mcp_bus_reply via CRC.
    let pay_byte: usize = kani::any();
    kani::assume(pay_byte < payload.len());
    frame[64 + pay_byte] ^= mask;
    let result = decode_mcp_bus_reply(&frame);
    assert!(matches!(result, Err(ProtoError::Transport(_))));
}

#[kani::proof]
#[kani::unwind(12)]
fn kani_bridge_tool_name_and_reserved_domains() {
    assert_eq!(split_tool_name("kern.vfs.stat"), Some(("kern", "vfs.stat")));
    assert_eq!(split_tool_name("vfs.stat"), Some(("vfs", "stat")));
    assert_eq!(split_tool_name("vfs."), None);
    assert_eq!(split_tool_name(".stat"), None);
    assert_eq!(split_tool_name("nodot"), None);
    assert!(RESERVED_DOMAINS.contains(&"kern.vfs"));
    assert!(RESERVED_DOMAINS.contains(&"kern.gov"));
    assert!(RESERVED_DOMAINS.contains(&"kern.ns"));
    assert!(RESERVED_DOMAINS.contains(&"kern.plumber"));
    assert!(!RESERVED_DOMAINS.contains(&"demo"));
}
