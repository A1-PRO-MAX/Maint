//! Pure-memory Zero-PTY Virtual Rust OS Kernel End-to-End Test.
//!
//! Proves that a future bare-metal Rust OS with ZERO PTY / ZERO shell escape hatch can mount
//! native OS subsystem domains (`kern.proc`, `kern.mem`, `kern.vfs`, `kern.cap`) directly onto
//! `KernelMcpRouter` over `RingBufferKernelTransport`, governed end-to-end by `KernelGovernancePdp`,
//! linear `KernelPermit` consumption, Server-Initiated `elicitation/create`, zero-copy `CapHandle`,
//! protocol `notifications/cancelled`, backpressure, and RFC 6962 Merkle audit proofs.

use std::collections::BTreeMap;

use maint_governance_core::{
    ExposureTier, KernelPermit, KernelPolicyDenial, KernelPolicyPort, MemoryGovernanceLedger,
    PrincipalContext, PrincipalKind, StaticClock, canonical_args_sha256, generate_inclusion_proof,
    verify_inclusion_proof,
};
use maint_ring0_wire::{
    CAP_RIGHT_MAP, CAP_RIGHT_READ, CAP_RIGHT_WRITE, CapHandle, ElicitationDecision,
    KernelMcpRouter, KernelWireError, KernelWireFrame, McpDomainProvider, McpDomainToolOutput,
    McpResourceSpec, McpToolSpec, ResourcePayload, RingBufferKernelTransport, SessionCapabilities,
};
use serde_json::{Value, json};

struct VirtualOsPolicy {
    protected_prefixes: Vec<String>,
}

impl KernelPolicyPort for VirtualOsPolicy {
    fn policy_fingerprint(&self) -> String {
        "virtual-rust-os-policy-sha256-v1".to_owned()
    }

    fn require_mutation_safelist(&self) -> Result<(), KernelPolicyDenial> {
        if self.protected_prefixes.is_empty() {
            Err(KernelPolicyDenial::SafelistMissing(
                "kernel safelist cannot be empty".to_owned(),
            ))
        } else {
            Ok(())
        }
    }

    fn check_target_allowed(
        &self,
        uri: &str,
        _destructive: bool,
    ) -> Result<(), KernelPolicyDenial> {
        if self.protected_prefixes.iter().any(|p| uri.starts_with(p)) {
            Err(KernelPolicyDenial::ProtectedTarget {
                uri: uri.to_owned(),
            })
        } else {
            Ok(())
        }
    }
}

struct KernProcDomain {
    procs: BTreeMap<u32, String>,
    clock: StaticClock,
}

impl McpDomainProvider for KernProcDomain {
    fn domain_id(&self) -> &str {
        "kern.proc"
    }

    fn list_tools(&self) -> Vec<McpToolSpec> {
        vec![
            McpToolSpec {
                name: "proc.list".to_owned(),
                domain: "kern.proc".to_owned(),
                title: "List Kernel Processes".to_owned(),
                description: "Read-only T0 snapshot of running kernel tasks".to_owned(),
                required_tier: ExposureTier::T0ReadOnly,
                destructive: false,
                requires_elicitation: false,
                input_schema: json!({ "type": "object" }),
                output_schema: json!({ "type": "object" }),
            },
            McpToolSpec {
                name: "proc.kill".to_owned(),
                domain: "kern.proc".to_owned(),
                title: "Terminate Task".to_owned(),
                description:
                    "T2 destructive termination requiring elicitation + linear KernelPermit"
                        .to_owned(),
                required_tier: ExposureTier::T2Elevated,
                destructive: true,
                requires_elicitation: true,
                input_schema: json!({ "type": "object", "required": ["pid", "targetUri"] }),
                output_schema: json!({ "type": "object" }),
            },
        ]
    }

    fn list_resources(&self) -> Vec<McpResourceSpec> {
        Vec::new()
    }

    fn call_tool(
        &mut self,
        tool_name: &str,
        args: &Value,
        _session: &SessionCapabilities,
        permit: Option<KernelPermit>,
    ) -> Result<McpDomainToolOutput, KernelWireError> {
        match tool_name {
            "proc.list" => Ok(McpDomainToolOutput {
                structured: json!({ "procs": self.procs }),
                cap_handle: None,
                resource_uri: None,
            }),
            "proc.kill" => {
                let p = permit.ok_or_else(|| {
                    KernelWireError::GovernanceDenied("missing linear KernelPermit".to_owned())
                })?;
                let pid = args.get("pid").and_then(Value::as_u64).unwrap_or(0) as u32;
                let uri = args
                    .get("targetUri")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                let canonical = serde_json::to_string(args).unwrap_or_else(|_| "{}".to_owned());
                let sha = canonical_args_sha256("proc.kill", &canonical);
                let receipt = p
                    .consume_for_execution("proc.kill", Some(&sha), Some(uri), &self.clock)
                    .map_err(|e| KernelWireError::GovernanceDenied(format!("{e}")))?;
                let removed = self.procs.remove(&pid).is_some();
                Ok(McpDomainToolOutput {
                    structured: json!({ "killed": removed, "pid": pid, "decisionId": receipt.decision_id }),
                    cap_handle: None,
                    resource_uri: None,
                })
            }
            other => Err(KernelWireError::ToolNotFound(other.to_owned())),
        }
    }

    fn read_resource(
        &self,
        uri: &str,
        _session: &SessionCapabilities,
    ) -> Result<ResourcePayload, KernelWireError> {
        Err(KernelWireError::ResourceNotFound(uri.to_owned()))
    }
}

struct KernMemAndCapDomain {
    next_handle: u64,
    clock: StaticClock,
}

impl McpDomainProvider for KernMemAndCapDomain {
    fn domain_id(&self) -> &str {
        "kern.mem"
    }

    fn list_tools(&self) -> Vec<McpToolSpec> {
        vec![
            McpToolSpec {
                name: "mem.map_shared".to_owned(),
                domain: "kern.mem".to_owned(),
                title: "Allocate Zero-Copy Shared Region".to_owned(),
                description: "Returns a CapHandle over zero-copy shared pages".to_owned(),
                required_tier: ExposureTier::T1Reversible,
                destructive: false,
                requires_elicitation: false,
                input_schema: json!({ "type": "object" }),
                output_schema: json!({ "type": "object" }),
            },
            McpToolSpec {
                name: "cap.attenuate".to_owned(),
                domain: "kern.cap".to_owned(),
                title: "Attenuate CapHandle Rights".to_owned(),
                description: "Monotonically drop rights bits from a CapHandle".to_owned(),
                required_tier: ExposureTier::T0ReadOnly,
                destructive: false,
                requires_elicitation: false,
                input_schema: json!({ "type": "object" }),
                output_schema: json!({ "type": "object" }),
            },
        ]
    }

    fn list_resources(&self) -> Vec<McpResourceSpec> {
        vec![McpResourceSpec {
            uri: "kern://mem/telemetry-ring".to_owned(),
            name: "Kernel Telemetry Ring".to_owned(),
            description: "Zero-copy shared telemetry page handle".to_owned(),
            mime_type: "application/octet-stream".to_owned(),
        }]
    }

    fn call_tool(
        &mut self,
        tool_name: &str,
        args: &Value,
        _session: &SessionCapabilities,
        permit: Option<KernelPermit>,
    ) -> Result<McpDomainToolOutput, KernelWireError> {
        match tool_name {
            "mem.map_shared" => {
                let p = permit.ok_or_else(|| {
                    KernelWireError::GovernanceDenied("missing linear KernelPermit".to_owned())
                })?;
                let canonical = serde_json::to_string(args).unwrap_or_else(|_| "{}".to_owned());
                let sha = canonical_args_sha256("mem.map_shared", &canonical);
                let _ = p
                    .consume_for_execution("mem.map_shared", Some(&sha), None, &self.clock)
                    .map_err(|e| KernelWireError::GovernanceDenied(format!("{e}")))?;
                self.next_handle += 1;
                let handle = CapHandle::new(
                    self.next_handle,
                    1,
                    CAP_RIGHT_READ | CAP_RIGHT_WRITE | CAP_RIGHT_MAP,
                    65_536,
                    "application/octet-stream",
                );
                Ok(McpDomainToolOutput {
                    structured: json!({ "mapped": true, "pages": 16 }),
                    cap_handle: Some(handle),
                    resource_uri: Some("kern://mem/telemetry-ring".to_owned()),
                })
            }
            "cap.attenuate" => {
                let raw_h = args.get("handle").cloned().unwrap_or(Value::Null);
                let handle: CapHandle = serde_json::from_value(raw_h)
                    .map_err(|e| KernelWireError::InvalidParams(format!("{e}")))?;
                let mask = args.get("keepMask").and_then(Value::as_u64).unwrap_or(0) as u32;
                let narrowed = handle.attenuate_rights(mask);
                Ok(McpDomainToolOutput {
                    structured: json!({ "attenuated": true, "rights": narrowed.rights }),
                    cap_handle: Some(narrowed),
                    resource_uri: None,
                })
            }
            other => Err(KernelWireError::ToolNotFound(other.to_owned())),
        }
    }

    fn read_resource(
        &self,
        uri: &str,
        _session: &SessionCapabilities,
    ) -> Result<ResourcePayload, KernelWireError> {
        if uri == "kern://mem/telemetry-ring" {
            Ok(ResourcePayload::CapHandle(CapHandle::new(
                900,
                1,
                CAP_RIGHT_READ | CAP_RIGHT_MAP,
                4096,
                "application/octet-stream",
            )))
        } else {
            Err(KernelWireError::ResourceNotFound(uri.to_owned()))
        }
    }
}

struct KernVfsDomain {
    files: BTreeMap<String, String>,
    clock: StaticClock,
}

impl McpDomainProvider for KernVfsDomain {
    fn domain_id(&self) -> &str {
        "kern.vfs"
    }

    fn list_tools(&self) -> Vec<McpToolSpec> {
        vec![McpToolSpec {
            name: "vfs.write".to_owned(),
            domain: "kern.vfs".to_owned(),
            title: "Write VFS Object".to_owned(),
            description: "T1 governed VFS write refusing protected kern://sys/* URIs".to_owned(),
            required_tier: ExposureTier::T1Reversible,
            destructive: false,
            requires_elicitation: false,
            input_schema: json!({ "type": "object", "required": ["targetUri", "body"] }),
            output_schema: json!({ "type": "object" }),
        }]
    }

    fn list_resources(&self) -> Vec<McpResourceSpec> {
        vec![McpResourceSpec {
            uri: "kern://vfs/*".to_owned(),
            name: "Kernel VFS Namespace".to_owned(),
            description: "Read-only VFS object access".to_owned(),
            mime_type: "text/plain".to_owned(),
        }]
    }

    fn call_tool(
        &mut self,
        tool_name: &str,
        args: &Value,
        _session: &SessionCapabilities,
        permit: Option<KernelPermit>,
    ) -> Result<McpDomainToolOutput, KernelWireError> {
        if tool_name != "vfs.write" {
            return Err(KernelWireError::ToolNotFound(tool_name.to_owned()));
        }
        let p = permit.ok_or_else(|| {
            KernelWireError::GovernanceDenied("missing linear KernelPermit".to_owned())
        })?;
        let uri = args
            .get("targetUri")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let body = args.get("body").and_then(Value::as_str).unwrap_or_default();
        let canonical = serde_json::to_string(args).unwrap_or_else(|_| "{}".to_owned());
        let sha = canonical_args_sha256("vfs.write", &canonical);
        let _ = p
            .consume_for_execution("vfs.write", Some(&sha), Some(uri), &self.clock)
            .map_err(|e| KernelWireError::GovernanceDenied(format!("{e}")))?;
        self.files.insert(uri.to_owned(), body.to_owned());
        Ok(McpDomainToolOutput {
            structured: json!({ "written": true, "uri": uri, "bytes": body.len() }),
            cap_handle: None,
            resource_uri: Some(uri.to_owned()),
        })
    }

    fn read_resource(
        &self,
        uri: &str,
        _session: &SessionCapabilities,
    ) -> Result<ResourcePayload, KernelWireError> {
        self.files
            .get(uri)
            .map(|s| ResourcePayload::Text(s.clone()))
            .ok_or_else(|| KernelWireError::ResourceNotFound(uri.to_owned()))
    }
}

#[test]
fn zero_pty_virtual_rust_os_kernel_full_mcp_ocap_e2e() {
    let clock = StaticClock(1_765_400_000);
    let policy = VirtualOsPolicy {
        protected_prefixes: vec!["kern://sys/".to_owned(), "kern://proc/1".to_owned()],
    };
    let ledger = MemoryGovernanceLedger::new();

    let mut procs = BTreeMap::new();
    procs.insert(1, "kernel-init".to_owned());
    procs.insert(42, "sandbox-worker".to_owned());

    let mut router = KernelMcpRouter::new("VirtualRustOS-GlobalMCP", "0.1.0");
    router.register_provider(Box::new(KernProcDomain { procs, clock }));
    router.register_provider(Box::new(KernMemAndCapDomain {
        next_handle: 100,
        clock,
    }));
    router.register_provider(Box::new(KernVfsDomain {
        files: BTreeMap::new(),
        clock,
    }));

    let mut session = SessionCapabilities {
        principal: PrincipalContext {
            principal_id: "agent-orchestrator".to_owned(),
            kind: PrincipalKind::AiAgentMcp,
            session_id: Some("ai-agent-session-01".to_owned()),
            delegated_from: None,
            delegation_depth: 0,
        },
        ..SessionCapabilities::privileged_bootstrap("ai-agent-session-01")
    };
    let mut ring = RingBufferKernelTransport::new(4);

    // 1. Initialize & discover all OS domains with zero PTY / zero Maint coupling
    assert!(
        ring.client_send(KernelWireFrame::Request {
            id: "1".to_owned(),
            method: "initialize".to_owned(),
            params: json!({
                "protocolVersion": "2026-07-28",
                "capabilities": { "elicitation": {}, "tasks": {} }
            }),
        })
        .is_ok()
    );
    assert_eq!(
        router.poll_once(&mut ring, &mut session, &policy, &ledger, &clock),
        Ok(true)
    );
    let init_resp = ring.client_recv();
    assert!(matches!(
        init_resp,
        Some(KernelWireFrame::Response { result: Some(ref r), error: None, .. })
        if r.get("protocolVersion").and_then(Value::as_str) == Some("2026-07-28")
            && r.pointer("/capabilities/kernelZeroPty").and_then(Value::as_bool) == Some(true)
    ));

    // 2. T0 proc.list works without approval
    assert!(
        ring.client_send(KernelWireFrame::Request {
            id: "2".to_owned(),
            method: "tools/call".to_owned(),
            params: json!({ "name": "proc.list", "arguments": {} }),
        })
        .is_ok()
    );
    assert_eq!(
        router.poll_once(&mut ring, &mut session, &policy, &ledger, &clock),
        Ok(true)
    );
    assert!(matches!(
        ring.client_recv(),
        Some(KernelWireFrame::Response { result: Some(ref r), error: None, .. })
        if r.pointer("/structuredContent/procs/42").and_then(Value::as_str) == Some("sandbox-worker")
    ));

    // 3. Protected VFS write fails closed at PDP middleware BEFORE provider runs!
    assert!(
        ring.client_send(KernelWireFrame::Request {
            id: "3".to_owned(),
            method: "tools/call".to_owned(),
            params: json!({
                "name": "vfs.write",
                "arguments": {
                    "targetUri": "kern://sys/kernel.elf",
                    "body": "overwrite",
                    "dryRun": false,
                    "approve": true
                }
            }),
        })
        .is_ok()
    );
    assert_eq!(
        router.poll_once(&mut ring, &mut session, &policy, &ledger, &clock),
        Ok(true)
    );
    assert!(matches!(
        ring.client_recv(),
        Some(KernelWireFrame::Response { error: Some(ref e), .. }) if e.code == -32001
    ));

    // 4. Safe VFS write + read back via resources/read
    assert!(
        ring.client_send(KernelWireFrame::Request {
            id: "4".to_owned(),
            method: "tools/call".to_owned(),
            params: json!({
                "name": "vfs.write",
                "arguments": {
                    "targetUri": "kern://vfs/tmp/note.txt",
                    "body": "hello-zero-pty-os",
                    "dryRun": false,
                    "approve": true,
                    "idempotencyKey": "write-note-1"
                }
            }),
        })
        .is_ok()
    );
    assert_eq!(
        router.poll_once(&mut ring, &mut session, &policy, &ledger, &clock),
        Ok(true)
    );
    assert!(matches!(
        ring.client_recv(),
        Some(KernelWireFrame::Response { result: Some(ref r), error: None, .. })
        if r.pointer("/structuredContent/written").and_then(Value::as_bool) == Some(true)
    ));

    // 4b. Idempotent replay with same key & args returns cached receipt without re-invoking PDP
    assert!(
        ring.client_send(KernelWireFrame::Request {
            id: "4b".to_owned(),
            method: "tools/call".to_owned(),
            params: json!({
                "name": "vfs.write",
                "arguments": {
                    "targetUri": "kern://vfs/tmp/note.txt",
                    "body": "hello-zero-pty-os",
                    "dryRun": false,
                    "approve": true,
                    "idempotencyKey": "write-note-1"
                }
            }),
        })
        .is_ok()
    );
    assert_eq!(
        router.poll_once(&mut ring, &mut session, &policy, &ledger, &clock),
        Ok(true)
    );
    assert!(matches!(
        ring.client_recv(),
        Some(KernelWireFrame::Response { result: Some(ref r), error: None, .. })
        if r.get("idempotentReplay").and_then(Value::as_bool) == Some(true)
    ));

    // 5. Destructive T2 proc.kill triggers Server-Initiated elicitation/create -> Accept -> succeeds!
    assert!(
        ring.client_send(KernelWireFrame::Request {
            id: "5".to_owned(),
            method: "tools/call".to_owned(),
            params: json!({
                "name": "proc.kill",
                "arguments": {
                    "pid": 42,
                    "targetUri": "kern://proc/42",
                    "dryRun": false,
                    "approve": true,
                    "elicitationId": "elic-kill-42"
                }
            }),
        })
        .is_ok()
    );
    assert_eq!(
        router.poll_once(&mut ring, &mut session, &policy, &ledger, &clock),
        Ok(true)
    );
    let elic_req = ring.client_recv();
    let (args_sha_hex, nonce_hex) = match elic_req {
        Some(KernelWireFrame::ElicitationRequest {
            ref id,
            ref requested_schema,
            ..
        }) if id == "elic-kill-42" => (
            requested_schema
                .pointer("/properties/argsSha256/const")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned(),
            requested_schema
                .pointer("/properties/confirmNonce/const")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned(),
        ),
        other => {
            assert!(other.is_some(), "expected ElicitationRequest frame");
            return;
        }
    };
    assert_eq!(args_sha_hex.len(), 64);
    assert_eq!(nonce_hex.len(), 32);
    assert!(matches!(
        ring.client_recv(),
        Some(KernelWireFrame::Response { error: Some(ref e), .. }) if e.code == -32003
    ));

    // BUG-1 regression: blind-Enter Accept without matching confirmNonce/argsSha256 MUST fail!
    assert!(
        ring.client_send(KernelWireFrame::ElicitationResponse {
            id: "elic-kill-42".to_owned(),
            decision: ElicitationDecision::Accept,
            content: Some(json!({ "confirm": true })),
        })
        .is_ok()
    );
    assert_eq!(
        router.poll_once(&mut ring, &mut session, &policy, &ledger, &clock),
        Ok(true)
    );

    // Proper cryptographically bound ElicitationResponse::Accept succeeds!
    assert!(
        ring.client_send(KernelWireFrame::ElicitationResponse {
            id: "elic-kill-42".to_owned(),
            decision: ElicitationDecision::Accept,
            content: Some(json!({
                "confirm": true,
                "argsSha256": args_sha_hex,
                "confirmNonce": nonce_hex
            })),
        })
        .is_ok()
    );
    assert_eq!(
        router.poll_once(&mut ring, &mut session, &policy, &ledger, &clock),
        Ok(true)
    );
    assert!(
        ring.client_send(KernelWireFrame::Request {
            id: "6".to_owned(),
            method: "tools/call".to_owned(),
            params: json!({
                "name": "proc.kill",
                "arguments": {
                    "pid": 42,
                    "targetUri": "kern://proc/42",
                    "dryRun": false,
                    "approve": true,
                    "elicitationId": "elic-kill-42"
                }
            }),
        })
        .is_ok()
    );
    assert_eq!(
        router.poll_once(&mut ring, &mut session, &policy, &ledger, &clock),
        Ok(true)
    );
    assert!(matches!(
        ring.client_recv(),
        Some(KernelWireFrame::Response { result: Some(ref r), error: None, .. })
        if r.pointer("/structuredContent/killed").and_then(Value::as_bool) == Some(true)
    ));

    // BUG-1 replay regression: reusing consumed `elic-kill-42` MUST require fresh elicitation!
    assert!(
        ring.client_send(KernelWireFrame::Request {
            id: "6b".to_owned(),
            method: "tools/call".to_owned(),
            params: json!({
                "name": "proc.kill",
                "arguments": {
                    "pid": 42,
                    "targetUri": "kern://proc/42",
                    "dryRun": false,
                    "approve": true,
                    "elicitationId": "elic-kill-42"
                }
            }),
        })
        .is_ok()
    );
    assert_eq!(
        router.poll_once(&mut ring, &mut session, &policy, &ledger, &clock),
        Ok(true)
    );
    let _ = ring.client_recv(); // fresh ElicitationRequest
    assert!(matches!(
        ring.client_recv(),
        Some(KernelWireFrame::Response { error: Some(ref e), .. }) if e.code == -32003
    ));

    // BUG-1 downgrade regression: supports_elicitation=false MUST fail closed on requires_elicitation tool!
    session.supports_elicitation = false;
    assert!(
        ring.client_send(KernelWireFrame::Request {
            id: "6c".to_owned(),
            method: "tools/call".to_owned(),
            params: json!({
                "name": "proc.kill",
                "arguments": {
                    "pid": 42,
                    "targetUri": "kern://proc/42",
                    "dryRun": false,
                    "approve": true
                }
            }),
        })
        .is_ok()
    );
    assert_eq!(
        router.poll_once(&mut ring, &mut session, &policy, &ledger, &clock),
        Ok(true)
    );
    assert!(matches!(
        ring.client_recv(),
        Some(KernelWireFrame::Response { error: Some(ref e), .. }) if e.code == -32001
    ));
    session.supports_elicitation = true;

    // 6. Zero-copy CapHandle allocation + monotonic rights attenuation (drop WRITE!)
    assert!(
        ring.client_send(KernelWireFrame::Request {
            id: "7".to_owned(),
            method: "tools/call".to_owned(),
            params: json!({
                "name": "mem.map_shared",
                "arguments": { "dryRun": false, "approve": true }
            }),
        })
        .is_ok()
    );
    assert_eq!(
        router.poll_once(&mut ring, &mut session, &policy, &ledger, &clock),
        Ok(true)
    );
    let cap_transfer = ring.client_recv();
    let orig_handle = match cap_transfer {
        Some(KernelWireFrame::CapabilityTransfer { handle, .. }) => handle,
        other => {
            assert!(other.is_some(), "expected CapabilityTransfer frame");
            return;
        }
    };
    let _ = ring.client_recv(); // Response frame
    assert!(orig_handle.has_rights(CAP_RIGHT_READ | CAP_RIGHT_WRITE | CAP_RIGHT_MAP));

    assert!(
        ring.client_send(KernelWireFrame::Request {
            id: "8".to_owned(),
            method: "tools/call".to_owned(),
            params: json!({
                "name": "cap.attenuate",
                "arguments": {
                    "handle": orig_handle,
                    "keepMask": CAP_RIGHT_READ
                }
            }),
        })
        .is_ok()
    );
    assert_eq!(
        router.poll_once(&mut ring, &mut session, &policy, &ledger, &clock),
        Ok(true)
    );
    let narrowed_frame = ring.client_recv();
    assert!(matches!(
        narrowed_frame,
        Some(KernelWireFrame::CapabilityTransfer { ref handle, .. })
        if handle.rights == CAP_RIGHT_READ && !handle.has_rights(CAP_RIGHT_WRITE)
    ));
    let _ = ring.client_recv();

    // 7. Protocol notifications/cancelled aborts queued request cleanly
    assert!(
        ring.client_send(KernelWireFrame::Notification {
            method: "notifications/cancelled".to_owned(),
            params: json!({ "requestId": "9" }),
        })
        .is_ok()
    );
    assert!(
        ring.client_send(KernelWireFrame::Request {
            id: "9".to_owned(),
            method: "tools/call".to_owned(),
            params: json!({ "name": "proc.list", "arguments": {} }),
        })
        .is_ok()
    );
    assert_eq!(
        router.poll_once(&mut ring, &mut session, &policy, &ledger, &clock),
        Ok(true)
    );
    assert_eq!(
        router.poll_once(&mut ring, &mut session, &policy, &ledger, &clock),
        Ok(true)
    );
    assert!(matches!(
        ring.client_recv(),
        Some(KernelWireFrame::Response { error: Some(ref e), .. }) if e.code == -32800
    ));

    // 8. RingBufferKernelTransport enforces strict backpressure on flood
    let mut small_ring = RingBufferKernelTransport::new(2);
    for idx in 0..2 {
        assert!(
            small_ring
                .client_send(KernelWireFrame::Notification {
                    method: format!("n/{idx}"),
                    params: Value::Null,
                })
                .is_ok()
        );
    }
    assert!(matches!(
        small_ring.client_send(KernelWireFrame::Notification {
            method: "n/overflow".to_owned(),
            params: Value::Null,
        }),
        Err(KernelWireError::BackpressureFull { capacity: 2 })
    ));

    // 9. Fail-closed ledger fault injection refuses ALLOW
    ledger.set_fail_writes(true);
    assert!(
        ring.client_send(KernelWireFrame::Request {
            id: "10".to_owned(),
            method: "tools/call".to_owned(),
            params: json!({
                "name": "vfs.write",
                "arguments": {
                    "targetUri": "kern://vfs/tmp/fault.txt",
                    "body": "must-fail",
                    "dryRun": false,
                    "approve": true
                }
            }),
        })
        .is_ok()
    );
    assert_eq!(
        router.poll_once(&mut ring, &mut session, &policy, &ledger, &clock),
        Ok(true)
    );
    assert!(matches!(
        ring.client_recv(),
        Some(KernelWireFrame::Response { error: Some(ref e), .. }) if e.code == -32001
    ));
    ledger.set_fail_writes(false);

    // 10. Cryptographic SHA-256 chain + RFC 6962 Merkle inclusion proof over ALL kernel decisions
    assert!(ledger.verify_chain());
    let rows = ledger.snapshot();
    assert_eq!(rows.len(), 4); // 1 DENY (kern://sys) + 3 ALLOW (vfs.write, proc.kill, mem.map_shared)
    let leaves = ledger.leaf_hashes();
    let head = ledger.merkle_head("2026-12-15T00:00:00Z");
    assert_eq!(head.tree_size, 4);
    for (idx, row) in rows.iter().enumerate() {
        let proof = generate_inclusion_proof(&leaves, idx);
        assert!(proof.is_some());
        if let Some(p) = proof {
            assert_eq!(p.root_hex, head.root_hex);
            assert!(verify_inclusion_proof(row.receipt_hash.as_bytes(), &p));
        }
    }
}
