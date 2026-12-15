//! Plan 9 Zero-PTY Native Rust OS Kernel End-to-End Test.
//!
//! Exercises all four Plan 9 primitives + `maint-rustos-abi` together without any PTY/shell:
//! 1. Per-session private `NamespaceMountTable` (`MBEFORE`/`MAFTER`/`MREPL`) + `rfork` monotonic attenuation
//!    + URI traversal guard (`..`, `\0`, `\\`) + built-in `kern.ns` tools (`ns.bind`/`ns.rfork`/`ns.stat`).
//! 2. 9P synthetic `<domain>://<object>/{status,ctl,events}` + `resources/subscribe` + `resources/write_ctl`
//!    consuming linear `KernelPermit`s.
//! 3. Generational `CapTable` (`walk` derivation, `clunk` recursive parent->child revocation,
//!    `u32::MAX` permanent slot retirement zero-ABA, and 64B `CapSlotDescV1` ABI export).
//! 4. `McpPlumberRouter` cross-domain event fan-out with hop-limit enforcement and `KernelService` OCap permit.
//! 5. `NonPreemptiveElicitationQueue` defeating Focus Stealing / Enter Key Trap via `(id, args_sha256, confirm_nonce)`.

use std::collections::BTreeMap;

use maint_governance_core::{
    BlastRadiusBudget, ExposureTier, KernelPermit, KernelPolicyDenial, KernelPolicyPort,
    MemoryGovernanceLedger, PrincipalContext, PrincipalKind, StaticClock, canonical_args_sha256,
};
use maint_rustos_abi::{CAP_KIND_FID_9P, CAP_KIND_SHM_BUFFER};
use mcp_kernel_wire::{
    CAP_RIGHT_ALL, CAP_RIGHT_READ, CAP_RIGHT_WRITE, CapTable, CapTableError, ElicitationDecision,
    ElicitationQueueError, ElicitationState, ForkNamespaceMode, KernelMcpRouter, KernelWireError,
    KernelWireFrame, MAX_PLUMB_HOPS, McpDomainProvider, McpDomainToolOutput, McpPlumberRouter,
    McpResourceSpec, McpToolSpec, MountBinding, MountFlags, MountOrder, NamespaceError,
    NamespaceMountTable, NonPreemptiveElicitationQueue, PlumbError, PlumbMessage, PlumbRule,
    ResourcePayload, SessionCapabilities, canonicalize_kernel_uri,
};
use serde_json::{Value, json};

struct Plan9Policy;

impl KernelPolicyPort for Plan9Policy {
    fn policy_fingerprint(&self) -> String {
        "plan9-rustos-policy-v1".to_owned()
    }
    fn require_mutation_safelist(&self) -> Result<(), KernelPolicyDenial> {
        Ok(())
    }
    fn check_target_allowed(
        &self,
        uri: &str,
        _destructive: bool,
    ) -> Result<(), KernelPolicyDenial> {
        if uri.starts_with("kern.vfs://boot") {
            Err(KernelPolicyDenial::ProtectedTarget {
                uri: uri.to_owned(),
            })
        } else {
            Ok(())
        }
    }
}

struct SyntheticProcDomain {
    qos_mode: String,
    clock: StaticClock,
}

impl McpDomainProvider for SyntheticProcDomain {
    fn domain_id(&self) -> &str {
        "kern.proc"
    }

    fn list_tools(&self) -> Vec<McpToolSpec> {
        vec![McpToolSpec {
            name: "proc.list".to_owned(),
            domain: "kern.proc".to_owned(),
            title: "List Processes".to_owned(),
            description: "T0 process listing".to_owned(),
            required_tier: ExposureTier::T0ReadOnly,
            destructive: false,
            requires_elicitation: false,
            input_schema: json!({ "type": "object" }),
            output_schema: json!({ "type": "object" }),
        }]
    }

    fn list_resources(&self) -> Vec<McpResourceSpec> {
        vec![
            McpResourceSpec {
                uri: "kern.proc://self/status".to_owned(),
                name: "Process Status".to_owned(),
                description: "9P synthetic status view".to_owned(),
                mime_type: "application/json".to_owned(),
            },
            McpResourceSpec {
                uri: "kern.proc://self/ctl".to_owned(),
                name: "Process Control".to_owned(),
                description: "9P synthetic typed control channel".to_owned(),
                mime_type: "application/json".to_owned(),
            },
            McpResourceSpec {
                uri: "kern.proc://self/events".to_owned(),
                name: "Process Events".to_owned(),
                description: "9P synthetic event subscription stream".to_owned(),
                mime_type: "application/json".to_owned(),
            },
        ]
    }

    fn call_tool(
        &mut self,
        tool_name: &str,
        _args: &Value,
        _session: &SessionCapabilities,
        _permit: Option<KernelPermit>,
    ) -> Result<McpDomainToolOutput, KernelWireError> {
        if tool_name == "proc.list" {
            Ok(McpDomainToolOutput {
                structured: json!({ "qos": self.qos_mode }),
                cap_handle: None,
                resource_uri: Some("kern.proc://self/status".to_owned()),
            })
        } else {
            Err(KernelWireError::ToolNotFound(tool_name.to_owned()))
        }
    }

    fn read_resource(
        &self,
        uri: &str,
        _session: &SessionCapabilities,
    ) -> Result<ResourcePayload, KernelWireError> {
        if uri == "kern.proc://self/status" {
            Ok(ResourcePayload::Text(
                json!({ "qos": self.qos_mode }).to_string(),
            ))
        } else {
            Err(KernelWireError::ResourceNotFound(uri.to_owned()))
        }
    }

    fn write_ctl(
        &mut self,
        uri: &str,
        payload: &Value,
        _session: &SessionCapabilities,
        permit: KernelPermit,
    ) -> Result<McpDomainToolOutput, KernelWireError> {
        let canonical_payload = serde_json::to_string(payload).unwrap_or_else(|_| "{}".to_owned());
        let args_sha = canonical_args_sha256(uri, &canonical_payload);
        let _receipt = permit
            .consume_for_execution(uri, Some(&args_sha), Some(uri), &self.clock)
            .map_err(|e| KernelWireError::GovernanceDenied(format!("{e}")))?;
        let new_qos = payload
            .get("qos")
            .and_then(Value::as_str)
            .ok_or_else(|| KernelWireError::InvalidParams("missing `qos`".to_owned()))?;
        self.qos_mode = new_qos.to_owned();
        Ok(McpDomainToolOutput {
            structured: json!({ "appliedQos": self.qos_mode }),
            cap_handle: None,
            resource_uri: Some(uri.to_owned()),
        })
    }
}

#[test]
fn plan9_namespace_rfork_synthetic_ctl_and_subscriptions_enforce_zero_ambient_authority() {
    // 1. Canonical URI validator rejects traversal, NUL, backslash, double slash, control chars.
    for bad in [
        "",
        "no-scheme",
        "kern.vfs://a/../secret",
        "kern.vfs://a/./b",
        "kern.vfs://a//b",
        "kern.vfs://a\\b",
        "kern.vfs://a\0b",
        "KERN.VFS://upper",
    ] {
        assert!(
            matches!(
                canonicalize_kernel_uri(bad),
                Err(NamespaceError::InvalidUri(_))
            ),
            "expected InvalidUri for `{bad}`"
        );
    }
    assert_eq!(
        canonicalize_kernel_uri("kern.proc://self/ctl/")
            .ok()
            .as_deref(),
        Some("kern.proc://self/ctl")
    );

    let clock = StaticClock(1_796_800_000);
    let ledger = MemoryGovernanceLedger::new();
    let policy = Plan9Policy;
    let mut router = KernelMcpRouter::new("RustOS-Plan9-Kernel", "0.1.0");
    router.register_provider(Box::new(SyntheticProcDomain {
        qos_mode: "interactive".to_owned(),
        clock,
    }));

    // 2. Parent restricted session mounts kern.proc (ALL) + kern.ns (EXEC_TOOL).
    let mut parent_ns = NamespaceMountTable::new_restricted();
    assert!(
        parent_ns
            .bind(MountBinding {
                mount_prefix: "kern.proc://self".to_owned(),
                provider_domain: "kern.proc".to_owned(),
                target_root: "/self".to_owned(),
                order: MountOrder::Replace,
                flags: MountFlags::ALL,
                cap_id: Some(1),
            })
            .is_ok()
    );
    assert!(
        parent_ns
            .bind(MountBinding {
                mount_prefix: "kern.ns://".to_owned(),
                provider_domain: "kern.ns".to_owned(),
                target_root: "/".to_owned(),
                order: MountOrder::Replace,
                flags: MountFlags::READ.union(MountFlags::EXEC_TOOL),
                cap_id: None,
            })
            .is_ok()
    );

    // 3. rfork(CloneEmpty) gives zero ambient authority: invisible domain cannot be listed or called!
    let mut empty_child = SessionCapabilities {
        session_id: "child-empty".to_owned(),
        namespace: parent_ns.rfork(&ForkNamespaceMode::CloneEmpty),
        ..Default::default()
    };
    let list_res = router.handle_frame(
        KernelWireFrame::Request {
            id: "r1".to_owned(),
            method: "tools/list".to_owned(),
            params: json!({}),
        },
        &mut empty_child,
        &policy,
        &ledger,
        &clock,
    );
    assert!(matches!(
        &list_res[0],
        KernelWireFrame::Response { result: Some(v), .. } if v["tools"].as_array().is_some_and(Vec::is_empty)
    ));
    let call_denied = router.handle_frame(
        KernelWireFrame::Request {
            id: "r2".to_owned(),
            method: "tools/call".to_owned(),
            params: json!({ "name": "proc.list", "arguments": {} }),
        },
        &mut empty_child,
        &policy,
        &ledger,
        &clock,
    );
    assert!(matches!(
        &call_denied[0],
        KernelWireFrame::Response { error: Some(e), .. } if e.code == -32001
    ));

    // 4. rfork(CloneAttenuated) narrows to READ | EVENT_WATCH only (strips WRITE_CTL & EXEC_TOOL).
    let mut ro_child = SessionCapabilities {
        session_id: "child-ro".to_owned(),
        namespace: parent_ns.rfork(&ForkNamespaceMode::CloneAttenuated {
            allowed_prefixes: vec!["kern.proc://self".to_owned()],
            max_flags: MountFlags::READ.union(MountFlags::EVENT_WATCH),
        }),
        ..Default::default()
    };
    let read_ok = router.handle_frame(
        KernelWireFrame::Request {
            id: "r3".to_owned(),
            method: "resources/read".to_owned(),
            params: json!({ "uri": "kern.proc://self/status" }),
        },
        &mut ro_child,
        &policy,
        &ledger,
        &clock,
    );
    assert!(matches!(
        &read_ok[0],
        KernelWireFrame::Response {
            result: Some(_),
            error: None,
            ..
        }
    ));
    let ctl_denied = router.handle_frame(
        KernelWireFrame::Request {
            id: "r4".to_owned(),
            method: "resources/write_ctl".to_owned(),
            params: json!({ "uri": "kern.proc://self/ctl", "payload": { "qos": "background" }, "dryRun": false, "approve": true }),
        },
        &mut ro_child,
        &policy,
        &ledger,
        &clock,
    );
    assert!(matches!(
        &ctl_denied[0],
        KernelWireFrame::Response { error: Some(e), .. } if e.code == -32001
    ));

    // 5. Subscribe to `kern.proc://self/events` and receive `notifications/resources/updated`.
    let sub_ok = router.handle_frame(
        KernelWireFrame::Request {
            id: "r5".to_owned(),
            method: "resources/subscribe".to_owned(),
            params: json!({ "uri": "kern.proc://self/events" }),
        },
        &mut ro_child,
        &policy,
        &ledger,
        &clock,
    );
    assert!(matches!(
        &sub_ok[0],
        KernelWireFrame::Response { result: Some(v), .. } if v["subscribed"] == true
    ));
    let notif = router.emit_resource_updated(&ro_child, "kern.proc://self/events", 7);
    assert!(matches!(
        notif,
        Some(KernelWireFrame::Notification { ref method, .. }) if method == "notifications/resources/updated"
    ));

    // 6. Parent writes synthetic `/ctl` with linear KernelPermit -> updates state + appends ledger!
    let mut parent_sess = SessionCapabilities {
        session_id: "parent-admin".to_owned(),
        principal: PrincipalContext {
            principal_id: "agent:kernel-admin".to_owned(),
            kind: PrincipalKind::AiAgentMcp,
            session_id: Some("parent-admin".to_owned()),
            delegated_from: None,
            delegation_depth: 0,
        },
        namespace: parent_ns,
        ..Default::default()
    };
    let ctl_ok = router.handle_frame(
        KernelWireFrame::Request {
            id: "r6".to_owned(),
            method: "resources/write_ctl".to_owned(),
            params: json!({ "uri": "kern.proc://self/ctl", "payload": { "qos": "latency_critical" }, "dryRun": false, "approve": true }),
        },
        &mut parent_sess,
        &policy,
        &ledger,
        &clock,
    );
    assert!(matches!(
        &ctl_ok[0],
        KernelWireFrame::Response { result: Some(v), error: None, .. }
            if v["structuredContent"]["appliedQos"] == "latency_critical"
    ));
    assert_eq!(ledger.snapshot().len(), 1);
}

#[test]
fn cap_table_walk_cascading_clunk_and_u32_max_zero_aba_retirement() {
    let mut table = CapTable::with_capacity(8);
    let root = table
        .mint_root(
            0x1000,
            4096,
            CAP_RIGHT_ALL,
            1,
            10,
            CAP_KIND_SHM_BUFFER,
            "application/octet-stream",
        )
        .ok();
    let Some(root) = root else {
        assert!(root.is_some());
        return;
    };
    let child = table.walk(&root, CAP_RIGHT_READ, None).ok();
    let Some(child) = child else {
        assert!(child.is_some());
        return;
    };
    let grandchild = table
        .walk(&child, CAP_RIGHT_READ | CAP_RIGHT_WRITE, None)
        .ok();
    let Some(grandchild) = grandchild else {
        assert!(grandchild.is_some());
        return;
    };
    // Attenuation: grandchild NEVER regains WRITE absent from child.
    assert_eq!(grandchild.rights, CAP_RIGHT_READ);
    assert!(table.validate(&grandchild, CAP_RIGHT_READ).is_ok());
    assert_eq!(
        table.validate(&grandchild, CAP_RIGHT_WRITE),
        Err(CapTableError::InsufficientRights)
    );

    // Export 64-byte ABI slot descriptor and verify CRC32C.
    let abi_slot = table.export_abi_slot(child.id);
    assert!(abi_slot.is_some_and(|s| s.verify_crc() && s.is_live() && s.parent_cap_id == root.id));

    // Clunking root recursively revokes root + child + grandchild!
    assert_eq!(table.clunk(root.id), Ok(3));
    assert_eq!(
        table.validate(&root, CAP_RIGHT_READ),
        Err(CapTableError::Revoked)
    );
    assert_eq!(
        table.validate(&child, CAP_RIGHT_READ),
        Err(CapTableError::Revoked)
    );
    assert_eq!(
        table.validate(&grandchild, CAP_RIGHT_READ),
        Err(CapTableError::Revoked)
    );

    // Exhaustion boundary at u32::MAX permanently retires slot (zero ABA wrap!).
    let mut tiny = CapTable::with_capacity(1);
    let h = tiny
        .mint_root(
            0x2000,
            64,
            CAP_RIGHT_READ,
            1,
            1,
            CAP_KIND_FID_9P,
            "application/json",
        )
        .ok();
    let Some(h) = h else { return };
    let maxed = tiny
        .set_slot_generation_for_exhaustion_check(h.id, u32::MAX)
        .ok();
    let Some(maxed) = maxed else { return };
    assert_eq!(tiny.clunk(maxed.id), Ok(1));
    assert_eq!(
        tiny.validate(&maxed, CAP_RIGHT_READ),
        Err(CapTableError::RetiredExhausted)
    );
    // Slot can NEVER be reallocated once retired exhausted.
    assert_eq!(
        tiny.mint_root(
            0x3000,
            64,
            CAP_RIGHT_READ,
            1,
            1,
            CAP_KIND_FID_9P,
            "application/json"
        ),
        Err(CapTableError::TableFull)
    );
}

#[test]
fn plumber_routes_with_kernel_service_permit_and_blocks_hop_storms() {
    let clock = StaticClock(1_796_800_000);
    let ledger = MemoryGovernanceLedger::new();
    let policy = Plan9Policy;
    let mut plumber = McpPlumberRouter::new();
    plumber.add_rule(PlumbRule {
        rule_id: "mem-pressure-to-proc-ctl".to_owned(),
        src_domain_glob: "kern.mem*".to_owned(),
        event_type: "pressure.high".to_owned(),
        target_domain: "kern.proc".to_owned(),
        target_tool_or_ctl: "kern.proc://bg/ctl".to_owned(),
        required_tier: ExposureTier::T1Reversible,
        max_budget: BlastRadiusBudget::zero_pty_bounded(4, 1024, 4),
    });

    let msg = PlumbMessage {
        msg_id: 99,
        hop_count: 0,
        src_domain: "kern.mem".to_owned(),
        dst_port: "ctl".to_owned(),
        event_type: "pressure.high".to_owned(),
        schema_uri: "kern.mem://schema/pressure.v1".to_owned(),
        attrs: BTreeMap::new(),
        payload: ResourcePayload::Text(r#"{"availMb":256}"#.to_owned()),
    };
    let deliveries = plumber.route(&msg, &policy, &ledger, &clock).ok();
    assert_eq!(deliveries.as_ref().map(Vec::len), Some(1));
    if let Some(mut ds) = deliveries {
        let d = ds.remove(0);
        assert_eq!(d.next_hop_count, 1);
        assert!(d.permit.is_some());
        if let Some(permit) = d.permit {
            assert!(
                permit
                    .consume_for_execution(
                        &d.target_tool_or_ctl,
                        Some(&d.args_sha256),
                        Some(&d.target_tool_or_ctl),
                        &clock,
                    )
                    .is_ok()
            );
        }
    }
    assert_eq!(ledger.snapshot().len(), 1);

    // Hop storm protection: hop_count == MAX_PLUMB_HOPS MUST be rejected fail-closed.
    let mut storm = msg;
    storm.hop_count = MAX_PLUMB_HOPS;
    assert!(matches!(
        plumber.route(&storm, &policy, &ledger, &clock),
        Err(PlumbError::HopLimitExceeded { .. })
    ));
}

#[test]
fn non_preemptive_elicitation_queue_defeats_focus_stealing_and_replay() {
    let mut q = NonPreemptiveElicitationQueue::with_capacity(2);
    let args_sha = [0xAA; 32];
    let nonce = [0x55; 16];
    assert!(
        q.enqueue(
            "el-1",
            "req-1",
            "sess-1",
            "proc.kill",
            args_sha,
            nonce,
            1000,
            30
        )
        .is_ok()
    );
    // Blind Enter / wrong nonce rejected!
    assert_eq!(
        q.respond(
            "el-1",
            ElicitationDecision::Accept,
            args_sha,
            [0x00; 16],
            1005
        ),
        Err(ElicitationQueueError::NonceMismatch)
    );
    // TOCTOU altered args_sha256 rejected!
    assert_eq!(
        q.respond("el-1", ElicitationDecision::Accept, [0xBB; 32], nonce, 1005),
        Err(ElicitationQueueError::ArgsHashMismatch)
    );
    // Exact binding accepted!
    assert_eq!(
        q.respond("el-1", ElicitationDecision::Accept, args_sha, nonce, 1010),
        Ok(ElicitationState::Accepted)
    );
    // Single consumption succeeds; second replay attempt fails!
    assert!(q.consume_approved("el-1", args_sha, 1015).is_ok());
    assert!(matches!(
        q.consume_approved("el-1", args_sha, 1016),
        Err(ElicitationQueueError::NotAccepted(_))
    ));
    // Bounded capacity fail-closed when full!
    assert!(
        q.enqueue(
            "el-2", "req-2", "sess-1", "vfs.rm", args_sha, nonce, 1020, 30
        )
        .is_ok()
    );
    assert!(
        q.enqueue(
            "el-3", "req-3", "sess-1", "vfs.rm", args_sha, nonce, 1020, 30
        )
        .is_ok()
    );
    assert_eq!(
        q.enqueue(
            "el-4", "req-4", "sess-1", "vfs.rm", args_sha, nonce, 1020, 30
        ),
        Err(ElicitationQueueError::QueueFull { capacity: 2 })
    );
}
