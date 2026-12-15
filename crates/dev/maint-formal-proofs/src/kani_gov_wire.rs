//! Shard 2 Kani symbolic proofs: `maint-governance-core`, `maint-governance`, `maint-ring0-wire`, `maint-protocol` (14 proofs).

use maint_core::ExposureTier as HostExposureTier;
use maint_governance::analyzer::PolicyEffect as HostPolicyEffect;
use maint_governance::merkle::largest_pow2_lt as host_largest_pow2_lt;
use maint_governance::permit::{
    ApprovalFlags as HostApprovalFlags, BlastRadiusBudget as HostBlastRadiusBudget,
    check_mutation_approval_gate as host_check_mutation_approval_gate,
    check_precondition_etag_matches,
};
use maint_governance_core::{
    ApprovalFlags, BlastRadiusBudget, ExposureTier, PolicyEffect, check_mutation_approval_gate,
    largest_pow2_lt,
};
use maint_ring0_wire::{
    CAP_RIGHT_ALL, CapHandle, KernelWireError, KernelWireFrame, RingBufferKernelTransport,
};

#[kani::proof]
fn kani_kernel_pdp_never_permits_unapproved_or_dry_run() {
    let tier_idx: u8 = kani::any();
    kani::assume(tier_idx < 3);
    let tier = match tier_idx {
        0 => ExposureTier::T0ReadOnly,
        1 => ExposureTier::T1Reversible,
        _ => ExposureTier::T2Elevated,
    };
    let req = ApprovalFlags {
        dry_run: kani::any(),
        approve: kani::any(),
    };
    let sess = ApprovalFlags {
        dry_run: kani::any(),
        approve: kani::any(),
    };
    let ok = check_mutation_approval_gate(tier, req, sess);
    if tier != ExposureTier::T0ReadOnly
        && (req.dry_run || !req.approve || sess.dry_run || !sess.approve)
    {
        assert!(!ok);
    }
}

#[kani::proof]
fn kani_kernel_kleene_lattice_axioms() {
    let pick = |v: u8| match v {
        0 => PolicyEffect::Allow,
        1 => PolicyEffect::Deny,
        _ => PolicyEffect::Indeterminate,
    };
    let (ai, bi, ci): (u8, u8, u8) = (kani::any(), kani::any(), kani::any());
    kani::assume(ai < 3 && bi < 3 && ci < 3);
    let (a, b, c) = (pick(ai), pick(bi), pick(ci));
    assert!(a.combine_forbid_overrides(b) == b.combine_forbid_overrides(a));
    assert!(
        a.combine_forbid_overrides(b).combine_forbid_overrides(c)
            == a.combine_forbid_overrides(b.combine_forbid_overrides(c))
    );
    assert!(a.combine_forbid_overrides(PolicyEffect::Deny) == PolicyEffect::Deny);
    assert!(
        !PolicyEffect::Indeterminate
            .combine_forbid_overrides(a)
            .is_explicit_allow()
    );
}

#[kani::proof]
fn kani_kernel_budget_attenuation_monotonic() {
    let a = BlastRadiusBudget {
        max_targets: kani::any(),
        max_bytes: kani::any(),
        max_deletes: kani::any(),
        max_subprocesses: kani::any(),
    };
    let b = BlastRadiusBudget {
        max_targets: kani::any(),
        max_bytes: kani::any(),
        max_deletes: kani::any(),
        max_subprocesses: kani::any(),
    };
    let targets: usize = kani::any();
    let bytes: u64 = kani::any();
    if a.is_subsumed_by(&b) && a.allows_request(targets, bytes) {
        assert!(b.allows_request(targets, bytes));
    }
}

#[kani::proof]
#[kani::unwind(24)]
fn kani_kernel_merkle_split_invariant() {
    let n: usize = kani::any();
    kani::assume((2..=65_536).contains(&n));
    let k = largest_pow2_lt(n);
    assert!(k.is_power_of_two() && k < n && k >= n / 2);
}

#[kani::proof]
fn kani_governance_never_permits_unapproved_or_dry_run() {
    let tier_idx: u8 = kani::any();
    kani::assume(tier_idx < 3);
    let tier = match tier_idx {
        0 => HostExposureTier::T0ReadOnly,
        1 => HostExposureTier::T1Reversible,
        _ => HostExposureTier::T2Elevated,
    };
    let req = HostApprovalFlags {
        dry_run: kani::any(),
        approve: kani::any(),
    };
    let ctx = HostApprovalFlags {
        dry_run: kani::any(),
        approve: kani::any(),
    };

    let allowed = host_check_mutation_approval_gate(tier, req, ctx);
    if tier != HostExposureTier::T0ReadOnly {
        if req.dry_run || !req.approve || ctx.dry_run || !ctx.approve {
            assert!(!allowed);
        } else {
            assert!(allowed);
        }
    } else {
        assert!(allowed);
    }
}

#[kani::proof]
fn kani_kleene_forbid_overrides_lattice_axioms() {
    let pick = |v: u8| -> HostPolicyEffect {
        match v {
            0 => HostPolicyEffect::Allow,
            1 => HostPolicyEffect::Deny,
            _ => HostPolicyEffect::Indeterminate,
        }
    };
    let ai: u8 = kani::any();
    let bi: u8 = kani::any();
    let ci: u8 = kani::any();
    kani::assume(ai < 3 && bi < 3 && ci < 3);
    let (a, b, c) = (pick(ai), pick(bi), pick(ci));

    assert!(a.combine_forbid_overrides(b) == b.combine_forbid_overrides(a));
    assert!(a.combine_forbid_overrides(a) == a);
    assert!(
        a.combine_forbid_overrides(b).combine_forbid_overrides(c)
            == a.combine_forbid_overrides(b.combine_forbid_overrides(c))
    );
    assert!(a.combine_forbid_overrides(HostPolicyEffect::Deny) == HostPolicyEffect::Deny);
    assert!(
        !HostPolicyEffect::Indeterminate
            .combine_forbid_overrides(a)
            .is_explicit_allow()
    );
}

#[kani::proof]
#[kani::unwind(24)]
fn kani_merkle_largest_pow2_lt_exact_split() {
    let n: usize = kani::any();
    kani::assume((2..=65_536).contains(&n));
    let k = host_largest_pow2_lt(n);
    assert!(k.is_power_of_two());
    assert!(k < n);
    assert!(k >= n / 2);
}

#[kani::proof]
fn kani_ocap_budget_attenuation_monotonic_and_transitive() {
    let a = HostBlastRadiusBudget {
        max_targets: kani::any(),
        max_bytes: kani::any(),
        max_deletes: kani::any(),
        max_subprocesses: kani::any(),
    };
    let b = HostBlastRadiusBudget {
        max_targets: kani::any(),
        max_bytes: kani::any(),
        max_deletes: kani::any(),
        max_subprocesses: kani::any(),
    };
    let c = HostBlastRadiusBudget {
        max_targets: kani::any(),
        max_bytes: kani::any(),
        max_deletes: kani::any(),
        max_subprocesses: kani::any(),
    };
    assert!(a.is_subsumed_by(&a));
    if a.is_subsumed_by(&b) && b.is_subsumed_by(&c) {
        assert!(a.is_subsumed_by(&c));
    }
    let tgt: usize = kani::any();
    let bytes: u64 = kani::any();
    if a.is_subsumed_by(&b) && a.allows_request(tgt, bytes) {
        assert!(b.allows_request(tgt, bytes));
    }
}

/// Bounded-length ETag CAS proof (fixes P0-2 CBMC unbounded `memcmp` unwind on symbolic slices).
#[kani::proof]
#[kani::unwind(10)]
fn kani_precondition_etag_cas_fail_closed() {
    let exp_present: bool = kani::any();
    let act_present: bool = kani::any();
    let same: bool = kani::any();
    let tag_a = [b'e', b'1'];
    let tag_b = [b'e', b'2'];
    let sa = core::str::from_utf8(&tag_a).unwrap_or("");
    let sb = core::str::from_utf8(&tag_b).unwrap_or("");
    let exp = exp_present.then_some(sa);
    let act = if act_present {
        Some(if same { sa } else { sb })
    } else {
        None
    };
    let ok = check_precondition_etag_matches(exp, act);
    if exp_present && (!act_present || !same) {
        assert!(!ok);
    }
    if !exp_present || (act_present && same) {
        assert!(ok);
    }
}

#[kani::proof]
fn kani_cap_handle_attenuation_never_amplifies_rights() {
    let initial_rights: u32 = kani::any();
    let keep_mask: u32 = kani::any();
    let h = CapHandle {
        id: 1,
        generation: 1,
        rights: initial_rights & CAP_RIGHT_ALL,
        len: 4096,
        mime_type: String::new(),
    };
    let child = h.attenuate_rights(keep_mask);
    assert!((child.rights & !h.rights) == 0);
    assert!((child.rights & !keep_mask) == 0);
    assert!((child.rights & !CAP_RIGHT_ALL) == 0);
}

#[kani::proof]
#[kani::unwind(4)]
fn kani_ring_transport_backpressure_never_exceeds_capacity() {
    let cap: usize = kani::any();
    kani::assume((1..=2).contains(&cap));
    let mut ring = RingBufferKernelTransport::new(cap);
    let make_frame = || KernelWireFrame::CapabilityTransfer {
        handle: CapHandle {
            id: 1,
            generation: 1,
            rights: CAP_RIGHT_ALL,
            len: 0,
            mime_type: String::new(),
        },
        owner_domain: String::new(),
    };
    for _ in 0..cap {
        let ok = ring.client_send(make_frame());
        assert!(ok.is_ok());
    }
    let overflow = ring.client_send(make_frame());
    assert!(matches!(
        overflow,
        Err(KernelWireError::BackpressureFull { .. })
    ));
    // Skip recursive `BTreeMap<String, serde_json::Value>` drop_glue inside `KernelWireFrame`.
    core::mem::forget(ring);
}

/// Proof #30: `NonPreemptiveElicitationQueue` capacity bound, `(id, args_sha256, nonce)` binding, single consume.
#[kani::proof]
#[kani::unwind(4)]
fn kani_non_preemptive_elicitation_queue_bounds_and_single_consume() {
    use maint_ring0_wire::{
        ElicitationDecision, ElicitationQueueError, ElicitationState, NonPreemptiveElicitationQueue,
    };

    let mut q = NonPreemptiveElicitationQueue::with_capacity(1);
    let sha_byte: u8 = kani::any();
    let nonce_byte: u8 = kani::any();
    let probe_sha_byte: u8 = kani::any();
    let probe_nonce_byte: u8 = kani::any();
    let sha = [sha_byte; 32];
    let nonce = [nonce_byte; 16];

    assert!(q.enqueue("e", "", "", "", sha, nonce, 100, 30).is_ok());
    assert!(q.pending_count() == 1);
    assert_eq!(
        q.enqueue("x", "", "", "", sha, nonce, 100, 30),
        Err(ElicitationQueueError::QueueFull { capacity: 1 })
    );

    let resp = q.respond(
        "e",
        ElicitationDecision::Accept,
        [probe_sha_byte; 32],
        [probe_nonce_byte; 16],
        105,
    );
    if probe_sha_byte != sha_byte {
        assert_eq!(resp, Err(ElicitationQueueError::ArgsHashMismatch));
    } else if probe_nonce_byte != nonce_byte {
        assert_eq!(resp, Err(ElicitationQueueError::NonceMismatch));
    } else {
        assert_eq!(resp, Ok(ElicitationState::Accepted));
        assert!(q.consume_approved("e", sha, 106).is_ok());
        assert!(q.consume_approved("e", sha, 107).is_err());
    }
}

fn kani_stub_receipt_hash(_r: &maint_governance_core::KernelDecisionReceipt) -> String {
    String::from("h1")
}

fn kani_stub_fmt_format(_args: core::fmt::Arguments<'_>) -> String {
    String::new()
}

/// Proof #33: `KernelPermit::attenuate` depth bound, non-extended expiry, and empty `narrow_uris` never widens parent.
#[kani::proof]
#[kani::unwind(8)]
#[kani::stub(
    maint_governance_core::pdp::compute_kernel_receipt_hash,
    kani_stub_receipt_hash
)]
#[kani::stub(std::fmt::format, kani_stub_fmt_format)]
fn kani_kernel_permit_attenuate_monotonic_and_never_widens() {
    use maint_governance_core::{
        KernelGovernancePdp, KernelPolicyDenial, KernelPolicyPort, KernelRequest,
        MemoryGovernanceLedger, OcapRequestMeta, PrincipalContext, PrincipalKind, StaticClock,
    };

    struct AllowAllPolicy;
    impl KernelPolicyPort for AllowAllPolicy {
        fn policy_fingerprint(&self) -> String {
            String::from("fp")
        }
        fn require_mutation_safelist(&self) -> Result<(), KernelPolicyDenial> {
            Ok(())
        }
        fn check_target_allowed(
            &self,
            _uri: &str,
            _destructive: bool,
        ) -> Result<(), KernelPolicyDenial> {
            Ok(())
        }
    }

    let clock = StaticClock(1000);
    let ledger = MemoryGovernanceLedger::new();
    let policy = AllowAllPolicy;
    let uri = String::from("u1");
    let make_req = |did: &'static str, oid: &'static str| KernelRequest {
        decision_id: did,
        op_id: oid,
        trace_id: "t1",
        action_name: "a1",
        required_tier: ExposureTier::T1Reversible,
        session_max_tier: ExposureTier::T2Elevated,
        req_flags: ApprovalFlags {
            dry_run: false,
            approve: true,
        },
        session_flags: ApprovalFlags {
            dry_run: false,
            approve: true,
        },
        target_uris: core::slice::from_ref(&uri),
        destructive: false,
        requires_safelist: true,
    };
    let make_meta = || OcapRequestMeta {
        principal: PrincipalContext {
            principal_id: String::from("p1"),
            kind: PrincipalKind::AiAgentMcp,
            session_id: Some(String::from("s1")),
            delegation_depth: 0,
            delegated_from: None,
        },
        budget: BlastRadiusBudget::zero_pty_bounded(2, 1024, 2),
        args_sha256: None,
        precondition_etag: None,
        actual_etag: None,
        estimated_bytes: 64,
        permit_ttl_secs: Some(60),
    };

    // Case 1: Empty `narrow_uris` MUST NEVER widen a non-empty parent URI restriction.
    if let Ok(p1) = KernelGovernancePdp::authorize(
        &policy,
        &ledger,
        &clock,
        &make_req("d1", "o1"),
        &make_meta(),
    ) {
        let widen = p1.attenuate(
            &[],
            BlastRadiusBudget::zero_pty_bounded(1, 512, 1),
            30,
            "c1",
            &clock,
        );
        assert!(widen.is_err());
    }

    // Case 2: Valid narrowed attenuation monotonically clamps expiry and increments delegation depth.
    if let Ok(p2) = KernelGovernancePdp::authorize(
        &policy,
        &ledger,
        &clock,
        &make_req("d2", "o2"),
        &make_meta(),
    ) {
        let child_ttl: i64 = kani::any();
        kani::assume((1..=120).contains(&child_ttl));
        let parent_exp = p2.expires_at_epoch_secs();
        let child = p2.attenuate(
            core::slice::from_ref(&uri),
            BlastRadiusBudget::zero_pty_bounded(1, 512, 1),
            child_ttl,
            "c2",
            &clock,
        );
        assert!(child.is_ok());
        if let Ok(c) = child {
            assert!(c.principal().delegation_depth == 1);
            assert!(c.expires_at_epoch_secs() <= parent_exp);
            assert!(c.authorized_uris().len() == 1);
        }
    }
}

/// Proof #35: `LimitedStringWriter` never exceeds `max_bytes` and never splits multi-byte UTF-8 codepoints.
#[kani::proof]
#[kani::unwind(8)]
fn kani_limited_string_writer_bounds_and_utf8_boundary() {
    use maint_protocol::LimitedStringWriter;

    let max_bytes: usize = kani::any();
    kani::assume(max_bytes <= 6);
    let pick: u8 = kani::any();
    kani::assume(pick < 4);
    let sample = match pick {
        0 => "abcd",
        1 => "aé",
        2 => "中文",
        _ => "a🦀",
    };

    let mut w = LimitedStringWriter::new(max_bytes);
    let fit = w.push_str_bounded(sample);
    let out = w.as_str();
    assert!(out.len() <= max_bytes);
    assert!(sample.is_char_boundary(out.len()));
    assert!(fit == (sample.len() <= max_bytes));
    assert!(w.is_overflowed() == (sample.len() > max_bytes));
    for i in 0..out.len() {
        assert!(out.as_bytes()[i] == sample.as_bytes()[i]);
    }
}
