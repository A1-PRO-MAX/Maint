//! Shard 2 Kani symbolic proofs: `maint-governance-core`, `maint-governance`, `mcp-kernel-wire` (11 proofs).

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
use mcp_kernel_wire::{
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
#[kani::unwind(8)]
fn kani_ring_transport_backpressure_never_exceeds_capacity() {
    let cap: usize = kani::any();
    kani::assume((1..=4).contains(&cap));
    let mut ring = RingBufferKernelTransport::new(cap);
    for _ in 0..cap {
        let ok = ring.client_send(KernelWireFrame::Notification {
            method: String::new(),
            params: serde_json::Value::Null,
        });
        assert!(ok.is_ok());
    }
    let overflow = ring.client_send(KernelWireFrame::Notification {
        method: String::new(),
        params: serde_json::Value::Null,
    });
    assert!(matches!(
        overflow,
        Err(KernelWireError::BackpressureFull { .. })
    ));
}
