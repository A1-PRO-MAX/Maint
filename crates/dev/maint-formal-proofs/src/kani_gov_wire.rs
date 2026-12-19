//! Shard 2 Kani symbolic proofs: host `maint-governance-core` gates & URI boundary proofs.

use maint_governance_core::{
    AccessTier, ApprovalFlags, check_dry_run_plan_gate, check_mutation_approval_gate,
    uri_within_prefix,
};

#[kani::proof]
#[kani::unwind(16)]
fn kani_kernel_approval_and_dry_run_gate_partition() {
    let tier_bits: u8 = kani::any();
    kani::assume(tier_bits <= 3);
    let tier = match tier_bits {
        0 => AccessTier::ReadOnly,
        1 => AccessTier::ReversibleLocal,
        2 => AccessTier::ElevatedSystem,
        _ => AccessTier::ElevatedBatch,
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
    if matches!(tier, AccessTier::ReadOnly) {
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
