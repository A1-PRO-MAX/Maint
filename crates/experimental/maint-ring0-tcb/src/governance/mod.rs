//! Ring0 TCB governance: static policy partial order, approval state machine, zero-RefCell
//! SHA-256 MAC/Merkle audit ledger, and permit-minting gate.

pub mod approval;
pub mod approval_record;
pub mod gate;
pub mod ledger;
pub mod receipt;
pub mod static_policy;

pub use approval::{
    APPROVAL_APPROVED, APPROVAL_CANCELLED, APPROVAL_CONSUMED, APPROVAL_DENIED, APPROVAL_EXPIRED,
    APPROVAL_PENDING, ApprovalEndpointProof, ApprovalQueue, ApprovalRecord,
    DEFAULT_APPROVAL_RETENTION_TICKS,
};
pub use gate::{
    ChargeVector, GateRequest, KernelPermitV2, PermitPurpose, PermitReceipt, evaluate_and_mint,
    unconsumed_permit_drops,
};
pub use ledger::{AuditEntry, AuditRing, MerkleFrontier};
pub use receipt::{IdempotencyCheck, ReceiptEntry, ReceiptKey, ReceiptTable};
pub use static_policy::{PolicyDelta, PolicyState, check_anti_downgrade};
