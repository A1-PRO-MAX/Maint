//! 8-dimensional `TaskSystemView`, 6-layer bounded Operation IR, `StateByReference`, and `TestReportDiff`.

use os_abi::error::KernelErrorCode;
use os_abi::native_bus::{ObjectId, ObjectVersion};

/// Monotonic 6-layer bounded execution IR preventing unverified jumps straight to execution.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum OperationIrLayer {
    Intent = 1,
    CapabilityCheck = 2,
    Plan = 3,
    Approval = 4,
    Execute = 5,
    Verify = 6,
}

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaskStatus {
    Pending = 0,
    Running = 1,
    WaitingApproval = 2,
    Completed = 3,
    Failed = 4,
    RolledBack = 5,
}

/// Pass state by immutable object reference + version rather than copying bulk blobs into prompts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StateObjectRef {
    pub object_id: ObjectId,
    pub version: ObjectVersion,
    pub content_digest: [u8; 32],
}

/// Structured diff between baseline and candidate test runs (avoids noisy raw terminal logs).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TestReportDiff {
    pub total_tests: u32,
    pub newly_passing: u32,
    pub newly_failing: u32,
    pub unchanged_failing: u32,
    pub evidence_digest: [u8; 32],
}

impl TestReportDiff {
    #[must_use]
    pub const fn has_regressions(&self) -> bool {
        self.newly_failing > 0
    }
}

/// First-class 8-dimension kernel/runtime task metadata visible to both Human & AI Agent subjects.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskSystemView {
    pub task_id: u64,
    pub owner_principal_id: u32,
    pub status: TaskStatus,
    pub layer: OperationIrLayer,
    pub budget_bytes_used: u64,
    pub policy_epoch: u64,
    pub target_refs: Vec<StateObjectRef>,
    pub evidence_hash: [u8; 32],
    pub rollback_handle: Option<u64>,
}

impl TaskSystemView {
    #[must_use]
    pub fn new(task_id: u64, owner_principal_id: u32, policy_epoch: u64) -> Self {
        Self {
            task_id,
            owner_principal_id,
            status: TaskStatus::Pending,
            layer: OperationIrLayer::Intent,
            budget_bytes_used: 0,
            policy_epoch,
            target_refs: Vec::new(),
            evidence_hash: [0u8; 32],
            rollback_handle: None,
        }
    }

    /// Enforce strict step-by-step monotonic advancement across the 6 Operation IR layers.
    pub fn advance_layer(&mut self, next: OperationIrLayer) -> Result<(), KernelErrorCode> {
        let cur = self.layer as u8;
        let tgt = next as u8;
        if tgt != cur + 1 {
            return Err(KernelErrorCode::InvalidRequest);
        }
        self.layer = next;
        self.status = match next {
            OperationIrLayer::Approval => TaskStatus::WaitingApproval,
            OperationIrLayer::Verify => TaskStatus::Completed,
            _ => TaskStatus::Running,
        };
        Ok(())
    }
}
