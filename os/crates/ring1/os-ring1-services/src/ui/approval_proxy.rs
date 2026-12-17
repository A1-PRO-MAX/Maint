//! Dedicated Ring 1 approval proxy: builds 184-byte `ElicitationRespondPayloadV2` frames
//! bound to kernel nonces and hashes, strictly isolated from ordinary caller sessions.

use core::fmt;

use os_abi::constants::{RING0_APPROVAL_DECISION_APPROVE, RING0_APPROVAL_DECISION_DENY};
use os_abi::error::KernelErrorCode;
use os_abi::mcp_payload::ElicitationRespondPayloadV2;
use os_abi::native_bus::{ApprovalAuthority, approval_action_sha256};

/// Redacted structured prompt delivered exclusively to a trusted supervisor approval UI.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ApprovalPromptView {
    pub approval_id: u64,
    pub policy_epoch: u64,
    pub session_badge: u64,
    pub domain_id: u16,
    pub operation_id: u32,
    pub bound_uri_sha256: [u8; 32],
    pub bound_args_sha256: [u8; 32],
    pub bound_profile_sha256: [u8; 32],
    nonce: [u8; 16],
}

impl fmt::Debug for ApprovalPromptView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApprovalPromptView")
            .field("approval_id", &self.approval_id)
            .field("policy_epoch", &self.policy_epoch)
            .field("session_badge", &self.session_badge)
            .field("domain_id", &self.domain_id)
            .field("operation_id", &self.operation_id)
            .field("nonce", &"<redacted>")
            .finish()
    }
}

/// Input specification for constructing a redacted [`ApprovalPromptView`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApprovalPromptSpec {
    pub approval_id: u64,
    pub policy_epoch: u64,
    pub session_badge: u64,
    pub domain_id: u16,
    pub operation_id: u32,
    pub bound_uri_sha256: [u8; 32],
    pub bound_args_sha256: [u8; 32],
    pub bound_profile_sha256: [u8; 32],
    pub nonce: [u8; 16],
}

impl ApprovalPromptView {
    #[must_use]
    pub const fn from_spec(spec: ApprovalPromptSpec) -> Self {
        Self {
            approval_id: spec.approval_id,
            policy_epoch: spec.policy_epoch,
            session_badge: spec.session_badge,
            domain_id: spec.domain_id,
            operation_id: spec.operation_id,
            bound_uri_sha256: spec.bound_uri_sha256,
            bound_args_sha256: spec.bound_args_sha256,
            bound_profile_sha256: spec.bound_profile_sha256,
            nonce: spec.nonce,
        }
    }

    /// Build a CRC32C-sealed 184-byte `ElicitationRespondPayloadV2` for Ring 0 submission.
    /// Requires non-`None` [`ApprovalAuthority`]; ordinary callers cannot mint responses.
    pub fn build_response(
        &self,
        authority: ApprovalAuthority,
        approve: bool,
    ) -> Result<ElicitationRespondPayloadV2, KernelErrorCode> {
        if authority == ApprovalAuthority::None {
            return Err(KernelErrorCode::PermissionDenied);
        }
        if self.approval_id == 0 || self.session_badge == 0 || self.domain_id == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        let raw = ElicitationRespondPayloadV2 {
            approval_id: self.approval_id,
            policy_epoch: self.policy_epoch,
            session_badge: self.session_badge,
            decision: if approve {
                RING0_APPROVAL_DECISION_APPROVE
            } else {
                RING0_APPROVAL_DECISION_DENY
            },
            reserved0: [0; 7],
            bound_action_sha256: approval_action_sha256(self.domain_id, self.operation_id),
            bound_uri_sha256: self.bound_uri_sha256,
            bound_args_sha256: self.bound_args_sha256,
            bound_profile_sha256: self.bound_profile_sha256,
            nonce: self.nonce,
            crc32c: 0,
            reserved1: 0,
        };
        let bytes = raw.to_le_bytes();
        ElicitationRespondPayloadV2::parse(&bytes)
    }
}

/// Bounded Ring 1 queue staging pending approval prompts for the human supervisor endpoint.
#[derive(Debug, Clone)]
pub struct ApprovalProxyQueue<const N: usize> {
    slots: [Option<ApprovalPromptView>; N],
}

impl<const N: usize> Default for ApprovalProxyQueue<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> ApprovalProxyQueue<N> {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            slots: [const { None }; N],
        }
    }

    #[must_use]
    pub fn pending_count(&self) -> usize {
        self.slots.iter().filter(|s| s.is_some()).count()
    }

    pub fn enqueue(&mut self, prompt: ApprovalPromptView) -> Result<(), KernelErrorCode> {
        if prompt.approval_id == 0 || prompt.session_badge == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        if self
            .slots
            .iter()
            .any(|s| s.is_some_and(|p| p.approval_id == prompt.approval_id))
        {
            return Err(KernelErrorCode::ApprovalConflict);
        }
        let Some(slot) = self.slots.iter_mut().find(|s| s.is_none()) else {
            return Err(KernelErrorCode::ApprovalQueueFull);
        };
        *slot = Some(prompt);
        Ok(())
    }

    /// Consume a staged prompt and produce a sealed 184-byte response for the supervisor.
    pub fn decide(
        &mut self,
        authority: ApprovalAuthority,
        approval_id: u64,
        approve: bool,
    ) -> Result<ElicitationRespondPayloadV2, KernelErrorCode> {
        if authority == ApprovalAuthority::None {
            return Err(KernelErrorCode::PermissionDenied);
        }
        let Some(slot) = self
            .slots
            .iter_mut()
            .find(|s| s.is_some_and(|p| p.approval_id == approval_id))
        else {
            return Err(KernelErrorCode::ResourceNotFound);
        };
        let Some(prompt) = *slot else {
            return Err(KernelErrorCode::ResourceNotFound);
        };
        let response = prompt.build_response(authority, approve)?;
        *slot = None;
        Ok(response)
    }
}
