//! Trusted Path anti-enter-trap approval dialog, Focus-Free parallel edit locks, and GOP rescue frontend.

use std::collections::{BTreeMap, VecDeque};

use os_abi::error::KernelErrorCode;
use os_abi::rescue_port::{RESCUE_MAX_FRAME_BYTES, RescueTransportPort};

/// Minimum human deliberation window (600 ms) rejecting accidental Enter/Space keystrokes.
pub const ANTI_ENTER_TRAP_COOLDOWN_MS: u64 = 600;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalGesture {
    /// Accidental/ambient keyboard Enter or Space while typing in another window — ALWAYS rejected.
    AccidentalEnterOrSpace,
    /// Explicit non-auto-focused Trusted Path button/hotkey gesture bound to exact summary digest.
    ExplicitTrustedConfirm([u8; 32]),
    /// Explicit human rejection.
    ExplicitDeny,
}

/// Trusted Path compositor approval dialog enforcing anti-enter-trap and digest binding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrustedApprovalDialog {
    pub approval_id: u64,
    pub shown_at_ms: u64,
    pub summary_digest: [u8; 32],
    pub decided: Option<bool>,
}

impl TrustedApprovalDialog {
    #[must_use]
    pub const fn present(approval_id: u64, shown_at_ms: u64, summary_digest: [u8; 32]) -> Self {
        Self {
            approval_id,
            shown_at_ms,
            summary_digest,
            decided: None,
        }
    }

    /// Evaluate a human input gesture against anti-enter-trap cooldown & immutable digest binding.
    pub fn handle_gesture(
        &mut self,
        now_ms: u64,
        gesture: ApprovalGesture,
    ) -> Result<bool, KernelErrorCode> {
        if self.decided.is_some() {
            return Err(KernelErrorCode::ApprovalConsumed);
        }
        match gesture {
            ApprovalGesture::AccidentalEnterOrSpace => Err(KernelErrorCode::PermissionDenied),
            ApprovalGesture::ExplicitDeny => {
                self.decided = Some(false);
                Ok(false)
            }
            ApprovalGesture::ExplicitTrustedConfirm(digest) => {
                if now_ms.saturating_sub(self.shown_at_ms) < ANTI_ENTER_TRAP_COOLDOWN_MS {
                    return Err(KernelErrorCode::PermissionDenied);
                }
                if !os_abi::crypto::ct_eq(&digest, &self.summary_digest) {
                    return Err(KernelErrorCode::IdentityMismatch);
                }
                self.decided = Some(true);
                Ok(true)
            }
        }
    }
}

/// Focus-Free compositor workspace: background AI agents edit target objects through explicit
/// non-focus-stealing surface leases while human window focus remains strictly untouched.
#[derive(Debug, Clone, Default)]
pub struct FocusFreeWorkspace {
    human_focused_window: Option<u32>,
    agent_active_objects: BTreeMap<u64, u32>,
}

impl FocusFreeWorkspace {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_human_focus(&mut self, window_id: u32) {
        self.human_focused_window = Some(window_id);
    }

    #[must_use]
    pub const fn human_focused_window(&self) -> Option<u32> {
        self.human_focused_window
    }

    /// Acquire a background agent edit lease on `object_id` WITHOUT touching `human_focused_window`.
    pub fn acquire_background_agent_edit(
        &mut self,
        agent_id: u32,
        object_id: u64,
    ) -> Result<(), KernelErrorCode> {
        if agent_id == 0 || object_id == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        if let Some(&holder) = self.agent_active_objects.get(&object_id)
            && holder != agent_id
        {
            return Err(KernelErrorCode::ProviderConflict);
        }
        self.agent_active_objects.insert(object_id, agent_id);
        Ok(())
    }

    pub fn release_background_agent_edit(&mut self, agent_id: u32, object_id: u64) {
        if self.agent_active_objects.get(&object_id) == Some(&agent_id) {
            self.agent_active_objects.remove(&object_id);
        }
    }
}

/// Phase 5 UEFI GOP / compositor rescue frontend adapter implementing arch-neutral `RescueTransportPort`.
#[derive(Debug, Default)]
pub struct GopRescueTransport {
    framebuffer_width: u32,
    framebuffer_height: u32,
    inbound: VecDeque<Vec<u8>>,
    outbound: VecDeque<Vec<u8>>,
}

impl GopRescueTransport {
    #[must_use]
    pub fn new(width: u32, height: u32) -> Self {
        Self {
            framebuffer_width: width,
            framebuffer_height: height,
            inbound: VecDeque::new(),
            outbound: VecDeque::new(),
        }
    }

    #[must_use]
    pub const fn resolution(&self) -> (u32, u32) {
        (self.framebuffer_width, self.framebuffer_height)
    }

    pub fn enqueue_user_frame(&mut self, encoded_frame: &[u8]) {
        self.inbound.push_back(encoded_frame.to_vec());
    }

    pub fn dequeue_rendered_reply(&mut self) -> Option<Vec<u8>> {
        self.outbound.pop_front()
    }
}

impl RescueTransportPort for GopRescueTransport {
    type Error = KernelErrorCode;

    fn write_frame(&mut self, encoded_frame: &[u8]) -> Result<(), Self::Error> {
        if encoded_frame.is_empty() || encoded_frame.len() > RESCUE_MAX_FRAME_BYTES {
            return Err(KernelErrorCode::InvalidLength);
        }
        self.outbound.push_back(encoded_frame.to_vec());
        Ok(())
    }

    fn read_frame(&mut self, out: &mut [u8]) -> Result<Option<usize>, Self::Error> {
        let Some(frame) = self.inbound.pop_front() else {
            return Ok(None);
        };
        if frame.len() > out.len() {
            return Err(KernelErrorCode::BufferTooSmall);
        }
        out[..frame.len()].copy_from_slice(&frame);
        Ok(Some(frame.len()))
    }

    fn flush(&mut self) -> Result<(), Self::Error> {
        Ok(())
    }
}
