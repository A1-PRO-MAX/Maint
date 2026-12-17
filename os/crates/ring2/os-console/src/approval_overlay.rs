//! Trusted Human Approval Card Overlay (`ApprovalCardOverlay`, `#![no_std]`, zero alloc).
//!
//! Strictly enforces D1 (#102) anti-focus-stealing and anti-stale-Enter invariants:
//! - Every modal open binds to a fresh compositor `focus_generation` and arming delay ticks.
//! - Any buffered keystroke from an earlier `focus_generation` is rejected immediately.
//! - Raw `Enter` is NEVER allowed to approve a destructive T2 action; requires explicit `[A]`/`[D]`.

use os_abi::bus_payload::ElicitationRespondPayloadV2;
use os_abi::constants::{RING0_APPROVAL_ARM_DELAY_TICKS, RING0_KEY_ENTER, RING0_KEY_ESC};
use os_abi::error::KernelErrorCode;
use os_abi::input_abi::{KeyActionV2, KeyEventV2};
use os_abi::native_bus::ApprovalAuthority;

use crate::approval_proxy::ApprovalPromptView;

/// Result of routing a hardware keyboard event into [`ApprovalCardOverlay`].
// ALLOW_REASON: `#![no_std]` zero-alloc Ring 2 return enum cannot `Box` the 184B `ElicitationRespondPayloadV2` payload.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalKeyOutcome {
    Inactive,
    RejectedStaleFocus,
    IgnoredArmingDelay,
    IgnoredEnterForbidden,
    IgnoredNonDecisionKey,
    Decided(ElicitationRespondPayloadV2),
    AuthorityDenied(KernelErrorCode),
}

/// Isolated modal state for a single active trusted human T2 approval card.
#[derive(Debug, Clone, Copy)]
pub struct ApprovalCardOverlay {
    active_prompt: Option<ApprovalPromptView>,
    armed_focus_gen: u64,
    armed_after_tick: u64,
    stale_focus_rejections: u64,
    enter_rejections: u64,
}

impl Default for ApprovalCardOverlay {
    fn default() -> Self {
        Self::new()
    }
}

impl ApprovalCardOverlay {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            active_prompt: None,
            armed_focus_gen: 0,
            armed_after_tick: 0,
            stale_focus_rejections: 0,
            enter_rejections: 0,
        }
    }

    #[inline(always)]
    #[must_use]
    pub const fn is_active(&self) -> bool {
        self.active_prompt.is_some()
    }

    #[must_use]
    pub const fn active_prompt(&self) -> Option<&ApprovalPromptView> {
        self.active_prompt.as_ref()
    }

    #[must_use]
    pub const fn armed_focus_gen(&self) -> u64 {
        self.armed_focus_gen
    }

    #[must_use]
    pub const fn stale_focus_rejections(&self) -> u64 {
        self.stale_focus_rejections
    }

    #[must_use]
    pub const fn enter_rejections(&self) -> u64 {
        self.enter_rejections
    }

    /// Open (or replace) the trusted approval overlay bound to a new monotonic `focus_gen`.
    /// Any content replacement requires a strictly higher `focus_gen` to invalidate old gestures.
    pub fn open(
        &mut self,
        prompt: ApprovalPromptView,
        new_focus_gen: u64,
        now_tick: u64,
    ) -> Result<(), KernelErrorCode> {
        if new_focus_gen <= self.armed_focus_gen {
            return Err(KernelErrorCode::InvalidGeneration);
        }
        self.active_prompt = Some(prompt);
        self.armed_focus_gen = new_focus_gen;
        self.armed_after_tick = now_tick.saturating_add(RING0_APPROVAL_ARM_DELAY_TICKS);
        Ok(())
    }

    pub fn dismiss(&mut self) {
        self.active_prompt = None;
    }

    /// Process one focus-tagged keyboard event against the trusted approval overlay.
    pub fn handle_key_event(
        &mut self,
        ev: KeyEventV2,
        now_tick: u64,
        authority: ApprovalAuthority,
    ) -> ApprovalKeyOutcome {
        let Some(prompt) = self.active_prompt else {
            return ApprovalKeyOutcome::Inactive;
        };
        if ev.action != KeyActionV2::Press as u8 {
            return ApprovalKeyOutcome::IgnoredNonDecisionKey;
        }
        if ev.focus_generation != self.armed_focus_gen {
            self.stale_focus_rejections = self.stale_focus_rejections.saturating_add(1);
            return ApprovalKeyOutcome::RejectedStaleFocus;
        }
        if now_tick < self.armed_after_tick {
            return ApprovalKeyOutcome::IgnoredArmingDelay;
        }
        if ev.keycode == RING0_KEY_ENTER || ev.utf8_scalar == u32::from(b'\n') {
            self.enter_rejections = self.enter_rejections.saturating_add(1);
            return ApprovalKeyOutcome::IgnoredEnterForbidden;
        }
        let decision = if ev.utf8_scalar == u32::from(b'a') || ev.utf8_scalar == u32::from(b'A') {
            Some(true)
        } else if ev.keycode == RING0_KEY_ESC
            || ev.utf8_scalar == u32::from(b'd')
            || ev.utf8_scalar == u32::from(b'D')
        {
            Some(false)
        } else {
            None
        };
        let Some(approve) = decision else {
            return ApprovalKeyOutcome::IgnoredNonDecisionKey;
        };
        match prompt.build_response(authority, approve) {
            Ok(resp) => {
                self.active_prompt = None;
                ApprovalKeyOutcome::Decided(resp)
            }
            Err(err) => ApprovalKeyOutcome::AuthorityDenied(err),
        }
    }
}
