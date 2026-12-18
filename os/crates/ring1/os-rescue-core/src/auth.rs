//! Offline local challenge-response authenticator for local rescue recovery (zero network).

use os_abi::constants::{RING0_DOM_RESCUE_AUTH1, RING0_RESCUE_NONCE_BYTES};
use os_abi::crypto::{ct_eq, domain_hash, is_entropy_healthy};
use os_abi::error::KernelErrorCode;

pub const MAX_AUTH_FAILURES: u8 = 3;

/// Compute canonical domain-separated challenge-response digest (`R0RESCUE-AUTH1`).
#[must_use]
pub fn compute_challenge_response(
    recovery_secret: &[u8; 32],
    nonce: &[u8; 32],
    session_counter: u64,
) -> [u8; 32] {
    let mut material = [0u8; 72];
    material[0..32].copy_from_slice(recovery_secret);
    material[32..64].copy_from_slice(nonce);
    material[64..72].copy_from_slice(&session_counter.to_le_bytes());
    domain_hash(RING0_DOM_RESCUE_AUTH1, &material)
}

/// Offline challenge-response state machine with constant-time verify & brute-force lockout.
#[derive(Debug, Clone)]
pub struct OfflineRescueAuth {
    expected_secret: [u8; 32],
    active_nonce: Option<[u8; RING0_RESCUE_NONCE_BYTES]>,
    session_counter: u64,
    authenticated: bool,
    failed_attempts: u8,
}

impl OfflineRescueAuth {
    #[must_use]
    pub const fn new(expected_secret: [u8; 32]) -> Self {
        Self {
            expected_secret,
            active_nonce: None,
            session_counter: 0,
            authenticated: false,
            failed_attempts: 0,
        }
    }

    #[must_use]
    pub const fn is_authenticated(&self) -> bool {
        self.authenticated
    }

    #[must_use]
    pub const fn is_locked_out(&self) -> bool {
        self.failed_attempts >= MAX_AUTH_FAILURES
    }

    /// Issue a fresh single-use 32-byte challenge nonce bound to a monotonic `session_counter`.
    pub fn issue_challenge(
        &mut self,
        fresh_nonce: [u8; RING0_RESCUE_NONCE_BYTES],
    ) -> Result<([u8; RING0_RESCUE_NONCE_BYTES], u64), KernelErrorCode> {
        if self.is_locked_out() {
            return Err(KernelErrorCode::PermissionDenied);
        }
        if !is_entropy_healthy(&fresh_nonce) {
            return Err(KernelErrorCode::EntropyUnavailable);
        }
        self.session_counter = self
            .session_counter
            .checked_add(1)
            .ok_or(KernelErrorCode::ReceiptSeqOverflow)?;
        self.active_nonce = Some(fresh_nonce);
        self.authenticated = false;
        Ok((fresh_nonce, self.session_counter))
    }

    /// Verify a presented 32-byte response in constant time; consumes nonce to prevent replay.
    pub fn verify_response(&mut self, presented: &[u8; 32]) -> Result<(), KernelErrorCode> {
        if self.is_locked_out() {
            return Err(KernelErrorCode::PermissionDenied);
        }
        let Some(mut active_nonce) = self.active_nonce.take() else {
            return Err(KernelErrorCode::InvalidRequest);
        };
        let expected =
            compute_challenge_response(&self.expected_secret, &active_nonce, self.session_counter);
        // Zeroize local nonce copy regardless of pass/fail so replays are impossible.
        active_nonce.fill(0);
        if ct_eq(presented, &expected) {
            self.authenticated = true;
            self.failed_attempts = 0;
            Ok(())
        } else {
            self.authenticated = false;
            self.failed_attempts = self.failed_attempts.saturating_add(1);
            Err(KernelErrorCode::PermissionDenied)
        }
    }

    pub fn deauthenticate(&mut self) {
        self.authenticated = false;
    }
}
