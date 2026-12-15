//! Non-preemptive asynchronous approval queue (`NonPreemptiveElicitationQueue`) defeating
//! Focus Stealing and Enter Key Trap attacks via cryptographic `(id, args_sha256, confirm_nonce)` binding.

use alloc::borrow::ToOwned;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use serde::{Deserialize, Serialize};

use crate::frame::ElicitationDecision;

/// Default bounded pending elicitation queue depth (fail-closed when full).
pub const DEFAULT_MAX_PENDING_ELICITATIONS: usize = 64;

/// Lifecycle state of an asynchronous approval item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ElicitationState {
    Pending,
    Accepted,
    Declined,
    Cancelled,
    Expired,
    Consumed,
}

/// Cryptographically bound pending human/supervisor approval item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PendingElicitation {
    pub elicitation_id: String,
    pub req_id: String,
    pub session_id: String,
    pub action: String,
    pub args_sha256: [u8; 32],
    pub confirm_nonce: [u8; 16],
    pub created_epoch_secs: u64,
    pub expires_epoch_secs: u64,
    pub state: ElicitationState,
}

/// Typed errors returned by [`NonPreemptiveElicitationQueue`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ElicitationQueueError {
    QueueFull { capacity: usize },
    NotFound(String),
    AlreadyResolved(String),
    Expired(String),
    ArgsHashMismatch,
    NonceMismatch,
    NotAccepted(String),
}

impl fmt::Display for ElicitationQueueError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::QueueFull { capacity } => {
                write!(f, "non-preemptive elicitation queue full (cap={capacity})")
            }
            Self::NotFound(id) => write!(f, "elicitation `{id}` not found"),
            Self::AlreadyResolved(id) => write!(f, "elicitation `{id}` already resolved/consumed"),
            Self::Expired(id) => write!(f, "elicitation `{id}` expired"),
            Self::ArgsHashMismatch => {
                write!(
                    f,
                    "elicitation confirmation args_sha256 mismatch (TOCTOU blocked)"
                )
            }
            Self::NonceMismatch => {
                write!(
                    f,
                    "elicitation confirmation nonce mismatch (blind-enter trap blocked)"
                )
            }
            Self::NotAccepted(id) => write!(f, "elicitation `{id}` has not been accepted"),
        }
    }
}

/// Bounded asynchronous approval queue ensuring confirmation responses strictly bind
/// `elicitation_id + args_sha256 + confirm_nonce` and can be consumed at most once.
#[derive(Debug, Clone)]
pub struct NonPreemptiveElicitationQueue {
    items: Vec<PendingElicitation>,
    max_pending: usize,
}

impl Default for NonPreemptiveElicitationQueue {
    fn default() -> Self {
        Self::with_capacity(DEFAULT_MAX_PENDING_ELICITATIONS)
    }
}

impl NonPreemptiveElicitationQueue {
    #[must_use]
    pub fn with_capacity(max_pending: usize) -> Self {
        Self {
            items: Vec::new(),
            max_pending: max_pending.max(1),
        }
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.items.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    #[must_use]
    pub fn capacity(&self) -> usize {
        self.max_pending
    }

    #[must_use]
    pub fn pending_count(&self) -> usize {
        self.items
            .iter()
            .filter(|i| i.state == ElicitationState::Pending)
            .count()
    }

    /// Reap expired or terminal entries to keep memory strictly bounded.
    pub fn purge_terminal_and_expired(&mut self, now_epoch_secs: u64) {
        for item in &mut self.items {
            if matches!(
                item.state,
                ElicitationState::Pending | ElicitationState::Accepted
            ) && now_epoch_secs > item.expires_epoch_secs
            {
                item.state = ElicitationState::Expired;
            }
        }
        self.items.retain(|i| {
            matches!(
                i.state,
                ElicitationState::Pending | ElicitationState::Accepted
            )
        });
    }

    /// Enqueue a new non-preemptive approval prompt. Fail-closed when pending capacity is full.
    // ALLOW_REASON: binds explicit non-forgeable elicitation metadata fields without intermediate allocation.
    #[allow(clippy::too_many_arguments)]
    pub fn enqueue(
        &mut self,
        elicitation_id: &str,
        req_id: &str,
        session_id: &str,
        action: &str,
        args_sha256: [u8; 32],
        confirm_nonce: [u8; 16],
        now_epoch_secs: u64,
        ttl_secs: u64,
    ) -> Result<&PendingElicitation, ElicitationQueueError> {
        self.purge_terminal_and_expired(now_epoch_secs);
        if let Some(pos) = self.items.iter().position(|i| {
            i.elicitation_id == elicitation_id && i.state == ElicitationState::Pending
        }) {
            return Ok(&self.items[pos]);
        }
        if self.items.len() >= self.max_pending {
            return Err(ElicitationQueueError::QueueFull {
                capacity: self.max_pending,
            });
        }
        let expires_epoch_secs = now_epoch_secs.saturating_add(ttl_secs.max(1));
        self.items.push(PendingElicitation {
            elicitation_id: elicitation_id.to_owned(),
            req_id: req_id.to_owned(),
            session_id: session_id.to_owned(),
            action: action.to_owned(),
            args_sha256,
            confirm_nonce,
            created_epoch_secs: now_epoch_secs,
            expires_epoch_secs,
            state: ElicitationState::Pending,
        });
        let last = self.items.len() - 1;
        Ok(&self.items[last])
    }

    /// Record a supervisor/user response; `Accept` requires exact `args_sha256` + `confirm_nonce` match.
    pub fn respond(
        &mut self,
        elicitation_id: &str,
        decision: ElicitationDecision,
        args_sha256: [u8; 32],
        confirm_nonce: [u8; 16],
        now_epoch_secs: u64,
    ) -> Result<ElicitationState, ElicitationQueueError> {
        let item = self
            .items
            .iter_mut()
            .find(|i| i.elicitation_id == elicitation_id)
            .ok_or_else(|| ElicitationQueueError::NotFound(elicitation_id.to_owned()))?;
        if item.state != ElicitationState::Pending {
            return Err(ElicitationQueueError::AlreadyResolved(
                elicitation_id.to_owned(),
            ));
        }
        if now_epoch_secs > item.expires_epoch_secs {
            item.state = ElicitationState::Expired;
            return Err(ElicitationQueueError::Expired(elicitation_id.to_owned()));
        }
        if decision == ElicitationDecision::Accept {
            if !ct_eq_32(&item.args_sha256, &args_sha256) {
                return Err(ElicitationQueueError::ArgsHashMismatch);
            }
            if !ct_eq_16(&item.confirm_nonce, &confirm_nonce) {
                return Err(ElicitationQueueError::NonceMismatch);
            }
            item.state = ElicitationState::Accepted;
        } else if decision == ElicitationDecision::Decline {
            item.state = ElicitationState::Declined;
        } else {
            item.state = ElicitationState::Cancelled;
        }
        Ok(item.state)
    }

    /// Atomically consume an accepted approval once for the exact matching `args_sha256`.
    /// Immediately transitions the entry to [`ElicitationState::Consumed`] to prevent replay.
    pub fn consume_approved(
        &mut self,
        elicitation_id: &str,
        args_sha256: [u8; 32],
        now_epoch_secs: u64,
    ) -> Result<(), ElicitationQueueError> {
        let item = self
            .items
            .iter_mut()
            .find(|i| i.elicitation_id == elicitation_id)
            .ok_or_else(|| ElicitationQueueError::NotFound(elicitation_id.to_owned()))?;
        if now_epoch_secs > item.expires_epoch_secs {
            item.state = ElicitationState::Expired;
            return Err(ElicitationQueueError::Expired(elicitation_id.to_owned()));
        }
        if item.state != ElicitationState::Accepted {
            return Err(ElicitationQueueError::NotAccepted(
                elicitation_id.to_owned(),
            ));
        }
        if !ct_eq_32(&item.args_sha256, &args_sha256) {
            return Err(ElicitationQueueError::ArgsHashMismatch);
        }
        item.state = ElicitationState::Consumed;
        Ok(())
    }

    #[must_use]
    pub fn get(&self, elicitation_id: &str) -> Option<&PendingElicitation> {
        self.items
            .iter()
            .find(|i| i.elicitation_id == elicitation_id)
    }
}

/// Constant-time 32-byte digest comparison (avoids early-exit timing side channels).
#[inline]
const fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u64;
    diff |= u64::from_le_bytes([a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7]])
        ^ u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
    diff |= u64::from_le_bytes([a[8], a[9], a[10], a[11], a[12], a[13], a[14], a[15]])
        ^ u64::from_le_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]);
    diff |= u64::from_le_bytes([a[16], a[17], a[18], a[19], a[20], a[21], a[22], a[23]])
        ^ u64::from_le_bytes([b[16], b[17], b[18], b[19], b[20], b[21], b[22], b[23]]);
    diff |= u64::from_le_bytes([a[24], a[25], a[26], a[27], a[28], a[29], a[30], a[31]])
        ^ u64::from_le_bytes([b[24], b[25], b[26], b[27], b[28], b[29], b[30], b[31]]);
    diff == 0
}

/// Constant-time 16-byte nonce comparison (avoids early-exit timing side channels).
#[inline]
const fn ct_eq_16(a: &[u8; 16], b: &[u8; 16]) -> bool {
    let lo = u64::from_le_bytes([a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7]])
        ^ u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
    let hi = u64::from_le_bytes([a[8], a[9], a[10], a[11], a[12], a[13], a[14], a[15]])
        ^ u64::from_le_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]);
    (lo | hi) == 0
}
