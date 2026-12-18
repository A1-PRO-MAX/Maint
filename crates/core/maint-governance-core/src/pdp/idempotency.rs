//! Compact `#![no_std]` + `alloc` FIFO idempotency ledger with single-allocation `Arc<str>` key/session sharing.

use alloc::borrow::ToOwned;
use alloc::collections::{BTreeMap, VecDeque};
use alloc::string::String;
use alloc::sync::Arc;
use maint_primitives::limits;

use super::errors::GovernanceErrorCode;
use super::ledger::KernelConsumedReceipt;

/// Outcome of consulting a bounded [`IdempotencyLedger`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdempotencyLookup {
    Fresh,
    Replay(KernelConsumedReceipt),
    Conflict {
        key: String,
        prior_args_sha256: String,
    },
}

#[derive(Debug, Clone)]
struct IdempotencySlot {
    key: Arc<str>,
    session_id: Arc<str>,
    args_sha256: String,
    receipt: KernelConsumedReceipt,
}

/// Pure `#![no_std]` + `alloc` bounded FIFO idempotency ledger preventing duplicate AI-Agent retries.
///
/// Uses a contiguous `VecDeque<IdempotencySlot>` indexed by monotonic sequence offset so key/session
/// strings are stored once via `Arc<str>` (eliminating redundant multi-`BTreeMap` `String` copies).
#[derive(Debug, Clone)]
pub struct IdempotencyLedger {
    max_entries: usize,
    max_per_session: usize,
    head_seq: u64,
    slots: VecDeque<IdempotencySlot>,
    key_index: BTreeMap<Arc<str>, u64>,
    session_counts: BTreeMap<Arc<str>, usize>,
}

impl Default for IdempotencyLedger {
    fn default() -> Self {
        Self::with_capacity(limits::IDEMPOTENCY_DEFAULT_CAPACITY)
    }
}

impl IdempotencyLedger {
    #[must_use]
    pub fn with_capacity(max_entries: usize) -> Self {
        let cap = max_entries.clamp(
            limits::IDEMPOTENCY_MIN_CAPACITY,
            limits::IDEMPOTENCY_MAX_CAPACITY,
        );
        let max_per_session = (cap / 4).clamp(
            limits::IDEMPOTENCY_MIN_CAPACITY,
            limits::IDEMPOTENCY_MAX_PER_SESSION_CAP,
        );
        Self::with_quotas(cap, max_per_session)
    }

    #[must_use]
    pub fn with_quotas(max_entries: usize, max_per_session: usize) -> Self {
        let cap = max_entries.clamp(
            limits::IDEMPOTENCY_MIN_CAPACITY,
            limits::IDEMPOTENCY_MAX_CAPACITY,
        );
        let per_session = max_per_session.clamp(1, cap);
        Self {
            max_entries: cap,
            max_per_session: per_session,
            head_seq: 0,
            slots: VecDeque::with_capacity(cap.min(limits::IDEMPOTENCY_DEFAULT_CAPACITY)),
            key_index: BTreeMap::new(),
            session_counts: BTreeMap::new(),
        }
    }

    #[must_use]
    pub const fn max_per_session(&self) -> usize {
        self.max_per_session
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.slots.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.slots.is_empty()
    }

    #[must_use]
    pub fn lookup(&self, key: &str, args_sha256: &str) -> IdempotencyLookup {
        let Some(&seq) = self.key_index.get(key) else {
            return IdempotencyLookup::Fresh;
        };
        let Some(idx) = seq.checked_sub(self.head_seq).map(|d| d as usize) else {
            return IdempotencyLookup::Fresh;
        };
        let Some(slot) = self.slots.get(idx) else {
            return IdempotencyLookup::Fresh;
        };
        if slot.args_sha256 == args_sha256 {
            IdempotencyLookup::Replay(slot.receipt.clone())
        } else {
            IdempotencyLookup::Conflict {
                key: key.to_owned(),
                prior_args_sha256: slot.args_sha256.clone(),
            }
        }
    }

    /// Record an idempotency entry enforcing both the global FIFO bound and the
    /// per-session quota (fail-closed `QuotaExceeded`; no cross-session eviction pressure).
    pub fn record_for_session(
        &mut self,
        session_id: &str,
        key: String,
        args_sha256: String,
        receipt: KernelConsumedReceipt,
    ) -> Result<(), GovernanceErrorCode> {
        if let Some(&seq) = self.key_index.get(key.as_str())
            && let Some(idx) = seq.checked_sub(self.head_seq).map(|d| d as usize)
            && let Some(slot) = self.slots.get_mut(idx)
        {
            slot.args_sha256 = args_sha256;
            slot.receipt = receipt;
            return Ok(());
        }

        let used = self.session_counts.get(session_id).copied().unwrap_or(0);
        let self_evict_frees = self.slots.len() >= self.max_entries
            && self
                .slots
                .front()
                .is_some_and(|front| front.session_id.as_ref() == session_id);
        if used >= self.max_per_session && !self_evict_frees {
            return Err(GovernanceErrorCode::QuotaExceeded);
        }

        while self.slots.len() >= self.max_entries {
            if let Some(evicted) = self.slots.pop_front() {
                self.head_seq = self.head_seq.saturating_add(1);
                self.key_index.remove(evicted.key.as_ref());
                if let Some(count) = self.session_counts.get_mut(evicted.session_id.as_ref()) {
                    if *count <= 1 {
                        self.session_counts.remove(evicted.session_id.as_ref());
                    } else {
                        *count -= 1;
                    }
                }
            }
        }

        let sess_arc = match self.session_counts.get_key_value(session_id) {
            Some((existing, _)) => Arc::clone(existing),
            None => Arc::from(session_id),
        };
        let key_arc: Arc<str> = Arc::from(key);
        let seq = self.head_seq.saturating_add(self.slots.len() as u64);
        self.slots.push_back(IdempotencySlot {
            key: Arc::clone(&key_arc),
            session_id: Arc::clone(&sess_arc),
            args_sha256,
            receipt,
        });
        self.key_index.insert(key_arc, seq);
        *self.session_counts.entry(sess_arc).or_insert(0) += 1;
        Ok(())
    }

    /// Record keyed by the receipt's `principal_id`, enforcing the per-session quota.
    pub fn record(
        &mut self,
        key: String,
        args_sha256: String,
        receipt: KernelConsumedReceipt,
    ) -> Result<(), GovernanceErrorCode> {
        let session_id = receipt.principal_id.clone();
        self.record_for_session(&session_id, key, args_sha256, receipt)
    }
}
