//! Bounded idempotency and commit-receipt table for crash/reply-drop recovery.
//!
//! Receipts are scoped by `(boot_generation, session_badge, domain_id, tool_id, uri_sha256,
//! idempotency_key)`. `phase` tracks authoritative commit state separately from
//! `delivery_confirmed`, so a caller whose reply was dropped can query the receipt without
//! re-executing a committed side effect.

use maint_ring0_abi::crypto::ct_eq;
use maint_ring0_abi::error::KernelErrorCode;
use maint_ring0_abi::native_bus::OperationPhase;

/// Scoped idempotency key preventing cross-boot, cross-session, or cross-URI collisions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ReceiptKey {
    pub boot_generation: u64,
    pub session_badge: u64,
    pub domain_id: u16,
    pub tool_id: u32,
    pub uri_sha256: [u8; 32],
    pub idempotency_key: u64,
}

/// Authoritative commit and delivery receipt stored inside the TCB.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReceiptEntry {
    pub key: ReceiptKey,
    pub intent_sha256: [u8; 32],
    pub phase: OperationPhase,
    pub status: KernelErrorCode,
    pub receipt_seq: u64,
    pub audit_chain_prefix: u32,
    pub approval_id: u64,
    pub permit_id: u64,
    pub rev_before: u64,
    pub rev_after: u64,
    pub delivery_confirmed: bool,
    pub updated_tick: u64,
}

impl ReceiptEntry {
    const fn empty() -> Self {
        Self {
            key: ReceiptKey {
                boot_generation: 0,
                session_badge: 0,
                domain_id: 0,
                tool_id: 0,
                uri_sha256: [0; 32],
                idempotency_key: 0,
            },
            intent_sha256: [0; 32],
            phase: OperationPhase::Unknown,
            status: KernelErrorCode::Ok,
            receipt_seq: 0,
            audit_chain_prefix: 0,
            approval_id: 0,
            permit_id: 0,
            rev_before: 0,
            rev_after: 0,
            delivery_confirmed: false,
            updated_tick: 0,
        }
    }
}

/// Result of checking a scoped idempotency key against existing kernel receipts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdempotencyCheck<'a> {
    Fresh,
    Replay(&'a ReceiptEntry),
    Conflict,
}

/// Bounded zero-alloc kernel receipt table.
#[derive(Debug, Clone)]
pub struct ReceiptTable<const N: usize> {
    entries: [ReceiptEntry; N],
    occupied: [bool; N],
    active_count: usize,
}

impl<const N: usize> Default for ReceiptTable<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> ReceiptTable<N> {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: [const { ReceiptEntry::empty() }; N],
            occupied: [false; N],
            active_count: 0,
        }
    }

    #[must_use]
    pub const fn len(&self) -> usize {
        self.active_count
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.active_count == 0
    }

    fn find_index(&self, key: &ReceiptKey) -> Option<usize> {
        if self.active_count == 0 || key.idempotency_key == 0 || key.session_badge == 0 {
            return None;
        }
        // Entropy-first comparison short-circuits mismatches on `idempotency_key` before 32B hash.
        (0..N).find(|&idx| {
            self.occupied[idx]
                && self.entries[idx].key.idempotency_key == key.idempotency_key
                && self.entries[idx].key == *key
        })
    }

    #[must_use]
    pub fn lookup(&self, key: &ReceiptKey) -> Option<&ReceiptEntry> {
        let idx = self.find_index(key)?;
        Some(&self.entries[idx])
    }

    /// Check whether `key` is fresh, an identical idempotent replay, or a conflicting reuse.
    #[must_use]
    pub fn check_idempotency<'a>(
        &'a self,
        key: &ReceiptKey,
        intent_sha256: &[u8; 32],
    ) -> IdempotencyCheck<'a> {
        let Some(existing) = self.lookup(key) else {
            return IdempotencyCheck::Fresh;
        };
        if ct_eq(&existing.intent_sha256, intent_sha256) {
            IdempotencyCheck::Replay(existing)
        } else {
            IdempotencyCheck::Conflict
        }
    }

    /// True iff inserting/updating `key` is guaranteed to succeed without overflowing unconfirmed
    /// receipts (allows pre-check BEFORE consuming permit, budget, or approval).
    #[must_use]
    pub fn can_record(&self, key: &ReceiptKey) -> bool {
        if key.idempotency_key == 0 {
            return true;
        }
        if self.find_index(key).is_some() {
            return true;
        }
        if self.active_count < N {
            return true;
        }
        (0..N).any(|idx| {
            self.occupied[idx]
                && self.entries[idx].delivery_confirmed
                && self.entries[idx].phase.is_terminal()
        })
    }

    /// Record or update a receipt; if full, evicts only the oldest confirmed terminal receipt.
    pub fn record(&mut self, entry: ReceiptEntry) -> Result<(), KernelErrorCode> {
        if entry.key.idempotency_key == 0 || entry.key.session_badge == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        if let Some(idx) = self.find_index(&entry.key) {
            self.entries[idx] = entry;
            return Ok(());
        }
        if self.active_count < N
            && let Some(idx) = (0..N).find(|&i| !self.occupied[i])
        {
            self.entries[idx] = entry;
            self.occupied[idx] = true;
            self.active_count += 1;
            return Ok(());
        }
        // Evict only the oldest confirmed terminal slot; never evict unconfirmed/in-flight work.
        let mut evict: Option<(usize, u64)> = None;
        for idx in 0..N {
            if self.occupied[idx]
                && self.entries[idx].delivery_confirmed
                && self.entries[idx].phase.is_terminal()
                && evict.is_none_or(|(_, tick)| self.entries[idx].updated_tick < tick)
            {
                evict = Some((idx, self.entries[idx].updated_tick));
            }
        }
        let Some((idx, _)) = evict else {
            return Err(KernelErrorCode::QuotaExceeded);
        };
        self.entries[idx] = entry;
        self.occupied[idx] = true;
        Ok(())
    }

    /// Mark an existing receipt as delivered to the caller after reply encoding succeeds.
    pub fn confirm_delivery(&mut self, key: &ReceiptKey) -> Result<(), KernelErrorCode> {
        let Some(idx) = self.find_index(key) else {
            return Err(KernelErrorCode::ResourceNotFound);
        };
        self.entries[idx].delivery_confirmed = true;
        Ok(())
    }
}
