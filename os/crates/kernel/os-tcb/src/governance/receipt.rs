//! Bounded SoA idempotency and commit-receipt table for crash/reply-drop recovery.
//!
//! Hot lookup metadata (`idemp_keys: [u64; N]`, `occupied_mask: u64`,
//! `confirmed_terminal_mask: u64`) is packed separately from the cold 152 B `ReceiptEntry`
//! array so a 32-slot miss scan touches at most 4 cache lines (<= 25 ns).

use os_abi::crypto::ct_eq;
use os_abi::error::KernelErrorCode;
use os_abi::native_bus::OperationPhase;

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

    #[inline]
    const fn is_confirmed_terminal(&self) -> bool {
        self.delivery_confirmed && self.phase.is_terminal()
    }
}

/// Result of checking a scoped idempotency key against existing kernel receipts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdempotencyCheck<'a> {
    Fresh,
    Replay(&'a ReceiptEntry),
    Conflict,
}

const fn valid_slot_mask<const N: usize>() -> u64 {
    assert!(N <= 64);
    if N == 64 {
        u64::MAX
    } else if N == 0 {
        0
    } else {
        (1u64 << N) - 1
    }
}

/// Bounded zero-alloc SoA kernel receipt table (`N <= 64`).
#[derive(Debug, Clone)]
pub struct ReceiptTable<const N: usize> {
    idemp_keys: [u64; N],
    occupied_mask: u64,
    confirmed_terminal_mask: u64,
    active_count: usize,
    entries: [ReceiptEntry; N],
}

impl<const N: usize> Default for ReceiptTable<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> ReceiptTable<N> {
    const VALID_MASK: u64 = valid_slot_mask::<N>();

    #[must_use]
    pub const fn new() -> Self {
        let _ = Self::VALID_MASK;
        Self {
            idemp_keys: [0u64; N],
            occupied_mask: 0,
            confirmed_terminal_mask: 0,
            active_count: 0,
            entries: [const { ReceiptEntry::empty() }; N],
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

    #[inline]
    fn find_index(&self, key: &ReceiptKey) -> Option<usize> {
        if self.occupied_mask == 0 || key.idempotency_key == 0 || key.session_badge == 0 {
            return None;
        }
        let target = key.idempotency_key;
        // Flat branchless-friendly scan over contiguous `idemp_keys`: empty slots hold `0`
        // (never equal to `target != 0`), enabling auto-vectorized miss scans without a serial
        // `mask &= mask - 1` dependency chain.
        let mut hit_mask = 0u64;
        let mut i = 0usize;
        while i < N {
            if self.idemp_keys[i] == target {
                hit_mask |= 1u64 << i;
            }
            i += 1;
        }
        let mut candidates = hit_mask & self.occupied_mask;
        while candidates != 0 {
            let idx = candidates.trailing_zeros() as usize;
            candidates &= candidates - 1;
            if self.entries[idx].key == *key {
                return Some(idx);
            }
        }
        None
    }

    #[inline]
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
        if self.active_count < N || self.confirmed_terminal_mask != 0 {
            return true;
        }
        self.find_index(key).is_some()
    }

    #[inline]
    fn sync_slot(&mut self, idx: usize, entry: ReceiptEntry) {
        let bit = 1u64 << idx;
        self.idemp_keys[idx] = entry.key.idempotency_key;
        self.occupied_mask |= bit;
        if entry.is_confirmed_terminal() {
            self.confirmed_terminal_mask |= bit;
        } else {
            self.confirmed_terminal_mask &= !bit;
        }
        self.entries[idx] = entry;
    }

    /// Record or update a receipt; if full, evicts only the oldest confirmed terminal receipt.
    pub fn record(&mut self, entry: ReceiptEntry) -> Result<(), KernelErrorCode> {
        if entry.key.idempotency_key == 0 || entry.key.session_badge == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        if let Some(idx) = self.find_index(&entry.key) {
            self.sync_slot(idx, entry);
            return Ok(());
        }
        let free = (!self.occupied_mask) & Self::VALID_MASK;
        if free != 0 {
            let idx = free.trailing_zeros() as usize;
            self.sync_slot(idx, entry);
            self.active_count += 1;
            return Ok(());
        }
        let mut mask = self.confirmed_terminal_mask;
        let mut evict: Option<(usize, u64)> = None;
        while mask != 0 {
            let idx = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            let tick = self.entries[idx].updated_tick;
            if evict.is_none_or(|(_, best)| tick < best) {
                evict = Some((idx, tick));
            }
        }
        let Some((idx, _)) = evict else {
            return Err(KernelErrorCode::QuotaExceeded);
        };
        self.sync_slot(idx, entry);
        Ok(())
    }

    /// Mark an existing receipt as delivered to the caller after reply encoding succeeds.
    pub fn confirm_delivery(&mut self, key: &ReceiptKey) -> Result<(), KernelErrorCode> {
        let Some(idx) = self.find_index(key) else {
            return Err(KernelErrorCode::ResourceNotFound);
        };
        self.entries[idx].delivery_confirmed = true;
        if self.entries[idx].phase.is_terminal() {
            self.confirmed_terminal_mask |= 1u64 << idx;
        }
        Ok(())
    }
}
