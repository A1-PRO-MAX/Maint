//! Fail-closed hash-chained decision receipts, bounded [`MemoryGovernanceLedger`],
//! [`IdempotencyLedger`], and zero-allocation [`NumericLedgerPort`] for Ring 0/1 fast paths.

use alloc::borrow::ToOwned;
use alloc::collections::{BTreeMap, VecDeque};
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::types::{GENESIS_HASH, GovernanceErrorCode, KernelGovernanceError};
use crate::merkle::{Hash32, IncrementalMerkleAcc, MerkleTreeHead, hash_leaf, hash32_to_hex};

/// Immutable SHA-256 hash-chained decision receipt emitted by [`super::KernelGovernancePdp`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KernelDecisionReceipt {
    pub schema: u32,
    pub decision_id: String,
    pub epoch_secs: i64,
    pub op_id: String,
    pub trace_id: String,
    pub principal_id: String,
    pub action: String,
    pub tier: String,
    pub outcome: String,
    pub reason: String,
    pub policy_sha256: String,
    pub target_count: usize,
    pub prev_hash: String,
    pub receipt_hash: String,
}

/// Compute the deterministic, injective length-prefixed SHA-256 chain hash for a [`KernelDecisionReceipt`].
#[must_use]
pub fn compute_kernel_receipt_hash(r: &KernelDecisionReceipt) -> String {
    let mut hasher = Sha256::new();
    let update_str = |h: &mut Sha256, s: &str| {
        let len = u32::try_from(s.len()).unwrap_or(u32::MAX);
        h.update(len.to_le_bytes());
        h.update(s.as_bytes());
    };
    hasher.update(b"MGVR1\0");
    hasher.update(r.schema.to_le_bytes());
    update_str(&mut hasher, &r.decision_id);
    hasher.update(r.epoch_secs.to_le_bytes());
    update_str(&mut hasher, &r.op_id);
    update_str(&mut hasher, &r.trace_id);
    update_str(&mut hasher, &r.principal_id);
    update_str(&mut hasher, &r.action);
    update_str(&mut hasher, &r.tier);
    update_str(&mut hasher, &r.outcome);
    update_str(&mut hasher, &r.reason);
    update_str(&mut hasher, &r.policy_sha256);
    hasher.update((r.target_count as u64).to_le_bytes());
    update_str(&mut hasher, &r.prev_hash);
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for b in digest {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Pluggable fail-closed audit ledger sink (`MemoryGovernanceLedger` in kernels, file-backed in hosts).
pub trait GovernanceLedgerPort {
    fn append_receipt(
        &mut self,
        receipt: KernelDecisionReceipt,
    ) -> Result<KernelDecisionReceipt, KernelGovernanceError>;
}

/// Fixed-width zero-allocation governance receipt emitted by the numeric Ring 0/1 PDP fast path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NumericReceiptRecord {
    pub seq: u64,
    pub epoch_secs: i64,
    pub domain_id: u32,
    pub op_code: u16,
    pub error_code: GovernanceErrorCode,
    pub principal_id_hash: u64,
    pub target_uri_hash: u64,
    pub policy_epoch: u64,
}

/// Zero-allocation fail-closed audit sink for binary Ring 0/1 governance decisions.
pub trait NumericLedgerPort {
    fn append_numeric_receipt(
        &mut self,
        record: NumericReceiptRecord,
    ) -> Result<[u8; 16], GovernanceErrorCode>;
}

/// Domain-separated SHA-256 IV (`H256_256` XOR `"MGNR1"` tag) for single-block Davies-Meyer chaining.
const NUMERIC_LEDGER_IV: [u32; 8] = [
    0x6a09_e667 ^ 0x4d47_4e52,
    0xbb67_ae85 ^ 0x3100_0001,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

/// Fixed-stack zero-allocation bounded ring sink implementing [`NumericLedgerPort`]
/// with a full 256-bit SHA-256 single-block Davies-Meyer chain (no interior mutability; `&mut` only).
#[derive(Debug)]
pub struct FixedRingNumericLedger<const N: usize> {
    ring: [NumericReceiptRecord; N],
    head: usize,
    total_count: u64,
    chain_state: [u32; 8],
    fail_writes: bool,
}

impl<const N: usize> Default for FixedRingNumericLedger<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> FixedRingNumericLedger<N> {
    #[must_use]
    pub const fn new() -> Self {
        let blank = NumericReceiptRecord {
            seq: 0,
            epoch_secs: 0,
            domain_id: 0,
            op_code: 0,
            error_code: GovernanceErrorCode::Ok,
            principal_id_hash: 0,
            target_uri_hash: 0,
            policy_epoch: 0,
        };
        Self {
            ring: [blank; N],
            head: 0,
            total_count: 0,
            chain_state: NUMERIC_LEDGER_IV,
            fail_writes: false,
        }
    }

    pub fn set_fail_writes(&mut self, fail: bool) {
        self.fail_writes = fail;
    }

    #[must_use]
    pub const fn total_count(&self) -> u64 {
        self.total_count
    }
}

impl<const N: usize> NumericLedgerPort for FixedRingNumericLedger<N> {
    #[inline]
    fn append_numeric_receipt(
        &mut self,
        record: NumericReceiptRecord,
    ) -> Result<[u8; 16], GovernanceErrorCode> {
        if self.fail_writes {
            return Err(GovernanceErrorCode::LedgerFailClosed);
        }
        // Pack all record fields + domain tag + monotonic counter into one exact 64-byte
        // SHA-256 block so each receipt runs a single full-strength 256-bit compression.
        let mut block = [0u8; 64];
        block[0..8].copy_from_slice(b"MGNR1\0\0\0");
        block[8..16].copy_from_slice(&self.total_count.to_le_bytes());
        block[16..24].copy_from_slice(&record.seq.to_le_bytes());
        block[24..32].copy_from_slice(&record.epoch_secs.to_le_bytes());
        block[32..36].copy_from_slice(&record.domain_id.to_le_bytes());
        block[36..38].copy_from_slice(&record.op_code.to_le_bytes());
        block[38..40].copy_from_slice(&record.error_code.as_u16().to_le_bytes());
        block[40..48].copy_from_slice(&record.principal_id_hash.to_le_bytes());
        block[48..56].copy_from_slice(&record.target_uri_hash.to_le_bytes());
        block[56..64].copy_from_slice(&record.policy_epoch.to_le_bytes());
        sha2::block_api::compress256(&mut self.chain_state, &[block]);
        let mut next = [0u8; 16];
        next[0..4].copy_from_slice(&self.chain_state[0].to_be_bytes());
        next[4..8].copy_from_slice(&self.chain_state[1].to_be_bytes());
        next[8..12].copy_from_slice(&self.chain_state[2].to_be_bytes());
        next[12..16].copy_from_slice(&self.chain_state[3].to_be_bytes());
        if N > 0 {
            let idx = self.head;
            self.ring[idx] = record;
            let next_head = idx + 1;
            self.head = if next_head == N { 0 } else { next_head };
        }
        self.total_count = self.total_count.saturating_add(1);
        Ok(next)
    }
}
/// Default bounded ring capacity for [`MemoryGovernanceLedger`] preventing Ring 0/1 OOM.
pub const DEFAULT_MEMORY_LEDGER_CAPACITY: usize = 1024;

/// Pure-memory `#![no_std]` + `alloc` bounded hash-chained governance ledger with constant-memory
/// incremental RFC 6962 Merkle roots (owned state; `&mut` on append, no `RefCell`).
#[derive(Debug)]
pub struct MemoryGovernanceLedger {
    rows: VecDeque<KernelDecisionReceipt>,
    max_rows: usize,
    head_hash: String,
    merkle_acc: IncrementalMerkleAcc,
    total_appended: usize,
    fail_writes: bool,
}

impl Default for MemoryGovernanceLedger {
    fn default() -> Self {
        Self::new()
    }
}

impl MemoryGovernanceLedger {
    #[must_use]
    pub const fn new() -> Self {
        Self::with_capacity(DEFAULT_MEMORY_LEDGER_CAPACITY)
    }

    #[must_use]
    pub const fn with_capacity(max_rows: usize) -> Self {
        let cap = if max_rows == 0 { 1 } else { max_rows };
        Self {
            rows: VecDeque::new(),
            max_rows: cap,
            head_hash: String::new(),
            merkle_acc: IncrementalMerkleAcc::new(),
            total_appended: 0,
            fail_writes: false,
        }
    }

    pub fn set_fail_writes(&mut self, fail: bool) {
        self.fail_writes = fail;
    }

    #[must_use]
    pub const fn total_appended(&self) -> usize {
        self.total_appended
    }

    #[must_use]
    pub fn snapshot(&self) -> Vec<KernelDecisionReceipt> {
        self.rows.iter().cloned().collect()
    }

    #[must_use]
    pub fn verify_chain(&self) -> bool {
        let mut expected_prev: Option<&str> = if self.total_appended == self.rows.len() {
            Some(GENESIS_HASH)
        } else {
            None
        };
        for r in &self.rows {
            if let Some(exp) = expected_prev
                && r.prev_hash != exp
            {
                return false;
            }
            if compute_kernel_receipt_hash(r) != r.receipt_hash {
                return false;
            }
            expected_prev = Some(&r.receipt_hash);
        }
        true
    }

    #[must_use]
    pub fn leaf_hashes(&self) -> Vec<Hash32> {
        self.rows
            .iter()
            .map(|r| hash_leaf(r.receipt_hash.as_bytes()))
            .collect()
    }

    #[must_use]
    pub fn merkle_head(&self, ts_utc: &str) -> MerkleTreeHead {
        let root = self.merkle_acc.root();
        MerkleTreeHead {
            schema: 1,
            tree_size: self.total_appended,
            root_hex: hash32_to_hex(&root),
            ts_utc: ts_utc.to_owned(),
        }
    }
}

impl GovernanceLedgerPort for MemoryGovernanceLedger {
    fn append_receipt(
        &mut self,
        mut receipt: KernelDecisionReceipt,
    ) -> Result<KernelDecisionReceipt, KernelGovernanceError> {
        if self.fail_writes {
            return Err(KernelGovernanceError::LedgerWriteFailed(
                "memory governance ledger fault injected".to_owned(),
            ));
        }
        receipt.prev_hash = if self.head_hash.is_empty() {
            GENESIS_HASH.to_owned()
        } else {
            self.head_hash.clone()
        };
        receipt.receipt_hash = compute_kernel_receipt_hash(&receipt);
        self.head_hash.clone_from(&receipt.receipt_hash);
        self.merkle_acc
            .push_leaf_hash(hash_leaf(receipt.receipt_hash.as_bytes()));
        self.total_appended = self.total_appended.saturating_add(1);
        while self.rows.len() >= self.max_rows {
            let _ = self.rows.pop_front();
        }
        self.rows.push_back(receipt.clone());
        Ok(receipt)
    }
}
/// Receipt proving a linear [`super::KernelPermit`] was consumed once for its authorized action.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KernelConsumedReceipt {
    pub decision_id: String,
    pub op_id: String,
    pub action_name: String,
    pub principal_id: String,
    pub consumed_epoch_secs: i64,
}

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

/// Pure `#![no_std]` + `alloc` bounded FIFO idempotency ledger preventing duplicate AI-Agent retries.
#[derive(Debug, Clone)]
pub struct IdempotencyLedger {
    max_entries: usize,
    max_per_session: usize,
    order: VecDeque<String>,
    session_of_key: BTreeMap<String, String>,
    session_counts: BTreeMap<String, usize>,
    entries: BTreeMap<String, (String, KernelConsumedReceipt)>,
}

impl Default for IdempotencyLedger {
    fn default() -> Self {
        Self::with_capacity(1024)
    }
}

impl IdempotencyLedger {
    #[must_use]
    pub fn with_capacity(max_entries: usize) -> Self {
        let cap = max_entries.clamp(16, 65_536);
        let max_per_session = (cap / 4).clamp(16, 4096);
        Self::with_quotas(cap, max_per_session)
    }

    #[must_use]
    pub fn with_quotas(max_entries: usize, max_per_session: usize) -> Self {
        let cap = max_entries.clamp(16, 65_536);
        let per_session = max_per_session.clamp(1, cap);
        Self {
            max_entries: cap,
            max_per_session: per_session,
            order: VecDeque::with_capacity(cap.min(1024)),
            session_of_key: BTreeMap::new(),
            session_counts: BTreeMap::new(),
            entries: BTreeMap::new(),
        }
    }

    #[must_use]
    pub const fn max_per_session(&self) -> usize {
        self.max_per_session
    }

    #[must_use]
    pub fn lookup(&self, key: &str, args_sha256: &str) -> IdempotencyLookup {
        match self.entries.get(key) {
            None => IdempotencyLookup::Fresh,
            Some((prev, receipt)) if prev == args_sha256 => {
                IdempotencyLookup::Replay(receipt.clone())
            }
            Some((prev, _)) => IdempotencyLookup::Conflict {
                key: key.to_owned(),
                prior_args_sha256: prev.clone(),
            },
        }
    }

    /// Record an idempotency entry enforcing both the global FIFO bound and the
    /// per-session quota (fail-closed QuotaExceeded; no cross-session eviction pressure).
    pub fn record_for_session(
        &mut self,
        session_id: &str,
        key: String,
        args_sha256: String,
        receipt: KernelConsumedReceipt,
    ) -> Result<(), GovernanceErrorCode> {
        if !self.entries.contains_key(&key) {
            let used = self.session_counts.get(session_id).copied().unwrap_or(0);
            if used >= self.max_per_session {
                return Err(GovernanceErrorCode::QuotaExceeded);
            }
            while self.order.len() >= self.max_entries {
                if let Some(evicted) = self.order.pop_front() {
                    self.entries.remove(&evicted);
                    if let Some(owner) = self.session_of_key.remove(&evicted)
                        && let Some(count) = self.session_counts.get_mut(&owner)
                    {
                        *count = count.saturating_sub(1);
                    }
                }
            }
            self.order.push_back(key.clone());
            self.session_of_key
                .insert(key.clone(), session_id.to_owned());
            *self
                .session_counts
                .entry(session_id.to_owned())
                .or_insert(0) += 1;
        }
        self.entries.insert(key, (args_sha256, receipt));
        Ok(())
    }

    /// Record keyed by the receipt's principal_id, enforcing the per-session quota.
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
