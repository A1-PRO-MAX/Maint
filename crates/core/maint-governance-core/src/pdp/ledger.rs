//! Fail-closed hash-chained decision receipts, bounded [`MemoryGovernanceLedger`],
//! [`IdempotencyLedger`], and zero-allocation [`NumericLedgerPort`] for Ring 0/1 fast paths.

use alloc::borrow::ToOwned;
use alloc::collections::{BTreeMap, VecDeque};
use alloc::string::String;
use alloc::vec::Vec;
use core::cell::RefCell;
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
        &self,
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
        &self,
        record: NumericReceiptRecord,
    ) -> Result<[u8; 16], GovernanceErrorCode>;
}

/// Fixed-stack zero-allocation bounded ring sink implementing [`NumericLedgerPort`].
#[derive(Debug)]
pub struct FixedRingNumericLedger<const N: usize> {
    inner: RefCell<FixedRingNumericInner<N>>,
}

#[derive(Debug)]
struct FixedRingNumericInner<const N: usize> {
    ring: [NumericReceiptRecord; N],
    head: usize,
    total_count: u64,
    chain_hash: [u8; 16],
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
            inner: RefCell::new(FixedRingNumericInner {
                ring: [blank; N],
                head: 0,
                total_count: 0,
                chain_hash: [0u8; 16],
                fail_writes: false,
            }),
        }
    }

    pub fn set_fail_writes(&self, fail: bool) {
        self.inner.borrow_mut().fail_writes = fail;
    }

    #[must_use]
    pub fn total_count(&self) -> u64 {
        self.inner.borrow().total_count
    }
}

impl<const N: usize> NumericLedgerPort for FixedRingNumericLedger<N> {
    fn append_numeric_receipt(
        &self,
        record: NumericReceiptRecord,
    ) -> Result<[u8; 16], GovernanceErrorCode> {
        let mut st = self.inner.borrow_mut();
        if st.fail_writes {
            return Err(GovernanceErrorCode::LedgerFailClosed);
        }
        // Lightweight non-allocating FNV-1a/mix chain over previous 16-byte head + record fields.
        let mut h0 = u64::from_le_bytes([
            st.chain_hash[0],
            st.chain_hash[1],
            st.chain_hash[2],
            st.chain_hash[3],
            st.chain_hash[4],
            st.chain_hash[5],
            st.chain_hash[6],
            st.chain_hash[7],
        ]) ^ record.seq
            ^ record.policy_epoch;
        let mut h1 = u64::from_le_bytes([
            st.chain_hash[8],
            st.chain_hash[9],
            st.chain_hash[10],
            st.chain_hash[11],
            st.chain_hash[12],
            st.chain_hash[13],
            st.chain_hash[14],
            st.chain_hash[15],
        ]) ^ record.principal_id_hash
            ^ record.target_uri_hash;
        h0 = h0
            .wrapping_mul(0x9E37_79B9_7F4A_7C15)
            .wrapping_add(u64::from(record.op_code));
        h1 = h1
            .wrapping_mul(0xBF58_476D_1CE4_E5B9)
            .wrapping_add(u64::from(record.error_code.as_u16()));
        let b0 = h0.to_le_bytes();
        let b1 = h1.to_le_bytes();
        let mut next = [0u8; 16];
        next[..8].copy_from_slice(&b0);
        next[8..16].copy_from_slice(&b1);
        st.chain_hash = next;
        if N > 0 {
            let idx = st.head;
            st.ring[idx] = record;
            st.head = (idx + 1) % N;
        }
        st.total_count = st.total_count.saturating_add(1);
        Ok(next)
    }
}

/// Default bounded ring capacity for [`MemoryGovernanceLedger`] preventing Ring 0/1 OOM.
pub const DEFAULT_MEMORY_LEDGER_CAPACITY: usize = 1024;

#[derive(Debug)]
struct MemoryLedgerInner {
    rows: VecDeque<KernelDecisionReceipt>,
    max_rows: usize,
    head_hash: String,
    merkle_acc: IncrementalMerkleAcc,
    total_appended: usize,
    fail_writes: bool,
}

/// Pure-memory `#![no_std]` + `alloc` bounded hash-chained governance ledger with constant-memory
/// incremental RFC 6962 Merkle roots.
#[derive(Debug)]
pub struct MemoryGovernanceLedger {
    inner: RefCell<MemoryLedgerInner>,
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
            inner: RefCell::new(MemoryLedgerInner {
                rows: VecDeque::new(),
                max_rows: cap,
                head_hash: String::new(),
                merkle_acc: IncrementalMerkleAcc::new(),
                total_appended: 0,
                fail_writes: false,
            }),
        }
    }

    pub fn set_fail_writes(&self, fail: bool) {
        self.inner.borrow_mut().fail_writes = fail;
    }

    #[must_use]
    pub fn total_appended(&self) -> usize {
        self.inner.borrow().total_appended
    }

    #[must_use]
    pub fn snapshot(&self) -> Vec<KernelDecisionReceipt> {
        self.inner.borrow().rows.iter().cloned().collect()
    }

    #[must_use]
    pub fn verify_chain(&self) -> bool {
        let inner = self.inner.borrow();
        let mut expected_prev: Option<&str> = if inner.total_appended == inner.rows.len() {
            Some(GENESIS_HASH)
        } else {
            None
        };
        for r in &inner.rows {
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
        self.inner
            .borrow()
            .rows
            .iter()
            .map(|r| hash_leaf(r.receipt_hash.as_bytes()))
            .collect()
    }

    #[must_use]
    pub fn merkle_head(&self, ts_utc: &str) -> MerkleTreeHead {
        let inner = self.inner.borrow();
        let root = inner.merkle_acc.root();
        MerkleTreeHead {
            schema: 1,
            tree_size: inner.total_appended,
            root_hex: hash32_to_hex(&root),
            ts_utc: ts_utc.to_owned(),
        }
    }
}

impl GovernanceLedgerPort for MemoryGovernanceLedger {
    fn append_receipt(
        &self,
        mut receipt: KernelDecisionReceipt,
    ) -> Result<KernelDecisionReceipt, KernelGovernanceError> {
        let mut inner = self.inner.borrow_mut();
        if inner.fail_writes {
            return Err(KernelGovernanceError::LedgerWriteFailed(
                "memory governance ledger fault injected".to_owned(),
            ));
        }
        receipt.prev_hash = if inner.head_hash.is_empty() {
            GENESIS_HASH.to_owned()
        } else {
            inner.head_hash.clone()
        };
        receipt.receipt_hash = compute_kernel_receipt_hash(&receipt);
        inner.head_hash.clone_from(&receipt.receipt_hash);
        inner
            .merkle_acc
            .push_leaf_hash(hash_leaf(receipt.receipt_hash.as_bytes()));
        inner.total_appended = inner.total_appended.saturating_add(1);
        while inner.rows.len() >= inner.max_rows {
            let _ = inner.rows.pop_front();
        }
        inner.rows.push_back(receipt.clone());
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
    order: VecDeque<String>,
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
        Self {
            max_entries: cap,
            order: VecDeque::with_capacity(cap.min(1024)),
            entries: BTreeMap::new(),
        }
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

    pub fn record(&mut self, key: String, args_sha256: String, receipt: KernelConsumedReceipt) {
        if !self.entries.contains_key(&key) {
            while self.order.len() >= self.max_entries {
                if let Some(evicted) = self.order.pop_front() {
                    self.entries.remove(&evicted);
                }
            }
            self.order.push_back(key.clone());
        }
        self.entries.insert(key, (args_sha256, receipt));
    }
}
