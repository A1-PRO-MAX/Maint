//! Fail-closed hash-chained decision receipts, bounded [`MemoryGovernanceLedger`],
//! [`super::IdempotencyLedger`], and zero-allocation [`NumericLedgerPort`] for binary TCB fast paths.

use alloc::borrow::ToOwned;
use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec::Vec;
use maint_primitives::{format_hex_lower_32, limits, strings};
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
pub fn compute_kernel_receipt_hash(receipt: &KernelDecisionReceipt) -> String {
    let mut hasher = Sha256::new();
    let update_str = |sha256: &mut Sha256, value: &str| {
        let len = u32::try_from(value.len()).unwrap_or(u32::MAX);
        sha256.update(len.to_le_bytes());
        sha256.update(value.as_bytes());
    };
    hasher.update(strings::DOM_TAG_GOV_RECEIPT_V4);
    hasher.update(receipt.schema.to_le_bytes());
    update_str(&mut hasher, &receipt.decision_id);
    hasher.update(receipt.epoch_secs.to_le_bytes());
    update_str(&mut hasher, &receipt.op_id);
    update_str(&mut hasher, &receipt.trace_id);
    update_str(&mut hasher, &receipt.principal_id);
    update_str(&mut hasher, &receipt.action);
    update_str(&mut hasher, &receipt.tier);
    update_str(&mut hasher, &receipt.outcome);
    update_str(&mut hasher, &receipt.reason);
    update_str(&mut hasher, &receipt.policy_sha256);
    hasher.update((receipt.target_count as u64).to_le_bytes());
    update_str(&mut hasher, &receipt.prev_hash);
    let digest: [u8; 32] = hasher.finalize().into();
    format_hex_lower_32(&digest)
}

/// Pluggable fail-closed audit ledger sink (`MemoryGovernanceLedger` in kernels, file-backed in hosts).
pub trait GovernanceLedgerPort {
    fn append_receipt(
        &mut self,
        receipt: KernelDecisionReceipt,
    ) -> Result<KernelDecisionReceipt, KernelGovernanceError>;
}

/// Fixed-width zero-allocation governance receipt emitted by the numeric PDP fast path.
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

/// Zero-allocation fail-closed audit sink for binary TCB governance decisions.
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
        block[0..8].copy_from_slice(strings::DOM_TAG_GOV_NUMERIC_V4);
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
/// Default bounded ring capacity for [`MemoryGovernanceLedger`] preventing OOM.
pub const DEFAULT_MEMORY_LEDGER_CAPACITY: usize = limits::DEFAULT_MEMORY_LEDGER_CAPACITY;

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
            schema: limits::GOV_RECORD_SCHEMA_VERSION,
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
                strings::REASON_LEDGER_FAULT_INJECTED.to_owned(),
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
/// Outcome receipt proving a linear permit was consumed once for its authorized action.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KernelConsumedReceipt {
    pub decision_id: String,
    pub op_id: String,
    pub action_name: String,
    pub principal_id: String,
    pub consumed_epoch_secs: i64,
}
