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
    pub policy_epoch: u64,
    pub domain_id: u32,
    pub manifest_id: u64,
    pub dry_run: bool,
    pub action: String,
    pub tier: String,
    pub outcome: String,
    pub reason: String,
    pub policy_sha256: String,
    pub target_count: usize,
    pub prev_hash: String,
    pub receipt_hash: String,
}

/// Borrowed canonical view of a v5 governance decision receipt for zero-allocation SHA-256 hashing.
pub struct KernelReceiptHashFields<'a> {
    pub schema: u32,
    pub decision_id: &'a str,
    pub epoch_secs: i64,
    pub op_id: &'a str,
    pub trace_id: &'a str,
    pub principal_id: &'a str,
    pub policy_epoch: u64,
    pub domain_id: u32,
    pub manifest_id: u64,
    pub dry_run: bool,
    pub action: &'a str,
    pub tier: &'a str,
    pub outcome: &'a str,
    pub reason: &'a str,
    pub policy_sha256: &'a str,
    pub target_count: usize,
    pub prev_hash: &'a str,
}

/// Compute the raw 32-byte deterministic, injective length-prefixed SHA-256 digest under `DOM_TAG_GOV_RECEIPT_V5`.
#[must_use]
pub fn compute_kernel_receipt_digest(fields: &KernelReceiptHashFields<'_>) -> [u8; 32] {
    let mut hasher = Sha256::new();
    let update_str = |sha256: &mut Sha256, value: &str| {
        let len = u32::try_from(value.len()).unwrap_or(u32::MAX);
        sha256.update(len.to_le_bytes());
        sha256.update(value.as_bytes());
    };
    hasher.update(strings::DOM_TAG_GOV_RECEIPT_V5);
    hasher.update(fields.schema.to_le_bytes());
    update_str(&mut hasher, fields.decision_id);
    hasher.update(fields.epoch_secs.to_le_bytes());
    update_str(&mut hasher, fields.op_id);
    update_str(&mut hasher, fields.trace_id);
    update_str(&mut hasher, fields.principal_id);
    hasher.update(fields.policy_epoch.to_le_bytes());
    hasher.update(fields.domain_id.to_le_bytes());
    hasher.update(fields.manifest_id.to_le_bytes());
    hasher.update([u8::from(fields.dry_run)]);
    update_str(&mut hasher, fields.action);
    update_str(&mut hasher, fields.tier);
    update_str(&mut hasher, fields.outcome);
    update_str(&mut hasher, fields.reason);
    update_str(&mut hasher, fields.policy_sha256);
    hasher.update((fields.target_count as u64).to_le_bytes());
    update_str(&mut hasher, fields.prev_hash);
    hasher.finalize().into()
}

/// Compute the deterministic, injective length-prefixed SHA-256 chain hash for a [`KernelDecisionReceipt`].
#[must_use]
pub fn compute_kernel_receipt_hash(receipt: &KernelDecisionReceipt) -> String {
    let digest = compute_kernel_receipt_digest(&KernelReceiptHashFields {
        schema: receipt.schema,
        decision_id: &receipt.decision_id,
        epoch_secs: receipt.epoch_secs,
        op_id: &receipt.op_id,
        trace_id: &receipt.trace_id,
        principal_id: &receipt.principal_id,
        policy_epoch: receipt.policy_epoch,
        domain_id: receipt.domain_id,
        manifest_id: receipt.manifest_id,
        dry_run: receipt.dry_run,
        action: &receipt.action,
        tier: &receipt.tier,
        outcome: &receipt.outcome,
        reason: &receipt.reason,
        policy_sha256: &receipt.policy_sha256,
        target_count: receipt.target_count,
        prev_hash: &receipt.prev_hash,
    });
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

/// Domain-separated SipHash-1-3-128 IV (`"somepseudorandomlygeneratedbytes"` XOR `"MGNR2"` tag).
const NUMERIC_LEDGER_IV: [u64; 4] = [
    0x736f_6d65_7073_6575 ^ 0x4d47_4e52_3200_0001,
    0x646f_7261_6e64_6f6d,
    0x6c79_6765_6e65_7261,
    0x7465_6462_7974_6573,
];

#[inline(always)]
fn sip_round(v0: &mut u64, v1: &mut u64, v2: &mut u64, v3: &mut u64) {
    *v0 = v0.wrapping_add(*v1);
    *v1 = v1.rotate_left(13);
    *v1 ^= *v0;
    *v0 = v0.rotate_left(32);
    *v2 = v2.wrapping_add(*v3);
    *v3 = v3.rotate_left(16);
    *v3 ^= *v2;
    *v0 = v0.wrapping_add(*v3);
    *v3 = v3.rotate_left(21);
    *v3 ^= *v0;
    *v2 = v2.wrapping_add(*v1);
    *v1 = v1.rotate_left(17);
    *v1 ^= *v2;
    *v2 = v2.rotate_left(32);
}

#[inline]
fn siphash13_128_chain(state: &mut [u64; 4], words: [u64; 8]) -> [u8; 16] {
    let mut v0 = state[0];
    let mut v1 = state[1] ^ 0xee;
    let mut v2 = state[2];
    let mut v3 = state[3];
    for m in words {
        v3 ^= m;
        sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
        v0 ^= m;
    }
    // SipHash-1-3-128 finalization producing two independent 64-bit halves with full 256-bit chaining.
    v3 ^= 64;
    sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
    v0 ^= 64;
    v2 ^= 0xee;
    sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
    sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
    sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
    let lo = v0 ^ v1 ^ v2 ^ v3;
    v2 ^= 0xdd;
    sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
    sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
    sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
    let hi = v0 ^ v1 ^ v2 ^ v3;
    *state = [v0, v1, v2, v3];
    let mut next = [0u8; 16];
    next[0..8].copy_from_slice(&lo.to_le_bytes());
    next[8..16].copy_from_slice(&hi.to_le_bytes());
    next
}

/// Fixed-stack zero-allocation bounded ring sink implementing [`NumericLedgerPort`]
/// with a full 256-bit SipHash-1-3-128 ARX chain (no interior mutability; `&mut` only).
/// Persistent JSONL audit chains and Merkle roots remain full SHA-256.
#[derive(Debug)]
pub struct FixedRingNumericLedger<const N: usize> {
    ring: [NumericReceiptRecord; N],
    head: usize,
    total_count: u64,
    chain_state: [u64; 4],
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
        let dom_tag = u64::from_le_bytes([
            strings::DOM_TAG_GOV_NUMERIC_V5[0],
            strings::DOM_TAG_GOV_NUMERIC_V5[1],
            strings::DOM_TAG_GOV_NUMERIC_V5[2],
            strings::DOM_TAG_GOV_NUMERIC_V5[3],
            strings::DOM_TAG_GOV_NUMERIC_V5[4],
            strings::DOM_TAG_GOV_NUMERIC_V5[5],
            strings::DOM_TAG_GOV_NUMERIC_V5[6],
            strings::DOM_TAG_GOV_NUMERIC_V5[7],
        ]);
        let packed_ids = u64::from(record.domain_id)
            | (u64::from(record.op_code) << 32)
            | (u64::from(record.error_code.as_u16()) << 48);
        let next = siphash13_128_chain(
            &mut self.chain_state,
            [
                dom_tag,
                self.total_count,
                record.seq,
                record.epoch_secs as u64,
                packed_ids,
                record.principal_id_hash,
                record.target_uri_hash,
                record.policy_epoch,
            ],
        );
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
