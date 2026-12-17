//! Ring 1 CPL3 RFC 6962 Merkle audit sealer backed by `maint_governance_core::merkle`
//! enforcing the 7-step durable-commit-before-ACK protocol (C2).
//!
//! Ring 0 never executes SHA-256 Merkle tree updates; it emits single-pass SipHash-128 chained
//! `MacAuditEntry` batches that this Ring 1 service validates, persists durably via
//! `DurableAuditSinkPort`, seals into `IncrementalMerkleAcc`, and only THEN acknowledges.

use maint_governance_core::merkle::{Hash32, IncrementalMerkleAcc, hash_leaf};
use os_abi::audit::MacAuditEntry;
use os_abi::crypto::ct_eq;
use os_abi::error::KernelErrorCode;

/// Durable storage sink implemented by `os-svc-storage` (or test double).
/// Must flush/fsync the batch and Merkle head before returning `Ok(())`.
pub trait DurableAuditSinkPort {
    fn commit_durable_batch(
        &mut self,
        boot_generation: u64,
        stream_id: u32,
        batch_id: u64,
        entries: &[MacAuditEntry],
        merkle_root: &Hash32,
    ) -> Result<(), KernelErrorCode>;
}

/// Receipt emitted strictly AFTER durable commit + Merkle commit, authorizing Ring 0 ACK.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuditAckReceipt {
    pub boot_generation: u64,
    pub stream_id: u32,
    pub batch_id: u64,
    pub first_seq: u64,
    pub last_seq: u64,
    pub tree_size: u64,
    pub merkle_root: Hash32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditCommitOutcome {
    Committed(AuditAckReceipt),
    DuplicateAck(AuditAckReceipt),
}

/// Canonical 96-byte leaf encoding fed into `maint_governance_core::merkle::hash_leaf`.
#[must_use]
pub fn encode_audit_leaf_bytes(entry: &MacAuditEntry) -> [u8; 96] {
    let mut raw = [0u8; 96];
    raw[..80].copy_from_slice(&entry.serialize_mac_input());
    raw[80..96].copy_from_slice(&entry.mac);
    raw
}

/// Stateful CPL3 Ring 1 Merkle audit bridge with durable-before-ACK idempotency.
#[derive(Debug, Clone)]
pub struct Ring1AuditMerkleBridge {
    boot_generation: u64,
    stream_id: u32,
    acc: IncrementalMerkleAcc,
    last_committed_seq: u64,
    last_committed_mac: [u8; 16],
    last_receipt: Option<AuditAckReceipt>,
}

impl Ring1AuditMerkleBridge {
    #[must_use]
    pub const fn new(boot_generation: u64, stream_id: u32) -> Self {
        Self {
            boot_generation: if boot_generation == 0 {
                1
            } else {
                boot_generation
            },
            stream_id: if stream_id == 0 { 1 } else { stream_id },
            acc: IncrementalMerkleAcc::new(),
            last_committed_seq: 0,
            last_committed_mac: [0u8; 16],
            last_receipt: None,
        }
    }

    #[must_use]
    pub fn merkle_root(&self) -> Hash32 {
        self.acc.root()
    }

    #[must_use]
    pub const fn tree_size(&self) -> u64 {
        self.acc.leaf_count()
    }

    #[must_use]
    pub const fn last_committed_seq(&self) -> u64 {
        self.last_committed_seq
    }

    /// Execute the 7-step durable commit protocol:
    /// 1. Bind `(boot_generation, stream_id)` and deduplicate already-committed batch prefixes.
    /// 2. Verify contiguous `seq` and `prev_mac -> mac` link continuity.
    /// 3. Verify optional caller-supplied keyed MAC / lease proof callback.
    /// 4. Stage RFC 6962 leaves on a cloned `IncrementalMerkleAcc` (atomic rollback on error).
    /// 5. Commit durably through `sink` BEFORE mutating in-memory frontier state.
    /// 6. Advance committed frontier & watermark only after durable sink returns `Ok(())`.
    /// 7. Return `AuditAckReceipt` authorizing Ring 0 `ack_batch_checked`.
    pub fn ingest_and_commit_batch<S: DurableAuditSinkPort>(
        &mut self,
        boot_generation: u64,
        stream_id: u32,
        batch_id: u64,
        entries: &[MacAuditEntry],
        sink: &mut S,
        verify_keyed_mac: impl FnOnce(&[MacAuditEntry]) -> bool,
    ) -> Result<AuditCommitOutcome, KernelErrorCode> {
        if entries.is_empty() || batch_id == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        if boot_generation != self.boot_generation || stream_id != self.stream_id {
            return Err(KernelErrorCode::IdentityMismatch);
        }
        let first_seq = entries[0].seq;
        let last_seq = entries[entries.len() - 1].seq;
        if first_seq == 0 || last_seq < first_seq {
            return Err(KernelErrorCode::InvalidField);
        }
        // Step 1b: idempotent duplicate batch replay (after crash between durable commit and Ring 0 ACK).
        if let Some(prev) = self.last_receipt
            && last_seq <= self.last_committed_seq
        {
            if prev.batch_id == batch_id && prev.first_seq == first_seq && prev.last_seq == last_seq
            {
                return Ok(AuditCommitOutcome::DuplicateAck(prev));
            }
            return Err(KernelErrorCode::InvalidRequest);
        }
        // Step 2: strict continuity from last committed watermark.
        let expected_first = if self.last_committed_seq == 0 {
            first_seq
        } else {
            self.last_committed_seq
                .checked_add(1)
                .ok_or(KernelErrorCode::ReceiptSeqOverflow)?
        };
        if first_seq != expected_first {
            return Err(KernelErrorCode::InvalidRequest);
        }
        let mut expected_prev_mac = if self.last_committed_seq == 0 {
            entries[0].prev_mac
        } else {
            self.last_committed_mac
        };
        for (offset, entry) in entries.iter().enumerate() {
            let expected_seq = expected_first
                .checked_add(offset as u64)
                .ok_or(KernelErrorCode::ReceiptSeqOverflow)?;
            if entry.seq != expected_seq || !ct_eq(&entry.prev_mac, &expected_prev_mac) {
                return Err(KernelErrorCode::InternalCorruption);
            }
            expected_prev_mac = entry.mac;
        }
        // Step 3: keyed batch MAC proof verification.
        if !verify_keyed_mac(entries) {
            return Err(KernelErrorCode::InternalCorruption);
        }
        // Step 4: stage RFC 6962 leaves without touching `self.acc`.
        let mut staged = self.acc.clone();
        for entry in entries {
            let raw = encode_audit_leaf_bytes(entry);
            staged.push_leaf_hash(hash_leaf(&raw));
        }
        let new_root = staged.root();
        // Step 5: durable storage commit MUST succeed before committing state or issuing ACK.
        sink.commit_durable_batch(boot_generation, stream_id, batch_id, entries, &new_root)?;
        // Step 6 & 7: commit watermark and return ACK receipt.
        self.acc = staged;
        self.last_committed_seq = last_seq;
        self.last_committed_mac = entries[entries.len() - 1].mac;
        let receipt = AuditAckReceipt {
            boot_generation,
            stream_id,
            batch_id,
            first_seq,
            last_seq,
            tree_size: self.acc.leaf_count(),
            merkle_root: new_root,
        };
        self.last_receipt = Some(receipt);
        Ok(AuditCommitOutcome::Committed(receipt))
    }
}
