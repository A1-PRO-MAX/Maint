//! Option-B Ring 1 batch audit sealer (`MerkleFrontier` moved out of Ring 0 TCB).
//!
//! Collects drained `MacAuditEntry` batches from `SeqMacAuditRing`, builds an RFC 6962
//! SHA-256 Merkle frontier in Ring 1, and optionally commits slow-path root digests via
//! `ArchPort::audit_root_extend`.

use os_abi::arch_port::ArchPort;
use os_abi::audit::MacAuditEntry;
use os_abi::crypto::{ct_eq, sha256};
use os_abi::error::KernelErrorCode;

fn rfc6962_node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut buf = [0u8; 65];
    buf[0] = 0x01;
    buf[1..33].copy_from_slice(left);
    buf[33..65].copy_from_slice(right);
    sha256(&buf)
}

/// Fixed-memory RFC 6962 Merkle mountain frontier (O(log N) state, zero alloc).
#[derive(Debug, Clone)]
pub struct MerkleFrontier {
    peaks: [[u8; 32]; 32],
    count: u64,
}

impl Default for MerkleFrontier {
    fn default() -> Self {
        Self::new()
    }
}

impl MerkleFrontier {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            peaks: [[0u8; 32]; 32],
            count: 0,
        }
    }

    #[must_use]
    pub const fn size(&self) -> u64 {
        self.count
    }

    pub fn append_leaf(&mut self, leaf: [u8; 32]) -> Result<u64, KernelErrorCode> {
        if self.count == u64::MAX {
            return Err(KernelErrorCode::ReceiptSeqOverflow);
        }
        let mut cur = leaf;
        let mut idx = self.count;
        let mut h = 0usize;
        while (idx & 1) == 1 && h < 32 {
            cur = rfc6962_node(&self.peaks[h], &cur);
            idx >>= 1;
            h += 1;
        }
        if h >= 32 {
            return Err(KernelErrorCode::ReceiptSeqOverflow);
        }
        self.peaks[h] = cur;
        self.count += 1;
        Ok(self.count)
    }

    #[must_use]
    pub fn root(&self) -> [u8; 32] {
        if self.count == 0 {
            return sha256(b"");
        }
        let mut acc: Option<[u8; 32]> = None;
        let mut h = 0usize;
        while h < 32 {
            if ((self.count >> h) & 1) == 1 {
                acc = Some(match acc {
                    None => self.peaks[h],
                    Some(right) => rfc6962_node(&self.peaks[h], &right),
                });
            }
            h += 1;
        }
        acc.unwrap_or([0u8; 32])
    }
}

/// Compute canonical RFC 6962 leaf digest (`0x00 || MacAuditEntry (96B)`).
#[must_use]
pub fn compute_audit_leaf(entry: &MacAuditEntry) -> [u8; 32] {
    let mut buf = [0u8; 97];
    buf[0] = 0x00;
    buf[1..81].copy_from_slice(&entry.serialize_mac_input());
    buf[81..97].copy_from_slice(&entry.mac);
    sha256(&buf)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuditSealSummary {
    pub sealed_count: u64,
    pub last_seq: u64,
    pub merkle_root: [u8; 32],
    pub extended_hw_root: bool,
}

/// Stateful Ring 1 batch verifier and RFC 6962 Merkle sealer for Ring 0 MAC batches.
#[derive(Debug, Clone, Default)]
pub struct AuditBatchSealer {
    frontier: MerkleFrontier,
    last_sealed_seq: u64,
    last_sealed_mac: [u8; 16],
    has_sealed: bool,
}

impl AuditBatchSealer {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            frontier: MerkleFrontier::new(),
            last_sealed_seq: 0,
            last_sealed_mac: [0u8; 16],
            has_sealed: false,
        }
    }

    #[must_use]
    pub fn merkle_root(&self) -> [u8; 32] {
        self.frontier.root()
    }

    #[must_use]
    pub const fn merkle_size(&self) -> u64 {
        self.frontier.size()
    }

    #[must_use]
    pub const fn last_sealed_seq(&self) -> u64 {
        self.last_sealed_seq
    }

    /// Transactionally seal a borrowed batch of `MacAuditEntry` records: checks strict `seq`
    /// monotonicity, `prev_mac -> mac` link continuity, 32-level frontier capacity, and optional
    /// `ArchPort::audit_root_extend` against an ephemeral staged frontier before committing `self`.
    pub fn seal_batch<P: ArchPort>(
        &mut self,
        entries: &[MacAuditEntry],
        arch: Option<&mut P>,
    ) -> Result<AuditSealSummary, KernelErrorCode> {
        if entries.is_empty() {
            return Ok(AuditSealSummary {
                sealed_count: self.frontier.size(),
                last_seq: self.last_sealed_seq,
                merkle_root: self.frontier.root(),
                extended_hw_root: false,
            });
        }
        let total_after = self
            .frontier
            .size()
            .checked_add(entries.len() as u64)
            .ok_or(KernelErrorCode::ReceiptSeqOverflow)?;
        if total_after > u64::from(u32::MAX) {
            return Err(KernelErrorCode::ReceiptSeqOverflow);
        }
        let mut expected_seq = if self.has_sealed {
            self.last_sealed_seq
                .checked_add(1)
                .ok_or(KernelErrorCode::ReceiptSeqOverflow)?
        } else {
            entries[0].seq
        };
        if expected_seq == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        let mut expected_prev = if self.has_sealed {
            self.last_sealed_mac
        } else {
            entries[0].prev_mac
        };

        let mut staged_frontier = self.frontier.clone();
        let mut i = 0usize;
        while i < entries.len() {
            let entry = &entries[i];
            if entry.seq != expected_seq || !ct_eq(&entry.prev_mac, &expected_prev) {
                return Err(KernelErrorCode::InternalCorruption);
            }
            let leaf = compute_audit_leaf(entry);
            staged_frontier.append_leaf(leaf)?;
            expected_prev = entry.mac;
            expected_seq = expected_seq
                .checked_add(1)
                .ok_or(KernelErrorCode::ReceiptSeqOverflow)?;
            i += 1;
        }
        let root = staged_frontier.root();
        let mut extended_hw_root = false;
        if let Some(arch_port) = arch {
            arch_port
                .audit_root_extend(&root)
                .map_err(|_| KernelErrorCode::InternalCorruption)?;
            extended_hw_root = true;
        }
        if let Some(last) = entries.last() {
            self.frontier = staged_frontier;
            self.last_sealed_seq = last.seq;
            self.last_sealed_mac = last.mac;
            self.has_sealed = true;
        }
        Ok(AuditSealSummary {
            sealed_count: self.frontier.size(),
            last_seq: self.last_sealed_seq,
            merkle_root: root,
            extended_hw_root,
        })
    }
}
