//! Option-B Ring 1 batch audit sealer (`MerkleFrontier` moved out of Ring 0 TCB).
//!
//! Collects drained `MacAuditEntry` batches from `SeqMacAuditRing`, builds an RFC 6962
//! SHA-256 Merkle frontier in Ring 1 using zero-clone incremental peak rollback deltas and
//! pluggable `DigestAccelPort` hardware acceleration (SHA-NI without arch coupling).

use os_abi::arch_port::ArchPort;
use os_abi::audit::MacAuditEntry;
use os_abi::crypto::{SHA256_EMPTY, ct_eq};
use os_abi::error::KernelErrorCode;
use os_abi::service_channel::{DigestAccelPort, SoftDigestAccel};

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

/// Compact rollback delta recording ONLY the peak heights mutated during a staged batch
/// (avoids cloning the entire 1,032-byte `MerkleFrontier` on every batch).
struct FrontierDelta {
    saved_mask: u32,
    saved_peaks: [[u8; 32]; 32],
    prev_count: u64,
}

impl FrontierDelta {
    #[inline]
    fn begin(frontier: &MerkleFrontier) -> Self {
        Self {
            saved_mask: 0,
            saved_peaks: [[0u8; 32]; 32],
            prev_count: frontier.count,
        }
    }

    #[inline(always)]
    fn record_peak(&mut self, height: usize, old_val: [u8; 32]) {
        let bit = 1u32 << height;
        if (self.saved_mask & bit) == 0 {
            self.saved_mask |= bit;
            self.saved_peaks[height] = old_val;
        }
    }

    #[cold]
    fn rollback(self, frontier: &mut MerkleFrontier) {
        let mut mask = self.saved_mask;
        while mask != 0 {
            let h = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            frontier.peaks[h] = self.saved_peaks[h];
        }
        frontier.count = self.prev_count;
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
        self.append_leaf_with(&SoftDigestAccel, leaf, None)
    }

    fn append_leaf_with<D: DigestAccelPort>(
        &mut self,
        accel: &D,
        leaf: [u8; 32],
        delta: Option<&mut FrontierDelta>,
    ) -> Result<u64, KernelErrorCode> {
        if self.count == u64::MAX {
            return Err(KernelErrorCode::ReceiptSeqOverflow);
        }
        let mut cur = leaf;
        let mut idx = self.count;
        let mut h = 0usize;
        while (idx & 1) == 1 && h < 32 {
            cur = accel.sha256_rfc6962_node(&self.peaks[h], &cur);
            idx >>= 1;
            h += 1;
        }
        if h >= 32 {
            return Err(KernelErrorCode::ReceiptSeqOverflow);
        }
        if let Some(d) = delta {
            d.record_peak(h, self.peaks[h]);
        }
        self.peaks[h] = cur;
        self.count += 1;
        Ok(self.count)
    }

    #[must_use]
    pub fn root(&self) -> [u8; 32] {
        self.root_with(&SoftDigestAccel)
    }

    #[must_use]
    pub fn root_with<D: DigestAccelPort>(&self, accel: &D) -> [u8; 32] {
        if self.count == 0 {
            return SHA256_EMPTY;
        }
        let mut acc: Option<[u8; 32]> = None;
        let mut h = 0usize;
        while h < 32 {
            if ((self.count >> h) & 1) == 1 {
                acc = Some(match acc {
                    None => self.peaks[h],
                    Some(right) => accel.sha256_rfc6962_node(&self.peaks[h], &right),
                });
            }
            h += 1;
        }
        acc.unwrap_or([0u8; 32])
    }
}

/// Compute canonical RFC 6962 leaf digest (`0x00 || MacAuditEntry (96B)`) using software SHA-256.
#[must_use]
pub fn compute_audit_leaf(entry: &MacAuditEntry) -> [u8; 32] {
    compute_audit_leaf_with(&SoftDigestAccel, entry)
}

/// Compute canonical RFC 6962 leaf digest via pluggable `DigestAccelPort` (SHA-NI or software).
#[inline]
#[must_use]
pub fn compute_audit_leaf_with<D: DigestAccelPort>(accel: &D, entry: &MacAuditEntry) -> [u8; 32] {
    let mut raw = [0u8; 96];
    raw[..80].copy_from_slice(&entry.serialize_mac_input());
    raw[80..96].copy_from_slice(&entry.mac);
    accel.sha256_rfc6962_leaf_96(&raw)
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

    /// Transactionally seal a borrowed batch of `MacAuditEntry` records using software SHA-256.
    pub fn seal_batch<P: ArchPort>(
        &mut self,
        entries: &[MacAuditEntry],
        arch: Option<&mut P>,
    ) -> Result<AuditSealSummary, KernelErrorCode> {
        self.seal_batch_with_accel(entries, arch, &SoftDigestAccel)
    }

    /// Zero-clone transactional batch sealing with pluggable `DigestAccelPort` (SHA-NI hook).
    ///
    /// Pre-validates sequence monotonicity and `prev_mac -> mac` continuity before mutating any
    /// frontier peak, records only touched peaks in a sparse rollback delta, and restores exact
    /// pre-call state if `ArchPort::audit_root_extend` fails.
    pub fn seal_batch_with_accel<P: ArchPort, D: DigestAccelPort>(
        &mut self,
        entries: &[MacAuditEntry],
        arch: Option<&mut P>,
        accel: &D,
    ) -> Result<AuditSealSummary, KernelErrorCode> {
        if entries.is_empty() {
            return Ok(AuditSealSummary {
                sealed_count: self.frontier.size(),
                last_seq: self.last_sealed_seq,
                merkle_root: self.frontier.root_with(accel),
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
        // Pass 0 (zero-mutation pre-validation): verify seq & MAC chain before touching any peak.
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
        for entry in entries {
            if entry.seq != expected_seq || !ct_eq(&entry.prev_mac, &expected_prev) {
                return Err(KernelErrorCode::InternalCorruption);
            }
            expected_prev = entry.mac;
            expected_seq = expected_seq
                .checked_add(1)
                .ok_or(KernelErrorCode::ReceiptSeqOverflow)?;
        }

        // Pass 1 (in-place sparse-delta update): record only mutated peaks (zero 1 KiB clone!).
        let mut delta = FrontierDelta::begin(&self.frontier);
        for entry in entries {
            let leaf = compute_audit_leaf_with(accel, entry);
            if let Err(err) = self
                .frontier
                .append_leaf_with(accel, leaf, Some(&mut delta))
            {
                delta.rollback(&mut self.frontier);
                return Err(err);
            }
        }
        let root = self.frontier.root_with(accel);
        let mut extended_hw_root = false;
        if let Some(arch_port) = arch {
            if arch_port.audit_root_extend(&root).is_err() {
                delta.rollback(&mut self.frontier);
                return Err(KernelErrorCode::InternalCorruption);
            }
            extended_hw_root = true;
        }
        if let Some(last) = entries.last() {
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
