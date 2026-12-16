//! Zero-`RefCell` bounded audit ring with SHA-256 MAC chaining, post-wrap window anchor
//! verification, redacted `Debug`, and atomic RFC 6962 incremental Merkle frontier.

use core::fmt;

use maint_ring0_abi::crypto::{Sha256, ct_eq};
use maint_ring0_abi::error::KernelErrorCode;

/// One tamper-evident audit record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AuditEntry {
    pub receipt_seq: u64,
    pub domain_id: u16,
    pub manifest_id: u32,
    pub decision: u8,
    pub error_code: u16,
    pub policy_epoch: u64,
    pub args_sha256_prefix: [u8; 16],
    pub uri_sha256_prefix: [u8; 16],
    pub prev_mac: [u8; 16],
    pub mac: [u8; 16],
}

/// Incremental RFC 6962 hash frontier (complete subtree roots, 32-bit occupancy bitmask).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MerkleFrontier {
    levels: [[u8; 32]; 32],
    filled_mask: u32,
    size: u64,
}

impl Default for MerkleFrontier {
    fn default() -> Self {
        Self::new()
    }
}

fn merkle_node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut buf = [0u8; 65];
    buf[0] = 0x01;
    buf[1..33].copy_from_slice(left);
    buf[33..65].copy_from_slice(right);
    let mut h = Sha256::new();
    h.update(&buf);
    h.finalize()
}

impl MerkleFrontier {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            levels: [[0u8; 32]; 32],
            filled_mask: 0,
            size: 0,
        }
    }

    #[must_use]
    pub const fn size(&self) -> u64 {
        self.size
    }

    /// True iff at least one more leaf can be appended without overflowing the 32-level tree.
    #[must_use]
    pub const fn can_append(&self) -> bool {
        self.size < u64::MAX && self.filled_mask != u32::MAX
    }

    /// Atomically append a domain-separated leaf hash; on overflow leaves frontier untouched.
    pub fn append_leaf(&mut self, leaf: [u8; 32]) -> Result<u64, KernelErrorCode> {
        let next_size = self
            .size
            .checked_add(1)
            .ok_or(KernelErrorCode::ReceiptSeqOverflow)?;
        if self.filled_mask == u32::MAX {
            return Err(KernelErrorCode::ReceiptSeqOverflow);
        }
        let mut carry = leaf;
        let mut level = 0usize;
        while level < self.levels.len() {
            let bit = 1u32 << level;
            if (self.filled_mask & bit) == 0 {
                self.levels[level] = carry;
                self.filled_mask |= bit;
                self.size = next_size;
                return Ok(self.size);
            }
            carry = merkle_node(&self.levels[level], &carry);
            self.filled_mask &= !bit;
            level += 1;
        }
        Err(KernelErrorCode::ReceiptSeqOverflow)
    }

    /// Compute the exact RFC 6962 Merkle Tree Hash by folding occupied subtrees low-to-high
    /// via trailing-zero bit iteration (`MTH(D[0..n]) = H(MTH(D[0..k]), MTH(D[k..n]))`).
    #[must_use]
    pub fn root(&self) -> [u8; 32] {
        let mut mask = self.filled_mask;
        if self.size == 0 || mask == 0 {
            return [0u8; 32];
        }
        let first = mask.trailing_zeros() as usize;
        mask &= mask - 1;
        let mut acc = self.levels[first];
        while mask != 0 {
            let level = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            acc = merkle_node(&self.levels[level], &acc);
        }
        acc
    }
}

/// Bounded audit ring with a per-boot CSPRNG MAC key and post-wrap anchor verification.
#[derive(Clone)]
pub struct AuditRing<const N: usize> {
    entries: [AuditEntry; N],
    head: usize,
    len: usize,
    next_seq: u64,
    prev_mac: [u8; 16],
    window_anchor_prev_mac: [u8; 16],
    key: [u8; 32],
    merkle: MerkleFrontier,
}

impl<const N: usize> fmt::Debug for AuditRing<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuditRing")
            .field("capacity", &N)
            .field("head", &self.head)
            .field("len", &self.len)
            .field("next_seq", &self.next_seq)
            .field("merkle_size", &self.merkle.size())
            .field("key", &"<redacted>")
            .finish()
    }
}

impl<const N: usize> AuditRing<N> {
    #[must_use]
    pub const fn new(key: [u8; 32]) -> Self {
        Self {
            entries: [const {
                AuditEntry {
                    receipt_seq: 0,
                    domain_id: 0,
                    manifest_id: 0,
                    decision: 0,
                    error_code: 0,
                    policy_epoch: 0,
                    args_sha256_prefix: [0; 16],
                    uri_sha256_prefix: [0; 16],
                    prev_mac: [0; 16],
                    mac: [0; 16],
                }
            }; N],
            head: 0,
            len: 0,
            next_seq: 1,
            prev_mac: [0; 16],
            window_anchor_prev_mac: [0; 16],
            key,
            merkle: MerkleFrontier::new(),
        }
    }

    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[must_use]
    pub const fn next_seq(&self) -> u64 {
        self.next_seq
    }

    #[must_use]
    pub const fn window_anchor_prev_mac(&self) -> [u8; 16] {
        self.window_anchor_prev_mac
    }

    #[must_use]
    pub const fn tail_mac(&self) -> [u8; 16] {
        self.prev_mac
    }

    #[must_use]
    pub fn can_append(&self) -> bool {
        self.next_seq.checked_add(1).is_some() && self.merkle.can_append()
    }

    #[must_use]
    pub fn merkle_root(&self) -> [u8; 32] {
        self.merkle.root()
    }

    #[must_use]
    pub const fn merkle_size(&self) -> u64 {
        self.merkle.size()
    }

    fn compute_mac(&self, entry: &AuditEntry) -> [u8; 16] {
        let mut buf = [0u8; 114];
        buf[0..9].copy_from_slice(b"R0AU-MAC1");
        buf[9..41].copy_from_slice(&self.key);
        buf[41..57].copy_from_slice(&entry.prev_mac);
        buf[57..65].copy_from_slice(&entry.receipt_seq.to_le_bytes());
        buf[65..67].copy_from_slice(&entry.domain_id.to_le_bytes());
        buf[67..71].copy_from_slice(&entry.manifest_id.to_le_bytes());
        buf[71] = entry.decision;
        buf[72..74].copy_from_slice(&entry.error_code.to_le_bytes());
        buf[74..82].copy_from_slice(&entry.policy_epoch.to_le_bytes());
        buf[82..98].copy_from_slice(&entry.args_sha256_prefix);
        buf[98..114].copy_from_slice(&entry.uri_sha256_prefix);
        let mut h = Sha256::new();
        h.update(&buf);
        let digest = h.finalize();
        let mut mac = [0u8; 16];
        mac.copy_from_slice(&digest[..16]);
        mac
    }

    fn compute_leaf(entry: &AuditEntry) -> [u8; 32] {
        let mut buf = [0u8; 58];
        buf[0] = 0x00;
        buf[1..9].copy_from_slice(&entry.receipt_seq.to_le_bytes());
        buf[9..11].copy_from_slice(&entry.domain_id.to_le_bytes());
        buf[11..15].copy_from_slice(&entry.manifest_id.to_le_bytes());
        buf[15] = entry.decision;
        buf[16..18].copy_from_slice(&entry.error_code.to_le_bytes());
        buf[18..26].copy_from_slice(&entry.policy_epoch.to_le_bytes());
        buf[26..42].copy_from_slice(&entry.prev_mac);
        buf[42..58].copy_from_slice(&entry.mac);
        let mut h = Sha256::new();
        h.update(&buf);
        h.finalize()
    }

    /// Append an audited decision; uses checked arithmetic and fails closed on overflow.
    // ALLOW_REASON: explicit kernel binding fields without wrapping structs
    #[allow(clippy::too_many_arguments)]
    pub fn append(
        &mut self,
        domain_id: u16,
        manifest_id: u32,
        decision: u8,
        error_code: u16,
        policy_epoch: u64,
        args_sha256_prefix: [u8; 16],
        uri_sha256_prefix: [u8; 16],
    ) -> Result<(u64, [u8; 16]), KernelErrorCode> {
        let seq = self.next_seq;
        let next_seq = seq
            .checked_add(1)
            .ok_or(KernelErrorCode::ReceiptSeqOverflow)?;
        let mut entry = AuditEntry {
            receipt_seq: seq,
            domain_id,
            manifest_id,
            decision,
            error_code,
            policy_epoch,
            args_sha256_prefix,
            uri_sha256_prefix,
            prev_mac: self.prev_mac,
            mac: [0; 16],
        };
        entry.mac = self.compute_mac(&entry);
        let leaf = Self::compute_leaf(&entry);
        self.merkle.append_leaf(leaf)?;
        self.prev_mac = entry.mac;
        if N > 0 {
            let idx = (self.head + self.len) % N;
            if self.len == N {
                // Anchor the retained window against the MAC of the evicted head entry.
                self.window_anchor_prev_mac = self.entries[self.head].mac;
                self.head = (self.head + 1) % N;
            } else {
                self.len += 1;
            }
            self.entries[idx] = entry;
        }
        self.next_seq = next_seq;
        Ok((seq, entry.mac))
    }

    #[must_use]
    pub fn get(&self, index: usize) -> Option<&AuditEntry> {
        if index >= self.len || N == 0 {
            return None;
        }
        let idx = (self.head + index) % N;
        Some(&self.entries[idx])
    }

    /// Copy the retained chronological window into `out`, returning the entry count copied.
    pub fn snapshot_window(&self, out: &mut [AuditEntry]) -> usize {
        let count = self.len.min(out.len());
        for (i, dst) in out.iter_mut().take(count).enumerate() {
            if let Some(entry) = self.get(i) {
                *dst = *entry;
            }
        }
        count
    }

    /// Constant-time MAC verification for a single audit entry.
    #[must_use]
    pub fn verify(&self, entry: &AuditEntry) -> bool {
        let expected = self.compute_mac(entry);
        ct_eq(&expected, &entry.mac)
    }

    /// Verify a chronological audit window against its anchor MAC, sequence numbers, and tail MAC.
    #[must_use]
    pub fn verify_window(
        &self,
        window: &[AuditEntry],
        anchor_prev_mac: [u8; 16],
        expected_next_seq: u64,
        expected_tail_mac: [u8; 16],
    ) -> bool {
        if expected_next_seq == 0 {
            return false;
        }
        if window.is_empty() {
            return expected_next_seq == 1
                && ct_eq(&anchor_prev_mac, &[0; 16])
                && ct_eq(&expected_tail_mac, &[0; 16]);
        }
        let Some(first_seq) = expected_next_seq.checked_sub(window.len() as u64) else {
            return false;
        };
        if first_seq == 0 {
            return false;
        }
        let mut expected_prev = anchor_prev_mac;
        for (i, entry) in window.iter().enumerate() {
            let Some(expected_seq) = first_seq.checked_add(i as u64) else {
                return false;
            };
            if entry.receipt_seq != expected_seq {
                return false;
            }
            if !ct_eq(&entry.prev_mac, &expected_prev) {
                return false;
            }
            if !ct_eq(&entry.mac, &self.compute_mac(entry)) {
                return false;
            }
            expected_prev = entry.mac;
        }
        ct_eq(&expected_prev, &expected_tail_mac)
    }

    /// Verify the full MAC chain and contiguous sequence numbers over the retained window,
    /// BOTH before and after ring wrap-around.
    #[must_use]
    pub fn verify_chain(&self) -> bool {
        if self.next_seq == 0 || self.len > N {
            return false;
        }
        if self.len == 0 {
            return self.next_seq == 1
                && ct_eq(&self.window_anchor_prev_mac, &[0; 16])
                && ct_eq(&self.prev_mac, &[0; 16]);
        }
        let Some(first_seq) = self.next_seq.checked_sub(self.len as u64) else {
            return false;
        };
        if first_seq == 0 {
            return false;
        }
        let mut expected_prev = self.window_anchor_prev_mac;
        for i in 0..self.len {
            let Some(entry) = self.get(i) else {
                return false;
            };
            let Some(expected_seq) = first_seq.checked_add(i as u64) else {
                return false;
            };
            if entry.receipt_seq != expected_seq {
                return false;
            }
            if !ct_eq(&entry.prev_mac, &expected_prev) {
                return false;
            }
            if !ct_eq(&entry.mac, &self.compute_mac(entry)) {
                return false;
            }
            expected_prev = entry.mac;
        }
        ct_eq(&expected_prev, &self.prev_mac)
    }
}
