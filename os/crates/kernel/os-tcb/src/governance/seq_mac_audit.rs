//! Option-B Ring 0 audit ring (`SeqMacAuditRing`): 1x lightweight keyed symmetric MAC
//! (`siphash24_128`), monotonic `seq`, fail-closed `ReceiptSeqOverflow` on unsealed overflow,
//! and explicit `borrow_batch`/`ack_batch` handoff to Ring 1 Merkle sealing. Zero Merkle state in Ring 0.

use core::fmt;

pub use os_abi::audit::MacAuditEntry;
use os_abi::audit::{siphash_derive_keys, siphash24_128_words10};
use os_abi::crypto::ct_eq;
use os_abi::error::KernelErrorCode;

/// Bounded Ring 0 audit ring keyed by derived SipHash subkeys (raw key dropped after KDF).
#[derive(Clone)]
pub struct SeqMacAuditRing<const N: usize> {
    entries: [MacAuditEntry; N],
    boot_generation: u64,
    next_seq: u64,
    key_k0: u64,
    key_k1: u64,
    prev_mac: [u8; 16],
    window_anchor_prev_mac: [u8; 16],
    stream_id: u32,
    head: u32,
    len: u32,
    unsealed: u32,
    reserved_urgent: u32,
}

impl<const N: usize> fmt::Debug for SeqMacAuditRing<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SeqMacAuditRing")
            .field("len", &self.len)
            .field("unsealed", &self.unsealed)
            .field("reserved_urgent", &self.reserved_urgent)
            .field("boot_generation", &self.boot_generation)
            .field("stream_id", &self.stream_id)
            .field("next_seq", &self.next_seq)
            .field("key", &"<redacted>")
            .finish()
    }
}

impl<const N: usize> SeqMacAuditRing<N> {
    #[must_use]
    pub const fn new(key: [u8; 32]) -> Self {
        Self::new_configured(key, 1, 1, 0)
    }

    /// Construct a ring bound to `(boot_generation, stream_id)` with `reserved_urgent` tail slots
    /// kept available for revocation/rescue events even under normal traffic backpressure.
    #[must_use]
    pub const fn new_configured(
        key: [u8; 32],
        boot_generation: u64,
        stream_id: u32,
        reserved_urgent: usize,
    ) -> Self {
        let clamped_reserved = if N > 1 && reserved_urgent < N {
            reserved_urgent
        } else {
            0
        };
        let (key_k0, key_k1) = siphash_derive_keys(&key);
        Self {
            entries: [const {
                MacAuditEntry {
                    seq: 0,
                    policy_epoch: 0,
                    tool_id: 0,
                    domain_id: 0,
                    error_code: 0,
                    decision: 0,
                    reserved: [0u8; 7],
                    args_sha256_prefix: [0u8; 16],
                    uri_sha256_prefix: [0u8; 16],
                    prev_mac: [0u8; 16],
                    mac: [0u8; 16],
                }
            }; N],
            head: 0,
            len: 0,
            unsealed: 0,
            reserved_urgent: clamped_reserved as u32,
            boot_generation: if boot_generation == 0 {
                1
            } else {
                boot_generation
            },
            stream_id: if stream_id == 0 { 1 } else { stream_id },
            next_seq: 1,
            prev_mac: [0u8; 16],
            window_anchor_prev_mac: [0u8; 16],
            key_k0,
            key_k1,
        }
    }

    #[must_use]
    pub const fn boot_generation(&self) -> u64 {
        self.boot_generation
    }
    #[must_use]
    pub const fn stream_id(&self) -> u32 {
        self.stream_id
    }
    #[must_use]
    pub const fn reserved_urgent_slots(&self) -> usize {
        self.reserved_urgent as usize
    }
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len as usize
    }
    #[must_use]
    pub const fn unsealed_len(&self) -> usize {
        self.unsealed as usize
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
    pub const fn tail_mac(&self) -> [u8; 16] {
        self.prev_mac
    }
    #[must_use]
    pub const fn window_anchor_prev_mac(&self) -> [u8; 16] {
        self.window_anchor_prev_mac
    }

    /// True iff at least one normal unsealed slot remains (preserving `reserved_urgent` slots
    /// for revocation/rescue events) and `next_seq` will not overflow.
    #[must_use]
    pub const fn can_append(&self) -> bool {
        N > 0 && ((self.unsealed + self.reserved_urgent) as usize) < N && self.next_seq != u64::MAX
    }

    /// True iff at least one slot remains including the urgent revocation/rescue tail reserve.
    #[must_use]
    pub const fn can_append_urgent(&self) -> bool {
        N > 0 && (self.unsealed as usize) < N && self.next_seq != u64::MAX
    }

    #[inline(always)]
    const fn wrap_idx(idx: usize) -> usize {
        if N.is_power_of_two() {
            idx & (N - 1)
        } else {
            idx % N
        }
    }

    #[inline(always)]
    #[must_use]
    fn compute_mac(&self, entry: &MacAuditEntry) -> [u8; 16] {
        siphash24_128_words10(self.key_k0, self.key_k1, entry.to_mac_words10())
    }

    /// Append one authenticated audit record (`seq` monotonic, chained `prev_mac -> mac`).
    // ALLOW_REASON: explicit flat POD audit binding fields without wrapping structs.
    #[allow(clippy::too_many_arguments)]
    pub fn append(
        &mut self,
        domain_id: u16,
        tool_id: u32,
        decision: u8,
        error_code: u16,
        policy_epoch: u64,
        args_sha256_prefix: [u8; 16],
        uri_sha256_prefix: [u8; 16],
    ) -> Result<(u64, [u8; 16]), KernelErrorCode> {
        if !self.can_append() {
            return Err(KernelErrorCode::ReceiptSeqOverflow);
        }
        self.append_inner(
            domain_id,
            tool_id,
            decision,
            error_code,
            policy_epoch,
            args_sha256_prefix,
            uri_sha256_prefix,
        )
    }

    /// Append a high-priority revocation or offline-rescue audit record using reserved tail slots.
    // ALLOW_REASON: explicit flat POD audit binding fields without wrapping structs.
    #[allow(clippy::too_many_arguments)]
    pub fn append_urgent(
        &mut self,
        domain_id: u16,
        tool_id: u32,
        decision: u8,
        error_code: u16,
        policy_epoch: u64,
        args_sha256_prefix: [u8; 16],
        uri_sha256_prefix: [u8; 16],
    ) -> Result<(u64, [u8; 16]), KernelErrorCode> {
        if !self.can_append_urgent() {
            return Err(KernelErrorCode::ReceiptSeqOverflow);
        }
        self.append_inner(
            domain_id,
            tool_id,
            decision,
            error_code,
            policy_epoch,
            args_sha256_prefix,
            uri_sha256_prefix,
        )
    }

    // ALLOW_REASON: internal helper sharing append logic between normal and urgent lanes.
    #[allow(clippy::too_many_arguments)]
    fn append_inner(
        &mut self,
        domain_id: u16,
        tool_id: u32,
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
        let mut entry = MacAuditEntry {
            seq,
            policy_epoch,
            tool_id,
            domain_id,
            error_code,
            decision,
            reserved: [0u8; 7],
            args_sha256_prefix,
            uri_sha256_prefix,
            prev_mac: self.prev_mac,
            mac: [0u8; 16],
        };
        let mac = self.compute_mac(&entry);
        entry.mac = mac;
        let slot = Self::wrap_idx((self.head as usize) + (self.len as usize));
        self.entries[slot] = entry;
        if (self.len as usize) == N {
            self.head = Self::wrap_idx((self.head as usize) + 1) as u32;
            self.window_anchor_prev_mac = self.entries[self.head as usize].prev_mac;
        } else {
            self.len += 1;
        }
        self.unsealed += 1;
        self.prev_mac = mac;
        self.next_seq = next_seq;
        Ok((seq, mac))
    }

    /// Non-destructively borrow up to `out.len()` oldest unsealed records in chronological
    /// order for two-phase Ring 1 Merkle sealing. Slots remain pinned until `ack_batch`.
    #[must_use]
    pub fn borrow_batch(&self, out: &mut [MacAuditEntry]) -> Option<super::AuditBatchLease> {
        if self.unsealed == 0 || out.is_empty() || N == 0 {
            return None;
        }
        let take = out.len().min(self.unsealed as usize);
        let start_offset = (self.len as usize).saturating_sub(self.unsealed as usize);
        let mut idx = 0usize;
        while idx < take {
            out[idx] = self.entries[Self::wrap_idx((self.head as usize) + start_offset + idx)];
            idx += 1;
        }
        let first_seq = out[0].seq;
        let last_seq = out[take - 1].seq;
        let anchor_prev_mac = out[0].prev_mac;
        let mut lease = super::AuditBatchLease {
            boot_generation: self.boot_generation,
            stream_id: self.stream_id,
            batch_id: first_seq,
            first_seq,
            last_seq,
            count: take,
            anchor_prev_mac,
            batch_mac: [0u8; 16],
        };
        lease.batch_mac = lease.compute_mac_keyed(self.key_k0, self.key_k1, &out[take - 1].mac);
        Some(lease)
    }

    /// Verify that `entries` match the keyed `AuditBatchLease` binding and MAC chain.
    #[must_use]
    pub fn verify_batch_lease(
        &self,
        lease: &super::AuditBatchLease,
        entries: &[MacAuditEntry],
    ) -> bool {
        if entries.is_empty()
            || entries.len() != lease.count
            || lease.boot_generation != self.boot_generation
            || lease.stream_id != self.stream_id
            || lease.first_seq != entries[0].seq
            || lease.last_seq != entries[entries.len() - 1].seq
            || !ct_eq(&lease.anchor_prev_mac, &entries[0].prev_mac)
        {
            return false;
        }
        let expected_mac =
            lease.compute_mac_keyed(self.key_k0, self.key_k1, &entries[entries.len() - 1].mac);
        if !ct_eq(&expected_mac, &lease.batch_mac) {
            return false;
        }
        self.verify_window(
            entries,
            lease.anchor_prev_mac,
            lease.last_seq.saturating_add(1),
            entries[entries.len() - 1].mac,
        )
    }

    /// Checked batch acknowledgement verifying `(boot_generation, stream_id)` before releasing slots.
    pub fn ack_batch_checked(
        &mut self,
        lease: &super::AuditBatchLease,
    ) -> Result<usize, KernelErrorCode> {
        if lease.boot_generation != self.boot_generation || lease.stream_id != self.stream_id {
            return Err(KernelErrorCode::IdentityMismatch);
        }
        self.ack_batch(lease.first_seq, lease.last_seq)
    }

    /// Release oldest unsealed slots only after Ring 1 confirms contiguous durable sealing of
    /// `[first_seq, last_seq_inclusive]`. Duplicate ACKs for already-acked entries return `Ok(0)`;
    /// gaps/skips or future sequences fail closed without releasing slots.
    pub fn ack_batch(
        &mut self,
        first_seq: u64,
        last_seq_inclusive: u64,
    ) -> Result<usize, os_abi::error::KernelErrorCode> {
        use os_abi::error::KernelErrorCode;
        if first_seq == 0 || last_seq_inclusive < first_seq {
            return Err(KernelErrorCode::InvalidField);
        }
        if last_seq_inclusive >= self.next_seq {
            return Err(KernelErrorCode::InvalidRequest);
        }
        let oldest_unacked_seq = self.next_seq.saturating_sub(self.unsealed as u64);
        if self.unsealed == 0 || last_seq_inclusive < oldest_unacked_seq {
            // Idempotent duplicate ACK for an already-acknowledged prefix.
            return Ok(0);
        }
        if first_seq != oldest_unacked_seq {
            // Out-of-order / skipped sequence range: fail closed without releasing unsealed slots.
            return Err(KernelErrorCode::InvalidRequest);
        }
        let acked = usize::try_from(last_seq_inclusive - oldest_unacked_seq + 1)
            .map_err(|_| KernelErrorCode::InvalidRequest)?;
        if acked > (self.unsealed as usize) {
            return Err(KernelErrorCode::InvalidRequest);
        }
        self.unsealed -= acked as u32;
        Ok(acked)
    }

    #[must_use]
    pub fn get(&self, index: usize) -> Option<&MacAuditEntry> {
        if index >= (self.len as usize) || N == 0 {
            return None;
        }
        Some(&self.entries[Self::wrap_idx((self.head as usize) + index)])
    }

    /// Snapshot the retained window in chronological order (`oldest -> newest`).
    pub fn snapshot_window(&self, out: &mut [MacAuditEntry]) -> usize {
        let count = (self.len as usize).min(out.len());
        let mut idx = 0usize;
        while idx < count {
            if let Some(entry) = self.get(idx) {
                out[idx] = *entry;
            }
            idx += 1;
        }
        count
    }

    #[must_use]
    pub fn verify(&self, entry: &MacAuditEntry) -> bool {
        ct_eq(&entry.mac, &self.compute_mac(entry))
    }

    #[must_use]
    pub fn verify_window(
        &self,
        window: &[MacAuditEntry],
        anchor_prev_mac: [u8; 16],
        expected_next_seq: u64,
        expected_tail_mac: [u8; 16],
    ) -> bool {
        if window.is_empty() {
            return expected_tail_mac == [0u8; 16];
        }
        if expected_next_seq < 2 {
            return false;
        }
        let mut expected_prev = anchor_prev_mac;
        let expected_first_seq = match expected_next_seq.checked_sub(window.len() as u64) {
            Some(s) if s >= 1 => s,
            _ => return false,
        };
        let mut idx = 0usize;
        while idx < window.len() {
            let entry = &window[idx];
            if entry.seq != expected_first_seq + idx as u64
                || !ct_eq(&entry.prev_mac, &expected_prev)
                || !self.verify(entry)
            {
                return false;
            }
            expected_prev = entry.mac;
            idx += 1;
        }
        ct_eq(&expected_prev, &expected_tail_mac)
    }

    #[must_use]
    pub fn verify_chain(&self) -> bool {
        let mut window = [MacAuditEntry::default(); N];
        let count = self.snapshot_window(&mut window);
        if count != (self.len as usize) {
            return false;
        }
        self.verify_window(
            &window[..count],
            self.window_anchor_prev_mac,
            self.next_seq,
            self.prev_mac,
        )
    }
}
