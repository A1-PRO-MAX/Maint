//! Unified Ring 0 -> Ring 1 zero-copy upcall event ring ABI (`#![no_std]`,
//! `#![forbid(unsafe_code)]`, zero heap, 64 B cache-line-aligned descriptors).
//!
//! Consolidates asynchronous kernel->service notifications (process exit, fault, hotplug/unplug,
//! IRQ, watchdog, memory pressure, cap revocation) into one CRC32C-sealed bounded channel.

use crate::codec::{crc32c_abi, wrap_ring_index, write_bytes};
use crate::constants::{ABI_UPCALL_EVENT_MAGIC, ABI_VERSION};
use crate::error::KernelErrorCode;

/// Canonical Ring 0 -> Ring 1 asynchronous upcall event kinds.
#[repr(u16)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum KernelUpcallKind {
    #[default]
    ProcExited = 1,
    DomainFault = 2,
    DeviceHotplug = 3,
    DeviceUnplug = 4,
    IrqTriggered = 5,
    WatchdogAlert = 6,
    MemoryPressure = 7,
    CapRevoked = 8,
    SecurityViolation = 9,
}

impl KernelUpcallKind {
    #[inline(always)]
    #[must_use]
    pub const fn from_u16(raw: u16) -> Option<Self> {
        match raw {
            1 => Some(Self::ProcExited),
            2 => Some(Self::DomainFault),
            3 => Some(Self::DeviceHotplug),
            4 => Some(Self::DeviceUnplug),
            5 => Some(Self::IrqTriggered),
            6 => Some(Self::WatchdogAlert),
            7 => Some(Self::MemoryPressure),
            8 => Some(Self::CapRevoked),
            9 => Some(Self::SecurityViolation),
            _ => None,
        }
    }

    #[inline(always)]
    #[must_use]
    pub const fn bit(self) -> u16 {
        1u16 << ((self as u16) - 1)
    }
}

/// 64-byte cache-line-aligned CRC32C-sealed Ring 0 -> Ring 1 upcall event.
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct KernelUpcallEventV2 {
    pub magic: u32,
    pub abi_version: u16,
    pub kind: u16,
    pub flags: u16,
    pub severity: u16,
    pub target_domain_id: u32,
    pub source_domain_id: u32,
    pub subject_id: u32,
    pub detail_code: u32,
    pub epoch: u32,
    pub seq: u64,
    pub tick: u64,
    pub payload_word0: u64,
    pub payload_word1: u32,
    pub crc32c: u32,
}

const _: () = {
    assert!(core::mem::size_of::<KernelUpcallEventV2>() == 64);
    assert!(core::mem::align_of::<KernelUpcallEventV2>() == 64);
    assert!(core::mem::offset_of!(KernelUpcallEventV2, crc32c) == 60);
};

impl KernelUpcallEventV2 {
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            magic: 0,
            abi_version: 0,
            kind: 0,
            flags: 0,
            severity: 0,
            target_domain_id: 0,
            source_domain_id: 0,
            subject_id: 0,
            detail_code: 0,
            epoch: 0,
            seq: 0,
            tick: 0,
            payload_word0: 0,
            payload_word1: 0,
            crc32c: 0,
        }
    }

    #[inline]
    fn encode_body(&self) -> [u8; 60] {
        let mut out = [0u8; 60];
        let _ = write_bytes(&mut out, 0, &self.magic.to_le_bytes());
        let _ = write_bytes(&mut out, 4, &self.abi_version.to_le_bytes());
        let _ = write_bytes(&mut out, 6, &self.kind.to_le_bytes());
        let _ = write_bytes(&mut out, 8, &self.flags.to_le_bytes());
        let _ = write_bytes(&mut out, 10, &self.severity.to_le_bytes());
        let _ = write_bytes(&mut out, 12, &self.target_domain_id.to_le_bytes());
        let _ = write_bytes(&mut out, 16, &self.source_domain_id.to_le_bytes());
        let _ = write_bytes(&mut out, 20, &self.subject_id.to_le_bytes());
        let _ = write_bytes(&mut out, 24, &self.detail_code.to_le_bytes());
        let _ = write_bytes(&mut out, 28, &self.epoch.to_le_bytes());
        let _ = write_bytes(&mut out, 32, &self.seq.to_le_bytes());
        let _ = write_bytes(&mut out, 40, &self.tick.to_le_bytes());
        let _ = write_bytes(&mut out, 48, &self.payload_word0.to_le_bytes());
        let _ = write_bytes(&mut out, 56, &self.payload_word1.to_le_bytes());
        out
    }

    #[must_use]
    pub fn seal(mut self) -> Self {
        self.magic = ABI_UPCALL_EVENT_MAGIC;
        self.abi_version = ABI_VERSION;
        self.crc32c = crc32c_abi(&self.encode_body());
        self
    }

    pub fn validate(&self) -> Result<(), KernelErrorCode> {
        if self.magic != ABI_UPCALL_EVENT_MAGIC {
            return Err(KernelErrorCode::InvalidMagic);
        }
        if self.abi_version != ABI_VERSION {
            return Err(KernelErrorCode::UnsupportedVersion);
        }
        if KernelUpcallKind::from_u16(self.kind).is_none() || self.target_domain_id == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        if crc32c_abi(&self.encode_body()) != self.crc32c {
            return Err(KernelErrorCode::InvalidCrc);
        }
        Ok(())
    }
}

/// Zero-heap, power-of-two Ring 0 -> Ring 1 upcall ring with explicit overflow accounting.
#[repr(C, align(64))]
#[derive(Debug, Clone)]
pub struct UpcallRingV2<const CAP: usize = 64> {
    head: usize,
    len: usize,
    next_seq: u64,
    dropped_overflow: u64,
    slots: [KernelUpcallEventV2; CAP],
}

impl<const CAP: usize> Default for UpcallRingV2<CAP> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const CAP: usize> UpcallRingV2<CAP> {
    const CHECK_CAP: () = {
        assert!(CAP > 0 && CAP.is_power_of_two() && CAP <= 256);
    };

    #[must_use]
    pub const fn new() -> Self {
        let () = Self::CHECK_CAP;
        Self {
            head: 0,
            len: 0,
            next_seq: 1,
            dropped_overflow: 0,
            slots: [const { KernelUpcallEventV2::empty() }; CAP],
        }
    }

    #[inline(always)]
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    #[inline(always)]
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[inline(always)]
    #[must_use]
    pub const fn dropped_overflow(&self) -> u64 {
        self.dropped_overflow
    }

    /// Push and seal an upcall event with monotonic sequence number; fails closed on full ring.
    pub fn push(&mut self, mut ev: KernelUpcallEventV2) -> Result<u64, KernelErrorCode> {
        if KernelUpcallKind::from_u16(ev.kind).is_none() || ev.target_domain_id == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.len >= CAP {
            self.dropped_overflow = self.dropped_overflow.saturating_add(1);
            return Err(KernelErrorCode::BackpressureFull);
        }
        let seq = self.next_seq;
        self.next_seq = self
            .next_seq
            .checked_add(1)
            .ok_or(KernelErrorCode::ReceiptSeqOverflow)?;
        ev.seq = seq;
        let sealed = ev.seal();
        let idx = wrap_ring_index::<CAP>(self.head + self.len);
        self.slots[idx] = sealed;
        self.len += 1;
        Ok(seq)
    }

    /// Pop oldest upcall event unconditionally.
    #[inline]
    pub fn pop(&mut self) -> Option<KernelUpcallEventV2> {
        if self.len == 0 {
            return None;
        }
        let ev = self.slots[self.head];
        self.head = wrap_ring_index::<CAP>(self.head + 1);
        self.len -= 1;
        Some(ev)
    }

    /// Drain up to `out.len()` events targeting `target_domain_id` matching `kind_mask`,
    /// preserving non-matching events for other Ring 1 domains in FIFO order.
    pub fn drain_for_domain(
        &mut self,
        target_domain_id: u32,
        kind_mask: u16,
        out: &mut [KernelUpcallEventV2],
    ) -> usize {
        if self.len == 0 || out.is_empty() {
            return 0;
        }
        let initial = self.len;
        let mut drained = 0usize;
        let mut i = 0usize;
        while i < initial {
            let Some(ev) = self.pop() else {
                break;
            };
            let kind_ok = KernelUpcallKind::from_u16(ev.kind)
                .map(|k| (kind_mask & k.bit()) != 0)
                .unwrap_or(false);
            if ev.target_domain_id == target_domain_id && kind_ok && drained < out.len() {
                out[drained] = ev;
                drained += 1;
            } else {
                let idx = wrap_ring_index::<CAP>(self.head + self.len);
                self.slots[idx] = ev;
                self.len += 1;
            }
            i += 1;
        }
        drained
    }
}
