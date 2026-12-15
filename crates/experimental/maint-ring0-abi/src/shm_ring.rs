//! Cache-line isolated cross-ring shared-memory ring headers (`ShmRingHeaderV1`, 128 B)
//! and per-slot frame headers (`ShmFrameSlotHeaderV1`, 16 B).
//!
//! Producer (`align(64)`) and consumer (`align(64)`) sit on disjoint 64-byte hardware cache lines
//! eliminating cross-core false sharing under high-frequency SPSC messaging.

use crate::codec::{crc32c_abi, read_u16_le, read_u32_le, read_u64_le, write_bytes};
use crate::constants::{
    FRAME_KIND_GOV_POLICY_COMMIT_V1, FRAME_KIND_GOV_REQ_V1, FRAME_KIND_GOV_VERDICT_V1,
    FRAME_KIND_MFR1_MCP, FRAME_KIND_STRUCTURED_DIAG_V1, FRAME_KIND_TYPED_CQE_V1,
    FRAME_KIND_TYPED_SQE_V1, MAX_SHM_SLOT_STRIDE_BYTES, QOS_BACKGROUND, SHM_RING_MAGIC,
    WAIT_HINT_DOORBELL_IRQ,
};

/// 2A. Cross-ring shared-memory MCP ring producer cache line (exact 64 bytes, 64-byte aligned).
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShmRingProducerLineV1 {
    pub prod_seq: u64,
    pub capacity_pow2: u32,
    pub slot_stride_bytes: u32,
    pub notify_wait_hint: u32,
    pub magic: u32,
    pub header_crc32c: u32,
    pub qos_class: u8,
    pub reserved: [u8; 35],
}

const _: () = assert!(core::mem::size_of::<ShmRingProducerLineV1>() == 64);
const _: () = assert!(core::mem::align_of::<ShmRingProducerLineV1>() == 64);

impl ShmRingProducerLineV1 {
    /// Construct a sealed valid producer header line.
    #[must_use]
    pub fn new(
        capacity_pow2: u32,
        slot_stride_bytes: u32,
        notify_wait_hint: u32,
        qos_class: u8,
    ) -> Self {
        let mut line = Self {
            prod_seq: 0,
            capacity_pow2,
            slot_stride_bytes,
            notify_wait_hint,
            magic: SHM_RING_MAGIC,
            header_crc32c: 0,
            qos_class,
            reserved: [0u8; 35],
        };
        line.seal();
        line
    }

    #[must_use]
    pub fn compute_config_crc32c(&self) -> u32 {
        let mut buf = [0u8; 52];
        write_bytes(&mut buf, 0, &self.capacity_pow2.to_le_bytes());
        write_bytes(&mut buf, 4, &self.slot_stride_bytes.to_le_bytes());
        write_bytes(&mut buf, 8, &self.notify_wait_hint.to_le_bytes());
        write_bytes(&mut buf, 12, &self.magic.to_le_bytes());
        buf[16] = self.qos_class;
        write_bytes(&mut buf, 17, &self.reserved);
        crc32c_abi(&buf)
    }

    pub fn seal(&mut self) {
        self.header_crc32c = self.compute_config_crc32c();
    }

    /// Validate magic, power-of-two capacity (`>= 2`), 8-byte aligned slot stride (`16..=MAX`),
    /// QoS/wait enums, zero reserved tail, and config CRC32C.
    #[inline]
    #[must_use]
    pub fn is_valid(&self) -> bool {
        let mut res_or = 0u8;
        let mut i = 0usize;
        while i < self.reserved.len() {
            res_or |= self.reserved[i];
            i += 1;
        }
        self.magic == SHM_RING_MAGIC
            && self.capacity_pow2 >= 2
            && self.capacity_pow2.is_power_of_two()
            && self.slot_stride_bytes >= 16
            && self.slot_stride_bytes <= MAX_SHM_SLOT_STRIDE_BYTES
            && (self.slot_stride_bytes & 7) == 0
            && self.notify_wait_hint <= WAIT_HINT_DOORBELL_IRQ
            && self.qos_class <= QOS_BACKGROUND
            && res_or == 0
            && self.header_crc32c == self.compute_config_crc32c()
    }
}

/// 2B. Cross-ring shared-memory MCP ring consumer cache line (exact 64 bytes, 64-byte aligned).
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShmRingConsumerLineV1 {
    pub cons_seq: u64,
    pub overrun_count: u64,
    pub crc_error_count: u64,
    pub last_heartbeat_tick: u64,
    pub reserved: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<ShmRingConsumerLineV1>() == 64);
const _: () = assert!(core::mem::align_of::<ShmRingConsumerLineV1>() == 64);

/// Dual-cache-line shared-memory ring header eliminating producer/consumer false sharing (exact 128 bytes).
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShmRingHeaderV1 {
    pub producer: ShmRingProducerLineV1,
    pub consumer: ShmRingConsumerLineV1,
}

const _: () = assert!(core::mem::size_of::<ShmRingHeaderV1>() == 128);
const _: () = assert!(core::mem::align_of::<ShmRingHeaderV1>() == 64);

impl ShmRingHeaderV1 {
    /// Compute occupied slots using wrapping subtraction clamped to capacity (never underflows).
    #[inline]
    #[must_use]
    pub const fn occupied_slots(&self) -> u64 {
        let diff = self.producer.prod_seq.wrapping_sub(self.consumer.cons_seq);
        let cap = self.producer.capacity_pow2 as u64;
        if diff > cap { cap } else { diff }
    }
}

/// Per-slot header preceding each framed message inside a shared-memory ring (exact 16 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShmFrameSlotHeaderV1 {
    pub seq: u64,
    pub payload_len: u32,
    pub flags: u16,
    pub frame_kind: u16,
}

const _: () = assert!(core::mem::size_of::<ShmFrameSlotHeaderV1>() == 16);
const _: () = assert!(core::mem::align_of::<ShmFrameSlotHeaderV1>() == 8);

impl ShmFrameSlotHeaderV1 {
    #[must_use]
    pub fn to_le_bytes(&self) -> [u8; 16] {
        let mut out = [0u8; 16];
        write_bytes(&mut out, 0, &self.seq.to_le_bytes());
        write_bytes(&mut out, 8, &self.payload_len.to_le_bytes());
        write_bytes(&mut out, 12, &self.flags.to_le_bytes());
        write_bytes(&mut out, 14, &self.frame_kind.to_le_bytes());
        out
    }

    #[must_use]
    pub const fn from_le_bytes(buf: &[u8; 16]) -> Self {
        Self {
            seq: read_u64_le(buf, 0),
            payload_len: read_u32_le(buf, 8),
            flags: read_u16_le(buf, 12),
            frame_kind: read_u16_le(buf, 14),
        }
    }

    /// Verify payload fits cleanly inside `slot_stride_bytes` with zero overflow and valid frame kind.
    #[inline]
    #[must_use]
    pub const fn is_valid(&self, slot_stride_bytes: u32) -> bool {
        matches!(
            self.frame_kind,
            FRAME_KIND_MFR1_MCP
                | FRAME_KIND_GOV_REQ_V1
                | FRAME_KIND_GOV_VERDICT_V1
                | FRAME_KIND_GOV_POLICY_COMMIT_V1
                | FRAME_KIND_STRUCTURED_DIAG_V1
                | FRAME_KIND_TYPED_SQE_V1
                | FRAME_KIND_TYPED_CQE_V1
        ) && match 16u32.checked_add(self.payload_len) {
            Some(total) => total <= slot_stride_bytes,
            None => false,
        }
    }
}
