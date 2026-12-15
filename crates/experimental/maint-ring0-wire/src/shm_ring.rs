//! Zero-allocation `#![no_std]` `#![forbid(unsafe_code)]` shared-memory SPSC byte ring driver
//! operating directly over a flat caller-provided `&mut [u8]` region formatted with
//! `maint_ring0_abi::{ShmRingHeaderV1, ShmFrameSlotHeaderV1}`.

use core::fmt;
use maint_ring0_abi::{
    QOS_LATENCY_CRITICAL, SHM_RING_MAGIC, ShmFrameSlotHeaderV1, ShmRingConsumerLineV1,
    ShmRingHeaderV1, ShmRingProducerLineV1, WAIT_HINT_UMWAIT_TPAUSE,
};

/// Errors produced by [`ByteSliceShmRing`] initialization or frame push/pop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShmRingError {
    BufferTooSmall { required: usize, actual: usize },
    InvalidConfig,
    RingFull,
    PayloadTooLarge { len: usize, max: usize },
    CorruptSlotHeader,
}

impl fmt::Display for ShmRingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BufferTooSmall { required, actual } => write!(
                f,
                "SHM ring buffer too small (required={required}, actual={actual})"
            ),
            Self::InvalidConfig => write!(f, "invalid SHM ring capacity or stride configuration"),
            Self::RingFull => write!(f, "SHM ring backpressure full"),
            Self::PayloadTooLarge { len, max } => {
                write!(f, "SHM frame payload {len} exceeds slot max {max}")
            }
            Self::CorruptSlotHeader => write!(f, "corrupt SHM slot frame header"),
        }
    }
}

/// Zero-copy, zero-heap-allocation SPSC shared-memory ring backed by a caller-owned byte slice.
/// Layout: `capacity_pow2` contiguous slots of `slot_stride_bytes`, each prefixed with a 16-byte
/// [`ShmFrameSlotHeaderV1`].
#[derive(Debug)]
pub struct ByteSliceShmRing<'a> {
    header: ShmRingHeaderV1,
    slots_buf: &'a mut [u8],
}

impl<'a> ByteSliceShmRing<'a> {
    /// Required byte length for `capacity_pow2` slots of `slot_stride_bytes`.
    #[inline]
    #[must_use]
    pub const fn required_bytes(capacity_pow2: u32, slot_stride_bytes: u32) -> Option<usize> {
        let cap = capacity_pow2 as usize;
        let stride = slot_stride_bytes as usize;
        cap.checked_mul(stride)
    }

    /// Initialize a fresh shared-memory ring over `slots_buf`.
    pub fn init(
        slots_buf: &'a mut [u8],
        capacity_pow2: u32,
        slot_stride_bytes: u32,
    ) -> Result<Self, ShmRingError> {
        let prod = ShmRingProducerLineV1::new(
            capacity_pow2,
            slot_stride_bytes,
            WAIT_HINT_UMWAIT_TPAUSE,
            QOS_LATENCY_CRITICAL,
        );
        if !prod.is_valid() {
            return Err(ShmRingError::InvalidConfig);
        }
        let Some(required) = Self::required_bytes(capacity_pow2, slot_stride_bytes) else {
            return Err(ShmRingError::InvalidConfig);
        };
        if slots_buf.len() < required {
            return Err(ShmRingError::BufferTooSmall {
                required,
                actual: slots_buf.len(),
            });
        }
        let header = ShmRingHeaderV1 {
            producer: prod,
            consumer: ShmRingConsumerLineV1 {
                cons_seq: 0,
                overrun_count: 0,
                crc_error_count: 0,
                last_heartbeat_tick: 0,
                reserved: [0u8; 32],
            },
        };
        Ok(Self { header, slots_buf })
    }

    #[inline]
    #[must_use]
    pub const fn header(&self) -> &ShmRingHeaderV1 {
        &self.header
    }

    #[inline]
    #[must_use]
    pub const fn occupied(&self) -> u64 {
        self.header.occupied_slots()
    }

    #[inline]
    #[must_use]
    pub const fn max_payload_bytes(&self) -> usize {
        (self.header.producer.slot_stride_bytes as usize).saturating_sub(16)
    }

    /// Push one typed binary frame into the next free slot with zero heap allocation.
    pub fn try_push_frame(
        &mut self,
        frame_kind: u16,
        flags: u16,
        payload: &[u8],
    ) -> Result<u64, ShmRingError> {
        if self.header.producer.magic != SHM_RING_MAGIC {
            return Err(ShmRingError::InvalidConfig);
        }
        let cap = u64::from(self.header.producer.capacity_pow2);
        let occupied = self
            .header
            .producer
            .prod_seq
            .wrapping_sub(self.header.consumer.cons_seq);
        if occupied >= cap {
            self.header.consumer.overrun_count =
                self.header.consumer.overrun_count.saturating_add(1);
            return Err(ShmRingError::RingFull);
        }
        let max_payload = self.max_payload_bytes();
        if payload.len() > max_payload {
            return Err(ShmRingError::PayloadTooLarge {
                len: payload.len(),
                max: max_payload,
            });
        }
        let seq = self.header.producer.prod_seq;
        let slot_idx = (seq & (cap - 1)) as usize;
        let stride = self.header.producer.slot_stride_bytes as usize;
        let off = slot_idx.saturating_mul(stride);
        let payload_len =
            u32::try_from(payload.len()).map_err(|_| ShmRingError::PayloadTooLarge {
                len: payload.len(),
                max: max_payload,
            })?;
        let slot_hdr = ShmFrameSlotHeaderV1 {
            seq,
            payload_len,
            flags,
            frame_kind,
        };
        if !slot_hdr.is_valid(self.header.producer.slot_stride_bytes) {
            return Err(ShmRingError::CorruptSlotHeader);
        }
        let hdr_bytes = slot_hdr.to_le_bytes();
        self.slots_buf[off..off + 16].copy_from_slice(&hdr_bytes);
        self.slots_buf[off + 16..off + 16 + payload.len()].copy_from_slice(payload);
        self.header.producer.prod_seq = seq.wrapping_add(1);
        Ok(seq)
    }

    /// Pop one typed binary frame into caller-provided `out_payload` with zero heap allocation.
    pub fn try_pop_frame_into(
        &mut self,
        out_payload: &mut [u8],
    ) -> Result<Option<(ShmFrameSlotHeaderV1, usize)>, ShmRingError> {
        if self.header.consumer.cons_seq == self.header.producer.prod_seq {
            return Ok(None);
        }
        let cap = u64::from(self.header.producer.capacity_pow2);
        let seq = self.header.consumer.cons_seq;
        let slot_idx = (seq & (cap - 1)) as usize;
        let stride = self.header.producer.slot_stride_bytes as usize;
        let off = slot_idx.saturating_mul(stride);
        let mut hdr_raw = [0u8; 16];
        hdr_raw.copy_from_slice(&self.slots_buf[off..off + 16]);
        let hdr = ShmFrameSlotHeaderV1::from_le_bytes(&hdr_raw);
        if !hdr.is_valid(self.header.producer.slot_stride_bytes) || hdr.seq != seq {
            self.header.consumer.crc_error_count =
                self.header.consumer.crc_error_count.saturating_add(1);
            return Err(ShmRingError::CorruptSlotHeader);
        }
        let plen = hdr.payload_len as usize;
        if out_payload.len() < plen {
            return Err(ShmRingError::PayloadTooLarge {
                len: plen,
                max: out_payload.len(),
            });
        }
        out_payload[..plen].copy_from_slice(&self.slots_buf[off + 16..off + 16 + plen]);
        self.header.consumer.cons_seq = seq.wrapping_add(1);
        Ok(Some((hdr, plen)))
    }
}
