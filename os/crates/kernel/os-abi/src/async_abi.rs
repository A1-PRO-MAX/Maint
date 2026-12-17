//! Zero-syscall cross-ring asynchronous submission/completion primitives (`#![no_std]`,
//! `#![forbid(unsafe_code)]`, zero heap, cache-line aligned 64 B SQE / 32 B CQE).

use crate::codec::{crc32c_abi, write_bytes};
use crate::constants::{RING0_ABI_VERSION, RING0_ASYNC_CQE_MAGIC, RING0_ASYNC_SQE_MAGIC};
use crate::error::KernelErrorCode;

/// 4-level hierarchical bitmap timer wheel parameters (`64^4 = 2^24` ticks O(1) span).
pub const RING0_TIMER_WHEEL_LEVELS: usize = 4;
pub const RING0_TIMER_WHEEL_SLOTS_PER_LEVEL: usize = 64;
pub const RING0_TIMER_WHEEL_SHIFT_PER_LEVEL: u32 = 6;
pub const RING0_TIMER_WHEEL_MAX_SPAN_TICKS: u64 = 1u64 << 24;

/// Cooperative priority classes for Ring 1 `AsyncTaskScheduler` and Ring 0 `KernelAsyncPort`.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum AsyncPriorityClass {
    InteractiveForeground = 0,
    ControlPlane = 1,
    BackgroundBatch = 2,
}

impl AsyncPriorityClass {
    #[must_use]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::InteractiveForeground),
            1 => Some(Self::ControlPlane),
            2 => Some(Self::BackgroundBatch),
            _ => None,
        }
    }
}

/// Closed asynchronous event kinds accepted by Ring 0 `KernelAsyncPort`.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AsyncEventKind {
    TimerArm = 1,
    NotifyWait = 2,
    DriverIoSubmit = 3,
    IdlBatchSubmit = 4,
    SurfaceCommit = 5,
}

impl AsyncEventKind {
    #[must_use]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::TimerArm),
            2 => Some(Self::NotifyWait),
            3 => Some(Self::DriverIoSubmit),
            4 => Some(Self::IdlBatchSubmit),
            5 => Some(Self::SurfaceCommit),
            _ => None,
        }
    }
}

/// Valid flag bits for `AsyncSqeV2::flags`.
pub const ASYNC_SQE_FLAG_DOORBELL_COALESCE: u16 = 1 << 0;
pub const ASYNC_SQE_FLAG_CANCEL_ON_EPOCH: u16 = 1 << 1;
pub const ASYNC_SQE_FLAG_ALL: u16 = 0x0003;

/// 64-byte cache-line-aligned asynchronous submission queue entry (Ring 1/2 -> Ring 0).
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AsyncSqeV2 {
    pub magic: u32,
    pub abi_version: u16,
    pub event_kind: u8,
    pub priority_class: u8,
    pub domain_id: u32,
    pub cancel_epoch: u32,
    pub task_token: u64,
    pub target_cap_slot: u32,
    pub target_cap_gen: u32,
    pub deadline_or_arg0: u64,
    pub arg1: u64,
    pub arg2: u64,
    pub flags: u16,
    pub reserved0: u16,
    pub crc32c: u32,
}

const _: () = {
    assert!(core::mem::size_of::<AsyncSqeV2>() == 64);
    assert!(core::mem::align_of::<AsyncSqeV2>() == 64);
    assert!(core::mem::offset_of!(AsyncSqeV2, crc32c) == 60);
};

impl AsyncSqeV2 {
    #[inline]
    fn encode_body(&self) -> [u8; 60] {
        let mut out = [0u8; 60];
        let _ = write_bytes(&mut out, 0, &self.magic.to_le_bytes());
        let _ = write_bytes(&mut out, 4, &self.abi_version.to_le_bytes());
        let _ = write_bytes(&mut out, 6, &[self.event_kind, self.priority_class]);
        let _ = write_bytes(&mut out, 8, &self.domain_id.to_le_bytes());
        let _ = write_bytes(&mut out, 12, &self.cancel_epoch.to_le_bytes());
        let _ = write_bytes(&mut out, 16, &self.task_token.to_le_bytes());
        let _ = write_bytes(&mut out, 24, &self.target_cap_slot.to_le_bytes());
        let _ = write_bytes(&mut out, 28, &self.target_cap_gen.to_le_bytes());
        let _ = write_bytes(&mut out, 32, &self.deadline_or_arg0.to_le_bytes());
        let _ = write_bytes(&mut out, 40, &self.arg1.to_le_bytes());
        let _ = write_bytes(&mut out, 48, &self.arg2.to_le_bytes());
        let _ = write_bytes(&mut out, 56, &self.flags.to_le_bytes());
        let _ = write_bytes(&mut out, 58, &self.reserved0.to_le_bytes());
        out
    }

    #[must_use]
    pub fn seal(mut self) -> Self {
        self.magic = RING0_ASYNC_SQE_MAGIC;
        self.abi_version = RING0_ABI_VERSION;
        self.crc32c = crc32c_abi(&self.encode_body());
        self
    }

    pub fn validate(&self) -> Result<(), KernelErrorCode> {
        if self.magic != RING0_ASYNC_SQE_MAGIC {
            return Err(KernelErrorCode::InvalidMagic);
        }
        if self.abi_version != RING0_ABI_VERSION {
            return Err(KernelErrorCode::UnsupportedVersion);
        }
        if AsyncEventKind::from_u8(self.event_kind).is_none()
            || AsyncPriorityClass::from_u8(self.priority_class).is_none()
        {
            return Err(KernelErrorCode::InvalidField);
        }
        if (self.flags & !ASYNC_SQE_FLAG_ALL) != 0 {
            return Err(KernelErrorCode::UnknownFlag);
        }
        if self.reserved0 != 0 {
            return Err(KernelErrorCode::ReservedNonZero);
        }
        if self.domain_id == 0 || self.task_token == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        if crc32c_abi(&self.encode_body()) != self.crc32c {
            return Err(KernelErrorCode::InvalidCrc);
        }
        Ok(())
    }
}

/// 32-byte asynchronous completion queue entry (Ring 0 -> Ring 1/2).
#[repr(C, align(8))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AsyncCqeV2 {
    pub magic: u32,
    pub abi_version: u16,
    pub event_kind: u8,
    pub status_code: u8,
    pub task_token: u64,
    pub result_value: u64,
    pub completed_tick_low: u32,
    pub crc32c: u32,
}

const _: () = {
    assert!(core::mem::size_of::<AsyncCqeV2>() == 32);
    assert!(core::mem::align_of::<AsyncCqeV2>() == 8);
    assert!(core::mem::offset_of!(AsyncCqeV2, crc32c) == 28);
};

impl AsyncCqeV2 {
    #[inline]
    fn encode_body(&self) -> [u8; 28] {
        let mut out = [0u8; 28];
        let _ = write_bytes(&mut out, 0, &self.magic.to_le_bytes());
        let _ = write_bytes(&mut out, 4, &self.abi_version.to_le_bytes());
        let _ = write_bytes(&mut out, 6, &[self.event_kind, self.status_code]);
        let _ = write_bytes(&mut out, 8, &self.task_token.to_le_bytes());
        let _ = write_bytes(&mut out, 16, &self.result_value.to_le_bytes());
        let _ = write_bytes(&mut out, 24, &self.completed_tick_low.to_le_bytes());
        out
    }

    #[must_use]
    pub fn seal(mut self) -> Self {
        self.magic = RING0_ASYNC_CQE_MAGIC;
        self.abi_version = RING0_ABI_VERSION;
        self.crc32c = crc32c_abi(&self.encode_body());
        self
    }

    pub fn validate(&self) -> Result<(), KernelErrorCode> {
        if self.magic != RING0_ASYNC_CQE_MAGIC {
            return Err(KernelErrorCode::InvalidMagic);
        }
        if self.abi_version != RING0_ABI_VERSION {
            return Err(KernelErrorCode::UnsupportedVersion);
        }
        if AsyncEventKind::from_u8(self.event_kind).is_none() || self.task_token == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        if crc32c_abi(&self.encode_body()) != self.crc32c {
            return Err(KernelErrorCode::InvalidCrc);
        }
        Ok(())
    }
}
