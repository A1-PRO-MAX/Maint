//! Canonical closed 24-primitive Ring 0 microkernel syscall ABI SSOT (`#![no_std]`,
//! `#![forbid(unsafe_code)]`, zero heap, strictly non-POSIX).
//!
//! Shared identically by Ring 0 (`os-kernel`), Ring 1 services, and Ring 2 (`os-user-rt`) so
//! syscall numbers, register packing, and privilege classification can NEVER drift across rings.

use crate::display_abi::DirtyRectV2;

/// Closed microkernel syscall numbers (1..=24, strictly non-POSIX).
pub const RING0_SYS_CAP_INVOKE_FAST: u64 = 1;
pub const RING0_SYS_CAP_ATTENUATE: u64 = 2;
pub const RING0_SYS_CAP_REVOKE: u64 = 3;
pub const RING0_SYS_BUDGET_DERIVE: u64 = 4;
pub const RING0_SYS_AUDIT_DRAIN: u64 = 5;
pub const RING0_SYS_AUDIT_ACK: u64 = 6;
pub const RING0_SYS_CLOCK_READ: u64 = 7;
pub const RING0_SYS_RESCUE_PROBE: u64 = 8;
pub const RING0_SYS_DRIVER_DMA_CONTROL: u64 = 9;
pub const RING0_SYS_IRQ_ACK_WAIT: u64 = 10;
pub const RING0_SYS_CAP_INVOKE_BATCH: u64 = 11;
pub const RING0_SYS_PREAUTH_BATCH_SUBMIT: u64 = 12;
pub const RING0_SYS_SERVICE_BIND_CHANNEL: u64 = 13;
pub const RING0_SYS_MEM_COMMIT_OP: u64 = 14;
pub const RING0_SYS_THREAD_SCHED_OP: u64 = 15;
pub const RING0_SYS_TOPOLOGY_QUERY: u64 = 16;
pub const RING0_SYS_PROC_LIFECYCLE_OP: u64 = 17;
pub const RING0_SYS_DEVICE_INVENTORY_QUERY: u64 = 18;
pub const RING0_SYS_DRIVER_GRANT_BIND: u64 = 19;
pub const RING0_SYS_FIRMWARE_QUERY: u64 = 20;
pub const RING0_SYS_SURFACE_COMMIT_OP: u64 = 21;
pub const RING0_SYS_INPUT_QUEUE_OP: u64 = 22;
pub const RING0_SYS_IDL_CHANNEL_CALL: u64 = 23;
pub const RING0_SYS_USER_WAIT_NOTIFY: u64 = 24;
pub const RING0_SYS_MAX_OP: u64 = 24;

/// Interaction channel classification for Ring 0 <-> Ring 1/2 primitives.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RingInteractionClass {
    /// Zero-copy register-only fast path (single transition, no payload copy).
    FastRegister = 1,
    /// Batched shared-memory ring submission with doorbell coalescing.
    BatchedShmRing = 2,
    /// Privileged Ring 1 control-plane lifecycle / capability / hardware grant call.
    ControlPlaneGrant = 3,
}

/// Closed 24-primitive native microkernel syscall enum (single source of truth across all rings).
#[repr(u64)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClosedSyscallOp {
    CapInvokeFast = RING0_SYS_CAP_INVOKE_FAST,
    CapAttenuate = RING0_SYS_CAP_ATTENUATE,
    CapRevoke = RING0_SYS_CAP_REVOKE,
    BudgetDerive = RING0_SYS_BUDGET_DERIVE,
    AuditDrain = RING0_SYS_AUDIT_DRAIN,
    AuditAck = RING0_SYS_AUDIT_ACK,
    ClockRead = RING0_SYS_CLOCK_READ,
    RescueProbe = RING0_SYS_RESCUE_PROBE,
    DriverDmaControl = RING0_SYS_DRIVER_DMA_CONTROL,
    IrqAckWait = RING0_SYS_IRQ_ACK_WAIT,
    CapInvokeBatch = RING0_SYS_CAP_INVOKE_BATCH,
    PreAuthBatchSubmit = RING0_SYS_PREAUTH_BATCH_SUBMIT,
    ServiceBindChannel = RING0_SYS_SERVICE_BIND_CHANNEL,
    MemCommitOp = RING0_SYS_MEM_COMMIT_OP,
    ThreadSchedOp = RING0_SYS_THREAD_SCHED_OP,
    TopologyQuery = RING0_SYS_TOPOLOGY_QUERY,
    ProcLifecycleOp = RING0_SYS_PROC_LIFECYCLE_OP,
    DeviceInventoryQuery = RING0_SYS_DEVICE_INVENTORY_QUERY,
    DriverGrantBind = RING0_SYS_DRIVER_GRANT_BIND,
    FirmwareQuery = RING0_SYS_FIRMWARE_QUERY,
    SurfaceCommitOp = RING0_SYS_SURFACE_COMMIT_OP,
    InputQueueOp = RING0_SYS_INPUT_QUEUE_OP,
    IdlChannelCall = RING0_SYS_IDL_CHANNEL_CALL,
    UserWaitNotify = RING0_SYS_USER_WAIT_NOTIFY,
}

impl ClosedSyscallOp {
    #[inline(always)]
    #[must_use]
    pub const fn from_u64(raw: u64) -> Option<Self> {
        match raw {
            RING0_SYS_CAP_INVOKE_FAST => Some(Self::CapInvokeFast),
            RING0_SYS_CAP_ATTENUATE => Some(Self::CapAttenuate),
            RING0_SYS_CAP_REVOKE => Some(Self::CapRevoke),
            RING0_SYS_BUDGET_DERIVE => Some(Self::BudgetDerive),
            RING0_SYS_AUDIT_DRAIN => Some(Self::AuditDrain),
            RING0_SYS_AUDIT_ACK => Some(Self::AuditAck),
            RING0_SYS_CLOCK_READ => Some(Self::ClockRead),
            RING0_SYS_RESCUE_PROBE => Some(Self::RescueProbe),
            RING0_SYS_DRIVER_DMA_CONTROL => Some(Self::DriverDmaControl),
            RING0_SYS_IRQ_ACK_WAIT => Some(Self::IrqAckWait),
            RING0_SYS_CAP_INVOKE_BATCH => Some(Self::CapInvokeBatch),
            RING0_SYS_PREAUTH_BATCH_SUBMIT => Some(Self::PreAuthBatchSubmit),
            RING0_SYS_SERVICE_BIND_CHANNEL => Some(Self::ServiceBindChannel),
            RING0_SYS_MEM_COMMIT_OP => Some(Self::MemCommitOp),
            RING0_SYS_THREAD_SCHED_OP => Some(Self::ThreadSchedOp),
            RING0_SYS_TOPOLOGY_QUERY => Some(Self::TopologyQuery),
            RING0_SYS_PROC_LIFECYCLE_OP => Some(Self::ProcLifecycleOp),
            RING0_SYS_DEVICE_INVENTORY_QUERY => Some(Self::DeviceInventoryQuery),
            RING0_SYS_DRIVER_GRANT_BIND => Some(Self::DriverGrantBind),
            RING0_SYS_FIRMWARE_QUERY => Some(Self::FirmwareQuery),
            RING0_SYS_SURFACE_COMMIT_OP => Some(Self::SurfaceCommitOp),
            RING0_SYS_INPUT_QUEUE_OP => Some(Self::InputQueueOp),
            RING0_SYS_IDL_CHANNEL_CALL => Some(Self::IdlChannelCall),
            RING0_SYS_USER_WAIT_NOTIFY => Some(Self::UserWaitNotify),
            _ => None,
        }
    }

    #[inline(always)]
    #[must_use]
    pub const fn interaction_class(self) -> RingInteractionClass {
        match self {
            Self::CapInvokeFast
            | Self::ClockRead
            | Self::TopologyQuery
            | Self::SurfaceCommitOp
            | Self::InputQueueOp
            | Self::UserWaitNotify => RingInteractionClass::FastRegister,
            Self::CapInvokeBatch | Self::PreAuthBatchSubmit | Self::IdlChannelCall => {
                RingInteractionClass::BatchedShmRing
            }
            Self::CapAttenuate
            | Self::CapRevoke
            | Self::BudgetDerive
            | Self::AuditDrain
            | Self::AuditAck
            | Self::RescueProbe
            | Self::DriverDmaControl
            | Self::IrqAckWait
            | Self::ServiceBindChannel
            | Self::MemCommitOp
            | Self::ThreadSchedOp
            | Self::ProcLifecycleOp
            | Self::DeviceInventoryQuery
            | Self::DriverGrantBind
            | Self::FirmwareQuery => RingInteractionClass::ControlPlaneGrant,
        }
    }
}

/// 32-byte register-file snapshot for zero-copy fast syscall arguments.
#[repr(C, align(8))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SyscallFastFrameV2 {
    pub op: u64,
    pub arg0: u64,
    pub arg1: u64,
    pub arg2: u64,
}

const _: () = {
    assert!(core::mem::size_of::<SyscallFastFrameV2>() == 32);
    assert!(core::mem::align_of::<SyscallFastFrameV2>() == 8);
};

/// Pack a [`DirtyRectV2`] into one 64-bit register (`x | y<<16 | w<<32 | h<<48`).
#[inline(always)]
#[must_use]
pub const fn pack_dirty_rect_u64(rect: DirtyRectV2) -> u64 {
    (rect.x as u64)
        | ((rect.y as u64) << 16)
        | ((rect.width as u64) << 32)
        | ((rect.height as u64) << 48)
}

/// Unpack a 64-bit register value back into a [`DirtyRectV2`].
#[inline(always)]
#[must_use]
pub const fn unpack_dirty_rect_u64(packed: u64) -> DirtyRectV2 {
    DirtyRectV2 {
        x: (packed & 0xFFFF) as u16,
        y: ((packed >> 16) & 0xFFFF) as u16,
        width: ((packed >> 32) & 0xFFFF) as u16,
        height: ((packed >> 48) & 0xFFFF) as u16,
    }
}
