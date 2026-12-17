//! Closed 24-primitive capability microkernel syscall ABI types (strictly non-POSIX,
//! `#![no_std]`, `#![forbid(unsafe_code)]`, zero heap).

use os_abi::accel_grant::AccelQueueGrantV2;
use os_abi::arch_port::PagePerms;
use os_abi::audit::MacAuditEntry;
use os_abi::batch_ipc::{BatchCqeV2, BatchSqeV2};
use os_abi::bitset_pool::GenHandle;
use os_abi::device_abi::{BusKind, DeviceDescV2, DriverClassId};
use os_abi::display_abi::{DisplaySurfaceGrantV2, SurfaceCommitReqV2};
use os_abi::driver_grant::DriverGrantBundleV2;
use os_abi::driver_ports::DeviceAdmissionVerdictV2;
use os_abi::fast_ipc::{FastIpcCapCallV2, FastIpcReplyV2};
use os_abi::firmware_abi::{FirmwareNodeDescV2, FirmwareNodeKind};
use os_abi::idl::IdlMessageHeaderV2;
use os_abi::input_abi::{InputQueueGrantV2, KeyEventV2};
use os_abi::native_bus::NativeCapRef;
use os_abi::passthrough_abi::{DriverPassthroughGrantV2, PassthroughMode};
use os_abi::procmgr_abi::{ProcExitNotifyV2, ProcSpawnRequestV2};
use os_abi::rescue_port::{RescueFrameV2, RescueOpcode};
use os_abi::service_channel::ServiceChannelDescV2;
use os_abi::thread_abi::ThreadSpawnDescV2;
use os_tcb::governance::AuditBatchLease;
use os_tcb::mm::{MemoryClass, VmaHandle};
use os_tcb::preauth::{PreAuthBatchSummary, PreAuthHandle};

/// Closed 24-primitive native microkernel syscall numbers (strictly non-POSIX).
#[repr(u64)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClosedSyscallOp {
    CapInvokeFast = 1,
    CapAttenuate = 2,
    CapRevoke = 3,
    BudgetDerive = 4,
    AuditDrain = 5,
    AuditAck = 6,
    ClockRead = 7,
    RescueProbe = 8,
    DriverDmaControl = 9,
    IrqAckWait = 10,
    CapInvokeBatch = 11,
    PreAuthBatchSubmit = 12,
    ServiceBindChannel = 13,
    MemCommitOp = 14,
    ThreadSchedOp = 15,
    TopologyQuery = 16,
    ProcLifecycleOp = 17,
    DeviceInventoryQuery = 18,
    DriverGrantBind = 19,
    FirmwareQuery = 20,
    SurfaceCommitOp = 21,
    InputQueueOp = 22,
    IdlChannelCall = 23,
    UserWaitNotify = 24,
}

impl ClosedSyscallOp {
    #[inline]
    #[must_use]
    pub const fn from_u64(raw: u64) -> Option<Self> {
        match raw {
            1 => Some(Self::CapInvokeFast),
            2 => Some(Self::CapAttenuate),
            3 => Some(Self::CapRevoke),
            4 => Some(Self::BudgetDerive),
            5 => Some(Self::AuditDrain),
            6 => Some(Self::AuditAck),
            7 => Some(Self::ClockRead),
            8 => Some(Self::RescueProbe),
            9 => Some(Self::DriverDmaControl),
            10 => Some(Self::IrqAckWait),
            11 => Some(Self::CapInvokeBatch),
            12 => Some(Self::PreAuthBatchSubmit),
            13 => Some(Self::ServiceBindChannel),
            14 => Some(Self::MemCommitOp),
            15 => Some(Self::ThreadSchedOp),
            16 => Some(Self::TopologyQuery),
            17 => Some(Self::ProcLifecycleOp),
            18 => Some(Self::DeviceInventoryQuery),
            19 => Some(Self::DriverGrantBind),
            20 => Some(Self::FirmwareQuery),
            21 => Some(Self::SurfaceCommitOp),
            22 => Some(Self::InputQueueOp),
            23 => Some(Self::IdlChannelCall),
            24 => Some(Self::UserWaitNotify),
            _ => None,
        }
    }
}

/// Process lifecycle sub-operations for `ClosedSyscallOp::ProcLifecycleOp` (17).
#[derive(Debug, Clone, Copy)]
pub enum ProcLifecycleAction<'a> {
    Spawn(&'a ProcSpawnRequestV2),
    TeardownCascade {
        handle: GenHandle,
        retire_epoch: u64,
        exit_code: i32,
    },
    Reap {
        handle: GenHandle,
    },
}

/// Read-only hardware inventory sub-operations for `ClosedSyscallOp::DeviceInventoryQuery` (18).
#[derive(Debug)]
pub enum DeviceInventoryAction<'a> {
    Snapshot {
        bus_filter: Option<BusKind>,
        out: &'a mut [DeviceDescV2],
    },
    LookupUid {
        device_uid: u32,
        out: &'a mut DeviceDescV2,
    },
}

/// Atomic driver/PASID passthrough grant binding & revocation for `ClosedSyscallOp::DriverGrantBind` (19).
#[derive(Debug, Clone, Copy)]
pub enum DriverGrantBindAction<'a> {
    BindDriver {
        device_uid: u32,
        class_id: DriverClassId,
        verdict: &'a DeviceAdmissionVerdictV2,
        bundle: &'a DriverGrantBundleV2,
        notif_index: u8,
        requested_mode: PassthroughMode,
    },
    BindAccel {
        device_uid: u32,
        class_id: DriverClassId,
        verdict: &'a DeviceAdmissionVerdictV2,
        queue_grant: &'a AccelQueueGrantV2,
    },
    BindMediated {
        device_uid: u32,
        domain_id: u32,
        class_id: DriverClassId,
        verdict: &'a DeviceAdmissionVerdictV2,
        mode: PassthroughMode,
        irq_notif_slot: u16,
    },
    RevokeDevice {
        device_uid: u32,
    },
    RevokeByOwner {
        owner_domain_id: u32,
    },
}

/// Read-only firmware topology sub-operations for `ClosedSyscallOp::FirmwareQuery` (20).
#[derive(Debug)]
pub enum FirmwareQueryAction<'a> {
    Snapshot {
        kind_filter: Option<FirmwareNodeKind>,
        out: &'a mut [FirmwareNodeDescV2],
    },
    LookupUid {
        node_uid: u32,
        out: &'a mut FirmwareNodeDescV2,
    },
}

/// Memory commit sub-operations for `ClosedSyscallOp::MemCommitOp` (14).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemCommitAction {
    Reserve {
        domain_id: u32,
        base_vaddr: u64,
        pages: u64,
        class: MemoryClass,
        perms: PagePerms,
    },
    Commit {
        vma: VmaHandle,
        pages: u64,
    },
    Release {
        vma: VmaHandle,
    },
}

/// Thread scheduler sub-operations for `ClosedSyscallOp::ThreadSchedOp` (15).
#[derive(Debug, Clone, Copy)]
pub enum ThreadSchedAction<'a> {
    Spawn(&'a ThreadSpawnDescV2),
    BeginDrain {
        handle: GenHandle,
        retire_epoch: u64,
        exit_code: i32,
    },
    ReapReady {
        min_active_epoch: u64,
    },
}

/// Display surface sub-operations for `ClosedSyscallOp::SurfaceCommitOp` (21).
#[derive(Debug, Clone, Copy)]
pub enum SurfaceCommitAction<'a> {
    BindSurface(&'a DisplaySurfaceGrantV2),
    CommitRects {
        caller_domain_id: u32,
        req: &'a SurfaceCommitReqV2,
    },
}

/// Input queue & focus-routing sub-operations for `ClosedSyscallOp::InputQueueOp` (22).
#[derive(Debug)]
pub enum InputQueueAction<'a> {
    BindQueue {
        grant: &'a InputQueueGrantV2,
        initial_focus_domain: u32,
    },
    SwitchFocus {
        new_domain_id: u32,
        is_approval_modal: bool,
    },
    PollEvents {
        caller_domain_id: u32,
        queue_cap_slot: u32,
        queue_cap_gen: u32,
        out: &'a mut [KeyEventV2],
    },
}

#[derive(Debug)]
pub enum KernelSyscallArgs<'a> {
    CapInvokeFast(&'a FastIpcCapCallV2),
    CapAttenuate {
        parent_cap_id: u32,
        parent_generation: u32,
        requested_rights: u32,
        badge: u64,
    },
    CapRevoke {
        slot: u32,
        generation: u32,
    },
    BudgetDerive {
        child_id: u32,
        child_generation: u32,
        child_targets: u64,
        child_bytes: u64,
        child_deletes: u64,
    },
    AuditDrain {
        out_entries: &'a mut [MacAuditEntry],
    },
    AuditAck {
        first_seq: u64,
        last_seq: u64,
    },
    ClockRead,
    RescueProbe(&'a RescueFrameV2),
    DriverDmaControl {
        driver_domain_id: u32,
        iommu_cap_slot: u32,
        iommu_cap_gen: u32,
        len_bytes: u64,
    },
    IrqAckWait {
        driver_domain_id: u32,
        irq_cap_slot: u32,
        irq_cap_gen: u32,
        irq_line: u16,
    },
    CapInvokeBatch {
        calls: &'a [FastIpcCapCallV2],
        replies_out: &'a mut [FastIpcReplyV2],
    },
    PreAuthBatchSubmit {
        handle: PreAuthHandle,
        sqes: &'a [BatchSqeV2],
        cqes_out: &'a mut [BatchCqeV2],
    },
    ServiceBindChannel(&'a ServiceChannelDescV2),
    MemCommitOp(MemCommitAction),
    ThreadSchedOp(ThreadSchedAction<'a>),
    TopologyQuery,
    ProcLifecycleOp(ProcLifecycleAction<'a>),
    DeviceInventoryQuery(DeviceInventoryAction<'a>),
    DriverGrantBind(DriverGrantBindAction<'a>),
    FirmwareQuery(FirmwareQueryAction<'a>),
    SurfaceCommitOp(SurfaceCommitAction<'a>),
    InputQueueOp(InputQueueAction<'a>),
    IdlChannelCall {
        header: &'a IdlMessageHeaderV2,
        payload: &'a [u8],
        handles: &'a [NativeCapRef],
    },
    UserWaitNotify {
        notif_cap_slot: u32,
        notif_cap_gen: u32,
        deadline_ticks: u64,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KernelSyscallResult {
    FastReply(FastIpcReplyV2),
    CapMinted {
        cap_id: u32,
        generation: u32,
    },
    BudgetDerived {
        id: u32,
        generation: u32,
        max_targets: u64,
    },
    AuditDrained(Option<AuditBatchLease>),
    Count(u64),
    Ticks(u64),
    RescueOk(RescueOpcode),
    DriverDmaDomain(u64),
    IrqAcked(u16),
    PreAuthBatch(PreAuthBatchSummary),
    ServiceChannelBound {
        service_id: u32,
        generation: u32,
    },
    VmaReserved(VmaHandle),
    ThreadSpawned(GenHandle),
    TopologySummary {
        online_cpus: u16,
        p_cores: u16,
        e_cores: u16,
        lpe_cores: u16,
    },
    ProcSpawned(GenHandle),
    ProcCascadeExited(ProcExitNotifyV2),
    InventoryRead {
        count: usize,
        inventory_epoch: u64,
    },
    PassthroughGranted(DriverPassthroughGrantV2),
    FirmwareRead {
        count: usize,
        firmware_epoch: u64,
    },
    SurfaceCommitted {
        valid_rects: usize,
        fb_virt_base: u64,
    },
    InputPolled {
        events_drained: usize,
        focus_generation: u64,
    },
    IdlValidated {
        domain_id: u16,
        operation_id: u32,
        field_count: usize,
        handle_count: u8,
    },
    NotifyReady {
        badge_bits: u64,
        timed_out: bool,
    },
}
