//! Closed 18-primitive capability microkernel syscall ABI & dispatchers
//! (zero POSIX fork/exec/open/ioctl, `#![no_std]`, `#![forbid(unsafe_code)]`).

use os_abi::arch_port::{ArchPort, PagePerms};
use os_abi::audit::MacAuditEntry;
use os_abi::batch_ipc::{BatchCqeV2, BatchSqeV2};
use os_abi::bitset_pool::GenHandle;
use os_abi::constants::{
    RING0_CAP_RIGHT_CONFIGURE, RING0_CAP_RIGHT_INVOKE, RING0_CAP_RIGHT_MAP, RING0_OBJ_IOMMU_DOMAIN,
    RING0_OBJ_IRQ_HANDLER,
};
use os_abi::device_abi::{BusKind, DeviceDescV2};
use os_abi::error::KernelErrorCode;
use os_abi::fast_ipc::{FastIpcCapCallV2, FastIpcReplyV2};
use os_abi::procmgr_abi::{ProcExitNotifyV2, ProcSpawnRequestV2};
use os_abi::rescue_port::{RescueFrameV2, RescueOpcode};
use os_abi::service_channel::ServiceChannelDescV2;
use os_abi::thread_abi::ThreadSpawnDescV2;
use os_tcb::KernelState;
use os_tcb::endpoint_ctx::TrustedEndpointHandle;
use os_tcb::governance::AuditBatchLease;
use os_tcb::mm::{MemoryClass, VmaHandle};
use os_tcb::objects::{DriverAuthorityTable, FixedBufTable};
use os_tcb::preauth::{PreAuthBatchSummary, PreAuthHandle, PreAuthLaneTable};

/// Closed 18-primitive native microkernel syscall numbers (strictly non-POSIX).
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
}

/// Dispatch core closed microkernel syscalls (ops 1..=8, 11) against `KernelState`.
pub fn dispatch_closed_syscall<
    P: ArchPort,
    const CAPS: usize,
    const AUDIT: usize,
    const APPROVALS: usize,
>(
    state: &mut KernelState<P, CAPS, AUDIT, APPROVALS>,
    caller: TrustedEndpointHandle,
    args: KernelSyscallArgs<'_>,
) -> Result<KernelSyscallResult, KernelErrorCode> {
    match args {
        KernelSyscallArgs::CapInvokeFast(call) => {
            let reply = state
                .invoke_fast_cap_call(caller, call, |entry| Ok([entry.object_ref, entry.badge]))?;
            Ok(KernelSyscallResult::FastReply(reply))
        }
        KernelSyscallArgs::CapAttenuate {
            parent_cap_id,
            parent_generation,
            requested_rights,
            badge,
        } => {
            let child = state.cspace_mut().mint(
                parent_cap_id,
                parent_generation,
                requested_rights,
                badge,
            )?;
            Ok(KernelSyscallResult::CapMinted {
                cap_id: child.cap_id,
                generation: child.generation,
            })
        }
        KernelSyscallArgs::CapRevoke { slot, generation } => {
            let epoch = state.policy().epoch();
            let count = state.cspace_mut().revoke(slot, generation, epoch)?;
            Ok(KernelSyscallResult::Count(count as u64))
        }
        KernelSyscallArgs::BudgetDerive {
            child_id,
            child_generation,
            child_targets,
            child_bytes,
            child_deletes,
        } => {
            let child = state.budget_mut().derive_child(
                child_id,
                child_generation,
                child_targets,
                child_bytes,
                child_deletes,
            )?;
            Ok(KernelSyscallResult::BudgetDerived {
                id: child.id,
                generation: child.generation,
                max_targets: child.max_targets,
            })
        }
        KernelSyscallArgs::AuditDrain { out_entries } => Ok(KernelSyscallResult::AuditDrained(
            state.borrow_audit_batch(out_entries),
        )),
        KernelSyscallArgs::AuditAck {
            first_seq,
            last_seq,
        } => {
            let acked = state.ack_audit_batch(first_seq, last_seq)?;
            Ok(KernelSyscallResult::Count(acked as u64))
        }
        KernelSyscallArgs::ClockRead => Ok(KernelSyscallResult::Ticks(state.tick())),
        KernelSyscallArgs::RescueProbe(frame) => {
            if frame.opcode == RescueOpcode::InspectHealth {
                Ok(KernelSyscallResult::RescueOk(RescueOpcode::ReplyOk))
            } else {
                Err(KernelErrorCode::PermissionDenied)
            }
        }
        KernelSyscallArgs::CapInvokeBatch { calls, replies_out } => {
            let ok = dispatch_cap_invoke_batch(state, caller, calls, replies_out)?;
            Ok(KernelSyscallResult::Count(ok as u64))
        }
        _ => Err(KernelErrorCode::Unsupported),
    }
}

/// Dispatch driver-plane closed syscalls (`9 = DriverDmaControl`, `10 = IrqAckWait`) gated by
/// both `CNode` hot capability lookup and `DriverAuthorityTable` ownership enforcement.
pub fn dispatch_driver_syscall<
    P: ArchPort,
    const CAPS: usize,
    const AUDIT: usize,
    const APPROVALS: usize,
    const DRIVERS: usize,
>(
    state: &KernelState<P, CAPS, AUDIT, APPROVALS>,
    drivers: &mut DriverAuthorityTable<DRIVERS>,
    arch: &mut P,
    args: KernelSyscallArgs<'_>,
) -> Result<KernelSyscallResult, KernelErrorCode> {
    match args {
        KernelSyscallArgs::DriverDmaControl {
            driver_domain_id,
            iommu_cap_slot,
            iommu_cap_gen,
            len_bytes,
        } => {
            let req_rights = RING0_CAP_RIGHT_MAP | RING0_CAP_RIGHT_CONFIGURE;
            let _ = state.cspace().verify_hot_access(
                iommu_cap_slot,
                iommu_cap_gen,
                RING0_OBJ_IOMMU_DOMAIN,
                driver_domain_id,
                req_rights,
            )?;
            let domain_id = drivers.authorize_dma_allocation(driver_domain_id, len_bytes)?;
            Ok(KernelSyscallResult::DriverDmaDomain(domain_id))
        }
        KernelSyscallArgs::IrqAckWait {
            driver_domain_id,
            irq_cap_slot,
            irq_cap_gen,
            irq_line,
        } => {
            let _ = state.cspace().verify_hot_access(
                irq_cap_slot,
                irq_cap_gen,
                RING0_OBJ_IRQ_HANDLER,
                driver_domain_id,
                RING0_CAP_RIGHT_INVOKE,
            )?;
            drivers.ack_driver_irq(driver_domain_id, irq_line, arch)?;
            Ok(KernelSyscallResult::IrqAcked(irq_line))
        }
        _ => Err(KernelErrorCode::InvalidRequest),
    }
}

/// Single-trap vectorized capability batch syscall (`11 = CapInvokeBatch`).
pub fn dispatch_cap_invoke_batch<
    P: ArchPort,
    const CAPS: usize,
    const AUDIT: usize,
    const APPROVALS: usize,
>(
    state: &mut KernelState<P, CAPS, AUDIT, APPROVALS>,
    caller: TrustedEndpointHandle,
    calls: &[FastIpcCapCallV2],
    replies_out: &mut [FastIpcReplyV2],
) -> Result<usize, KernelErrorCode> {
    if calls.is_empty() || replies_out.len() < calls.len() {
        return Err(KernelErrorCode::InvalidLength);
    }
    let mut succeeded = 0usize;
    let mut i = 0usize;
    while i < calls.len() {
        match state.invoke_fast_cap_call(caller, &calls[i], |entry| {
            Ok([entry.object_ref, entry.badge])
        }) {
            Ok(reply) => {
                replies_out[i] = reply;
                succeeded += 1;
            }
            Err(err) => {
                replies_out[i] = FastIpcReplyV2 {
                    magic: os_abi::constants::RING0_FAST_REPLY_MAGIC,
                    abi_version: os_abi::constants::RING0_ABI_VERSION,
                    status: err as u16,
                    request_id: calls[i].request_id,
                    policy_epoch: state.policy().epoch(),
                    audit_seq: 0,
                    words: [0, 0],
                };
            }
        }
        i += 1;
    }
    Ok(succeeded)
}

/// Single-trap pre-authorized locked pass-through batch syscall (`12 = PreAuthBatchSubmit`).
pub fn dispatch_preauth_batch_syscall<
    P: ArchPort,
    const CAPS: usize,
    const AUDIT: usize,
    const APPROVALS: usize,
    const LANES: usize,
    const BUFS: usize,
>(
    state: &mut KernelState<P, CAPS, AUDIT, APPROVALS>,
    lanes: &mut PreAuthLaneTable<LANES>,
    fixed_bufs: Option<&FixedBufTable<BUFS>>,
    handle: PreAuthHandle,
    sqes: &[BatchSqeV2],
    cqes_out: &mut [BatchCqeV2],
) -> Result<PreAuthBatchSummary, KernelErrorCode> {
    lanes.execute_preauth_batch(
        state,
        handle,
        sqes,
        fixed_bufs,
        cqes_out,
        |lane, sqe, buf_va| Ok([buf_va.unwrap_or(lane.object_ref), sqe.words[0]]),
    )
}
