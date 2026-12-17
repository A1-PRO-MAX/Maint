//! Closed 12-primitive capability microkernel syscall dispatcher (zero POSIX fork/exec/open/ioctl).

use os_abi::arch_port::ArchPort;
use os_abi::batch_ipc::{BatchCqeV2, BatchSqeV2};
use os_abi::constants::{
    RING0_CAP_RIGHT_CONFIGURE, RING0_CAP_RIGHT_INVOKE, RING0_CAP_RIGHT_MAP, RING0_OBJ_IOMMU_DOMAIN,
    RING0_OBJ_IRQ_HANDLER,
};
use os_abi::error::KernelErrorCode;
use os_abi::fast_ipc::{FastIpcCapCallV2, FastIpcReplyV2};
use os_abi::rescue_port::{RescueFrameV2, RescueOpcode};
use os_tcb::KernelState;
use os_tcb::endpoint_ctx::TrustedEndpointHandle;
use os_tcb::objects::{DriverAuthorityTable, FixedBufTable};
use os_tcb::preauth::{PreAuthBatchSummary, PreAuthHandle, PreAuthLaneTable};

/// Closed 12-primitive native microkernel syscall numbers (strictly non-POSIX).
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
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub enum KernelSyscallArgs<'a> {
    CapInvokeFast(&'a FastIpcCapCallV2),
    CapRevoke {
        slot: u32,
        generation: u32,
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
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KernelSyscallResult {
    FastReply(FastIpcReplyV2),
    Count(u64),
    Ticks(u64),
    RescueOk(RescueOpcode),
    DriverDmaDomain(u64),
    IrqAcked(u16),
}

/// Dispatch one of the 10 closed microkernel syscalls without heap allocation or POSIX `ioctl`.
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
        KernelSyscallArgs::CapRevoke { slot, generation } => {
            let epoch = state.policy().epoch();
            let count = state.cspace_mut().revoke(slot, generation, epoch)?;
            Ok(KernelSyscallResult::Count(count as u64))
        }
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
        KernelSyscallArgs::DriverDmaControl { .. } | KernelSyscallArgs::IrqAckWait { .. } => {
            Err(KernelErrorCode::Unsupported)
        }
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
            let Some(cap) = state.cspace().lookup_hot(iommu_cap_slot, iommu_cap_gen) else {
                return Err(KernelErrorCode::InvalidGeneration);
            };
            if cap.kind != RING0_OBJ_IOMMU_DOMAIN {
                return Err(KernelErrorCode::InvalidObjectKind);
            }
            if cap.owner_domain_id != driver_domain_id {
                return Err(KernelErrorCode::OwnerMismatch);
            }
            let req_rights = RING0_CAP_RIGHT_MAP | RING0_CAP_RIGHT_CONFIGURE;
            if (cap.rights & req_rights) != req_rights {
                return Err(KernelErrorCode::InvalidRights);
            }
            let domain_id = drivers.authorize_dma_allocation(driver_domain_id, len_bytes)?;
            Ok(KernelSyscallResult::DriverDmaDomain(domain_id))
        }
        KernelSyscallArgs::IrqAckWait {
            driver_domain_id,
            irq_cap_slot,
            irq_cap_gen,
            irq_line,
        } => {
            let Some(cap) = state.cspace().lookup_hot(irq_cap_slot, irq_cap_gen) else {
                return Err(KernelErrorCode::InvalidGeneration);
            };
            if cap.kind != RING0_OBJ_IRQ_HANDLER {
                return Err(KernelErrorCode::InvalidObjectKind);
            }
            if cap.owner_domain_id != driver_domain_id {
                return Err(KernelErrorCode::OwnerMismatch);
            }
            if (cap.rights & RING0_CAP_RIGHT_INVOKE) == 0 {
                return Err(KernelErrorCode::InvalidRights);
            }
            drivers.ack_driver_irq(driver_domain_id, irq_line, arch)?;
            Ok(KernelSyscallResult::IrqAcked(irq_line))
        }
        _ => Err(KernelErrorCode::InvalidRequest),
    }
}

/// Single-trap vectorized capability batch syscall (`11 = CapInvokeBatch`).
/// Executes up to `replies_out.len()` fastpath calls in one kernel entry, amortizing trap tax.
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
