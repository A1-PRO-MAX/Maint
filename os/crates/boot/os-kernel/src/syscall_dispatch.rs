//! Closed 20-primitive capability microkernel syscall dispatchers
//! (zero POSIX fork/exec/open/ioctl, `#![no_std]`, `#![forbid(unsafe_code)]`).

use os_abi::arch_port::ArchPort;
use os_abi::batch_ipc::{BatchCqeV2, BatchSqeV2};
use os_abi::constants::{
    RING0_CAP_RIGHT_CONFIGURE, RING0_CAP_RIGHT_INVOKE, RING0_CAP_RIGHT_MAP, RING0_OBJ_IOMMU_DOMAIN,
    RING0_OBJ_IRQ_HANDLER,
};
use os_abi::error::KernelErrorCode;
use os_abi::fast_ipc::{FastIpcCapCallV2, FastIpcReplyV2};
use os_abi::rescue_port::RescueOpcode;
use os_tcb::KernelState;
use os_tcb::endpoint_ctx::TrustedEndpointHandle;
use os_tcb::objects::{DriverAuthorityTable, FixedBufTable};
use os_tcb::preauth::{PreAuthBatchSummary, PreAuthHandle, PreAuthLaneTable};

pub use crate::syscall_types::{
    ClosedSyscallOp, DeviceInventoryAction, DriverGrantBindAction, FirmwareQueryAction,
    KernelSyscallArgs, KernelSyscallResult, MemCommitAction, ProcLifecycleAction,
    ThreadSchedAction,
};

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
