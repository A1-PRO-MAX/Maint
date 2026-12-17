//! Closed 8-primitive capability microkernel syscall dispatcher (zero POSIX fork/exec/open/ioctl).

use os_abi::arch_port::ArchPort;
use os_abi::error::KernelErrorCode;
use os_abi::fast_ipc::{FastIpcCapCallV2, FastIpcReplyV2};
use os_abi::rescue_port::{RescueFrameV2, RescueOpcode};
use os_tcb::KernelState;
use os_tcb::endpoint_ctx::TrustedEndpointHandle;

/// Closed 8-primitive native microkernel syscall numbers (non-POSIX).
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
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub enum KernelSyscallArgs<'a> {
    CapInvokeFast(&'a FastIpcCapCallV2),
    CapRevoke { slot: u32, generation: u32 },
    AuditAck { first_seq: u64, last_seq: u64 },
    ClockRead,
    RescueProbe(&'a RescueFrameV2),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KernelSyscallResult {
    FastReply(FastIpcReplyV2),
    Count(u64),
    Ticks(u64),
    RescueOk(RescueOpcode),
}

/// Dispatch one closed microkernel syscall without heap allocation or POSIX string paths.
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
    }
}
