//! seL4-style Direct IPC Switch (`Call` / `ReplyRecv`) with MCS scheduling-context donation,
//! priority-ceiling inheritance, and guaranteed budget return on server fault (zero runqueue touch).

use os_abi::error::KernelErrorCode;

use super::runqueue::{MAX_PRIORITY, NO_TCB};
use crate::objects::SchedulingContext;

/// Scheduling lifecycle state of a kernel TCB participating in Direct IPC.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcbSchedState {
    Ready = 0,
    Running = 1,
    BlockedOnSend = 2,
    BlockedOnRecv = 3,
    BlockedOnReply = 4,
    Depleted = 5,
    Faulted = 6,
}

/// Compact per-TCB scheduling & IPC donation metadata (zero heap).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpcTcbMeta {
    pub tcb_id: u16,
    pub base_prio: u8,
    pub effective_prio: u8,
    pub state: TcbSchedState,
    pub home_sc_idx: u16,
    pub active_sc_idx: u16,
    pub caller_tcb: u16,
    pub borrowed_depth: u8,
}

impl IpcTcbMeta {
    pub const fn new(
        tcb_id: u16,
        base_prio: u8,
        home_sc_idx: u16,
        state: TcbSchedState,
    ) -> Result<Self, KernelErrorCode> {
        if tcb_id == NO_TCB || base_prio > MAX_PRIORITY {
            return Err(KernelErrorCode::InvalidField);
        }
        Ok(Self {
            tcb_id,
            base_prio,
            effective_prio: base_prio,
            state,
            home_sc_idx,
            active_sc_idx: home_sc_idx,
            caller_tcb: NO_TCB,
            borrowed_depth: 0,
        })
    }
}

/// Zero-runqueue context-switch decision returned by [`DirectIpcScheduler`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SwitchDecision {
    DirectSwitch {
        from_tcb: u16,
        to_tcb: u16,
        donated_sc_idx: u16,
        effective_prio: u8,
    },
    BlockCaller {
        caller_tcb: u16,
    },
}

/// Stateless zero-lock Direct IPC handoff engine (`call_and_donate`, `reply_and_return`, fault unwind).
pub struct DirectIpcScheduler;

impl DirectIpcScheduler {
    /// Synchronously hand off execution and scheduling budget from `caller` directly to an
    /// awaiting `server` (`BlockedOnRecv`) with zero runqueue mutations.
    ///
    /// Enforces `SchedulingContext::donate_to_server()` (`depth <= 4`, non-zero budget, non-revoked)
    /// and clamps inherited priority by `sc.priority_ceiling`.
    #[inline]
    pub fn call_and_donate(
        caller: &mut IpcTcbMeta,
        server: &mut IpcTcbMeta,
        sc_table: &mut [SchedulingContext],
    ) -> Result<SwitchDecision, KernelErrorCode> {
        if caller.tcb_id == server.tcb_id || caller.state != TcbSchedState::Running {
            return Err(KernelErrorCode::InvalidRequest);
        }
        if server.state != TcbSchedState::BlockedOnRecv {
            caller.state = TcbSchedState::BlockedOnSend;
            return Ok(SwitchDecision::BlockCaller {
                caller_tcb: caller.tcb_id,
            });
        }
        let sc_idx = caller.active_sc_idx;
        let Some(sc) = sc_table.get_mut(usize::from(sc_idx)) else {
            return Err(KernelErrorCode::SlotNotFound);
        };
        let _depth = sc.donate_to_server()?;
        let ceiling = sc.priority_ceiling.min(MAX_PRIORITY);
        let inherited = caller.effective_prio.max(server.base_prio).min(ceiling);

        caller.state = TcbSchedState::BlockedOnReply;
        server.state = TcbSchedState::Running;
        server.active_sc_idx = sc_idx;
        server.caller_tcb = caller.tcb_id;
        server.effective_prio = inherited;
        server.borrowed_depth = server.borrowed_depth.saturating_add(1);

        Ok(SwitchDecision::DirectSwitch {
            from_tcb: caller.tcb_id,
            to_tcb: server.tcb_id,
            donated_sc_idx: sc_idx,
            effective_prio: inherited,
        })
    }

    /// Return the donated `SchedulingContext` from `server` back to `caller` and switch directly.
    #[inline]
    pub fn reply_and_return(
        server: &mut IpcTcbMeta,
        caller: &mut IpcTcbMeta,
        sc_table: &mut [SchedulingContext],
    ) -> Result<SwitchDecision, KernelErrorCode> {
        if server.state != TcbSchedState::Running
            || caller.state != TcbSchedState::BlockedOnReply
            || server.caller_tcb != caller.tcb_id
            || server.borrowed_depth == 0
        {
            return Err(KernelErrorCode::InvalidRequest);
        }
        let sc_idx = server.active_sc_idx;
        let Some(sc) = sc_table.get_mut(usize::from(sc_idx)) else {
            return Err(KernelErrorCode::SlotNotFound);
        };
        let _ = sc.return_donation()?;

        server.state = TcbSchedState::BlockedOnRecv;
        server.active_sc_idx = server.home_sc_idx;
        server.effective_prio = server.base_prio;
        server.caller_tcb = NO_TCB;
        server.borrowed_depth -= 1;

        caller.state = TcbSchedState::Running;
        Ok(SwitchDecision::DirectSwitch {
            from_tcb: server.tcb_id,
            to_tcb: caller.tcb_id,
            donated_sc_idx: caller.active_sc_idx,
            effective_prio: caller.effective_prio,
        })
    }

    /// Fault recovery: force-return all scheduling contexts borrowed by a crashing server and
    /// wake any blocked caller so neither priority elevation nor CPU budget leaks permanently.
    pub fn on_server_fault(
        server: &mut IpcTcbMeta,
        mut caller: Option<&mut IpcTcbMeta>,
        sc_table: &mut [SchedulingContext],
    ) -> Result<u8, KernelErrorCode> {
        let mut returned = 0u8;
        if server.borrowed_depth > 0 {
            if let Some(sc) = sc_table.get_mut(usize::from(server.active_sc_idx)) {
                while server.borrowed_depth > 0 {
                    let _ = sc.return_donation()?;
                    server.borrowed_depth -= 1;
                    returned = returned.saturating_add(1);
                }
            } else {
                return Err(KernelErrorCode::SlotNotFound);
            }
        }
        if let Some(ref mut c) = caller
            && c.tcb_id == server.caller_tcb
            && c.state == TcbSchedState::BlockedOnReply
        {
            c.state = TcbSchedState::Ready;
        }
        server.state = TcbSchedState::Faulted;
        server.active_sc_idx = server.home_sc_idx;
        server.effective_prio = server.base_prio;
        server.caller_tcb = NO_TCB;
        Ok(returned)
    }
}
