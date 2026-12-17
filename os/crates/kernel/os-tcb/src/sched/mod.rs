//! O(1) multi-core MCS scheduler, seL4-style Direct IPC switch, and coalesced TLB shootdown
//! (`#![no_std]`, `#![forbid(unsafe_code)]`, zero heap allocation, strictly arch-neutral).

pub mod direct_ipc;
pub mod dual_band;
pub mod eevdf;
pub mod eevdf_types;
pub mod process;
pub mod runqueue;
pub mod smp;
pub mod tlb_shootdown;

pub use direct_ipc::{DirectIpcScheduler, IpcTcbMeta, SwitchDecision, TcbSchedState};
pub use eevdf::{
    DualBandPick, DualBandScheduler, EevdfRunQueue, EevdfTaskSnapshot, EevdfTaskSpec,
    EevdfTaskState, NICE_LEVELS, NICE_WEIGHT_LUT, NICE_ZERO_IDX, scale_vruntime_delta,
};
pub use process::{
    ColdProcMeta, HotProcState, ProcLifecycleState, ProcSpawnSpec, ProcSwitchPlan, ProcessArena,
    ProcessHandle,
};
pub use runqueue::{MAX_PRIORITY, NO_TCB, PerCpuRunQueue, RefillEntry, RefillQueue};
pub use smp::{PerCpuWakeupInbox, SmpScheduler};
pub use tlb_shootdown::{TlbFlushReport, TlbShootdownBatcher, VSpaceActiveMask};
