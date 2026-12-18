//! `os-svc-procmgr`: bare-metal `#![no_std]`, `#![forbid(unsafe_code)]`, zero-heap Ring 1
//! System Process & Service Manager (`SystemProcManager` + `AsyncTaskScheduler`).

#![no_std]
#![forbid(unsafe_code)]
#![doc(hidden)]

pub mod async_sched;
pub mod circuit;
pub mod dag;
pub mod loop_engine;
pub mod manager;
pub mod unit_types;

pub use async_sched::{AsyncSchedStats, AsyncTaskScheduler, AsyncTaskSpec};
pub use circuit::{CircuitBreakerPolicy, CircuitState, ZeroAllocCircuitBreaker};
pub use dag::BitDependencyDag;
pub use loop_engine::{ProcMgrLoop, ProcMgrLoopStats, ProcMgrTickInput};
pub use manager::{ManagedUnitSpec, ManagedUnitState, ReconcileDirective, SystemProcManager};
