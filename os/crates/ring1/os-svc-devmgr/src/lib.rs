//! `os-svc-devmgr`: bare-metal `#![no_std]`, `#![forbid(unsafe_code)]`, zero-heap Ring 1
//! Device Discovery & Extensible Driver Manager domain.
//!
//! Architectural invariants:
//! - Strictly unprivileged CPL3 domain: consumes read-only hardware inventory snapshots (`BusEnumeratorPort`)
//!   and NEVER touches raw MMIO writes or port I/O.
//! - Zero hardcoded driver/product enums: Cargo DAG forbids depending on `os-svc-storage` or concrete
//!   device drivers; all bus enumerators, match rules (`DriverMatchRuleV2`), and driver class managers
//!   (`DriverClassManagerPort`) plug in dynamically via `os-abi` open contracts.

#![no_std]
#![forbid(unsafe_code)]
#![doc(hidden)]

pub mod accel_class;
pub mod loop_engine;
pub mod matcher;
pub mod orchestrator;
pub mod prober;

pub use accel_class::{AccelClassManager, AccelDriverHost, AccelJobReq, default_accel_match_rules};
pub use loop_engine::{DevMgrLoop, DevMgrTickReport};
pub use matcher::{DriverMatchTable, MatchedRule};
pub use orchestrator::{DeviceSlotRecord, DriverOrchestrator};
pub use prober::{DeviceProber, PlatformBusEnumerator, ProbeDeltaReport, SliceBusEnumerator};
