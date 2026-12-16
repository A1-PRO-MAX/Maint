//! `maint-ring0-tcb`: bare-metal `#![no_std]`, `#![forbid(unsafe_code)]`, zero-allocation
//! Ring0 Trusted Computing Base (seL4-equivalent capability model, Plan 9 namespace/plumber,
//! D4=B tighten-only governance, D7 approval channel, MCP bus dispatch).

#![no_std]
#![forbid(unsafe_code)]
#![doc(hidden)]

pub mod bus_frame;
pub mod cspace;
pub mod dispatch_native;
pub mod endpoint_ctx;
pub mod error;
pub mod governance;
pub mod ipc;
pub mod mcp_bus;
pub mod mcp_dispatch;
pub mod namespace;
pub mod objects;
pub mod plumber;
pub mod state;
pub mod state_boot;
pub mod untyped;

pub use error::{KernelErrorCode, TcbResult};
pub use state::KernelState;
