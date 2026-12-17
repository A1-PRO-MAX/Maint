//! `os-console`: Ring 2 `#![no_std]`, `#![forbid(unsafe_code)]` Zero-PTY typed command console,
//! redacted bounded history, isolated supervisor approval proxy, and session handle bindings.

#![no_std]
#![forbid(unsafe_code)]
#![doc(hidden)]

pub mod approval_overlay;
pub mod approval_proxy;
pub mod console;
pub mod console_history;
pub mod idl_parse;
pub mod screen_model;
pub mod session_loop;
pub mod user_iface;

pub use approval_overlay::{ApprovalCardOverlay, ApprovalKeyOutcome};
pub use screen_model::{ConsoleScreenModel, StyledRow};
pub use session_loop::{ConsoleLoopEvent, ConsoleSessionLoop};
