//! `os-console`: Ring 2 `#![no_std]`, `#![forbid(unsafe_code)]` Zero-PTY typed command console,
//! redacted bounded history, isolated supervisor approval proxy, and session handle bindings.

#![no_std]
#![forbid(unsafe_code)]
#![doc(hidden)]

pub mod approval_proxy;
pub mod console;
pub mod console_history;
pub mod user_iface;
