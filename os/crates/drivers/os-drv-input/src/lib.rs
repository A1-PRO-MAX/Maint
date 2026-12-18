//! `os-drv-input`: Isolated CPL3 Input Driver Domain (`#![no_std]`, `#![forbid(unsafe_code)]`,
//! zero heap, depends strictly on `os-abi`).

#![no_std]
#![forbid(unsafe_code)]
#![doc(hidden)]

pub mod class_mgr;
pub mod host_loop;
pub mod scancode_fsm;

pub use class_mgr::{InputClassManager, default_input_match_rules};
pub use host_loop::InputDriverHost;
pub use scancode_fsm::{ScancodeSet1Fsm, VirtioInputEventRaw, keycode_to_ascii};
