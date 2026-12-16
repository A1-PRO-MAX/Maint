//! `maint-ring0-arch-x86_64`: audited bare-metal x86_64 `ArchPort` implementation
//! (`#![no_std]`, only depends on `maint-ring0-abi`).

#![no_std]
#![doc(hidden)]
#![forbid(unsafe_op_in_unsafe_fn)]
#![deny(clippy::undocumented_unsafe_blocks)]

pub mod arch;
pub mod paging;

pub use arch::X86_64Arch;
