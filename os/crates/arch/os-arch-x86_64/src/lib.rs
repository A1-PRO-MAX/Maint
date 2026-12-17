//! `os-arch-x86_64`: Asterinas OSTD-style audited bare-metal x86_64 hardware abstraction
//! (`#![no_std]`, depends ONLY on `os-abi`, per-submodule unsafe budgets + full safety proofs).

#![no_std]
#![doc(hidden)]
#![forbid(unsafe_op_in_unsafe_fn)]
#![deny(clippy::undocumented_unsafe_blocks)]

pub mod acpi;
pub mod arch;
pub mod context;
pub mod cpu;
pub mod crc_hw;
pub mod iommu;
pub mod mm;
pub mod paging;
pub mod serial;
pub mod sync;
pub mod time;

pub use arch::X86_64Arch;
pub use crc_hw::{crc32c_gpr, has_hw_crc32c};
pub use serial::Uart16550;
