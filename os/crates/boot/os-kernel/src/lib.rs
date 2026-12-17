//! `os-kernel`: Higher-half bare-metal ELF64 Ring 0 kernel library (`#![no_std]`, zero alloc,
//! zero POSIX syscalls, zero dependency on host `crates/core/*`).

#![no_std]
#![forbid(unsafe_code)]
#![doc(hidden)]

pub mod runtime;
pub mod syscall_dispatch;

pub use os_arch_x86_64::X86_64Arch;
pub use runtime::KernelRuntime;
pub use syscall_dispatch::{
    ClosedSyscallOp, KernelSyscallArgs, KernelSyscallResult, MemCommitAction, ThreadSchedAction,
    dispatch_cap_invoke_batch, dispatch_closed_syscall, dispatch_driver_syscall,
    dispatch_preauth_batch_syscall,
};
