//! Centralized x86_64 architectural MSR and control-register bit constants (`0` unsafe).

use super::syscall::{
    EFER_NXE, EFER_SCE, IA32_EFER, IA32_FMASK, IA32_GS_BASE, IA32_KERNEL_GS_BASE, IA32_LSTAR,
    IA32_STAR,
};

pub const X86_MSR_IA32_EFER: u32 = IA32_EFER;
pub const X86_MSR_IA32_STAR: u32 = IA32_STAR;
pub const X86_MSR_IA32_LSTAR: u32 = IA32_LSTAR;
pub const X86_MSR_IA32_FMASK: u32 = IA32_FMASK;
pub const X86_MSR_IA32_GS_BASE: u32 = IA32_GS_BASE;
pub const X86_MSR_IA32_KERNEL_GS_BASE: u32 = IA32_KERNEL_GS_BASE;

/// `CR0.WP` (Write Protect): prevents Ring 0 writes to read-only pages.
pub const X86_CR0_WP: u64 = 1 << 16;
/// `IA32_EFER.SCE` (System Call Extensions).
pub const X86_EFER_SCE: u64 = EFER_SCE;
/// `IA32_EFER.NXE` (No-Execute Enable): enforces W^X NX page-table bit.
pub const X86_EFER_NXE: u64 = EFER_NXE;
