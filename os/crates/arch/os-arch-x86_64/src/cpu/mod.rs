//! x86_64 CPU privilege boundary primitives: GDT/TSS/IST, 256-entry IDT, PerCpu GSBASE & SYSCALL/SYSRET.

pub mod fast_hw;
pub mod features;
pub mod gdt_tss;
pub mod idt;
pub mod syscall;

pub use fast_hw::{
    adaptive_spin_wait, is_valid_fsgs_base, read_fs_base_hw, read_gs_base_hw, write_fs_base_hw,
    write_gs_base_hw,
};
pub use features::CpuFeatures;
pub use gdt_tss::{
    GdtTable, IST_DOUBLE_FAULT, IST_MACHINE_CHECK, IST_NMI, KERNEL_CS_SEL, KERNEL_DS_SEL, TSS_SEL,
    Tss64, USER_CS_SEL, USER_DS_SEL,
};
pub use idt::{IdtEntry64, IdtTable256, fault_vector_to_error_code};
pub use syscall::{
    IA32_EFER, IA32_FMASK, IA32_KERNEL_GS_BASE, IA32_LSTAR, IA32_STAR, PerCpuArea, SyscallMsrConfig,
};
