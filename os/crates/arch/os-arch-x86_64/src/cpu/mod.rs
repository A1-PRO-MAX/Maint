//! x86_64 CPU privilege boundary primitives: GDT/TSS/IST, 256-entry IDT, PerCpu GSBASE & SYSCALL/SYSRET.

pub mod fast_hw;
pub mod features;
pub mod gdt_tss;
pub mod idt;
pub mod msr;
pub mod syscall;
pub mod topology;

pub use fast_hw::{
    adaptive_spin_wait, is_valid_fsgs_base, read_current_cpu_id_hw, read_fs_base_hw,
    read_gs_base_hw, umonitor_umwait_hw, write_fs_base_hw, write_gs_base_hw,
};
pub use features::CpuFeatures;
pub use gdt_tss::{
    GdtTable, IST_DOUBLE_FAULT, IST_MACHINE_CHECK, IST_NMI, KERNEL_CS_SEL, KERNEL_DS_SEL, TSS_SEL,
    Tss64, USER_CS_SEL, USER_DS_SEL,
};
pub use idt::{IdtEntry64, IdtTable256, fault_vector_to_error_code};
pub use msr::{
    X86_CR0_WP, X86_EFER_NXE, X86_EFER_SCE, X86_MSR_IA32_EFER, X86_MSR_IA32_FMASK,
    X86_MSR_IA32_GS_BASE, X86_MSR_IA32_KERNEL_GS_BASE, X86_MSR_IA32_LSTAR, X86_MSR_IA32_STAR,
};
pub use syscall::{
    IA32_EFER, IA32_FMASK, IA32_KERNEL_GS_BASE, IA32_LSTAR, IA32_STAR, PerCpuArea, SyscallMsrConfig,
};
pub use topology::{
    CPUID_CORE_TYPE_E_CORE, CPUID_CORE_TYPE_LPE_CORE, CPUID_CORE_TYPE_P_CORE, CpuLeafSample,
    build_hybrid_topology_from_samples, classify_core_type, detect_current_topology_single_cpu,
    probe_current_cpu_leaf, summarize_hw_topology,
};
