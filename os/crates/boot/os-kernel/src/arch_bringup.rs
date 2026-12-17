//! Bare-metal x86_64 CPL0 hardware bring-up (`GDT/TSS/IST`, `IDT`, `IA32_PAT WC`, `SMEP/SMAP/UMIP`,
//! 8259 PIC mask, `LocalApic`, `SYSCALL/SYSRETQ`, and real CPL3 `IRETQ->SYSCALL->SYSRETQ` probe).

#![cfg(target_os = "none")]

use core::arch::asm;

use os_abi::boot_info::KernelBootInfoV2;
use os_abi::constants::{
    RING0_BOOT_FLAG_HAS_FRAMEBUFFER, RING0_COLOR_ACCENT, RING0_COLOR_BG, RING0_COLOR_STATUS_BG,
    RING0_CPL3_SELFTEST_CODE_VA, RING0_CPL3_SELFTEST_STACK_TOP_VA, RING0_FB_BASE_VA,
    RING0_TAG_KERNEL_TRAP_UNHANDLED,
};
use os_abi::display_abi::{BootFramebufferDescV2, DirtyRectV2};
use os_arch_x86_64::apic::{LocalApic, remap_and_disable_8259_pic};
use os_arch_x86_64::cpu::{
    CpuFeatures, GdtTable, IdtTable256, PerCpuArea, SyscallMsrConfig, Tss64,
    enable_cpu_security_and_pat,
};
use os_arch_x86_64::fb_blit::{WcBlitTarget, blit_dirty_rect_wc};
use os_arch_x86_64::trap::{
    CPL3_SELFTEST_OP_DONE, TrapFrame, enter_cpl3_selftest, install_default_isr_stubs,
    register_trap_handlers, signal_cpl3_selftest_complete, syscall_entry_addr,
};
use os_arch_x86_64::{Uart16550, X86_64Arch};
use os_kernel::ClosedSyscallOp;

#[repr(C, align(16))]
struct AlignedStack<const N: usize>([u8; N]);

static mut IST1_DF_STACK: AlignedStack<4096> = AlignedStack([0; 4096]);
static mut IST2_NMI_STACK: AlignedStack<4096> = AlignedStack([0; 4096]);
static mut IST3_MC_STACK: AlignedStack<4096> = AlignedStack([0; 4096]);
static mut SYSCALL_KSTACK: AlignedStack<8192> = AlignedStack([0; 8192]);
static mut BOOT_TSS: Tss64 = Tss64::new();
static mut BOOT_GDT: GdtTable = GdtTable::build_for_tss_addr(0);
static mut BOOT_IDT: IdtTable256 = IdtTable256::new();
static mut BOOT_PERCPU: PerCpuArea = PerCpuArea {
    kernel_rsp: 0,
    saved_user_rsp: 0,
    selftest_resume_rsp: 0,
    selftest_result: 0,
    cpu_id: 0,
    active_domain_id: 0,
    active_asid: 0,
    fpu_owner_dirty: 0,
    selftest_exit_flag: 0,
    reserved: [0; 4],
    active_pml4_phys: 0,
};

fn read_cr3_phys() -> u64 {
    let cr3: u64;
    // SAFETY: Reading `CR3` at CPL0 has no side effects.
    unsafe {
        asm!("mov {}, cr3", out(reg) cr3, options(nomem, nostack, preserves_flags));
    }
    cr3 & 0x000F_FFFF_FFFF_F000
}

fn baremetal_syscall_handler(frame: &mut TrapFrame) {
    let op = frame.rax;
    if op == ClosedSyscallOp::ClockRead as u64 {
        // SAFETY: `RDTSC` is architecturally available on x86_64 and has no memory side effects.
        let tsc = unsafe { core::arch::x86_64::_rdtsc() };
        frame.rax = tsc.max(1);
        return;
    }
    if op == CPL3_SELFTEST_OP_DONE {
        // SAFETY: Inside `os_arch_syscall_rust_entry` during boot selftest with active `PerCpuArea`.
        unsafe {
            signal_cpl3_selftest_complete(frame.rdi);
        }
        return;
    }
    frame.rax = u64::MAX;
}

fn baremetal_trap_handler(frame: &mut TrapFrame) {
    let serial = Uart16550::com1();
    if frame.vector == 255 {
        return;
    }
    serial.write_str(RING0_TAG_KERNEL_TRAP_UNHANDLED);
    loop {
        // SAFETY: Halting CPU on unexpected early hardware fault at CPL0.
        unsafe {
            asm!("cli", "hlt", options(nomem, nostack));
        }
    }
}

/// Complete real x86_64 hardware bring-up (GDT/TSS/IST/IDT/PAT/SMEP/SMAP/PIC/APIC/SYSCALL)
/// and execute a real hardware CPL3 `IRETQ -> SYSCALL(ClockRead) -> SYSRETQ -> SYSCALL(Done)` probe.
/// Returns `(real_arch, optional_fb_desc, cpl3_verified_tick)`.
pub fn bringup_x86_64_and_verify_cpl3(
    boot_info: &KernelBootInfoV2,
    features: CpuFeatures,
) -> (X86_64Arch, Option<BootFramebufferDescV2>, u64) {
    let cr3_phys = read_cr3_phys();

    // SAFETY: Single-threaded BSP early boot before interrupts or APs are enabled; all static
    // descriptor tables & stacks live in `.bss` mapped permanently in the higher-half kernel.
    unsafe {
        let rsp0 = (&raw const SYSCALL_KSTACK as u64) + 8192;
        let ist1 = (&raw const IST1_DF_STACK as u64) + 4096;
        let ist2 = (&raw const IST2_NMI_STACK as u64) + 4096;
        let ist3 = (&raw const IST3_MC_STACK as u64) + 4096;
        let tss_ptr = &raw mut BOOT_TSS;
        let _ = (*tss_ptr).configure_stacks(rsp0, ist1, ist2, ist3);
        let tss_addr = tss_ptr as u64;
        let gdt_ptr = &raw mut BOOT_GDT;
        *gdt_ptr = GdtTable::build_for_tss_addr(tss_addr);
        (*gdt_ptr).load_gdt_and_tss();

        register_trap_handlers(baremetal_syscall_handler, baremetal_trap_handler);
        let idt_ptr = &raw mut BOOT_IDT;
        install_default_isr_stubs(&mut *idt_ptr);
        (*idt_ptr).load();

        let _ = enable_cpu_security_and_pat(features);
        remap_and_disable_8259_pic();

        let percpu_ptr = &raw mut BOOT_PERCPU;
        (*percpu_ptr).kernel_rsp = rsp0;
        (*percpu_ptr).active_pml4_phys = cr3_phys;
        if let Ok(msr_cfg) = SyscallMsrConfig::build(syscall_entry_addr(), &*percpu_ptr) {
            msr_cfg.program_hardware();
        }
        if let Ok(lapic) = LocalApic::select_mode(features, None) {
            lapic.init_hardware();
        }
    }

    // Real CPL0 -> CPL3 (`IRETQ`) -> `SYSCALL(ClockRead)` -> `SYSRETQ` -> `SYSCALL(Done)` probe!
    // SAFETY: `os-boot-uefi` mapped immutable W^X CPL3 probe at `RING0_CPL3_SELFTEST_CODE_VA`
    // and user stack at `RING0_CPL3_SELFTEST_STACK_TOP_VA`; IF=0 (`0x002`) during probe.
    let cpl3_tick = unsafe {
        enter_cpl3_selftest(
            RING0_CPL3_SELFTEST_CODE_VA,
            RING0_CPL3_SELFTEST_STACK_TOP_VA,
            0x002,
        )
    };

    let fb_desc = if (boot_info.boot_flags & RING0_BOOT_FLAG_HAS_FRAMEBUFFER) != 0
        && boot_info.framebuffer_desc_phys != 0
    {
        let fb_va = boot_info
            .hhdm_offset
            .wrapping_add(boot_info.framebuffer_desc_phys);
        // SAFETY: Bootloader sealed `BootFramebufferDescV2` inside HHDM-mapped `boot_info` page.
        let candidate = unsafe { core::ptr::read(fb_va as *const BootFramebufferDescV2) };
        if candidate.validate().is_ok() && candidate.virt_base == RING0_FB_BASE_VA {
            Some(candidate)
        } else {
            None
        }
    } else {
        None
    };

    let arch = X86_64Arch::new(boot_info.hhdm_offset, cr3_phys, None, None);
    (arch, fb_desc, cpl3_tick)
}

/// Paint a crisp PAT-WC top status bar & dark console backdrop on the UEFI GOP framebuffer
/// (zero VRAM reads; compact 1 KiB tile buffer avoids stack pressure).
pub fn paint_boot_console_chrome(fb: &BootFramebufferDescV2) {
    const TILE_W: usize = 256;
    let w = (fb.width as usize).min(1024);
    let h = (fb.height as usize).min(768);
    let stride_bytes = (fb.stride_pixels as usize).saturating_mul(4);
    let tile_bg = [RING0_COLOR_BG; TILE_W];
    let tile_bar = [RING0_COLOR_STATUS_BG; TILE_W];
    let tile_accent = [RING0_COLOR_ACCENT; TILE_W];
    for y in 0..h {
        let src = if y < 30 {
            &tile_bar
        } else if y < 32 {
            &tile_accent
        } else {
            &tile_bg
        };
        let row_va = fb.virt_base.wrapping_add((y * stride_bytes) as u64);
        let mut x = 0usize;
        while x < w {
            let chunk = (w - x).min(TILE_W);
            let dst_va = row_va.wrapping_add((x * 4) as u64);
            // SAFETY: `fb` was validated against `RING0_FB_BASE_VA` and mapped PAT-WC by `os-boot-uefi`.
            let _ = unsafe {
                blit_dirty_rect_wc(
                    WcBlitTarget {
                        dst_fb_va: dst_va,
                        dst_len_bytes: chunk * 4,
                        dst_stride_px: chunk,
                        width_px: chunk,
                        height_px: 1,
                    },
                    &src[..chunk],
                    chunk,
                    DirtyRectV2 {
                        x: 0,
                        y: 0,
                        width: chunk as u16,
                        height: 1,
                    },
                )
            };
            x += chunk;
        }
    }
}
