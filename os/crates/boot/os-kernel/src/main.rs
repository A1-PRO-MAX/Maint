//! Higher-half ELF64 bare-metal kernel entry point (`_start`) for `x86_64-unknown-none`.

#![cfg_attr(target_os = "none", no_std)]
#![cfg_attr(target_os = "none", no_main)]

#[cfg(target_os = "none")]
mod arch_bringup;

#[cfg(target_os = "none")]
mod baremetal_entry {
    use core::arch::asm;

    use os_abi::boot_info::KernelBootInfoV2;
    use os_abi::constants::{
        RING0_BOOT_FLAG_INTERACTIVE_CONSOLE, RING0_CONSOLE_BANNER, RING0_CONSOLE_PROMPT,
        RING0_CRLF, RING0_EXIT_CODE_KERNEL_CPL3_FAIL, RING0_EXIT_CODE_KERNEL_HW_CAPS_FAIL,
        RING0_EXIT_CODE_KERNEL_INVALID_INFO, RING0_EXIT_CODE_KERNEL_LOOP_FAIL,
        RING0_EXIT_CODE_KERNEL_NULL_INFO, RING0_EXIT_CODE_KERNEL_PANIC,
        RING0_EXIT_CODE_KERNEL_SEC_BITS_FAIL, RING0_EXIT_CODE_KERNEL_TSC_FAIL,
        RING0_EXIT_CODE_KERNEL_WX_FAIL, RING0_EXIT_CODE_OK, RING0_HW_CAP_ALL,
        RING0_QEMU_DEBUG_EXIT_PORT, RING0_SELFCHECK_LOOP_TICKS, RING0_TAG_KERNEL_BOOT_INVALID,
        RING0_TAG_KERNEL_BOOT_NULL_INFO, RING0_TAG_KERNEL_CPL3_FAIL,
        RING0_TAG_KERNEL_CPL3_SYSCALL_OK, RING0_TAG_KERNEL_CPU_SEC_FAIL,
        RING0_TAG_KERNEL_GOP_READY, RING0_TAG_KERNEL_HIGHER_HALF_OK,
        RING0_TAG_KERNEL_HW_CAPS_MISMATCH, RING0_TAG_KERNEL_HW_SELFCHECK_OK,
        RING0_TAG_KERNEL_INTERACTIVE_READY, RING0_TAG_KERNEL_LOOP_FAIL, RING0_TAG_KERNEL_LOOP_OK,
        RING0_TAG_KERNEL_PANIC, RING0_TAG_KERNEL_TSC_NONMONOTONIC, RING0_TAG_KERNEL_WX_FAIL,
    };
    use os_arch_x86_64::cpu::{X86_CR0_WP, X86_EFER_NXE, X86_MSR_IA32_EFER, adaptive_spin_wait};
    use os_arch_x86_64::ps2_port::try_read_ps2_scancode;
    use os_arch_x86_64::time::DualMonotonicClock;
    use os_arch_x86_64::{CpuFeatures, Uart16550};
    use os_kernel::KernelMainLoop;
    use os_tcb::ipc::Notification;
    use os_tcb::sched::IdleAction;

    use crate::arch_bringup::{bringup_x86_64_and_verify_cpl3, paint_boot_console_chrome};

    unsafe extern "C" {
        static __text_start: u8;
        static __text_end: u8;
        static __rodata_start: u8;
        static __rodata_end: u8;
        static __data_start: u8;
        static __bss_end: u8;
    }

    fn qemu_debug_exit(code: u32) -> ! {
        // SAFETY: QEMU `isa-debug-exit` (`iobase=0xf4,iosize=0x04`) exits headless VM cleanly.
        unsafe {
            asm!(
                "out dx, eax",
                in("dx") RING0_QEMU_DEBUG_EXIT_PORT,
                in("eax") code,
                options(nomem, nostack)
            );
        }
        loop {
            // SAFETY: Halting CPU cleanly at CPL0 if `isa-debug-exit` is not attached.
            unsafe {
                asm!("cli", "hlt", options(nomem, nostack));
            }
        }
    }

    fn verify_linker_wx_boundaries() -> bool {
        let ts = (&raw const __text_start) as u64;
        let te = (&raw const __text_end) as u64;
        let rs = (&raw const __rodata_start) as u64;
        let re = (&raw const __rodata_end) as u64;
        let ds = (&raw const __data_start) as u64;
        let be = (&raw const __bss_end) as u64;
        let aligned = ((ts | te | rs | re | ds | be) & 0xFFF) == 0;
        let higher_half = ts >= 0xFFFF_FFFF_8000_0000;
        aligned && higher_half && ts < te && te <= rs && rs <= re && re <= ds && ds <= be
    }

    fn verify_cpu_wp_and_nxe() -> bool {
        let cr0: u64;
        let efer_lo: u32;
        let efer_hi: u32;
        // SAFETY: Reading `CR0` and `IA32_EFER` at CPL0 has no side effects.
        unsafe {
            asm!("mov {}, cr0", out(reg) cr0, options(nomem, nostack, preserves_flags));
            asm!(
                "rdmsr",
                in("ecx") X86_MSR_IA32_EFER,
                out("eax") efer_lo,
                out("edx") efer_hi,
                options(nomem, nostack, preserves_flags)
            );
        }
        let _ = efer_hi;
        let wp_on = (cr0 & X86_CR0_WP) != 0;
        let nxe_on = (u64::from(efer_lo) & X86_EFER_NXE) != 0;
        wp_on && nxe_on
    }

    #[unsafe(no_mangle)]
    #[unsafe(link_section = ".text._start")]
    pub extern "sysv64" fn _start(boot_info_ptr: *const KernelBootInfoV2) -> ! {
        let serial = Uart16550::com1();
        serial.init();
        if boot_info_ptr.is_null() {
            serial.write_str(RING0_TAG_KERNEL_BOOT_NULL_INFO);
            qemu_debug_exit(RING0_EXIT_CODE_KERNEL_NULL_INFO);
        }
        if !verify_linker_wx_boundaries() {
            serial.write_str(RING0_TAG_KERNEL_WX_FAIL);
            qemu_debug_exit(RING0_EXIT_CODE_KERNEL_WX_FAIL);
        }
        if !verify_cpu_wp_and_nxe() {
            serial.write_str(RING0_TAG_KERNEL_CPU_SEC_FAIL);
            qemu_debug_exit(RING0_EXIT_CODE_KERNEL_SEC_BITS_FAIL);
        }
        // SAFETY: Bootloader passes a non-null aligned pointer to a validated `KernelBootInfoV2`
        // mapped inside the higher-half direct map before jumping to `_start`.
        let boot_info = unsafe { &*boot_info_ptr };
        if boot_info.validate().is_err() {
            serial.write_str(RING0_TAG_KERNEL_BOOT_INVALID);
            qemu_debug_exit(RING0_EXIT_CODE_KERNEL_INVALID_INFO);
        }
        let features = CpuFeatures::detect();
        let cpu_caps = (features.bits() & u64::from(RING0_HW_CAP_ALL)) as u8;
        if cpu_caps != boot_info.hw_caps_flags {
            serial.write_str(RING0_TAG_KERNEL_HW_CAPS_MISMATCH);
            qemu_debug_exit(RING0_EXIT_CODE_KERNEL_HW_CAPS_FAIL);
        }
        let mut clock = DualMonotonicClock::new();
        // SAFETY: RDTSC is architecturally available on x86_64 and has no memory side effects.
        let r0 = unsafe { core::arch::x86_64::_rdtsc() };
        let t0 = clock.sample_active(r0);
        // SAFETY: Second RDTSC sample verifies monotonic hardware clock progression.
        let r1 = unsafe { core::arch::x86_64::_rdtsc() };
        let t1 = clock.sample_active(r1);
        if t1 < t0 {
            serial.write_str(RING0_TAG_KERNEL_TSC_NONMONOTONIC);
            qemu_debug_exit(RING0_EXIT_CODE_KERNEL_TSC_FAIL);
        }
        serial.write_str(RING0_TAG_KERNEL_HW_SELFCHECK_OK);
        serial.write_str(RING0_TAG_KERNEL_HIGHER_HALF_OK);

        // Bring up real GDT/TSS/IST/IDT/PAT-WC/SMEP/SMAP/APIC/SYSCALL + verify real CPL3 roundtrip!
        let (mut arch, fb_desc, cpl3_tick) = bringup_x86_64_and_verify_cpl3(boot_info, features);
        if cpl3_tick == 0 {
            serial.write_str(RING0_TAG_KERNEL_CPL3_FAIL);
            qemu_debug_exit(RING0_EXIT_CODE_KERNEL_CPL3_FAIL);
        }
        serial.write_str(RING0_TAG_KERNEL_CPL3_SYSCALL_OK);
        if let Some(ref fb) = fb_desc {
            paint_boot_console_chrome(fb);
            serial.write_str(RING0_TAG_KERNEL_GOP_READY);
        }

        // Initialize compact stack-local Ring 0 main loop (fits cleanly inside 32 KiB stack).
        let mut kloop: KernelMainLoop<4, 4, 2, 4, 4> = KernelMainLoop::from_boot_info(boot_info, 1);
        if kloop.bootstrap_control_plane(&[]).is_err() {
            serial.write_str(RING0_TAG_KERNEL_LOOP_FAIL);
            qemu_debug_exit(RING0_EXIT_CODE_KERNEL_LOOP_FAIL);
        }
        let mut notifs: [Notification; 0] = [];
        if kloop.selfcheck_exit_mode {
            let Ok(tel) = kloop.run_selfcheck_ticks(
                false,
                RING0_SELFCHECK_LOOP_TICKS,
                &mut notifs,
                &mut arch,
                |action| {
                    if action == IdleAction::SpinWait {
                        adaptive_spin_wait(4, 0);
                    }
                },
            ) else {
                serial.write_str(RING0_TAG_KERNEL_LOOP_FAIL);
                qemu_debug_exit(RING0_EXIT_CODE_KERNEL_LOOP_FAIL);
            };
            if tel.ticks_executed < u64::from(RING0_SELFCHECK_LOOP_TICKS) || tel.active_procs != 3 {
                serial.write_str(RING0_TAG_KERNEL_LOOP_FAIL);
                qemu_debug_exit(RING0_EXIT_CODE_KERNEL_LOOP_FAIL);
            }
            serial.write_str(RING0_TAG_KERNEL_LOOP_OK);
            qemu_debug_exit(RING0_EXIT_CODE_OK);
        }

        // Dual-channel interactive rescue / console loop (COM1 + PS/2 + UEFI GOP chrome).
        if (boot_info.boot_flags & RING0_BOOT_FLAG_INTERACTIVE_CONSOLE) != 0 {
            serial.write_str(RING0_TAG_KERNEL_INTERACTIVE_READY);
            serial.write_str(RING0_CONSOLE_BANNER);
            serial.write_str(RING0_CRLF);
            serial.write_str(RING0_CONSOLE_PROMPT);
        }
        let mut tick_seq = 1u64;
        let mut line_buf = [0u8; 64];
        let mut line_len = 0usize;
        loop {
            if let Some(b) = serial.try_read_byte() {
                if b == b'\r' || b == b'\n' {
                    serial.write_str(RING0_CRLF);
                    if &line_buf[..line_len] == b"sys.status" {
                        serial.write_str("OK procs=3 mode=ZERO_PTY_V2\r\n");
                    } else if &line_buf[..line_len] == b"power.halt" {
                        serial.write_str("HALT_ACK\r\n");
                        qemu_debug_exit(RING0_EXIT_CODE_OK);
                    } else if line_len > 0 {
                        serial.write_str("ERR use: sys.status | power.halt\r\n");
                    }
                    line_len = 0;
                    serial.write_str(RING0_CONSOLE_PROMPT);
                } else if (0x20..0x7F).contains(&b) && line_len < line_buf.len() {
                    line_buf[line_len] = b;
                    line_len += 1;
                    serial.write_byte(b);
                }
            }
            let _ = try_read_ps2_scancode();
            let _ = kloop.step_once(
                0,
                os_abi::topology::CpuCoreClass::Performance,
                false,
                tick_seq,
                tick_seq,
                &[],
                0,
                true,
                false,
                &mut notifs,
                &mut arch,
            );
            tick_seq = tick_seq.saturating_add(1);
            adaptive_spin_wait(8, 0);
        }
    }

    #[panic_handler]
    fn kernel_panic(_info: &core::panic::PanicInfo<'_>) -> ! {
        let serial = Uart16550::com1();
        serial.write_str(RING0_TAG_KERNEL_PANIC);
        qemu_debug_exit(RING0_EXIT_CODE_KERNEL_PANIC);
    }
}

#[cfg(not(target_os = "none"))]
fn main() {
    use os_kernel::ClosedSyscallOp;
    assert_eq!(
        ClosedSyscallOp::from_u64(1),
        Some(ClosedSyscallOp::CapInvokeFast)
    );
    assert_eq!(
        ClosedSyscallOp::from_u64(17),
        Some(ClosedSyscallOp::ProcLifecycleOp)
    );
    assert_eq!(
        ClosedSyscallOp::from_u64(18),
        Some(ClosedSyscallOp::DeviceInventoryQuery)
    );
    assert_eq!(
        ClosedSyscallOp::from_u64(19),
        Some(ClosedSyscallOp::DriverGrantBind)
    );
    assert_eq!(
        ClosedSyscallOp::from_u64(20),
        Some(ClosedSyscallOp::FirmwareQuery)
    );
    assert_eq!(
        ClosedSyscallOp::from_u64(21),
        Some(ClosedSyscallOp::SurfaceCommitOp)
    );
    assert_eq!(
        ClosedSyscallOp::from_u64(22),
        Some(ClosedSyscallOp::InputQueueOp)
    );
    assert_eq!(
        ClosedSyscallOp::from_u64(23),
        Some(ClosedSyscallOp::IdlChannelCall)
    );
    assert_eq!(
        ClosedSyscallOp::from_u64(24),
        Some(ClosedSyscallOp::UserWaitNotify)
    );
    assert_eq!(ClosedSyscallOp::from_u64(25), None);
    assert_eq!(ClosedSyscallOp::from_u64(99), None);
}
