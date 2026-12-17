//! Higher-half ELF64 bare-metal kernel entry point (`_start`) for `x86_64-unknown-none`.

#![cfg_attr(target_os = "none", no_std)]
#![cfg_attr(target_os = "none", no_main)]

#[cfg(target_os = "none")]
mod baremetal_entry {
    use core::arch::asm;

    use os_abi::boot_info::KernelBootInfoV2;
    use os_arch_x86_64::time::DualMonotonicClock;
    use os_arch_x86_64::{CpuFeatures, Uart16550};

    // SAFETY: Linker symbols exported by `targets/x86_64-kernel.ld` marking strict 4 KiB W^X boundaries.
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
            asm!("out dx, eax", in("dx") 0x00F4u16, in("eax") code, options(nomem, nostack));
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
        // SAFETY: Reading `CR0` and `IA32_EFER` (MSR `0xC000_0080`) at CPL0 has no side effects.
        unsafe {
            asm!("mov {}, cr0", out(reg) cr0, options(nomem, nostack, preserves_flags));
            asm!(
                "rdmsr",
                in("ecx") 0xC000_0080u32,
                out("eax") efer_lo,
                out("edx") efer_hi,
                options(nomem, nostack, preserves_flags)
            );
        }
        let _ = efer_hi;
        let wp_on = (cr0 & (1 << 16)) != 0;
        let nxe_on = (efer_lo & (1 << 11)) != 0;
        wp_on && nxe_on
    }

    #[unsafe(no_mangle)]
    #[unsafe(link_section = ".text._start")]
    pub extern "sysv64" fn _start(boot_info_ptr: *const KernelBootInfoV2) -> ! {
        let serial = Uart16550::com1();
        serial.init();
        if boot_info_ptr.is_null() {
            serial.write_str("OS_KERNEL_BOOT_NULL_INFO\r\n");
            qemu_debug_exit(0x21);
        }
        if !verify_linker_wx_boundaries() {
            serial.write_str("OS_KERNEL_WX_BOUNDARY_FAIL\r\n");
            qemu_debug_exit(0x22);
        }
        if !verify_cpu_wp_and_nxe() {
            serial.write_str("OS_KERNEL_CPU_SEC_BITS_FAIL\r\n");
            qemu_debug_exit(0x23);
        }
        // SAFETY: Bootloader passes a non-null aligned pointer to a validated `KernelBootInfoV2`
        // mapped inside the higher-half direct map before jumping to `_start`.
        let boot_info = unsafe { &*boot_info_ptr };
        if boot_info.validate().is_err() {
            serial.write_str("OS_KERNEL_BOOT_INVALID_INFO\r\n");
            qemu_debug_exit(0x24);
        }
        let cpu_caps = (CpuFeatures::detect().bits() & 0xFF) as u8;
        if cpu_caps != boot_info.hw_caps_flags {
            serial.write_str("OS_KERNEL_HW_CAPS_MISMATCH\r\n");
            qemu_debug_exit(0x26);
        }
        let mut clock = DualMonotonicClock::new();
        // SAFETY: RDTSC is architecturally available on x86_64 and has no memory side effects.
        let r0 = unsafe { core::arch::x86_64::_rdtsc() };
        let t0 = clock.sample_active(r0);
        // SAFETY: Second RDTSC sample verifies monotonic hardware clock progression.
        let r1 = unsafe { core::arch::x86_64::_rdtsc() };
        let t1 = clock.sample_active(r1);
        if t1 < t0 {
            serial.write_str("OS_KERNEL_TSC_NONMONOTONIC\r\n");
            qemu_debug_exit(0x27);
        }
        serial.write_str("OS_KERNEL_HW_SELFCHECK_OK\r\n");
        serial.write_str("OS_KERNEL_HIGHER_HALF_OK\r\n");
        qemu_debug_exit(0x10);
    }

    #[panic_handler]
    fn kernel_panic(_info: &core::panic::PanicInfo<'_>) -> ! {
        let serial = Uart16550::com1();
        serial.write_str("OS_KERNEL_PANIC\r\n");
        qemu_debug_exit(0x25);
    }
}

#[cfg(not(target_os = "none"))]
fn main() {
    use os_kernel::ClosedSyscallOp;
    assert_eq!(
        ClosedSyscallOp::from_u64(1),
        Some(ClosedSyscallOp::CapInvokeFast)
    );
    assert_eq!(ClosedSyscallOp::from_u64(99), None);
}
