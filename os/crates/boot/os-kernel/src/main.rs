//! Higher-half ELF64 bare-metal kernel entry point (`_start`) for `x86_64-unknown-none`.

#![cfg_attr(target_os = "none", no_std)]
#![cfg_attr(target_os = "none", no_main)]

#[cfg(target_os = "none")]
mod baremetal_entry {
    use core::arch::asm;

    use os_abi::boot_info::KernelBootInfoV2;
    use os_arch_x86_64::Uart16550;

    fn halt_loop() -> ! {
        loop {
            // SAFETY: Halting CPU cleanly at CPL0 after boot handoff or fatal fault.
            unsafe {
                asm!("cli", "hlt", options(nomem, nostack));
            }
        }
    }

    #[unsafe(no_mangle)]
    #[unsafe(link_section = ".text._start")]
    pub extern "sysv64" fn _start(boot_info_ptr: *const KernelBootInfoV2) -> ! {
        let serial = Uart16550::com1();
        serial.init();
        if boot_info_ptr.is_null() {
            serial.write_str("OS_KERNEL_BOOT_NULL_INFO\r\n");
            halt_loop();
        }
        // SAFETY: Bootloader passes a non-null aligned pointer to a validated `KernelBootInfoV2`
        // mapped inside the higher-half direct map before jumping to `_start`.
        let boot_info = unsafe { &*boot_info_ptr };
        if boot_info.validate().is_err() {
            serial.write_str("OS_KERNEL_BOOT_INVALID_INFO\r\n");
            halt_loop();
        }
        serial.write_str("OS_KERNEL_HIGHER_HALF_OK\r\n");
        halt_loop();
    }

    #[panic_handler]
    fn kernel_panic(_info: &core::panic::PanicInfo<'_>) -> ! {
        let serial = Uart16550::com1();
        serial.write_str("OS_KERNEL_PANIC\r\n");
        halt_loop();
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
