//! Bare-metal `x86_64-unknown-uefi` PE32+ entry point (`os-boot-uefi.efi`) for QEMU/OVMF H0 smoke.

#![cfg_attr(target_os = "uefi", no_std)]
#![cfg_attr(target_os = "uefi", no_main)]

use os_abi::boot_handoff::{UefiExitBootServicesMachine, UefiExitState};
use os_abi::rescue_port::{RescueFrameV2, RescueOpcode};
use os_arch_x86_64::{Uart16550, crc32c_gpr};
use os_boot_uefi::{BootSlotId, BootSlotMeta, select_boot_slot};

fn run_boot_loader_selftest() -> bool {
    let digest = [0x5Au8; 32];
    let slot_a = BootSlotMeta {
        slot: BootSlotId::SlotA,
        security_version: 2,
        kernel_sha256: digest,
        expected_sha256: digest,
        verified_signature: true,
        boot_attempts_left: 3,
        marked_good: true,
    };
    let slot_b = BootSlotMeta {
        slot: BootSlotId::SlotB,
        security_version: 1, // Below min_security_version=2 -> rollback rejected
        kernel_sha256: digest,
        expected_sha256: digest,
        verified_signature: true,
        boot_attempts_left: 3,
        marked_good: true,
    };
    let rescue = BootSlotMeta {
        slot: BootSlotId::Rescue,
        security_version: 2,
        kernel_sha256: digest,
        expected_sha256: digest,
        verified_signature: true,
        boot_attempts_left: 1,
        marked_good: true,
    };
    let Ok(sel) = select_boot_slot(BootSlotId::SlotB, &slot_a, &slot_b, &rescue, 2) else {
        return false;
    };
    if sel.chosen != BootSlotId::SlotA || !sel.fell_back {
        return false;
    }

    let mut exit_sm = UefiExitBootServicesMachine::new(4);
    if exit_sm.record_memory_map(100).is_err() {
        return false;
    }
    if exit_sm.try_exit_boot_services(100, 101).is_ok() {
        return false;
    }
    if exit_sm.record_memory_map(101).is_err() {
        return false;
    }
    if exit_sm.try_exit_boot_services(101, 101).is_err() {
        return false;
    }
    if exit_sm.state() != UefiExitState::ExitedToKernel {
        return false;
    }

    // Verify GPR-only hardware CRC32C matches IEEE/Castagnoli vector (0 XMM/FPU touch).
    if crc32c_gpr(b"123456789") != 0xE306_9283 {
        return false;
    }

    // Verify strongly-typed zero-PTY RescueFrameV2 codec roundtrip.
    let Ok(frame) = RescueFrameV2::from_payload(1, RescueOpcode::InspectHealth, b"UEFI_H0_OK")
    else {
        return false;
    };
    let mut wire = [0u8; 64];
    let Ok(len) = frame.encode_into(&mut wire) else {
        return false;
    };
    RescueFrameV2::decode_from(&wire[..len]) == Ok(frame)
}

#[cfg(target_os = "uefi")]
mod uefi_runtime {
    use core::arch::asm;

    use super::{Uart16550, run_boot_loader_selftest};

    fn qemu_debug_exit(code: u32) -> ! {
        // SAFETY: QEMU `isa-debug-exit` (`iobase=0xf4,iosize=0x04`) exits headless VM cleanly.
        unsafe {
            asm!("out dx, eax", in("dx") 0x00F4u16, in("eax") code, options(nomem, nostack));
        }
        loop {
            // SAFETY: Halt CPU if `isa-debug-exit` device is not attached.
            unsafe {
                asm!("hlt", options(nomem, nostack));
            }
        }
    }

    #[unsafe(no_mangle)]
    pub extern "efiapi" fn efi_main(
        _image_handle: *mut core::ffi::c_void,
        _system_table: *mut core::ffi::c_void,
    ) -> usize {
        let serial = Uart16550::com1();
        serial.init();
        if run_boot_loader_selftest() {
            serial.write_str("OS_BOOT_UEFI_H0_OK\r\n");
            qemu_debug_exit(0x10);
        } else {
            serial.write_str("OS_BOOT_UEFI_H0_FAIL\r\n");
            qemu_debug_exit(0x11);
        }
    }

    #[panic_handler]
    fn panic_halt(_info: &core::panic::PanicInfo<'_>) -> ! {
        let serial = Uart16550::com1();
        serial.write_str("OS_BOOT_UEFI_PANIC\r\n");
        qemu_debug_exit(0x12);
    }
}

#[cfg(not(target_os = "uefi"))]
fn main() {
    let _ = Uart16550::com1();
    assert!(run_boot_loader_selftest(), "os-boot-uefi selftest failed");
}
