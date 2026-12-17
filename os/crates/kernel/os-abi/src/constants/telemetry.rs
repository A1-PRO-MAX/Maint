//! Centralized boot & Ring 0 structured serial telemetry markers (zero scattered literals).

pub const RING0_CRLF: &str = "\r\n";

// UEFI bootloader structured serial markers.
pub const RING0_TAG_BOOT_H0_OK: &str = "OS_BOOT_UEFI_H0_OK\r\n";
pub const RING0_TAG_BOOT_H0_FAIL: &str = "OS_BOOT_UEFI_H0_FAIL";
pub const RING0_TAG_BOOT_ERR_BS: &str = "OS_BOOT_UEFI_ERR_BS";
pub const RING0_TAG_BOOT_ERR_FS: &str = "OS_BOOT_UEFI_ERR_FS";
pub const RING0_TAG_BOOT_ERR_ELF: &str = "OS_BOOT_UEFI_ERR_ELF";
pub const RING0_TAG_BOOT_ELF_LOADED: &str = "OS_BOOT_UEFI_ELF_LOADED\r\n";
pub const RING0_TAG_BOOT_ACPI_OK: &str = "OS_BOOT_UEFI_ACPI_OK\r\n";
pub const RING0_TAG_BOOT_GOP_OK: &str = "OS_BOOT_UEFI_GOP_OK\r\n";
pub const RING0_TAG_BOOT_ERR_ALLOC: &str = "OS_BOOT_UEFI_ERR_ALLOC";
pub const RING0_TAG_BOOT_ERR_PT: &str = "OS_BOOT_UEFI_ERR_PT";
pub const RING0_TAG_BOOT_ERR_PT_AUDIT: &str = "OS_BOOT_UEFI_ERR_PT_AUDIT";
pub const RING0_TAG_BOOT_PT_AUDITED: &str = "OS_BOOT_UEFI_PT_AUDITED\r\n";
pub const RING0_TAG_BOOT_ERR_EXIT: &str = "OS_BOOT_UEFI_ERR_EXIT";
pub const RING0_TAG_BOOT_PANIC: &str = "OS_BOOT_UEFI_PANIC\r\n";

// Ring 0 higher-half kernel structured serial markers.
pub const RING0_TAG_KERNEL_BOOT_NULL_INFO: &str = "OS_KERNEL_BOOT_NULL_INFO\r\n";
pub const RING0_TAG_KERNEL_WX_FAIL: &str = "OS_KERNEL_WX_BOUNDARY_FAIL\r\n";
pub const RING0_TAG_KERNEL_CPU_SEC_FAIL: &str = "OS_KERNEL_CPU_SEC_BITS_FAIL\r\n";
pub const RING0_TAG_KERNEL_BOOT_INVALID: &str = "OS_KERNEL_BOOT_INVALID_INFO\r\n";
pub const RING0_TAG_KERNEL_HW_CAPS_MISMATCH: &str = "OS_KERNEL_HW_CAPS_MISMATCH\r\n";
pub const RING0_TAG_KERNEL_TSC_NONMONOTONIC: &str = "OS_KERNEL_TSC_NONMONOTONIC\r\n";
pub const RING0_TAG_KERNEL_HW_SELFCHECK_OK: &str = "OS_KERNEL_HW_SELFCHECK_OK\r\n";
pub const RING0_TAG_KERNEL_HIGHER_HALF_OK: &str = "OS_KERNEL_HIGHER_HALF_OK\r\n";
pub const RING0_TAG_KERNEL_CPL3_SYSCALL_OK: &str = "OS_KERNEL_CPL3_SYSCALL_OK\r\n";
pub const RING0_TAG_KERNEL_CPL3_FAIL: &str = "OS_KERNEL_CPL3_FAIL\r\n";
pub const RING0_TAG_KERNEL_GOP_READY: &str = "OS_KERNEL_GOP_READY\r\n";
pub const RING0_TAG_KERNEL_INTERACTIVE_READY: &str = "OS_KERNEL_INTERACTIVE_READY\r\n";
pub const RING0_TAG_KERNEL_LOOP_OK: &str = "OS_KERNEL_LOOP_OK\r\n";
pub const RING0_TAG_KERNEL_LOOP_FAIL: &str = "OS_KERNEL_LOOP_FAIL\r\n";
pub const RING0_TAG_KERNEL_PANIC: &str = "OS_KERNEL_PANIC\r\n";
pub const RING0_TAG_KERNEL_TRAP_UNHANDLED: &str = "OS_KERNEL_TRAP_UNHANDLED\r\n";
