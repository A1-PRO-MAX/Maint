//! Boot handoff, higher-half address layout, architecture IDs, memory types, and exit codes.

/// Architecture IDs.
pub const RING0_ARCH_X86_64: u16 = 1;
pub const RING0_ARCH_AARCH64: u16 = 2;
pub const RING0_ARCH_RISCV64: u16 = 3;

/// Supported page shifts.
pub const RING0_PAGE_SHIFT_4K: u8 = 12;
pub const RING0_PAGE_SHIFT_64K: u8 = 16;
pub const RING0_PAGE_SHIFT_2M: u8 = 21;
pub const RING0_PAGE_SHIFT_1G: u8 = 30;

/// Memory map entry types.
pub const RING0_MEM_TYPE_USABLE: u8 = 1;
pub const RING0_MEM_TYPE_RESERVED: u8 = 2;
pub const RING0_MEM_TYPE_ACPI_RECLAIM: u8 = 3;
pub const RING0_MEM_TYPE_KERNEL_IMAGE: u8 = 4;
pub const RING0_MEM_TYPE_MMIO: u8 = 5;
pub const RING0_MEM_TYPE_FW_RESERVED: u8 = 6;

/// Boot / hardware / firmware flags.
pub const RING0_BOOT_FLAG_ZERO_PTY: u64 = 1 << 0;
pub const RING0_BOOT_FLAG_STRICT_ABI: u64 = 1 << 1;
pub const RING0_BOOT_FLAG_ZERO_ON_ALLOC: u64 = 1 << 2;
/// Execute deterministic multi-tick closed-loop self-check and exit cleanly (headless CI).
pub const RING0_BOOT_FLAG_SELFCHECK_EXIT: u64 = 1 << 3;
/// Enter live dual-channel interactive console (COM1 + UEFI GOP graphical terminal).
pub const RING0_BOOT_FLAG_INTERACTIVE_CONSOLE: u64 = 1 << 4;
/// Indicates a verified `BootFramebufferDescV2` is attached at `framebuffer_desc_phys`.
pub const RING0_BOOT_FLAG_HAS_FRAMEBUFFER: u64 = 1 << 5;
pub const RING0_BOOT_FLAG_ALL: u64 = 0x003F;

pub const RING0_FW_ATTEST_FLAG_ALL: u32 = 0x7;
pub const RING0_HW_CAP_IOMMU: u32 = 1 << 0;
pub const RING0_HW_CAP_CXL: u32 = 1 << 1;
pub const RING0_HW_CAP_ZNS_FDP: u32 = 1 << 2;
pub const RING0_HW_CAP_HYBRID: u32 = 1 << 3;
pub const RING0_HW_CAP_HFI: u32 = 1 << 4;
pub const RING0_HW_CAP_ALL: u32 = 0x1F;

/// Higher-half direct map and kernel stack layout shared between `os-boot-uefi` and `os-kernel`.
pub const RING0_HHDM_OFFSET: u64 = 0xFFFF_8000_0000_0000;
pub const RING0_KERNEL_STACK_GUARD_VA: u64 = 0xFFFF_FFFF_8020_0000;
pub const RING0_KERNEL_STACK_BASE_VA: u64 = 0xFFFF_FFFF_8020_1000;
pub const RING0_KERNEL_STACK_PAGES: usize = 8;
/// Lower-half user-accessible W^X pages (PML4E[1], disjoint from low trampoline) for boot CPL3 probe.
pub const RING0_CPL3_SELFTEST_CODE_VA: u64 = 0x0000_0080_0000_0000;
pub const RING0_CPL3_SELFTEST_STACK_VA: u64 = 0x0000_0080_0000_2000;
pub const RING0_CPL3_SELFTEST_STACK_TOP_VA: u64 = 0x0000_0080_0000_2FF0;

/// QEMU `isa-debug-exit` I/O port (`iobase=0xf4,iosize=0x04`) and deterministic exit codes.
/// Note: QEMU computes process exit code as `(value << 1) | 1` (`0x10` -> `33`).
pub const RING0_QEMU_DEBUG_EXIT_PORT: u16 = 0x00F4;
pub const RING0_EXIT_CODE_OK: u32 = 0x10;
pub const RING0_EXIT_CODE_H0_FAIL: u32 = 0x11;
pub const RING0_EXIT_CODE_BS_FAIL: u32 = 0x12;
pub const RING0_EXIT_CODE_FS_FAIL: u32 = 0x13;
pub const RING0_EXIT_CODE_ELF_FAIL: u32 = 0x14;
pub const RING0_EXIT_CODE_ALLOC_FAIL: u32 = 0x15;
pub const RING0_EXIT_CODE_PT_FAIL: u32 = 0x16;
pub const RING0_EXIT_CODE_PT_AUDIT_FAIL: u32 = 0x17;
pub const RING0_EXIT_CODE_EXIT_BS_FAIL: u32 = 0x18;
pub const RING0_EXIT_CODE_BOOT_PANIC: u32 = 0x19;
pub const RING0_EXIT_CODE_KERNEL_NULL_INFO: u32 = 0x20;
pub const RING0_EXIT_CODE_KERNEL_WX_FAIL: u32 = 0x21;
pub const RING0_EXIT_CODE_KERNEL_SEC_BITS_FAIL: u32 = 0x22;
pub const RING0_EXIT_CODE_KERNEL_INVALID_INFO: u32 = 0x23;
pub const RING0_EXIT_CODE_KERNEL_HW_CAPS_FAIL: u32 = 0x24;
pub const RING0_EXIT_CODE_KERNEL_TSC_FAIL: u32 = 0x25;
pub const RING0_EXIT_CODE_KERNEL_LOOP_FAIL: u32 = 0x26;
pub const RING0_EXIT_CODE_KERNEL_CPL3_FAIL: u32 = 0x27;
pub const RING0_EXIT_CODE_KERNEL_PANIC: u32 = 0x2F;

/// Canonical boot attestation policy label and self-test frame tag (zero scattered literals).
pub const RING0_UEFI_DEFAULT_POLICY_LABEL: &[u8] = b"os-boot-uefi-default-policy-v2";
pub const RING0_UEFI_SELFTEST_TAG: &[u8] = b"UEFI_H0_OK";

/// Primordial Ring 1 control-plane & isolated driver default address-space layout constants.
pub const RING0_PRIMORDIAL_PT_PROCMGR: u64 = 0x0011_0000;
pub const RING0_PRIMORDIAL_PT_GOV: u64 = 0x0012_0000;
pub const RING0_PRIMORDIAL_PT_DEVMGR: u64 = 0x0013_0000;
pub const RING0_PRIMORDIAL_IPC_BASE_VA: u64 = 0x1000_0000;
pub const RING0_PRIMORDIAL_IPC_STRIDE: u64 = 0x0001_0000;
pub const RING0_DRIVER_PT_BASE_PHYS: u64 = 0x0020_0000;
pub const RING0_DEFAULT_DRIVER_AFFINITY: u64 = 0x000F;
pub const RING0_DEFAULT_DRIVER_PRIO: u8 = 4;
pub const RING0_DEFAULT_DRIVER_FIXED_BUFS: u16 = 4;
