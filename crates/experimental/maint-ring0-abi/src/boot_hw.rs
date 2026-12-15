//! Bootloader handoff (`KernelBootInfoV1`), hardware topology (`HwTopologyDescV1`),
//! and firmware root-of-trust attestation (`FirmwareAttestDescV1`) descriptors (each exact 128 B).

use crate::codec::{crc32c_abi, read_u16_le, read_u32_le, read_u64_le, write_bytes};
use crate::constants::{
    ARCH_AARCH64, ARCH_RISCV64, ARCH_X86_64, BOOT_SEC_ALL, CLOCK_FLAG_ALL, FW_ATTEST_MAGIC,
    FW_KIND_DIRECT_PVH, FW_KIND_UEFI_2_10, HW_CAP_ALL, HW_TOPO_MAGIC, IOMMU_MODE_RISCV_IOMMU,
    ISA_FEATURE_ALL, MEM_ENC_ARM_CCA, RUSTOS_ABI_MAGIC, RUSTOS_ABI_VERSION_V1,
};

/// 1. Bootloader / Hypervisor -> Ring 0/1 kernel startup handoff descriptor (exact 128 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KernelBootInfoV1 {
    pub magic: u32,
    pub abi_version: u16,
    pub arch_id: u16,
    pub page_shift: u8,
    pub hw_caps_flags: u8,
    pub reserved_0: u16,
    pub mem_map_entries: u32,
    pub mem_map_phys_addr: u64,
    pub hhdm_offset: u64,
    pub acpi_or_dtb_phys: u64,
    pub root_cap_table_phys: u64,
    pub root_cap_slot_count: u32,
    pub boot_ring_count: u32,
    pub boot_epoch_secs: u64,
    pub entropy_seed: [u8; 32],
    pub kernel_cmd_ring_phys: u64,
    pub kernel_cmd_ring_len: u32,
    pub reserved_1: u32,
    pub boot_flags: u64,
    pub header_crc32c: u32,
    pub reserved_2: u32,
}

const _: () = assert!(core::mem::size_of::<KernelBootInfoV1>() == 128);
const _: () = assert!(core::mem::align_of::<KernelBootInfoV1>() == 8);

impl KernelBootInfoV1 {
    #[must_use]
    pub fn to_le_bytes(&self) -> [u8; 128] {
        let mut out = [0u8; 128];
        write_bytes(&mut out, 0, &self.magic.to_le_bytes());
        write_bytes(&mut out, 4, &self.abi_version.to_le_bytes());
        write_bytes(&mut out, 6, &self.arch_id.to_le_bytes());
        out[8] = self.page_shift;
        out[9] = self.hw_caps_flags;
        write_bytes(&mut out, 10, &self.reserved_0.to_le_bytes());
        write_bytes(&mut out, 12, &self.mem_map_entries.to_le_bytes());
        write_bytes(&mut out, 16, &self.mem_map_phys_addr.to_le_bytes());
        write_bytes(&mut out, 24, &self.hhdm_offset.to_le_bytes());
        write_bytes(&mut out, 32, &self.acpi_or_dtb_phys.to_le_bytes());
        write_bytes(&mut out, 40, &self.root_cap_table_phys.to_le_bytes());
        write_bytes(&mut out, 48, &self.root_cap_slot_count.to_le_bytes());
        write_bytes(&mut out, 52, &self.boot_ring_count.to_le_bytes());
        write_bytes(&mut out, 56, &self.boot_epoch_secs.to_le_bytes());
        write_bytes(&mut out, 64, &self.entropy_seed);
        write_bytes(&mut out, 96, &self.kernel_cmd_ring_phys.to_le_bytes());
        write_bytes(&mut out, 104, &self.kernel_cmd_ring_len.to_le_bytes());
        write_bytes(&mut out, 108, &self.reserved_1.to_le_bytes());
        write_bytes(&mut out, 112, &self.boot_flags.to_le_bytes());
        write_bytes(&mut out, 120, &self.header_crc32c.to_le_bytes());
        write_bytes(&mut out, 124, &self.reserved_2.to_le_bytes());
        out
    }

    #[must_use]
    pub fn from_le_bytes(buf: &[u8; 128]) -> Self {
        let mut entropy_seed = [0u8; 32];
        entropy_seed.copy_from_slice(&buf[64..96]);
        Self {
            magic: read_u32_le(buf, 0),
            abi_version: read_u16_le(buf, 4),
            arch_id: read_u16_le(buf, 6),
            page_shift: buf[8],
            hw_caps_flags: buf[9],
            reserved_0: read_u16_le(buf, 10),
            mem_map_entries: read_u32_le(buf, 12),
            mem_map_phys_addr: read_u64_le(buf, 16),
            hhdm_offset: read_u64_le(buf, 24),
            acpi_or_dtb_phys: read_u64_le(buf, 32),
            root_cap_table_phys: read_u64_le(buf, 40),
            root_cap_slot_count: read_u32_le(buf, 48),
            boot_ring_count: read_u32_le(buf, 52),
            boot_epoch_secs: read_u64_le(buf, 56),
            entropy_seed,
            kernel_cmd_ring_phys: read_u64_le(buf, 96),
            kernel_cmd_ring_len: read_u32_le(buf, 104),
            reserved_1: read_u32_le(buf, 108),
            boot_flags: read_u64_le(buf, 112),
            header_crc32c: read_u32_le(buf, 120),
            reserved_2: read_u32_le(buf, 124),
        }
    }

    #[must_use]
    pub fn compute_crc32c(&self) -> u32 {
        let bytes = self.to_le_bytes();
        crc32c_abi(&bytes[..120])
    }

    pub fn seal(&mut self) {
        self.header_crc32c = self.compute_crc32c();
    }

    #[must_use]
    pub fn validate(&self) -> bool {
        self.magic == RUSTOS_ABI_MAGIC
            && self.abi_version == RUSTOS_ABI_VERSION_V1
            && matches!(self.arch_id, ARCH_X86_64 | ARCH_AARCH64 | ARCH_RISCV64)
            && matches!(self.page_shift, 12 | 14 | 21)
            && (self.hw_caps_flags & !HW_CAP_ALL) == 0
            && self.reserved_0 == 0
            && self.reserved_1 == 0
            && self.reserved_2 == 0
            && self.header_crc32c == self.compute_crc32c()
    }
}

/// Hardware CPU/NUMA/Cache/ISA/IOMMU/Confidential-Compute topology descriptor (exact 128 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HwTopologyDescV1 {
    pub magic: u32,
    pub abi_version: u16,
    pub arch_id: u16,
    pub numa_node_count: u16,
    pub logical_cpu_count: u16,
    pub l1d_line_bytes: u16,
    pub l2_line_bytes: u16,
    pub l3_line_bytes: u16,
    pub iommu_mode: u8,
    pub mem_enc_mode: u8,
    pub clock_flags: u32,
    pub isa_feature_mask: u64,
    pub tsc_or_cntvct_hz: u64,
    pub phys_ram_bytes: u64,
    pub cxl_pool_bytes: u64,
    pub vendor_sig: [u8; 16],
    pub reserved: [u8; 48],
    pub topo_crc32c: u32,
    pub reserved_tail: u32,
}

const _: () = assert!(core::mem::size_of::<HwTopologyDescV1>() == 128);
const _: () = assert!(core::mem::align_of::<HwTopologyDescV1>() == 8);

impl HwTopologyDescV1 {
    #[must_use]
    pub fn to_le_bytes(&self) -> [u8; 128] {
        let mut out = [0u8; 128];
        write_bytes(&mut out, 0, &self.magic.to_le_bytes());
        write_bytes(&mut out, 4, &self.abi_version.to_le_bytes());
        write_bytes(&mut out, 6, &self.arch_id.to_le_bytes());
        write_bytes(&mut out, 8, &self.numa_node_count.to_le_bytes());
        write_bytes(&mut out, 10, &self.logical_cpu_count.to_le_bytes());
        write_bytes(&mut out, 12, &self.l1d_line_bytes.to_le_bytes());
        write_bytes(&mut out, 14, &self.l2_line_bytes.to_le_bytes());
        write_bytes(&mut out, 16, &self.l3_line_bytes.to_le_bytes());
        out[18] = self.iommu_mode;
        out[19] = self.mem_enc_mode;
        write_bytes(&mut out, 20, &self.clock_flags.to_le_bytes());
        write_bytes(&mut out, 24, &self.isa_feature_mask.to_le_bytes());
        write_bytes(&mut out, 32, &self.tsc_or_cntvct_hz.to_le_bytes());
        write_bytes(&mut out, 40, &self.phys_ram_bytes.to_le_bytes());
        write_bytes(&mut out, 48, &self.cxl_pool_bytes.to_le_bytes());
        write_bytes(&mut out, 56, &self.vendor_sig);
        write_bytes(&mut out, 72, &self.reserved);
        write_bytes(&mut out, 120, &self.topo_crc32c.to_le_bytes());
        write_bytes(&mut out, 124, &self.reserved_tail.to_le_bytes());
        out
    }

    #[must_use]
    pub fn from_le_bytes(buf: &[u8; 128]) -> Self {
        let mut vendor_sig = [0u8; 16];
        vendor_sig.copy_from_slice(&buf[56..72]);
        let mut reserved = [0u8; 48];
        reserved.copy_from_slice(&buf[72..120]);
        Self {
            magic: read_u32_le(buf, 0),
            abi_version: read_u16_le(buf, 4),
            arch_id: read_u16_le(buf, 6),
            numa_node_count: read_u16_le(buf, 8),
            logical_cpu_count: read_u16_le(buf, 10),
            l1d_line_bytes: read_u16_le(buf, 12),
            l2_line_bytes: read_u16_le(buf, 14),
            l3_line_bytes: read_u16_le(buf, 16),
            iommu_mode: buf[18],
            mem_enc_mode: buf[19],
            clock_flags: read_u32_le(buf, 20),
            isa_feature_mask: read_u64_le(buf, 24),
            tsc_or_cntvct_hz: read_u64_le(buf, 32),
            phys_ram_bytes: read_u64_le(buf, 40),
            cxl_pool_bytes: read_u64_le(buf, 48),
            vendor_sig,
            reserved,
            topo_crc32c: read_u32_le(buf, 120),
            reserved_tail: read_u32_le(buf, 124),
        }
    }

    #[must_use]
    pub fn compute_crc32c(&self) -> u32 {
        let bytes = self.to_le_bytes();
        crc32c_abi(&bytes[..120])
    }

    pub fn seal(&mut self) {
        self.topo_crc32c = self.compute_crc32c();
    }

    #[must_use]
    pub fn validate(&self) -> bool {
        let mut res_or = 0u8;
        let mut i = 0usize;
        while i < self.reserved.len() {
            res_or |= self.reserved[i];
            i += 1;
        }
        self.magic == HW_TOPO_MAGIC
            && self.abi_version == RUSTOS_ABI_VERSION_V1
            && matches!(self.arch_id, ARCH_X86_64 | ARCH_AARCH64 | ARCH_RISCV64)
            && self.numa_node_count >= 1
            && self.logical_cpu_count >= 1
            && matches!(self.l1d_line_bytes, 64 | 128)
            && matches!(self.l2_line_bytes, 64 | 128)
            && matches!(self.l3_line_bytes, 0 | 64 | 128)
            && self.iommu_mode <= IOMMU_MODE_RISCV_IOMMU
            && self.mem_enc_mode <= MEM_ENC_ARM_CCA
            && (self.clock_flags & !CLOCK_FLAG_ALL) == 0
            && (self.isa_feature_mask & !ISA_FEATURE_ALL) == 0
            && res_or == 0
            && self.reserved_tail == 0
            && self.topo_crc32c == self.compute_crc32c()
    }
}

/// Firmware (UEFI/ACPI/DTB/Coreboot) + TPM 2.0 Measured Boot root-of-trust descriptor (exact 128 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FirmwareAttestDescV1 {
    pub magic: u32,
    pub abi_version: u16,
    pub firmware_kind: u16,
    pub boot_security_flags: u32,
    pub acpi_or_dtb_len: u32,
    pub acpi_rsdp_or_dtb_phys: u64,
    pub smbios_board_hash: u64,
    pub tpm2_pcr_root: [u8; 32],
    pub reserved: [u8; 56],
    pub attest_crc32c: u32,
    pub reserved_tail: u32,
}

const _: () = assert!(core::mem::size_of::<FirmwareAttestDescV1>() == 128);
const _: () = assert!(core::mem::align_of::<FirmwareAttestDescV1>() == 8);

impl FirmwareAttestDescV1 {
    #[must_use]
    pub fn to_le_bytes(&self) -> [u8; 128] {
        let mut out = [0u8; 128];
        write_bytes(&mut out, 0, &self.magic.to_le_bytes());
        write_bytes(&mut out, 4, &self.abi_version.to_le_bytes());
        write_bytes(&mut out, 6, &self.firmware_kind.to_le_bytes());
        write_bytes(&mut out, 8, &self.boot_security_flags.to_le_bytes());
        write_bytes(&mut out, 12, &self.acpi_or_dtb_len.to_le_bytes());
        write_bytes(&mut out, 16, &self.acpi_rsdp_or_dtb_phys.to_le_bytes());
        write_bytes(&mut out, 24, &self.smbios_board_hash.to_le_bytes());
        write_bytes(&mut out, 32, &self.tpm2_pcr_root);
        write_bytes(&mut out, 64, &self.reserved);
        write_bytes(&mut out, 120, &self.attest_crc32c.to_le_bytes());
        write_bytes(&mut out, 124, &self.reserved_tail.to_le_bytes());
        out
    }

    #[must_use]
    pub fn from_le_bytes(buf: &[u8; 128]) -> Self {
        let mut tpm2_pcr_root = [0u8; 32];
        tpm2_pcr_root.copy_from_slice(&buf[32..64]);
        let mut reserved = [0u8; 56];
        reserved.copy_from_slice(&buf[64..120]);
        Self {
            magic: read_u32_le(buf, 0),
            abi_version: read_u16_le(buf, 4),
            firmware_kind: read_u16_le(buf, 6),
            boot_security_flags: read_u32_le(buf, 8),
            acpi_or_dtb_len: read_u32_le(buf, 12),
            acpi_rsdp_or_dtb_phys: read_u64_le(buf, 16),
            smbios_board_hash: read_u64_le(buf, 24),
            tpm2_pcr_root,
            reserved,
            attest_crc32c: read_u32_le(buf, 120),
            reserved_tail: read_u32_le(buf, 124),
        }
    }

    #[must_use]
    pub fn compute_crc32c(&self) -> u32 {
        let bytes = self.to_le_bytes();
        crc32c_abi(&bytes[..120])
    }

    pub fn seal(&mut self) {
        self.attest_crc32c = self.compute_crc32c();
    }

    #[must_use]
    pub fn validate(&self) -> bool {
        let mut res_or = 0u8;
        let mut i = 0usize;
        while i < self.reserved.len() {
            res_or |= self.reserved[i];
            i += 1;
        }
        self.magic == FW_ATTEST_MAGIC
            && self.abi_version == RUSTOS_ABI_VERSION_V1
            && (FW_KIND_UEFI_2_10..=FW_KIND_DIRECT_PVH).contains(&self.firmware_kind)
            && (self.boot_security_flags & !BOOT_SEC_ALL) == 0
            && res_or == 0
            && self.reserved_tail == 0
            && self.attest_crc32c == self.compute_crc32c()
    }
}
