//! Static zero-alloc ACPI `MADT`, `MCFG`, and `DMAR` table parsers (zero unsafe).

use os_abi::boot_handoff::validate_acpi_sdt_table;
use os_abi::codec::{read_u16_le, read_u32_le, read_u64_le};
use os_abi::error::KernelErrorCode;

const ACPI_SDT_HEADER_BYTES: usize = 36;

/// Parsed ACPI `APIC` (MADT) interrupt controller topology.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MadtInfo {
    pub lapic_phys_base: u64,
    pub ioapic_phys_base: Option<u64>,
    pub ioapic_gsi_base: u32,
    pub lapic_ids: [u8; 32],
    pub lapic_count: usize,
}

/// Parse an ACPI `MADT` (`"APIC"`) table after strict SDT checksum & signature verification.
pub fn parse_madt(raw: &[u8]) -> Result<MadtInfo, KernelErrorCode> {
    validate_acpi_sdt_table(raw, b"APIC")?;
    if raw.len() < ACPI_SDT_HEADER_BYTES + 8 {
        return Err(KernelErrorCode::InvalidLength);
    }
    let mut info = MadtInfo {
        lapic_phys_base: u64::from(read_u32_le(raw, ACPI_SDT_HEADER_BYTES)),
        ioapic_phys_base: None,
        ioapic_gsi_base: 0,
        lapic_ids: [0; 32],
        lapic_count: 0,
    };
    let mut off = ACPI_SDT_HEADER_BYTES + 8;
    while off + 2 <= raw.len() {
        let rec_type = raw[off];
        let rec_len = usize::from(raw[off + 1]);
        if rec_len < 2 || off + rec_len > raw.len() {
            return Err(KernelErrorCode::InvalidLength);
        }
        match rec_type {
            0 if rec_len >= 8 => {
                let apic_id = raw[off + 3];
                let flags = read_u32_le(raw, off + 4);
                if (flags & 1) != 0 && info.lapic_count < info.lapic_ids.len() {
                    info.lapic_ids[info.lapic_count] = apic_id;
                    info.lapic_count += 1;
                }
            }
            1 if rec_len >= 12 && info.ioapic_phys_base.is_none() => {
                info.ioapic_phys_base = Some(u64::from(read_u32_le(raw, off + 4)));
                info.ioapic_gsi_base = read_u32_le(raw, off + 8);
            }
            5 if rec_len >= 12 => {
                info.lapic_phys_base = read_u64_le(raw, off + 4);
            }
            _ => {}
        }
        off += rec_len;
    }
    Ok(info)
}

/// One PCIe Enhanced Configuration Access Mechanism (ECAM) segment from ACPI `MCFG`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct McfgSegment {
    pub ecam_base_phys: u64,
    pub segment_group: u16,
    pub start_bus: u8,
    pub end_bus: u8,
}

/// Parse up to `out.len()` PCIe ECAM segments from a validated ACPI `MCFG` table.
pub fn parse_mcfg(raw: &[u8], out: &mut [McfgSegment]) -> Result<usize, KernelErrorCode> {
    validate_acpi_sdt_table(raw, b"MCFG")?;
    if raw.len() < ACPI_SDT_HEADER_BYTES + 8 {
        return Err(KernelErrorCode::InvalidLength);
    }
    let mut off = ACPI_SDT_HEADER_BYTES + 8;
    let mut count = 0usize;
    while off + 16 <= raw.len() && count < out.len() {
        let ecam_base_phys = read_u64_le(raw, off);
        let segment_group = read_u16_le(raw, off + 8);
        let start_bus = raw[off + 10];
        let end_bus = raw[off + 11];
        if ecam_base_phys == 0 || end_bus < start_bus {
            return Err(KernelErrorCode::InvalidField);
        }
        out[count] = McfgSegment {
            ecam_base_phys,
            segment_group,
            start_bus,
            end_bus,
        };
        count += 1;
        off += 16;
    }
    Ok(count)
}

/// One Intel VT-d DMA Remapping Hardware Unit Definition (`DRHD`) from ACPI `DMAR`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DmarDrhdUnit {
    pub flags: u8,
    pub segment: u16,
    pub register_base_phys: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DmarInfo {
    pub host_addr_width_bits: u8,
    pub flags: u8,
    pub units: [DmarDrhdUnit; 8],
    pub unit_count: usize,
}

/// Parse Intel VT-d `DMAR` table and extract up to 8 `DRHD` hardware remapping units.
pub fn parse_dmar(raw: &[u8]) -> Result<DmarInfo, KernelErrorCode> {
    validate_acpi_sdt_table(raw, b"DMAR")?;
    if raw.len() < ACPI_SDT_HEADER_BYTES + 12 {
        return Err(KernelErrorCode::InvalidLength);
    }
    let mut info = DmarInfo {
        host_addr_width_bits: raw[ACPI_SDT_HEADER_BYTES].saturating_add(1),
        flags: raw[ACPI_SDT_HEADER_BYTES + 1],
        units: [DmarDrhdUnit::default(); 8],
        unit_count: 0,
    };
    let mut off = ACPI_SDT_HEADER_BYTES + 12;
    while off + 4 <= raw.len() {
        let remapping_type = read_u16_le(raw, off);
        let remapping_len = usize::from(read_u16_le(raw, off + 2));
        if remapping_len < 4 || off + remapping_len > raw.len() {
            return Err(KernelErrorCode::InvalidLength);
        }
        if remapping_type == 0 && remapping_len >= 16 && info.unit_count < info.units.len() {
            let register_base_phys = read_u64_le(raw, off + 8);
            if register_base_phys == 0 || !register_base_phys.is_multiple_of(4096) {
                return Err(KernelErrorCode::InvalidField);
            }
            info.units[info.unit_count] = DmarDrhdUnit {
                flags: raw[off + 4],
                segment: read_u16_le(raw, off + 6),
                register_base_phys,
            };
            info.unit_count += 1;
        }
        off += remapping_len;
    }
    Ok(info)
}
