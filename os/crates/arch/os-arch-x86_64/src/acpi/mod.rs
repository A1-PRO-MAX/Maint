//! Zero-unsafe ACPI static table parsers (`MADT`, `MCFG`, `DMAR`, `SRAT`, `FADT`, `HPET`, `TPM2`).

pub mod firmware;
pub mod tables;

pub use firmware::{
    FadtInfo, HpetInfo, Tpm2Info, emit_firmware_nodes, parse_fadt, parse_hpet, parse_tpm2,
};
pub use tables::{
    DmarDrhdUnit, DmarInfo, MadtInfo, McfgSegment, SratCpuAffinity, SratInfo, SratMemAffinity,
    parse_dmar, parse_madt, parse_mcfg, parse_srat,
};
