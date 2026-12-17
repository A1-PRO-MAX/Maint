//! Zero-unsafe ACPI static table parsers (`MADT`, `MCFG`, `DMAR`, `SRAT`) built over validated SDT bytes.

pub mod tables;

pub use tables::{
    DmarDrhdUnit, DmarInfo, MadtInfo, McfgSegment, SratCpuAffinity, SratInfo, SratMemAffinity,
    parse_dmar, parse_madt, parse_mcfg, parse_srat,
};
