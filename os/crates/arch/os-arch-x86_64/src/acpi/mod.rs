//! Zero-unsafe ACPI static table parsers (`MADT`, `MCFG`, `DMAR`) built over validated SDT bytes.

pub mod tables;

pub use tables::{
    DmarDrhdUnit, DmarInfo, MadtInfo, McfgSegment, parse_dmar, parse_madt, parse_mcfg,
};
