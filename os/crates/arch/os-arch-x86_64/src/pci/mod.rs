//! Read-only PCIe ECAM configuration space discovery box (`#![no_std]`, zero MMIO writes).

pub mod ecam;

pub use ecam::{
    EcamReadWindow, PciEcamReadPort, PcieParsedFunction, decode_msix_cap, decode_pcie_acs_cap,
    encode_bdf, parse_pcie_config_function, scan_mcfg_segment_readonly,
};
