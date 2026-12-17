//! Intel VT-d (`DMAR`) / AMD-Vi (`IVRS`) default-deny IOMMU domain & second-level page table manager.

pub mod vtd;

pub use vtd::{IommuBackendKind, IommuMappingEntry, VtdHardwareUnit};
