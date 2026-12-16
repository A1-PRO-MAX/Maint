//! Kernel object models: TCB, VSpace/ArchPort, IOMMU, IRQ, MCS budget contexts, SHM rings.

pub mod budget;
pub mod iommu;
pub mod irq;
pub mod shm;
pub mod tcb;
pub mod vspace;

pub use budget::BudgetContext;
pub use iommu::IommuDomain;
pub use irq::IrqCapability;
pub use shm::ShmRingBinding;
pub use tcb::{TcbObject, TcbState};
pub use vspace::{BatchUnmapReport, MapEntry, MapState, VSpace};
