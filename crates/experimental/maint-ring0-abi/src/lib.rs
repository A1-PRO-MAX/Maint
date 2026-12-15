//! Zero-dependency bare-metal `#![no_std]`, `#![forbid(unsafe_code)]` `#[repr(C)]` kernel docking ABI
//! for non-POSIX, Zero-PTY, globally addressed, strictly typed MCP/Plan 9 Rust OS kernels.
//!
//! Modular layout (every submodule `<= 360` lines for AI-agent auditability):
//! - [`constants`]: Magic headers, architecture/ISA/firmware flags, Plan 9 object kinds, Zero-PTY boot flags.
//! - [`codec`]: Slicing-by-8 Castagnoli CRC32C (`crc32c_abi`), formal bitwise reference, and LE byte helpers.
//! - [`boot_hw`]: `KernelBootInfoV1`, `HwTopologyDescV1`, and `FirmwareAttestDescV1` (each 128 B).
//! - [`addressing`]: Non-POSIX `GlobalObjectRefV1` (64 B) and Zero-PTY `StructuredDiagFrameV1` (64 B).
//! - [`shm_ring`]: Cache-line isolated `ShmRingHeaderV1` (128 B) and `ShmFrameSlotHeaderV1` (16 B).
//! - [`cap_page`]: `CapSlotDescV1` (64 B) and `PageGrantDescV1` (64 B) capability/page descriptors.
//! - [`dma_nvme`]: `ZnsObjectZoneHintV1` (32 B), `DmaSgEntryV1` (32 B), and `NvmeFdpZoneDescV1` (64 B).
//! - [`gov_abi`]: Zero-JSON `BlastRadiusBudgetV1`, `GovRequestDescV1`, `GovVerdictDescV1`, `GovPolicyCommitDescV1`.

#![no_std]
#![forbid(unsafe_code)]
#![doc(hidden)]

pub mod addressing;
pub mod boot_hw;
pub mod cap_page;
pub mod codec;
pub mod constants;
pub mod dma_nvme;
pub mod gov_abi;
pub mod shm_ring;

pub use addressing::{GlobalObjectRefV1, StructuredDiagFrameV1};
pub use boot_hw::{FirmwareAttestDescV1, HwTopologyDescV1, KernelBootInfoV1};
pub use cap_page::{CapSlotDescV1, PageGrantDescV1};
pub use codec::{crc32c_abi, crc32c_abi_bitwise_ref};
pub use constants::*;
pub use dma_nvme::{DmaSgEntryV1, NvmeFdpZoneDescV1, ZnsObjectZoneHintV1};
pub use gov_abi::{BlastRadiusBudgetV1, GovPolicyCommitDescV1, GovRequestDescV1, GovVerdictDescV1};
pub use shm_ring::{
    ShmFrameSlotHeaderV1, ShmRingConsumerLineV1, ShmRingHeaderV1, ShmRingProducerLineV1,
};
