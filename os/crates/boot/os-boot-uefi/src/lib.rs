//! `os-boot-uefi`: Self-hosted minimal pure-Rust UEFI PE32+ bootloader library (`#![no_std]`,
//! zero external bootloader deps).
//!
//! Responsibilities:
//! - A/B signed boot slot selection with monotonic `min_security_version` anti-rollback
//! - Pure-Rust ELF64 `PT_LOAD` segment parser enforcing strict W^X via `os_abi::validate_elf_wx_segments`
//! - `ExitBootServices` MapKey retry state machine & `KernelBootInfoV2` sealing

#![no_std]
#![forbid(unsafe_code)]
#![doc(hidden)]

pub mod chain_verify;
pub mod elf64;
pub mod page_table_builder;
pub mod slot_select;

pub use chain_verify::{BootChainInput, BootChainVerifier, VerifiedBootArtifacts};
pub use elf64::{Elf64ParsedImage, parse_and_validate_elf64};
pub use page_table_builder::{
    HUGE_PAGE_2M_BYTES, PageFrameSink, PageTableAuditSummary, PageTableBuilder,
    audit_page_tables_strict, lookup_leaf_pte,
};
pub use slot_select::{BootSlotId, BootSlotMeta, SlotSelection, select_boot_slot};
