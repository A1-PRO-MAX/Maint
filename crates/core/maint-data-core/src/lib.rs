//! Bare-metal `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]` Data Core for Maint & Native Rust OS.
//!
//! Zero filesystem, OS, or `std` dependencies — verified on `x86_64-unknown-none`:
//! - [`framing`]: Castagnoli CRC32C (`MFR1`) framing with crash-safe torn-tail prefix recovery.
//! - [`upcast`]: Strictly monotonic on-read schema evolution invariants & `CoreUpcasterChain`.
//! - [`object_meta`]: Write-time asymmetric `R1`/`R2` content-addressed object ledger metadata
//!   with `Owner`, `TTL`, `gen_epoch`, and NVMe `ZNS`/`FDP` placement hints.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::string::String;
use core::fmt;

pub mod framing;
pub mod object_meta;
pub mod upcast;

/// Typed `#![no_std]` error emitted by `maint-data-core`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DataCoreError {
    PayloadTooLarge { len: usize, max: usize },
    InvalidConfig(String),
}

impl fmt::Display for DataCoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PayloadTooLarge { len, max } => {
                write!(f, "framed record payload {len} bytes exceeds limit {max}")
            }
            Self::InvalidConfig(msg) => f.write_str(msg),
        }
    }
}

pub use framing::{
    DecodedFrame, FRAME_HEADER_LEN, FRAME_MAGIC_V1, FRAME_TRAILER_LEN, FrameStopReason,
    FramedRecoveryResult, MAX_FRAMED_RECORD_BYTES, crc32c, crc32c_update,
    decode_framed_records_recovering, encode_framed_record_core, encode_framed_record_raw,
};
pub use object_meta::{ObjectMetaV1, ObjectMutability, ReplicaTier, ZnsPlacementHint};
pub use upcast::{
    CoreFnUpcaster, CoreSchemaUpcaster, CoreUpcasterChain, MAX_UPCAST_HOPS, UpcastOutcome,
    VersionedEnvelope, validate_upcast_transition,
};
