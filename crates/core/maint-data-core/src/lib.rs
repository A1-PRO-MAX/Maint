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
#[cfg(feature = "std")]
extern crate std;

use alloc::string::String;
use core::fmt;

pub mod columnar;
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

pub use columnar::{
    BitReader, BitWriter, COLUMNAR_MAGIC_V1, COLUMNAR_SCHEMA_V1, ColumnarTelemetryBatch,
    FRAME_FLAG_COLUMNAR, decode_dict_rle_u16, decode_f32_gorilla, decode_f64_gorilla,
    decode_telemetry_payload, decode_telemetry_stream_mfr1, decode_timestamps_dod,
    encode_dict_rle_u16, encode_f32_gorilla, encode_f64_gorilla, encode_telemetry_block_mfr1,
    encode_timestamps_dod,
};
#[cfg(feature = "std")]
pub use framing::register_hw_crc32c_backend;
pub use framing::{
    Crc32cUpdateFn, DecodedFrame, DecodedFrameRef, FRAME_HEADER_LEN, FRAME_MAGIC_V1,
    FRAME_TRAILER_LEN, FrameStopReason, FramedRecoveryResult, FramedScanSummary,
    MAX_FRAMED_RECORD_BYTES, active_crc32c_backend_name, crc32c, crc32c_scalar_ref,
    crc32c_slicing8, crc32c_update, decode_framed_records_recovering, encode_framed_record_core,
    encode_framed_record_raw, for_each_framed_record_recovering,
};
pub use object_meta::{ObjectMetaV1, ObjectMutability, ReplicaTier, ZnsPlacementHint};
pub use upcast::{
    CoreFnUpcaster, CoreSchemaUpcaster, CoreUpcasterChain, MAX_UPCAST_HOPS, UpcastOutcome,
    VersionedEnvelope, validate_upcast_transition,
};
