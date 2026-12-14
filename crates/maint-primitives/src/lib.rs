//! Layer 0 OS-agnostic `#![forbid(unsafe_code)]` foundation library for Maint.
//!
//! Contains zero host-specific policy, zero Windows FFI, and minimal dependencies (`serde`/`serde_json`):
//! - [`bounds`]: Compile-time bounded numeric types (`BoundedU32`/`U64`/`Usize`/`I64`) and `BoundRange*` descriptors.
//! - [`stats`]: Mergeable relative-error [`DdSketch`] quantiles, [`EwmaTracker`], and two-sided [`CusumDetector`].
//! - [`arena`]: Contiguous `PathTrieArena`, `StringInterner`, `GuardedTarget`, `FastHashMap`, `InlineText`.
//! - [`radix_rules`]: Zero-dependency L3/L4 `CidrPrefix`, `CidrRadixSet`, `DomainSuffixTrie`, `PortRangeSet`.
//! - [`governance_port`]: Domain-agnostic [`GovernancePolicyPort`] trait decoupling governance engines from host schemas.

#![forbid(unsafe_code)]

pub mod arena;
pub mod bounds;
#[cfg(any(test, kani))]
mod formal_proofs;
pub mod governance_port;
pub mod radix_rules;
pub mod stats;

pub use arena::{
    CompactName, FastBuildHasher, FastHashMap, FastHashSet, GuardedTarget, InlineText, PathNodeId,
    PathStyle, PathTrieArena, StringInterner, SymId, Unchecked, Validated, group_sorted_collisions,
    partition_duplicates_by,
};
pub use bounds::{
    BoundRangeF64, BoundRangeI64, BoundRangeU32, BoundRangeU64, BoundRangeUsize, BoundedI64,
    BoundedU32, BoundedU64, BoundedUsize, NonEmptyTrimmed, OptF32,
};
pub use governance_port::{GovernancePolicyDenial, GovernancePolicyPort};
pub use radix_rules::{CidrPrefix, CidrRadixSet, DomainSuffixTrie, PortRangeSet};
pub use stats::{
    ChangePointAlert, ChangePointDirection, CusumDetector, DdSketch, EwmaState, EwmaTracker,
    detect_series_change_points,
};
