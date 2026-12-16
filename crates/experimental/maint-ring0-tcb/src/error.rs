//! Zero-allocation, panic-free deterministic error surface for the Ring0 TCB.

pub use maint_ring0_abi::error::KernelErrorCode;

/// TCB-local result alias over [`KernelErrorCode`].
pub type TcbResult<T> = Result<T, KernelErrorCode>;
