//! Slice-based zero-allocation Ring 0 client port contract for Ring 1 bridges/tests.

use crate::error::KernelErrorCode;

/// Transport-agnostic request/reply port implemented by `maint-ring0-tcb` (`KernelState`)
/// and consumed by `maint-ring0-wire-proto` / `maint-ring0-mcp-bridge`.
///
/// Requests are ABI v2 `McpBusHeaderV2` frames (header + canonical payload + external
/// capability transfer descriptors); replies use `McpReplyHeaderV2` framing. Callers supply
/// fixed buffers; implementations must never heap-allocate or trust caller-stated identities.
pub trait Ring0ClientPort {
    /// Submit one encoded request and write the encoded reply into `out_reply`.
    /// Returns the number of bytes written or a deterministic kernel error code.
    fn invoke(&mut self, request: &[u8], out_reply: &mut [u8]) -> Result<usize, KernelErrorCode>;

    /// Poll the next encoded kernel event frame (approval request, notification, diagnostic).
    /// Returns `Ok(None)` when no event is pending.
    fn poll_event(&mut self, out_frame: &mut [u8]) -> Result<Option<usize>, KernelErrorCode>;
}

/// Error type returned by port helpers when implementing [`Ring0ClientPort`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PortError(pub KernelErrorCode);

impl From<KernelErrorCode> for PortError {
    fn from(value: KernelErrorCode) -> Self {
        Self(value)
    }
}
