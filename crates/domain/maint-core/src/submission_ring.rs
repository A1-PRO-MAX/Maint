//! Non-POSIX capability-bound typed submission/completion ring port (`TypedSubmissionRingPort`).
//!
//! Designed for zero-`fd` global uniform addressing (`cap_id` + `object_uri_hash` + numeric `op_code`):
//! backends may map this port onto Windows `IORing`, Linux `io_uring`, or native Ring 0 SHM/NVMe
//! hardware queues without leaking OS-specific file descriptors into portable layers.

use crate::pal::{CapabilityUnavailable, PortOutcome, platform_ports};

/// Fixed-width typed submission queue entry (exact 48 bytes, zero POSIX `fd`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TypedIoSqe {
    pub op_code: u16,
    pub flags: u16,
    pub byte_len: u32,
    pub target_cap_id: u64,
    pub object_uri_hash: u64,
    pub byte_offset: u64,
    pub user_data: u64,
    pub domain_id: u32,
    pub reserved: u32,
}

const _: () = assert!(core::mem::size_of::<TypedIoSqe>() == 48);
const _: () = assert!(core::mem::align_of::<TypedIoSqe>() == 8);

/// Fixed-width typed completion queue entry (exact 24 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TypedIoCqe {
    pub user_data: u64,
    pub status_code: u16,
    pub flags: u16,
    pub bytes_transferred: u32,
    pub completion_tick: u64,
}

const _: () = assert!(core::mem::size_of::<TypedIoCqe>() == 24);
const _: () = assert!(core::mem::align_of::<TypedIoCqe>() == 8);

/// Optional Domain Port 7: Non-POSIX batch typed submission/completion ring port.
pub trait TypedSubmissionRingPort: Send + Sync {
    fn is_supported(&self) -> bool {
        false
    }

    /// Name of the active ring engine (`"std-unsupported"`, `"win32-ioring"`, `"linux-io-uring"`, `"ring0-shm"`).
    fn backend_name(&self) -> &'static str {
        "std-unsupported"
    }

    /// Maximum entries accepted in a single [`Self::submit_batch`] call.
    fn max_batch_depth(&self) -> usize {
        0
    }

    /// Submit a slice of capability-addressed [`TypedIoSqe`] operations and append completions into `out`.
    fn submit_batch(&self, _sqes: &[TypedIoSqe], _out: &mut Vec<TypedIoCqe>) -> PortOutcome<usize> {
        PortOutcome::Unsupported(CapabilityUnavailable {
            capability: "io_ring.typed_submission_ring",
            platform_id: platform_ports().identity.id,
            reason: "typed submission ring not implemented by active platform port".to_owned(),
        })
    }
}

/// Portable std-only fallback [`TypedSubmissionRingPort`].
#[derive(Debug, Default, Clone, Copy)]
pub struct StdTypedSubmissionRingPort;

impl TypedSubmissionRingPort for StdTypedSubmissionRingPort {}
