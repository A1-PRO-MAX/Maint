//! OS-neutral portable path fixtures (`WindowsDrive`, `PosixRoot`, `UniformUri`) and
//! capability-addressed `FakeTypedSubmissionRingPort` for cross-platform DST & contract tests.

use maint_core::pal::PortOutcome;
use maint_core::{TypedIoCqe, TypedIoSqe, TypedSubmissionRingPort};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

/// Addressing mode for parameterized portable path / namespace fixtures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PortableFixtureMode {
    /// Traditional Windows drive-letter rooted namespace (`X:\...`).
    WindowsDrive,
    /// Traditional POSIX root-slash namespace (`/...`).
    PosixRoot,
    /// Non-POSIX global uniform capability URI namespace (`kern.obj://...`).
    UniformUri,
}

impl PortableFixtureMode {
    /// All supported addressing modes for exhaustive parameterized testing.
    pub const ALL: [Self; 3] = [Self::WindowsDrive, Self::PosixRoot, Self::UniformUri];

    /// Construct a deterministic neutral synthetic root path under this addressing mode.
    #[must_use]
    pub fn synthetic_root(self, tenant: &str, subpath: &str) -> String {
        let clean_sub = subpath.trim_start_matches(['/', '\\']);
        match self {
            Self::WindowsDrive => {
                let win_sub = clean_sub.replace('/', "\\");
                if win_sub.is_empty() {
                    format!("Z:\\{tenant}")
                } else {
                    format!("Z:\\{tenant}\\{win_sub}")
                }
            }
            Self::PosixRoot => {
                let posix_sub = clean_sub.replace('\\', "/");
                if posix_sub.is_empty() {
                    format!("/var/lib/{tenant}")
                } else {
                    format!("/var/lib/{tenant}/{posix_sub}")
                }
            }
            Self::UniformUri => {
                let uri_sub = clean_sub.replace('\\', "/");
                if uri_sub.is_empty() {
                    format!("kern.obj://{tenant}")
                } else {
                    format!("kern.obj://{tenant}/{uri_sub}")
                }
            }
        }
    }

    /// Separator expected by this addressing mode.
    #[must_use]
    pub const fn separator(self) -> char {
        match self {
            Self::WindowsDrive => '\\',
            Self::PosixRoot | Self::UniformUri => '/',
        }
    }
}

/// Deterministic in-memory mock implementing [`TypedSubmissionRingPort`] without POSIX `fd`s.
#[derive(Debug)]
pub struct FakeTypedSubmissionRingPort {
    max_depth: usize,
    tick: AtomicU64,
    submitted: Mutex<Vec<TypedIoSqe>>,
    fail_cap_zero: bool,
}

impl Default for FakeTypedSubmissionRingPort {
    fn default() -> Self {
        Self::new(64)
    }
}

impl FakeTypedSubmissionRingPort {
    /// Construct a fake typed submission ring with bounded `max_depth`.
    #[must_use]
    pub fn new(max_depth: usize) -> Self {
        Self {
            max_depth: max_depth.max(1),
            tick: AtomicU64::new(1),
            submitted: Mutex::new(Vec::new()),
            fail_cap_zero: true,
        }
    }

    /// Inspect all submitted [`TypedIoSqe`] records in submission order.
    #[must_use]
    pub fn recorded_sqes(&self) -> Vec<TypedIoSqe> {
        self.submitted.lock().map(|g| g.clone()).unwrap_or_default()
    }
}

impl TypedSubmissionRingPort for FakeTypedSubmissionRingPort {
    fn is_supported(&self) -> bool {
        true
    }

    fn backend_name(&self) -> &'static str {
        "testkit-fake-typed-ring"
    }

    fn max_batch_depth(&self) -> usize {
        self.max_depth
    }

    fn submit_batch(&self, sqes: &[TypedIoSqe], out: &mut Vec<TypedIoCqe>) -> PortOutcome<usize> {
        let count = sqes.len().min(self.max_depth);
        if let Ok(mut guard) = self.submitted.lock() {
            guard.extend_from_slice(&sqes[..count]);
        }
        out.reserve(count);
        for sqe in &sqes[..count] {
            let status_code = if self.fail_cap_zero && sqe.target_cap_id == 0 {
                403
            } else {
                0
            };
            let bytes_transferred = if status_code == 0 { sqe.byte_len } else { 0 };
            let completion_tick = self.tick.fetch_add(1, Ordering::Relaxed);
            out.push(TypedIoCqe {
                user_data: sqe.user_data,
                status_code,
                flags: 0,
                bytes_transferred,
                completion_tick,
            });
        }
        PortOutcome::Ok(count)
    }
}
