//! Ring 2 User Job descriptor, spawn request, and telemetry types (`#![no_std]`,
//! `#![forbid(unsafe_code)]`, zero heap).

use os_abi::pipeline_abi::UserJobStateV2;

/// Classification of a Ring 2 user-space job.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum UserJobKind {
    #[default]
    InteractiveCommand = 1,
    TypedPipelineGroup = 2,
    BackgroundAgentTask = 3,
    UserApplication = 4,
}

/// Request specification to launch one Ring 2 user job inside an authenticated session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UserJobSpawnSpec<'a> {
    pub session_id: u32,
    pub group_id: u32,
    pub kind: UserJobKind,
    pub foreground: bool,
    pub target_user_domain: u32,
    pub requested_tier: u8,
    pub requested_rights: u32,
    pub mem_pages_quota: u64,
    pub stage_count: u8,
    pub label: &'a str,
}

/// Stored metadata for one Ring 2 user job slot (`0` heap).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UserJobRecord {
    pub job_id: u32,
    pub session_id: u32,
    pub group_id: u32,
    pub kind: UserJobKind,
    pub state: UserJobStateV2,
    pub target_user_domain: u32,
    pub requested_tier: u8,
    pub stage_count: u8,
    pub mem_pages_quota: u64,
    pub started_tick: u64,
    pub finished_tick: u64,
    pub exit_code: i32,
    pub label: [u8; 32],
    pub label_len: u8,
}

impl UserJobRecord {
    pub(crate) const fn empty() -> Self {
        Self {
            job_id: 0,
            session_id: 0,
            group_id: 0,
            kind: UserJobKind::InteractiveCommand,
            state: UserJobStateV2::Queued,
            target_user_domain: 0,
            requested_tier: 0,
            stage_count: 1,
            mem_pages_quota: 0,
            started_tick: 0,
            finished_tick: 0,
            exit_code: 0,
            label: [0u8; 32],
            label_len: 0,
        }
    }

    #[must_use]
    pub fn label_str(&self) -> &str {
        let len = usize::from(self.label_len).min(self.label.len());
        core::str::from_utf8(&self.label[..len]).unwrap_or("")
    }
}

/// Snapshot counters for Ring 2 user process manager telemetry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct UserProcStats {
    pub live_sessions: usize,
    pub active_jobs: usize,
    pub foreground_jobs: usize,
    pub background_jobs: usize,
    pub total_spawned: u64,
    pub total_cancelled: u64,
    pub total_completed: u64,
}
