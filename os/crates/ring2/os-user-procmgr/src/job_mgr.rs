//! Ring 2 User Process, Foreground/Background Job & Plan 9 Pipeline Job-Group Manager
//! (`UserProcessManager<N>`, `#![no_std]`, `#![forbid(unsafe_code)]`, zero heap, hot/cold SoA).
//!
//! Strictly prevents Ring 2 user jobs from escalating beyond their `UserSessionScopeV2` envelope
//! or directly mutating Ring 1 system/driver domains (`1..=RING0_SYSTEM_DOMAIN_CEILING`).

use os_abi::bitset_pool::valid_mask_u64;
use os_abi::constants::{
    RING0_MAX_USER_JOBS, RING0_MAX_USER_SESSIONS, RING0_SYSTEM_DOMAIN_CEILING,
};
use os_abi::error::KernelErrorCode;
use os_abi::idl::{IdlCellV2, IdlColumnDescV2, IdlResultTableV2, copy_fixed_ascii};
use os_abi::pipeline_abi::{UserJobStateV2, UserSessionScopeV2};

use crate::job_types::{UserJobKind, UserJobRecord, UserJobSpawnSpec, UserProcStats};
use crate::session::UserSessionTable;

/// Zero-heap hot/cold SoA Ring 2 User Session & Job Manager (`1 <= JOBS <= 64`).
#[repr(C, align(64))]
#[derive(Debug, Clone)]
pub struct UserProcessManager<
    const JOBS: usize = RING0_MAX_USER_JOBS,
    const SESSIONS: usize = RING0_MAX_USER_SESSIONS,
> {
    occupied_mask: u64,
    active_mask: u64,
    fg_mask: u64,
    next_job_id: u32,
    next_group_id: u32,
    total_spawned: u64,
    total_cancelled: u64,
    total_completed: u64,
    // Hot SoA scan arrays for O(active) group cancel & session teardown.
    hot_job_ids: [u32; JOBS],
    hot_session_ids: [u32; JOBS],
    hot_group_ids: [u32; JOBS],
    sessions: UserSessionTable<SESSIONS>,
    jobs: [UserJobRecord; JOBS],
}

impl<const JOBS: usize, const SESSIONS: usize> Default for UserProcessManager<JOBS, SESSIONS> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const JOBS: usize, const SESSIONS: usize> UserProcessManager<JOBS, SESSIONS> {
    const JOB_VALID_MASK: u64 = {
        assert!(JOBS > 0 && JOBS <= 64);
        valid_mask_u64(JOBS)
    };

    #[must_use]
    pub const fn new() -> Self {
        let _ = Self::JOB_VALID_MASK;
        Self {
            occupied_mask: 0,
            active_mask: 0,
            fg_mask: 0,
            next_job_id: 1,
            next_group_id: 1,
            total_spawned: 0,
            total_cancelled: 0,
            total_completed: 0,
            hot_job_ids: [0u32; JOBS],
            hot_session_ids: [0u32; JOBS],
            hot_group_ids: [0u32; JOBS],
            sessions: UserSessionTable::new(),
            jobs: [const { UserJobRecord::empty() }; JOBS],
        }
    }

    #[inline(always)]
    #[must_use]
    pub const fn sessions(&self) -> &UserSessionTable<SESSIONS> {
        &self.sessions
    }

    pub fn register_session(
        &mut self,
        scope: UserSessionScopeV2,
    ) -> Result<usize, KernelErrorCode> {
        self.sessions.register_session(scope)
    }

    /// Allocate a fresh monotonic Plan 9 pipeline job-group ID.
    pub fn alloc_group_id(&mut self) -> Result<u32, KernelErrorCode> {
        let gid = self.next_group_id;
        self.next_group_id = self
            .next_group_id
            .checked_add(1)
            .ok_or(KernelErrorCode::QuotaExceeded)?;
        Ok(gid)
    }

    #[inline]
    fn find_job_slot(&self, job_id: u32) -> Option<usize> {
        let mut mask = self.occupied_mask;
        while mask != 0 {
            let idx = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            if self.hot_job_ids[idx] == job_id {
                return Some(idx);
            }
        }
        None
    }

    /// Spawn a Ring 2 user job inside `spec.session_id`.
    /// Enforces:
    /// 1. `target_user_domain > RING0_SYSTEM_DOMAIN_CEILING` (never directly manages Ring 1 domains);
    /// 2. Monotonic capability attenuation against `UserSessionScopeV2`;
    /// 3. Focus-Free exclusivity: `BackgroundAgentTask` can NEVER take foreground focus;
    /// 4. At most one active foreground job per session.
    pub fn spawn_job(
        &mut self,
        spec: &UserJobSpawnSpec<'_>,
        now_tick: u64,
    ) -> Result<u32, KernelErrorCode> {
        if spec.target_user_domain <= RING0_SYSTEM_DOMAIN_CEILING {
            return Err(KernelErrorCode::PermissionDenied);
        }
        if spec.kind == UserJobKind::BackgroundAgentTask && spec.foreground {
            return Err(KernelErrorCode::PermissionDenied);
        }
        if spec.foreground {
            let mut fg = self.fg_mask & self.active_mask;
            while fg != 0 {
                let idx = fg.trailing_zeros() as usize;
                fg &= fg - 1;
                if self.hot_session_ids[idx] == spec.session_id {
                    return Err(KernelErrorCode::BackpressureFull);
                }
            }
        }
        self.sessions.charge_job_quota(
            spec.session_id,
            spec.requested_tier,
            spec.requested_rights,
            spec.mem_pages_quota,
        )?;
        let free = (!self.occupied_mask) & Self::JOB_VALID_MASK;
        let slot = if free != 0 {
            free.trailing_zeros() as usize
        } else {
            // Reclaim oldest finished/cancelled slot when table is full of historical records.
            let inactive = self.occupied_mask & (!self.active_mask);
            if inactive == 0 {
                self.sessions
                    .release_job_quota(spec.session_id, spec.mem_pages_quota);
                return Err(KernelErrorCode::QuotaExceeded);
            }
            inactive.trailing_zeros() as usize
        };
        let job_id = self.next_job_id;
        self.next_job_id = self
            .next_job_id
            .checked_add(1)
            .ok_or(KernelErrorCode::QuotaExceeded)?;
        let group_id = if spec.group_id == 0 {
            self.alloc_group_id()?
        } else {
            spec.group_id
        };
        let (label, label_len) = copy_fixed_ascii::<32>(spec.label);
        let state = if spec.foreground {
            UserJobStateV2::RunningForeground
        } else {
            UserJobStateV2::RunningBackground
        };
        let bit = 1u64 << slot;
        self.occupied_mask |= bit;
        self.active_mask |= bit;
        if spec.foreground {
            self.fg_mask |= bit;
        } else {
            self.fg_mask &= !bit;
        }
        self.hot_job_ids[slot] = job_id;
        self.hot_session_ids[slot] = spec.session_id;
        self.hot_group_ids[slot] = group_id;
        self.jobs[slot] = UserJobRecord {
            job_id,
            session_id: spec.session_id,
            group_id,
            kind: spec.kind,
            state,
            target_user_domain: spec.target_user_domain,
            requested_tier: spec.requested_tier,
            stage_count: spec.stage_count.max(1),
            mem_pages_quota: spec.mem_pages_quota,
            started_tick: now_tick,
            finished_tick: 0,
            exit_code: 0,
            label,
            label_len,
        };
        self.total_spawned = self.total_spawned.saturating_add(1);
        Ok(job_id)
    }

    /// Mark an active job finished (or failed) and release its session memory/concurrency quota.
    pub fn finish_job(
        &mut self,
        job_id: u32,
        exit_code: i32,
        now_tick: u64,
    ) -> Result<(), KernelErrorCode> {
        let slot = self
            .find_job_slot(job_id)
            .ok_or(KernelErrorCode::ResourceNotFound)?;
        let bit = 1u64 << slot;
        if (self.active_mask & bit) == 0 {
            return Err(KernelErrorCode::InvalidRequest);
        }
        self.active_mask &= !bit;
        self.fg_mask &= !bit;
        let rec = &mut self.jobs[slot];
        rec.state = if exit_code == 0 {
            UserJobStateV2::Completed
        } else {
            UserJobStateV2::Failed
        };
        rec.exit_code = exit_code;
        rec.finished_tick = now_tick;
        self.sessions
            .release_job_quota(rec.session_id, rec.mem_pages_quota);
        self.total_completed = self.total_completed.saturating_add(1);
        Ok(())
    }

    /// Cancel a single active Ring 2 job (verifying `caller_session_id` ownership).
    pub fn cancel_job(
        &mut self,
        caller_session_id: u32,
        job_id: u32,
        now_tick: u64,
    ) -> Result<(), KernelErrorCode> {
        let slot = self
            .find_job_slot(job_id)
            .ok_or(KernelErrorCode::ResourceNotFound)?;
        if self.hot_session_ids[slot] != caller_session_id {
            return Err(KernelErrorCode::OwnerMismatch);
        }
        let bit = 1u64 << slot;
        if (self.active_mask & bit) == 0 {
            return Err(KernelErrorCode::InvalidRequest);
        }
        self.cancel_slot(slot, now_tick);
        Ok(())
    }

    fn cancel_slot(&mut self, slot: usize, now_tick: u64) {
        let bit = 1u64 << slot;
        self.active_mask &= !bit;
        self.fg_mask &= !bit;
        let rec = &mut self.jobs[slot];
        rec.state = UserJobStateV2::Cancelled;
        rec.exit_code = -1;
        rec.finished_tick = now_tick;
        self.sessions
            .release_job_quota(rec.session_id, rec.mem_pages_quota);
        self.total_cancelled = self.total_cancelled.saturating_add(1);
    }

    /// Atomically cancel every active job in Plan 9 pipeline group `group_id` (`Ctrl+C`).
    pub fn cancel_job_group(
        &mut self,
        caller_session_id: u32,
        group_id: u32,
        now_tick: u64,
    ) -> usize {
        let mut mask = self.active_mask;
        let mut count = 0usize;
        while mask != 0 {
            let slot = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            if self.hot_session_ids[slot] == caller_session_id
                && self.hot_group_ids[slot] == group_id
            {
                self.cancel_slot(slot, now_tick);
                count += 1;
            }
        }
        count
    }

    /// Cancel the active foreground job (and its full pipeline group) for `session_id` on `Ctrl+C`.
    pub fn interrupt_foreground(&mut self, session_id: u32, now_tick: u64) -> usize {
        let mut fg = self.fg_mask & self.active_mask;
        while fg != 0 {
            let slot = fg.trailing_zeros() as usize;
            fg &= fg - 1;
            if self.hot_session_ids[slot] == session_id {
                let gid = self.hot_group_ids[slot];
                return self.cancel_job_group(session_id, gid, now_tick);
            }
        }
        0
    }

    /// Cascade-cancel all jobs in `session_id` and revoke the session cleanly.
    pub fn teardown_session(
        &mut self,
        session_id: u32,
        now_tick: u64,
    ) -> Result<usize, KernelErrorCode> {
        let mut mask = self.active_mask;
        let mut cancelled = 0usize;
        while mask != 0 {
            let slot = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            if self.hot_session_ids[slot] == session_id {
                self.cancel_slot(slot, now_tick);
                cancelled += 1;
            }
        }
        self.sessions.revoke_session(session_id)?;
        Ok(cancelled)
    }

    #[must_use]
    pub fn job(&self, job_id: u32) -> Option<&UserJobRecord> {
        let slot = self.find_job_slot(job_id)?;
        Some(&self.jobs[slot])
    }

    #[must_use]
    pub const fn stats(&self) -> UserProcStats {
        let active = self.active_mask.count_ones() as usize;
        let fg = (self.fg_mask & self.active_mask).count_ones() as usize;
        UserProcStats {
            live_sessions: self.sessions.live_count(),
            active_jobs: active,
            foreground_jobs: fg,
            background_jobs: active.saturating_sub(fg),
            total_spawned: self.total_spawned,
            total_cancelled: self.total_cancelled,
            total_completed: self.total_completed,
        }
    }

    /// Export live Ring 2 jobs into a zero-alloc [`IdlResultTableV2`] for `jobs.list`.
    #[must_use]
    pub fn export_jobs_table(&self, session_id: u32) -> IdlResultTableV2 {
        let mut t = IdlResultTableV2::new("RING 2 USER JOBS (os-user-procmgr)");
        let _ = t.add_column(IdlColumnDescV2::new("JOB_ID", 8));
        let _ = t.add_column(IdlColumnDescV2::new("STATE", 12));
        let _ = t.add_column(IdlColumnDescV2::new("STAGES", 8));
        let _ = t.add_column(IdlColumnDescV2::new("COMMAND", 28));
        let mut mask = self.occupied_mask;
        while mask != 0 {
            let slot = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            if session_id != 0 && self.hot_session_ids[slot] != session_id {
                continue;
            }
            let r = &self.jobs[slot];
            let state_str = match r.state {
                UserJobStateV2::Queued => "queued",
                UserJobStateV2::RunningForeground => "running_fg",
                UserJobStateV2::RunningBackground => "running_bg",
                UserJobStateV2::Suspended => "suspended",
                UserJobStateV2::Completed => "completed",
                UserJobStateV2::Cancelled => "cancelled",
                UserJobStateV2::Failed => "failed",
            };
            let _ = t.push_row(&[
                IdlCellV2::U64(u64::from(r.job_id)),
                IdlCellV2::text(state_str),
                IdlCellV2::U64(u64::from(r.stage_count)),
                IdlCellV2::text(r.label_str()),
            ]);
        }
        t
    }
}
