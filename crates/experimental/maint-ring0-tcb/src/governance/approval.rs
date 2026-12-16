//! D7 approval queue: CSPRNG-bound nonce, full constant-time 184B payload verification,
//! bounded terminal-slot reclamation, and unforgeable `ApprovalEndpoint` proof enforcement.

use maint_ring0_abi::arch_port::ArchPort;
use maint_ring0_abi::constants::{
    RING0_APPROVAL_DECISION_APPROVE, RING0_APPROVAL_DECISION_DENY, RING0_MAX_APPROVAL_TTL_TICKS,
    RING0_MAX_APPROVALS_PER_SESSION,
};
use maint_ring0_abi::crypto::ct_eq;
use maint_ring0_abi::error::KernelErrorCode;
use maint_ring0_abi::mcp_payload::ElicitationRespondPayloadV2;
use maint_ring0_abi::native_bus::approval_action_sha256;

pub use super::approval_record::{
    APPROVAL_APPROVED, APPROVAL_CANCELLED, APPROVAL_CONSUMED, APPROVAL_DENIED, APPROVAL_EXPIRED,
    APPROVAL_PENDING, ApprovalEndpointProof, ApprovalRecord, DEFAULT_APPROVAL_RETENTION_TICKS,
};

#[derive(Debug, Clone)]
pub struct ApprovalQueue<const N: usize> {
    records: [ApprovalRecord; N],
    occupied: [bool; N],
    active_count: usize,
    next_id: u64,
    approval_endpoint_badge: u64,
    retention_ticks: u64,
}

impl<const N: usize> ApprovalQueue<N> {
    #[must_use]
    pub const fn new(approval_endpoint_badge: u64) -> Self {
        Self::with_retention_ticks(approval_endpoint_badge, DEFAULT_APPROVAL_RETENTION_TICKS)
    }

    #[must_use]
    pub const fn with_retention_ticks(approval_endpoint_badge: u64, retention_ticks: u64) -> Self {
        Self {
            records: [const { ApprovalRecord::empty() }; N],
            occupied: [false; N],
            active_count: 0,
            next_id: 1,
            approval_endpoint_badge,
            retention_ticks,
        }
    }

    #[must_use]
    pub const fn retention_ticks(&self) -> u64 {
        self.retention_ticks
    }

    #[must_use]
    pub const fn occupied_count(&self) -> usize {
        self.active_count
    }

    #[must_use]
    pub fn find(&self, approval_id: u64) -> Option<&ApprovalRecord> {
        let idx = self.find_index(approval_id)?;
        Some(&self.records[idx])
    }

    fn find_index(&self, approval_id: u64) -> Option<usize> {
        if self.active_count == 0 || approval_id == 0 {
            return None;
        }
        (0..N).find(|&idx| self.occupied[idx] && self.records[idx].approval_id == approval_id)
    }

    fn pending_for_session(&self, session_badge: u64) -> usize {
        if self.active_count == 0 {
            return 0;
        }
        let mut count = 0usize;
        for idx in 0..N {
            if self.occupied[idx]
                && self.records[idx].session_badge == session_badge
                && !self.records[idx].is_terminal()
            {
                count += 1;
            }
        }
        count
    }

    fn healthy_nonce(nonce: &[u8; 16]) -> bool {
        let first = nonce[0];
        nonce.iter().any(|&b| b != 0) && nonce.iter().any(|&b| b != first)
    }

    /// Reclaim terminal slots (`DENIED`/`EXPIRED`/`CANCELLED`/`CONSUMED`) whose retention
    /// window has elapsed. Never evicts `PENDING` or `APPROVED` slots.
    pub fn reclaim_terminal(&mut self, now_tick: u64) -> usize {
        if self.active_count == 0 {
            return 0;
        }
        let mut reclaimed = 0usize;
        for idx in 0..N {
            if self.occupied[idx]
                && self.records[idx].is_terminal()
                && now_tick.saturating_sub(self.records[idx].terminal_tick) >= self.retention_ticks
            {
                self.records[idx] = ApprovalRecord::empty();
                self.occupied[idx] = false;
                self.active_count -= 1;
                reclaimed += 1;
            }
        }
        reclaimed
    }

    /// Create a new pending approval request with a strictly monotonic `approval_id` (checked
    /// arithmetic, never wraps/reuses) and a CSPRNG nonce from `ArchPort::fill_random`.
    // ALLOW_REASON: explicit kernel binding fields without wrapping structs
    #[allow(clippy::too_many_arguments)]
    pub fn request<P: ArchPort>(
        &mut self,
        arch: &mut P,
        now_tick: u64,
        ttl_ticks: u64,
        session_badge: u64,
        domain_id: u16,
        manifest_id: u32,
        principal_id_hash: [u8; 32],
        args_sha256: [u8; 32],
        uri_sha256: [u8; 32],
        policy_epoch: u64,
        budget_ctx_id: u32,
        budget_ctx_gen: u32,
    ) -> Result<ApprovalRecord, KernelErrorCode> {
        let approval_id = self.next_id;
        let next_id = approval_id
            .checked_add(1)
            .ok_or(KernelErrorCode::ReceiptSeqOverflow)?;
        let record = self.request_with_id(
            arch,
            approval_id,
            now_tick,
            ttl_ticks,
            session_badge,
            domain_id,
            manifest_id,
            principal_id_hash,
            args_sha256,
            uri_sha256,
            policy_epoch,
            budget_ctx_id,
            budget_ctx_gen,
        )?;
        if record.approval_id == approval_id {
            self.next_id = next_id;
        }
        Ok(record)
    }

    /// Idempotent request with an explicit `approval_id`: identical pending bindings return
    /// the existing record without resetting TTL; any mismatch or terminal id conflicts.
    // ALLOW_REASON: explicit kernel binding fields without wrapping structs
    #[allow(clippy::too_many_arguments)]
    pub fn request_with_id<P: ArchPort>(
        &mut self,
        arch: &mut P,
        approval_id: u64,
        now_tick: u64,
        ttl_ticks: u64,
        session_badge: u64,
        domain_id: u16,
        manifest_id: u32,
        principal_id_hash: [u8; 32],
        args_sha256: [u8; 32],
        uri_sha256: [u8; 32],
        policy_epoch: u64,
        budget_ctx_id: u32,
        budget_ctx_gen: u32,
    ) -> Result<ApprovalRecord, KernelErrorCode> {
        if approval_id == 0 || session_badge == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        let _ = self.expire(now_tick);
        if let Some(idx) = self.find_index(approval_id) {
            let existing = self.records[idx];
            let same_bindings = existing.session_badge == session_badge
                && existing.domain_id == domain_id
                && existing.manifest_id == manifest_id
                && ct_eq(&existing.principal_id_hash, &principal_id_hash)
                && ct_eq(&existing.args_sha256, &args_sha256)
                && ct_eq(&existing.uri_sha256, &uri_sha256)
                && existing.policy_epoch == policy_epoch
                && existing.budget_ctx_id == budget_ctx_id
                && existing.budget_ctx_gen == budget_ctx_gen;
            if same_bindings && existing.is_pending() {
                return Ok(existing);
            }
            return Err(KernelErrorCode::ApprovalConflict);
        }
        if ttl_ticks == 0 || ttl_ticks > RING0_MAX_APPROVAL_TTL_TICKS {
            return Err(KernelErrorCode::InvalidField);
        }
        let expires_tick = now_tick
            .checked_add(ttl_ticks)
            .ok_or(KernelErrorCode::InvalidField)?;
        if self.pending_for_session(session_badge) >= RING0_MAX_APPROVALS_PER_SESSION {
            return Err(KernelErrorCode::ApprovalQueueFull);
        }
        let slot = match (0..N).find(|idx| !self.occupied[*idx]) {
            Some(s) => s,
            None => {
                let _ = self.reclaim_terminal(now_tick);
                let Some(s) = (0..N).find(|idx| !self.occupied[*idx]) else {
                    return Err(KernelErrorCode::ApprovalQueueFull);
                };
                s
            }
        };
        let mut nonce = [0u8; 16];
        if arch.fill_random(&mut nonce).is_err() || !Self::healthy_nonce(&nonce) {
            nonce.fill(0);
            return Err(KernelErrorCode::EntropyUnavailable);
        }
        let record = ApprovalRecord {
            approval_id,
            session_badge,
            domain_id,
            manifest_id,
            principal_id_hash,
            args_sha256,
            uri_sha256,
            policy_epoch,
            budget_ctx_id,
            budget_ctx_gen,
            issued_tick: now_tick,
            expires_tick,
            terminal_tick: 0,
            state: APPROVAL_PENDING,
            nonce,
        };
        self.records[slot] = record;
        self.occupied[slot] = true;
        self.active_count += 1;
        Ok(record)
    }

    fn mark_terminal(record: &mut ApprovalRecord, state: u8, now_tick: u64) {
        record.state = state;
        record.terminal_tick = now_tick;
        record.nonce.fill(0);
    }

    fn apply_decision(
        record: &mut ApprovalRecord,
        approve: bool,
        now_tick: u64,
    ) -> Result<(), KernelErrorCode> {
        let target_state = if approve {
            APPROVAL_APPROVED
        } else {
            APPROVAL_DENIED
        };
        if record.state == target_state {
            return Ok(());
        }
        if record.state != APPROVAL_PENDING {
            return Err(KernelErrorCode::ApprovalConflict);
        }
        if target_state == APPROVAL_DENIED {
            Self::mark_terminal(record, APPROVAL_DENIED, now_tick);
        } else {
            record.state = APPROVAL_APPROVED;
        }
        Ok(())
    }

    /// Human/Supervisor decision by approval id; requires unforgeable approval-endpoint proof.
    pub fn respond(
        &mut self,
        proof: &ApprovalEndpointProof,
        approval_id: u64,
        approve: bool,
        now_tick: u64,
    ) -> Result<(), KernelErrorCode> {
        if self.approval_endpoint_badge == 0 || proof.endpoint_badge != self.approval_endpoint_badge
        {
            return Err(KernelErrorCode::PermissionDenied);
        }
        let Some(idx) = self.find_index(approval_id) else {
            return Err(KernelErrorCode::ResourceNotFound);
        };
        let record = &mut self.records[idx];
        if now_tick > record.expires_tick {
            Self::mark_terminal(record, APPROVAL_EXPIRED, now_tick);
            return Err(KernelErrorCode::ApprovalExpired);
        }
        Self::apply_decision(record, approve, now_tick)
    }

    /// Full 184-byte `ElicitationRespondPayloadV2` verification in constant time (`ct_eq`
    /// on nonce, action/URI/args/profile hashes, policy epoch, and target session badge).
    pub fn respond_payload(
        &mut self,
        proof: &ApprovalEndpointProof,
        payload: &ElicitationRespondPayloadV2,
        expected_profile_sha256: &[u8; 32],
        now_tick: u64,
    ) -> Result<(), KernelErrorCode> {
        if self.approval_endpoint_badge == 0 || proof.endpoint_badge != self.approval_endpoint_badge
        {
            return Err(KernelErrorCode::PermissionDenied);
        }
        let approve = match payload.decision {
            RING0_APPROVAL_DECISION_DENY => false,
            RING0_APPROVAL_DECISION_APPROVE => true,
            _ => return Err(KernelErrorCode::InvalidField),
        };
        let Some(idx) = self.find_index(payload.approval_id) else {
            return Err(KernelErrorCode::ResourceNotFound);
        };
        let record = &mut self.records[idx];
        if now_tick > record.expires_tick {
            Self::mark_terminal(record, APPROVAL_EXPIRED, now_tick);
            return Err(KernelErrorCode::ApprovalExpired);
        }
        let expected_action = approval_action_sha256(record.domain_id, record.manifest_id);
        let bound_ok = record.session_badge == payload.session_badge
            && record.policy_epoch == payload.policy_epoch
            && ct_eq(&record.nonce, &payload.nonce)
            && ct_eq(&expected_action, &payload.bound_action_sha256)
            && ct_eq(&record.uri_sha256, &payload.bound_uri_sha256)
            && ct_eq(&record.args_sha256, &payload.bound_args_sha256)
            && ct_eq(expected_profile_sha256, &payload.bound_profile_sha256);
        if !bound_ok {
            return Err(KernelErrorCode::ApprovalConflict);
        }
        Self::apply_decision(record, approve, now_tick)
    }

    /// Cancel a pending approval owned by `session_badge`.
    pub fn cancel(
        &mut self,
        session_badge: u64,
        approval_id: u64,
        now_tick: u64,
    ) -> Result<(), KernelErrorCode> {
        let Some(idx) = self.find_index(approval_id) else {
            return Err(KernelErrorCode::ResourceNotFound);
        };
        let record = &mut self.records[idx];
        if record.session_badge != session_badge {
            return Err(KernelErrorCode::OwnerMismatch);
        }
        if record.state == APPROVAL_CANCELLED {
            return Ok(());
        }
        if record.state != APPROVAL_PENDING {
            return Err(KernelErrorCode::ApprovalConflict);
        }
        Self::mark_terminal(record, APPROVAL_CANCELLED, now_tick);
        Ok(())
    }

    // ALLOW_REASON: explicit symmetric approval binding tuple without wrapping structs
    #[allow(clippy::too_many_arguments)]
    pub fn verify_binding(
        &self,
        approval_id: u64,
        session_badge: u64,
        domain_id: u16,
        manifest_id: u32,
        args_sha256: &[u8; 32],
        uri_sha256: &[u8; 32],
        policy_epoch: u64,
        budget_ctx_id: u32,
        budget_ctx_gen: u32,
        now_tick: u64,
    ) -> Result<(), KernelErrorCode> {
        let Some(record) = self.find(approval_id) else {
            return Err(KernelErrorCode::ApprovalRequired);
        };
        if now_tick > record.expires_tick {
            return Err(KernelErrorCode::ApprovalExpired);
        }
        if record.state != APPROVAL_APPROVED {
            return Err(KernelErrorCode::ApprovalRequired);
        }
        if record.session_badge != session_badge
            || record.domain_id != domain_id
            || record.manifest_id != manifest_id
            || !ct_eq(&record.args_sha256, args_sha256)
            || !ct_eq(&record.uri_sha256, uri_sha256)
            || record.policy_epoch != policy_epoch
            || record.budget_ctx_id != budget_ctx_id
            || record.budget_ctx_gen != budget_ctx_gen
        {
            return Err(KernelErrorCode::ApprovalConflict);
        }
        Ok(())
    }

    /// One-shot consumption of a verified Approved record (call after budget charge).
    pub fn consume_verified(
        &mut self,
        approval_id: u64,
        now_tick: u64,
    ) -> Result<(), KernelErrorCode> {
        let Some(idx) = self.find_index(approval_id) else {
            return Err(KernelErrorCode::ApprovalRequired);
        };
        let record = &mut self.records[idx];
        if now_tick > record.expires_tick {
            Self::mark_terminal(record, APPROVAL_EXPIRED, now_tick);
            return Err(KernelErrorCode::ApprovalExpired);
        }
        if record.state == APPROVAL_CONSUMED {
            return Err(KernelErrorCode::ApprovalConsumed);
        }
        if record.state != APPROVAL_APPROVED {
            return Err(KernelErrorCode::ApprovalRequired);
        }
        Self::mark_terminal(record, APPROVAL_CONSUMED, now_tick);
        Ok(())
    }

    /// Expire all pending/approved records whose TTL elapsed.
    pub fn expire(&mut self, now_tick: u64) -> usize {
        if self.active_count == 0 {
            return 0;
        }
        let mut expired = 0usize;
        for idx in 0..N {
            if self.occupied[idx]
                && matches!(
                    self.records[idx].state,
                    APPROVAL_PENDING | APPROVAL_APPROVED
                )
                && now_tick > self.records[idx].expires_tick
            {
                Self::mark_terminal(&mut self.records[idx], APPROVAL_EXPIRED, now_tick);
                expired += 1;
            }
        }
        expired
    }
}
