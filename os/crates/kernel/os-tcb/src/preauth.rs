//! Pre-Authorized Locked Pass-Through Processor (`PreAuthLaneTable`, `#![forbid(unsafe_code)]`).
//!
//! - **Control Plane (`open_lane`)**: verifies `Endpoint`, `PolicyState` ceiling, `CNode` hot cap,
//!   and carves an explicit quota slice from `BudgetContext`, binding a 64 B `HotPreAuthLane` to
//!   the table's monotonic `global_seal_epoch`.
//! - **Data Plane (`execute_preauth_batch`)**: executes up to 64 `BatchSqeV2` entries in one Ring 0
//!   entry with 1× `O(1)` epoch/generation check, 1× bulk budget deduction, optional O(1)
//!   `FixedBufTable` zero-copy resolution, and Path 0B (0-hash) / Path 1B (single folded batch
//!   SipHash-128 audit entry + individual rejection audit).
//! - **Instant O(1) Kill Switch**: `invalidate_all_lanes()` bumps `global_seal_epoch` (~2 ns).

use core::sync::atomic::{AtomicU64, Ordering};

use os_abi::arch_port::ArchPort;
use os_abi::batch_ipc::{BatchCqeV2, BatchSqeV2, RING0_MAX_BATCH_OPS};
use os_abi::constants::{RING0_CAP_RIGHT_WRITE, RING0_TIER_T1_REVERSIBLE};
use os_abi::error::KernelErrorCode;

use crate::endpoint_ctx::TrustedEndpointHandle;
use crate::objects::FixedBufTable;
pub use crate::preauth_types::{
    HotPreAuthLane, PREAUTH_FLAG_ALLOW_FIXED_BUF, PREAUTH_FLAG_ALLOW_MUTATING, PreAuthBatchSummary,
    PreAuthHandle, PreAuthOpenSpec,
};
use crate::state::{AuditRecordInput, KernelState};

const fn valid_lane_mask<const MAX_LANES: usize>() -> u64 {
    assert!(MAX_LANES > 0 && MAX_LANES <= 64);
    if MAX_LANES == 64 {
        u64::MAX
    } else {
        (1u64 << MAX_LANES) - 1
    }
}

#[inline(always)]
const fn pack_u64_pair(a: u64, b: u64) -> [u8; 16] {
    let lo = a.to_le_bytes();
    let hi = b.to_le_bytes();
    [
        lo[0], lo[1], lo[2], lo[3], lo[4], lo[5], lo[6], lo[7], hi[0], hi[1], hi[2], hi[3], hi[4],
        hi[5], hi[6], hi[7],
    ]
}

/// Cache-line-aligned pre-authorized locked pass-through lane table (`MAX_LANES <= 64`).
#[repr(C, align(64))]
#[derive(Debug)]
pub struct PreAuthLaneTable<const MAX_LANES: usize = 64> {
    global_seal_epoch: AtomicU64,
    active_mask: AtomicU64,
    lanes: [HotPreAuthLane; MAX_LANES],
    cap_gens: [u32; MAX_LANES],
}

impl<const MAX_LANES: usize> Default for PreAuthLaneTable<MAX_LANES> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_LANES: usize> PreAuthLaneTable<MAX_LANES> {
    const VALID_MASK: u64 = valid_lane_mask::<MAX_LANES>();

    #[must_use]
    pub const fn new() -> Self {
        let _ = Self::VALID_MASK;
        Self {
            global_seal_epoch: AtomicU64::new(1),
            active_mask: AtomicU64::new(0),
            lanes: [const { HotPreAuthLane::empty() }; MAX_LANES],
            cap_gens: [0u32; MAX_LANES],
        }
    }

    #[inline(always)]
    #[must_use]
    pub fn seal_epoch(&self) -> u64 {
        self.global_seal_epoch.load(Ordering::Acquire)
    }

    #[inline(always)]
    #[must_use]
    pub fn active_count(&self) -> usize {
        self.active_mask.load(Ordering::Acquire).count_ones() as usize
    }

    /// O(1) instant kill-switch (~2 ns): bumps `global_seal_epoch`, immediately failing closed
    /// every pre-authorized pass-through lane across the entire kernel without walking queues.
    #[inline(always)]
    pub fn invalidate_all_lanes(&self) -> u64 {
        self.global_seal_epoch
            .fetch_add(1, Ordering::AcqRel)
            .wrapping_add(1)
    }

    /// Control-plane slow path: validate endpoint, policy ceiling, hot capability, and pre-charge
    /// bounded `(quota_ops, quota_bytes)` from `KernelState::budget`, minting a sealed 64 B lane.
    pub fn open_lane<P: ArchPort, const C: usize, const A: usize, const Q: usize>(
        &mut self,
        state: &mut KernelState<P, C, A, Q>,
        caller: TrustedEndpointHandle,
        spec: &PreAuthOpenSpec,
    ) -> Result<PreAuthHandle, KernelErrorCode> {
        if spec.quota_ops == 0 || spec.domain_id == 0 || spec.required_rights == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        let endpoint = *state.endpoints.authenticate(caller)?;
        if endpoint.can_approve() {
            return Err(KernelErrorCode::PermissionDenied);
        }
        let ceiling = *state
            .policy
            .ceiling_for(endpoint.policy_principal_kind()?)?;
        if spec.allow_mutating && ceiling.max_tier < RING0_TIER_T1_REVERSIBLE {
            return Err(KernelErrorCode::TierDenied);
        }
        let Some(hot) = state
            .cspace
            .lookup_hot(spec.cap_slot, spec.cap_generation)
            .copied()
        else {
            return Err(KernelErrorCode::InvalidGeneration);
        };
        if hot.kind != spec.object_kind {
            return Err(KernelErrorCode::InvalidObjectKind);
        }
        if hot.owner_domain_id != endpoint.owner_domain_id {
            return Err(KernelErrorCode::OwnerMismatch);
        }
        let req_rights = if spec.allow_mutating {
            spec.required_rights | RING0_CAP_RIGHT_WRITE
        } else {
            spec.required_rights
        };
        if (hot.rights & req_rights) != req_rights {
            return Err(KernelErrorCode::InvalidRights);
        }
        if spec.quota_bytes > ceiling.max_bytes {
            return Err(KernelErrorCode::BudgetExhausted);
        }
        let cur_active = self.active_mask.load(Ordering::Acquire);
        let free = (!cur_active) & Self::VALID_MASK;
        if free == 0 {
            return Err(KernelErrorCode::QuotaExceeded);
        }
        if spec.allow_mutating {
            state
                .budget
                .charge(spec.quota_ops, spec.quota_bytes, 0, 0)?;
        }
        let slot = free.trailing_zeros() as usize;
        let lane_gen = self.lanes[slot].generation;
        let seal_epoch = self.global_seal_epoch.load(Ordering::Acquire);
        let flags = (u8::from(spec.allow_mutating) * PREAUTH_FLAG_ALLOW_MUTATING)
            | (u8::from(spec.allow_fixed_buf) * PREAUTH_FLAG_ALLOW_FIXED_BUF);
        self.lanes[slot] = HotPreAuthLane {
            bound_seal_epoch: seal_epoch,
            remaining_ops: spec.quota_ops,
            remaining_bytes: spec.quota_bytes,
            object_ref: hot.object_ref,
            badge: hot.badge,
            generation: lane_gen,
            owner_domain_id: hot.owner_domain_id,
            allowed_rights: req_rights,
            cap_slot: spec.cap_slot,
            domain_id: spec.domain_id,
            object_kind: hot.kind,
            max_tier: ceiling.max_tier,
            flags,
            _pad: 0,
        };
        self.cap_gens[slot] = spec.cap_generation;
        self.active_mask
            .store(cur_active | (1u64 << slot), Ordering::Release);
        Ok(PreAuthHandle {
            lane_id: slot as u16,
            generation: lane_gen,
            seal_epoch,
        })
    }

    /// Ultra-fast pass-through batch execution (`1..=64` SQEs in one Ring 0 entry).
    // ALLOW_REASON: explicit zero-alloc Ring 0 batch pass-through arguments without heap wrappers.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_preauth_batch<
        P: ArchPort,
        const C: usize,
        const A: usize,
        const Q: usize,
        const B: usize,
    >(
        &mut self,
        state: &mut KernelState<P, C, A, Q>,
        handle: PreAuthHandle,
        sqes: &[BatchSqeV2],
        fixed_bufs: Option<&FixedBufTable<B>>,
        cqes_out: &mut [BatchCqeV2],
        mut exec_fn: impl FnMut(
            &HotPreAuthLane,
            &BatchSqeV2,
            Option<u64>,
        ) -> Result<[u64; 2], KernelErrorCode>,
    ) -> Result<PreAuthBatchSummary, KernelErrorCode> {
        if sqes.is_empty() || sqes.len() > RING0_MAX_BATCH_OPS || cqes_out.len() < sqes.len() {
            return Err(KernelErrorCode::InvalidLength);
        }
        let idx = usize::from(handle.lane_id);
        let active = self.active_mask.load(Ordering::Acquire);
        if idx >= MAX_LANES || (active & (1u64 << idx)) == 0 {
            return Err(KernelErrorCode::InvalidGeneration);
        }
        let cur_seal = self.global_seal_epoch.load(Ordering::Acquire);
        let lane_snap = self.lanes[idx];
        if lane_snap.generation != handle.generation
            || lane_snap.bound_seal_epoch != handle.seal_epoch
            || lane_snap.bound_seal_epoch != cur_seal
        {
            return Err(KernelErrorCode::InvalidGeneration);
        }
        let batch_n = sqes.len() as u64;
        if lane_snap.remaining_ops < batch_n {
            return Err(KernelErrorCode::BudgetExhausted);
        }
        let allow_mut = (lane_snap.flags & PREAUTH_FLAG_ALLOW_MUTATING) != 0;
        let allow_fb = (lane_snap.flags & PREAUTH_FLAG_ALLOW_FIXED_BUF) != 0;
        let policy_epoch = state.policy.epoch();
        if sqes.iter().any(BatchSqeV2::is_mutating) {
            if !allow_mut {
                return Err(KernelErrorCode::PermissionDenied);
            }
            if !state.audit.can_append() {
                return Err(KernelErrorCode::ReceiptSeqOverflow);
            }
        }

        let (mut succeeded, mut failed, mut mut_ok) = (0usize, 0usize, 0usize);
        let mut bytes_used = 0u64;
        let mut fold_a = 0x9E37_79B9_7F4A_7C15u64 ^ lane_snap.object_ref;
        let mut fold_b = ((sqes.len() as u64) << 32) | u64::from(lane_snap.cap_slot);
        let mut last_mut_op = 0u32;

        for (i, sqe) in sqes.iter().enumerate() {
            if let Err(err) = sqe.validate() {
                cqes_out[i] = BatchCqeV2::err(sqe.request_id, err);
                failed += 1;
                continue;
            }
            if sqe.is_mutating() {
                let charge = u64::from(sqe.buf_len);
                let next_bytes = bytes_used.saturating_add(charge);
                if next_bytes > lane_snap.remaining_bytes {
                    cqes_out[i] = BatchCqeV2::err(sqe.request_id, KernelErrorCode::BudgetExhausted);
                    let _ = state.audit_reject_raw(
                        lane_snap.domain_id,
                        sqe.operation_id,
                        KernelErrorCode::BudgetExhausted,
                        policy_epoch,
                        pack_u64_pair(sqe.request_id, charge),
                        pack_u64_pair(lane_snap.object_ref, sqe.words[0]),
                    );
                    failed += 1;
                    continue;
                }
                bytes_used = next_bytes;
            }
            let resolved_va = if sqe.uses_fixed_buf() {
                if !allow_fb {
                    cqes_out[i] =
                        BatchCqeV2::err(sqe.request_id, KernelErrorCode::PermissionDenied);
                    failed += 1;
                    continue;
                }
                let Some(tbl) = fixed_bufs else {
                    cqes_out[i] = BatchCqeV2::err(sqe.request_id, KernelErrorCode::SlotNotFound);
                    failed += 1;
                    continue;
                };
                match tbl.resolve_slice_fast(
                    sqe.buf_slot,
                    lane_snap.owner_domain_id,
                    sqe.buf_offset,
                    sqe.buf_len,
                    sqe.writes_fixed_buf(),
                ) {
                    Ok(va) => Some(va),
                    Err(err) => {
                        cqes_out[i] = BatchCqeV2::err(sqe.request_id, err);
                        failed += 1;
                        continue;
                    }
                }
            } else {
                None
            };
            match exec_fn(&lane_snap, sqe, resolved_va) {
                Ok(res) => {
                    cqes_out[i] = BatchCqeV2::ok(sqe.request_id, 0, res);
                    succeeded += 1;
                    if sqe.is_mutating() {
                        mut_ok += 1;
                        last_mut_op = sqe.operation_id;
                        fold_a = fold_a.rotate_left(7)
                            ^ sqe.request_id
                            ^ ((sqe.operation_id as u64) << 32)
                            ^ u64::from(sqe.buf_len);
                        fold_b = fold_b.rotate_left(11) ^ sqe.words[0] ^ res[0];
                    }
                }
                Err(err) => {
                    cqes_out[i] = BatchCqeV2::err(sqe.request_id, err);
                    let _ = state.audit_reject_raw(
                        lane_snap.domain_id,
                        sqe.operation_id,
                        err,
                        policy_epoch,
                        pack_u64_pair(sqe.request_id, sqe.words[0]),
                        pack_u64_pair(lane_snap.object_ref, sqe.words[1]),
                    );
                    failed += 1;
                }
            }
        }

        self.lanes[idx].remaining_ops -= batch_n;
        self.lanes[idx].remaining_bytes -= bytes_used;
        let mut audit_seq = 0u64;
        if mut_ok > 0 {
            let (seq, _) = state.record_audit(AuditRecordInput {
                domain_id: lane_snap.domain_id,
                manifest_id: last_mut_op,
                decision: 1,
                error_code: KernelErrorCode::Ok,
                policy_epoch,
                args_prefix: pack_u64_pair(fold_a, (mut_ok as u64) | (bytes_used << 16)),
                uri_prefix: pack_u64_pair(fold_b, lane_snap.object_ref),
            })?;
            audit_seq = seq;
            let batch_id = seq as u32;
            for (k, sqe) in sqes.iter().enumerate() {
                if cqes_out[k].status == KernelErrorCode::Ok as u16 && sqe.is_mutating() {
                    cqes_out[k].audit_batch_id = batch_id;
                }
            }
        }
        Ok(PreAuthBatchSummary {
            total_submitted: sqes.len(),
            succeeded,
            failed,
            mutating_succeeded: mut_ok,
            audit_seq,
        })
    }

    /// Top-up lane ops/bytes quota on a verified live lane (benchmark/recycling helper).
    pub fn refill_lane_quota(
        &mut self,
        handle: PreAuthHandle,
        ops: u64,
        bytes: u64,
    ) -> Result<(), KernelErrorCode> {
        let idx = usize::from(handle.lane_id);
        let active = self.active_mask.load(Ordering::Acquire);
        if idx >= MAX_LANES
            || (active & (1u64 << idx)) == 0
            || self.lanes[idx].generation != handle.generation
            || self.lanes[idx].bound_seal_epoch != self.global_seal_epoch.load(Ordering::Acquire)
        {
            return Err(KernelErrorCode::InvalidGeneration);
        }
        self.lanes[idx].remaining_ops = self.lanes[idx].remaining_ops.saturating_add(ops);
        self.lanes[idx].remaining_bytes = self.lanes[idx].remaining_bytes.saturating_add(bytes);
        Ok(())
    }

    pub fn revoke_lane(&mut self, lane_id: u16) -> bool {
        let idx = usize::from(lane_id);
        let active = self.active_mask.load(Ordering::Acquire);
        if idx >= MAX_LANES || (active & (1u64 << idx)) == 0 {
            return false;
        }
        self.clear_lane(idx);
        self.active_mask
            .store(active & !(1u64 << idx), Ordering::Release);
        true
    }

    pub fn revoke_domain_lanes(&mut self, owner_domain_id: u32) -> usize {
        let mut active = self.active_mask.load(Ordering::Acquire);
        let mut scan = active;
        let mut removed = 0usize;
        while scan != 0 {
            let idx = scan.trailing_zeros() as usize;
            scan &= scan - 1;
            if self.lanes[idx].owner_domain_id == owner_domain_id {
                self.clear_lane(idx);
                active &= !(1u64 << idx);
                removed += 1;
            }
        }
        if removed > 0 {
            self.active_mask.store(active, Ordering::Release);
        }
        removed
    }

    #[inline(always)]
    fn clear_lane(&mut self, idx: usize) {
        let next_gen = self.lanes[idx].generation.wrapping_add(1);
        self.lanes[idx] = HotPreAuthLane::empty();
        self.lanes[idx].generation = if next_gen == 0 { 1 } else { next_gen };
        self.cap_gens[idx] = 0;
    }
}
