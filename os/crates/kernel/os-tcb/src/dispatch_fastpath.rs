//! Path 0 (Zero-Hash Fastpath) and Path 1 (Single-Pass SipHash Transition) Ring 0 dispatcher.
//!
//! Enforces full capability mediation (`CNode` generation, owner domain, rights bitmask,
//! O(1) principal ceiling LUT) with ZERO SHA-256, ZERO CRC32C, and ZERO URI parsing:
//! - Path 0 (authorized read/query): 0× SHA-256, 0× SipHash, 0× permanent audit append
//!   (denials/faults are still audited via single-pass SipHash-128).
//! - Path 1 (mutating state transition): 0× SHA-256, budget pre-charge + 1× single-pass
//!   SipHash-128 over fixed 80-byte integer metadata into `SeqMacAuditRing`.

use os_abi::arch_port::ArchPort;
use os_abi::constants::RING0_TIER_T1_REVERSIBLE;
use os_abi::error::KernelErrorCode;
use os_abi::fast_ipc::{FastIpcCapCallV2, FastIpcReplyV2};

use crate::cspace::CapEntry;
use crate::endpoint_ctx::TrustedEndpointHandle;
use crate::state::{AuditRecordInput, KernelState};

#[inline]
const fn fast_integer_summary16(a: u64, b: u64) -> [u8; 16] {
    let lo = a.to_le_bytes();
    let hi = b.to_le_bytes();
    [
        lo[0], lo[1], lo[2], lo[3], lo[4], lo[5], lo[6], lo[7], hi[0], hi[1], hi[2], hi[3], hi[4],
        hi[5], hi[6], hi[7],
    ]
}

impl<P: ArchPort, const CAPS: usize, const AUDIT: usize, const APPROVALS: usize>
    KernelState<P, CAPS, AUDIT, APPROVALS>
{
    /// Invoke a same-host integer capability call on the Zero-Hash Fastpath (Path 0) or
    /// Single-Pass SipHash State-Transition Path (Path 1).
    pub fn invoke_fast_cap_call(
        &mut self,
        caller: TrustedEndpointHandle,
        call: &FastIpcCapCallV2,
        exec_fn: impl FnOnce(&CapEntry) -> Result<[u64; 2], KernelErrorCode>,
    ) -> Result<FastIpcReplyV2, KernelErrorCode> {
        call.validate()?;
        let endpoint = *self.endpoints.authenticate(caller)?;
        if endpoint.can_approve() {
            return Err(KernelErrorCode::PermissionDenied);
        }
        let policy_epoch = self.policy.epoch();
        let principal_kind = endpoint.policy_principal_kind()?;
        let ceiling = match self.policy.ceiling_for(principal_kind) {
            Ok(c) => *c,
            Err(err) => {
                return Err(self.audit_fast_reject(call, err, policy_epoch));
            }
        };
        let Some(hot) = self
            .cspace
            .lookup_hot(call.cap_slot, call.cap_generation)
            .copied()
        else {
            return Err(self.audit_fast_reject(
                call,
                KernelErrorCode::InvalidGeneration,
                policy_epoch,
            ));
        };
        if hot.kind != call.object_kind {
            return Err(self.audit_fast_reject(
                call,
                KernelErrorCode::InvalidObjectKind,
                policy_epoch,
            ));
        }
        if hot.owner_domain_id != endpoint.owner_domain_id {
            return Err(self.audit_fast_reject(call, KernelErrorCode::OwnerMismatch, policy_epoch));
        }
        if (hot.rights & call.required_rights) != call.required_rights {
            return Err(self.audit_fast_reject(call, KernelErrorCode::InvalidRights, policy_epoch));
        }
        let entry = hot.to_fast_cap_entry(call.cap_slot);

        if !call.is_mutating() {
            // Path 0: zero SHA-256, zero SipHash, zero CRC32C, zero permanent audit append on Ok.
            let words = match exec_fn(&entry) {
                Ok(w) => w,
                Err(err) => {
                    return Err(self.audit_fast_reject(call, err, policy_epoch));
                }
            };
            return Ok(FastIpcReplyV2::ok(call.request_id, policy_epoch, 0, words));
        }

        // Path 1: mutating state transition — tier ceiling + budget pre-charge + 1x SipHash-128.
        if ceiling.max_tier < RING0_TIER_T1_REVERSIBLE {
            return Err(self.audit_fast_reject(call, KernelErrorCode::TierDenied, policy_epoch));
        }
        let charge_bytes = u64::from(call.budget_charge_bytes);
        if charge_bytes > ceiling.max_bytes {
            return Err(self.audit_fast_reject(
                call,
                KernelErrorCode::BudgetExhausted,
                policy_epoch,
            ));
        }
        if !self.audit.can_append() {
            return Err(KernelErrorCode::ReceiptSeqOverflow);
        }
        if let Err(err) = self.budget.charge(1, charge_bytes, 0, 0) {
            return Err(self.audit_fast_reject(call, err, policy_epoch));
        }
        let words = match exec_fn(&entry) {
            Ok(w) => w,
            Err(err) => {
                return Err(self.audit_fast_reject(call, err, policy_epoch));
            }
        };
        let args_prefix = fast_integer_summary16(call.words[0], call.words[1]);
        let uri_prefix = fast_integer_summary16(entry.object_ref, call.words[2]);
        let (seq, _) = self.record_audit(AuditRecordInput {
            domain_id: call.domain_id,
            manifest_id: call.operation_id,
            decision: 1,
            error_code: KernelErrorCode::Ok,
            policy_epoch,
            args_prefix,
            uri_prefix,
        })?;
        Ok(FastIpcReplyV2::ok(
            call.request_id,
            policy_epoch,
            seq,
            words,
        ))
    }

    #[cold]
    fn audit_fast_reject(
        &mut self,
        call: &FastIpcCapCallV2,
        err: KernelErrorCode,
        policy_epoch: u64,
    ) -> KernelErrorCode {
        let cap_word = (u64::from(call.cap_slot) << 32) | u64::from(call.cap_generation);
        let args_prefix = fast_integer_summary16(cap_word, call.words[0]);
        let uri_prefix = fast_integer_summary16(call.request_id, call.words[2]);
        self.audit_reject_raw(
            call.domain_id,
            call.operation_id,
            err,
            policy_epoch,
            args_prefix,
            uri_prefix,
        )
    }
}
