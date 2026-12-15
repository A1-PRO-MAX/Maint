//! Zero-JSON Ring 0 <-> Ring 1 strictly-typed binary governance gate (`Ring0GovernanceGate`)
//! with a **zero-heap-allocation** numeric fast path (`evaluate_binary_request_zero_alloc`)
//! backed by `KernelGovernancePdp::authorize_numeric` + seL4 CDT `CapTable`.

use alloc::vec::Vec;
use maint_governance_core::{
    ApprovalFlags, BlastRadiusBudget, CapBinding, CompiledGovernancePolicy, ExposureTier,
    GovernanceCompileViolation, GovernanceErrorCode, GovernanceKernelProfileV1,
    GovernancePolicyCompiler, GovernancePresetId, KernelGovernancePdp, MonotonicClockPort,
    NumericKernelRequest, NumericLedgerPort, NumericOcapMeta, PrincipalKind,
};
use maint_ring0_abi::{
    CAP_KIND_FID_9P, GOV_FLAG_ALLOW_EMPTY_TARGETS, GOV_FLAG_APPROVE, GOV_FLAG_DESTRUCTIVE,
    GOV_FLAG_DRY_RUN, GOV_FLAG_ENFORCE_ZERO_PTY, GOV_FLAG_SESSION_APPROVED, GOV_POLICY_MAGIC,
    GOV_VERDICT_MAGIC, GovPolicyCommitDescV1, GovRequestDescV1, GovVerdictDescV1,
    POLICY_COMMIT_FAIL_CLOSED_LEDGER, POLICY_COMMIT_ROLLBACK, POLICY_COMMIT_ZERO_PTY,
    RUSTOS_ABI_VERSION_V1,
};

use crate::cap_table::CapTable;
use crate::frame::{CAP_RIGHT_READ, CAP_RIGHT_WRITE};

/// Bounded LKG policy ring capacity sourced from bare-metal SSOT `maint-primitives`.
use maint_primitives::limits::GOV_LKG_POLICY_HISTORY_CAP as DEFAULT_MAX_LKG_HISTORY;

/// Ring 1 binary governance gate holding the active compiled policy, bounded LKG policy history
/// for instant rollback, and the seL4 CDT capability table.
#[derive(Debug)]
pub struct Ring0GovernanceGate {
    active_policy: CompiledGovernancePolicy,
    lkg_history: Vec<CompiledGovernancePolicy>,
    max_lkg: usize,
    cap_table: CapTable,
    receipt_seq: u64,
}

impl Ring0GovernanceGate {
    #[must_use]
    pub fn from_preset(preset: GovernancePresetId, cap_capacity: usize) -> Self {
        let profile = GovernanceKernelProfileV1::from_preset(preset);
        let active_policy = match GovernancePolicyCompiler::compile(&profile, 1) {
            Ok(compiled) => compiled,
            Err(_) => {
                let fallback =
                    GovernanceKernelProfileV1::from_preset(GovernancePresetId::ZeroPtyStrict);
                match GovernancePolicyCompiler::compile(&fallback, 1) {
                    Ok(c) => c,
                    Err(_) => unreachable_fallback_policy(),
                }
            }
        };
        Self {
            active_policy,
            lkg_history: Vec::new(),
            max_lkg: DEFAULT_MAX_LKG_HISTORY,
            cap_table: CapTable::with_capacity(cap_capacity),
            receipt_seq: 0,
        }
    }

    #[must_use]
    pub const fn active_policy(&self) -> &CompiledGovernancePolicy {
        &self.active_policy
    }

    #[must_use]
    pub const fn cap_table(&self) -> &CapTable {
        &self.cap_table
    }

    pub fn cap_table_mut(&mut self) -> &mut CapTable {
        &mut self.cap_table
    }

    #[must_use]
    pub const fn receipt_seq(&self) -> u64 {
        self.receipt_seq
    }

    pub(super) fn next_receipt_seq(&mut self) -> u64 {
        self.receipt_seq = self.receipt_seq.saturating_add(1);
        self.receipt_seq
    }

    pub fn apply_profile(
        &mut self,
        candidate: &GovernanceKernelProfileV1,
        now_tick: u64,
    ) -> Result<GovPolicyCommitDescV1, Vec<GovernanceCompileViolation>> {
        let next_epoch = self.active_policy.policy_epoch.saturating_add(1);
        let compiled = GovernancePolicyCompiler::compile(candidate, next_epoch)?;
        let prev = core::mem::replace(&mut self.active_policy, compiled);
        if self.lkg_history.len() >= self.max_lkg {
            let _ = self.lkg_history.remove(0);
        }
        self.lkg_history.push(prev);
        Ok(self.build_policy_commit_desc(now_tick, false))
    }

    pub fn rollback_lkg(&mut self, now_tick: u64) -> Option<GovPolicyCommitDescV1> {
        let prev = self.lkg_history.pop()?;
        let next_epoch = self.active_policy.policy_epoch.saturating_add(1);
        let mut restored = prev;
        restored.policy_epoch = next_epoch;
        self.active_policy = restored;
        Some(self.build_policy_commit_desc(now_tick, true))
    }

    fn build_policy_commit_desc(&self, now_tick: u64, is_rollback: bool) -> GovPolicyCommitDescV1 {
        let mut flags = 0u16;
        if self.active_policy.profile.enforce_zero_pty {
            flags |= POLICY_COMMIT_ZERO_PTY;
        }
        if self.active_policy.profile.fail_closed_ledger {
            flags |= POLICY_COMMIT_FAIL_CLOSED_LEDGER;
        }
        if is_rollback {
            flags |= POLICY_COMMIT_ROLLBACK;
        }
        let mut sha = [0u8; 32];
        decode_hex_prefix(&self.active_policy.policy_sha256, &mut sha);
        let mut desc = GovPolicyCommitDescV1 {
            magic: GOV_POLICY_MAGIC,
            abi_version: RUSTOS_ABI_VERSION_V1,
            flags,
            policy_epoch: self.active_policy.policy_epoch,
            activated_tick: now_tick,
            policy_sha256: sha,
            commit_crc32c: 0,
            reserved: 0,
        };
        desc.seal();
        desc
    }

    /// **Zero-heap-allocation** Ring 0 -> Ring 1 binary governance evaluation fast path.
    /// When `cap_table` already has reserved capacity, evaluates CRC32C, `CapTable::validate_by_id`,
    /// `KernelGovernancePdp::authorize_numeric`, linear permit consume, and `CapTable::mint_root_id`
    /// with **0 heap allocations** and deterministic CRC32C-sealed [`GovVerdictDescV1`].
    pub fn evaluate_binary_request_zero_alloc(
        &mut self,
        req: &GovRequestDescV1,
        target_uri: Option<&str>,
        ledger: &dyn NumericLedgerPort,
        clock: &dyn MonotonicClockPort,
    ) -> GovVerdictDescV1 {
        self.receipt_seq = self.receipt_seq.saturating_add(1);
        let seq = self.receipt_seq;
        if !req.validate() {
            return self.make_verdict(GovernanceErrorCode::InvalidPolicy, seq, 0, 0, [0u8; 16]);
        }
        let Some(required_tier) = tier_from_u8(req.required_tier) else {
            return self.make_verdict(GovernanceErrorCode::TierDenied, seq, 0, 0, [0u8; 16]);
        };
        let Some(session_max_tier) = tier_from_u8(req.session_max_tier) else {
            return self.make_verdict(GovernanceErrorCode::TierDenied, seq, 0, 0, [0u8; 16]);
        };
        let Some(principal_kind) = principal_kind_from_u8(req.principal_kind) else {
            return self.make_verdict(GovernanceErrorCode::InvalidPolicy, seq, 0, 0, [0u8; 16]);
        };

        let effective_max_tier = self
            .active_policy
            .principal_ceiling(principal_kind)
            .map_or(session_max_tier, |c| session_max_tier.min(c.max_tier));

        let cap_binding = if req.target_cap_id != 0 {
            let min_rights = if required_tier == ExposureTier::T0ReadOnly {
                CAP_RIGHT_READ
            } else {
                CAP_RIGHT_WRITE
            };
            let Ok(slot) = self.cap_table.validate_by_id(
                req.target_cap_id,
                req.target_cap_gen,
                CAP_RIGHT_READ | CAP_RIGHT_WRITE,
                min_rights,
            ) else {
                return self.make_verdict(
                    GovernanceErrorCode::PermitCapRevoked,
                    seq,
                    0,
                    0,
                    [0u8; 16],
                );
            };
            Some(CapBinding {
                cap_id: slot.cap_id,
                generation: slot.generation,
                revocation_epoch: slot.revocation_epoch,
                rights_mask: min_rights,
            })
        } else {
            None
        };

        let mut budget = BlastRadiusBudget {
            max_targets: usize::try_from(req.budget.max_targets).unwrap_or(usize::MAX),
            max_bytes: req.budget.max_bytes,
            max_deletes: usize::try_from(req.budget.max_deletes).unwrap_or(usize::MAX),
            max_subprocesses: req.budget.max_subprocesses,
        };
        if let Some(ceiling) = self.active_policy.principal_ceiling(principal_kind) {
            budget.max_targets = budget.max_targets.min(ceiling.max_budget.max_targets);
            budget.max_bytes = budget.max_bytes.min(ceiling.max_budget.max_bytes);
            budget.max_deletes = budget.max_deletes.min(ceiling.max_budget.max_deletes);
            budget.max_subprocesses = budget
                .max_subprocesses
                .min(ceiling.max_budget.max_subprocesses);
        }

        let target_count = usize::from(target_uri.is_some_and(|u| !u.is_empty()));
        let num_req = NumericKernelRequest {
            seq,
            domain_id: req.domain_id,
            op_code: req.op_code,
            required_tier,
            session_max_tier: effective_max_tier,
            req_flags: ApprovalFlags {
                dry_run: (req.req_flags & GOV_FLAG_DRY_RUN) != 0,
                approve: (req.req_flags & GOV_FLAG_APPROVE) != 0,
            },
            session_flags: ApprovalFlags {
                dry_run: false,
                approve: (req.req_flags & GOV_FLAG_SESSION_APPROVED) != 0,
            },
            target_uri,
            target_uri_hash: req.target_uri_hash,
            target_count,
            destructive: (req.req_flags & GOV_FLAG_DESTRUCTIVE) != 0,
            requires_safelist: true,
        };
        let num_meta = NumericOcapMeta {
            principal_id_hash: req.principal_id_hash,
            principal_kind,
            budget,
            args_sha256: req.args_sha256,
            precondition_etag_hash: req.precondition_etag_hash,
            actual_etag_hash: req.actual_etag_hash,
            estimated_bytes: req.estimated_bytes,
            estimated_deletes: req.estimated_deletes as usize,
            requested_subprocesses: req.requested_subprocesses,
            enforce_zero_pty: self.active_policy.profile.enforce_zero_pty
                || (req.req_flags & GOV_FLAG_ENFORCE_ZERO_PTY) != 0,
            allow_empty_targets: (req.req_flags & GOV_FLAG_ALLOW_EMPTY_TARGETS) != 0,
            cap_binding,
            permit_ttl_secs: Some(self.active_policy.profile.default_permit_ttl_secs),
            policy_epoch: self.active_policy.policy_epoch,
        };

        match KernelGovernancePdp::authorize_numeric(
            &self.active_policy,
            ledger,
            clock,
            &num_req,
            &num_meta,
        ) {
            Ok(permit) => {
                let expires_tick = u64::try_from(permit.expires_at_epoch_secs()).unwrap_or(0);
                match permit.consume_checked(
                    req.op_code,
                    &req.args_sha256,
                    req.target_uri_hash,
                    clock,
                    Some(&self.cap_table),
                ) {
                    Ok(receipt_head) => {
                        let permit_cap = self
                            .cap_table
                            .mint_root_id(
                                req.target_uri_hash,
                                req.estimated_bytes,
                                if required_tier == ExposureTier::T0ReadOnly {
                                    CAP_RIGHT_READ
                                } else {
                                    CAP_RIGHT_READ | CAP_RIGHT_WRITE
                                },
                                req.domain_id,
                                u32::try_from(self.active_policy.policy_epoch).unwrap_or(1),
                                CAP_KIND_FID_9P,
                            )
                            .map(|(id, _)| id)
                            .unwrap_or(0);
                        self.make_verdict(
                            GovernanceErrorCode::Ok,
                            seq,
                            permit_cap,
                            expires_tick,
                            receipt_head,
                        )
                    }
                    Err(code) => self.make_verdict(code, seq, 0, 0, [0u8; 16]),
                }
            }
            Err(code) => self.make_verdict(code, seq, 0, 0, [0u8; 16]),
        }
    }

    pub(super) fn make_verdict(
        &self,
        code: GovernanceErrorCode,
        receipt_seq: u64,
        permit_cap_id: u64,
        permit_expires_tick: u64,
        receipt_hash_head: [u8; 16],
    ) -> GovVerdictDescV1 {
        let mut v = GovVerdictDescV1 {
            magic: GOV_VERDICT_MAGIC,
            abi_version: RUSTOS_ABI_VERSION_V1,
            error_code: code.as_u16(),
            policy_epoch: self.active_policy.policy_epoch,
            receipt_seq,
            permit_cap_id,
            permit_expires_tick,
            receipt_hash_head,
            verdict_crc32c: 0,
            reserved: 0,
        };
        v.seal();
        v
    }
}

fn unreachable_fallback_policy() -> CompiledGovernancePolicy {
    let profile = GovernanceKernelProfileV1::from_preset(GovernancePresetId::ZeroPtyStrict);
    GovernancePolicyCompiler::compile(&profile, 1)
        .unwrap_or_else(|_| CompiledGovernancePolicy::fail_closed_minimal())
}

pub(super) const fn tier_from_u8(v: u8) -> Option<ExposureTier> {
    match v {
        0 => Some(ExposureTier::T0ReadOnly),
        1 => Some(ExposureTier::T1Reversible),
        2 => Some(ExposureTier::T2Elevated),
        _ => None,
    }
}

pub(super) const fn principal_kind_from_u8(v: u8) -> Option<PrincipalKind> {
    match v {
        0 => Some(PrincipalKind::HumanCli),
        1 => Some(PrincipalKind::AiAgentMcp),
        2 => Some(PrincipalKind::DaemonUser),
        3 => Some(PrincipalKind::DaemonSys),
        4 => Some(PrincipalKind::KernelService),
        _ => None,
    }
}

pub(super) fn decode_hex_prefix(hex: &str, out: &mut [u8]) {
    let bytes = hex.as_bytes();
    for (i, slot) in out.iter_mut().enumerate() {
        let Some(&hi_b) = bytes.get(i * 2) else {
            break;
        };
        let Some(&lo_b) = bytes.get(i * 2 + 1) else {
            break;
        };
        if let (Some(hi), Some(lo)) = (hex_nibble(hi_b), hex_nibble(lo_b)) {
            *slot = (hi << 4) | lo;
        }
    }
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
