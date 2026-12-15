//! Sealed linear (non-`Clone`) [`KernelPermit`] with monotonic attenuation and
//! TOCTOU / Ring 0 capability liveness consumption checks.

use alloc::borrow::ToOwned;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use super::ledger::KernelConsumedReceipt;
use super::types::{
    BlastRadiusBudget, CapBinding, CapRevocationCheckPort, ExposureTier, KernelGovernanceError,
    MAX_DELEGATION_DEPTH, MonotonicClockPort, PrincipalContext,
};

/// Sealed linear (non-`Clone`) capability token minted exclusively by [`super::KernelGovernancePdp`].
#[derive(Debug)]
#[must_use = "KernelPermit MUST be consumed via consume_for_execution() before executing side effects"]
pub struct KernelPermit {
    pub(super) decision_id: String,
    pub(super) op_id: String,
    pub(super) trace_id: String,
    pub(super) action_name: String,
    pub(super) tier: ExposureTier,
    pub(super) policy_sha256: String,
    pub(super) issued_epoch_secs: i64,
    pub(super) expires_at_epoch_secs: i64,
    pub(super) authorized_uris: Vec<String>,
    pub(super) principal: PrincipalContext,
    pub(super) budget: BlastRadiusBudget,
    pub(super) args_sha256: Option<String>,
    pub(super) cap_binding: Option<CapBinding>,
    pub(super) allow_empty_targets: bool,
    pub(super) _sealed: (),
}

impl KernelPermit {
    #[must_use]
    pub fn decision_id(&self) -> &str {
        &self.decision_id
    }

    #[must_use]
    pub fn op_id(&self) -> &str {
        &self.op_id
    }

    #[must_use]
    pub fn action_name(&self) -> &str {
        &self.action_name
    }

    #[must_use]
    pub const fn tier(&self) -> ExposureTier {
        self.tier
    }

    #[must_use]
    pub fn principal(&self) -> &PrincipalContext {
        &self.principal
    }

    #[must_use]
    pub const fn budget(&self) -> BlastRadiusBudget {
        self.budget
    }

    #[must_use]
    pub fn authorized_uris(&self) -> &[String] {
        &self.authorized_uris
    }

    #[must_use]
    pub fn args_sha256(&self) -> Option<&str> {
        self.args_sha256.as_deref()
    }

    #[must_use]
    pub const fn issued_epoch_secs(&self) -> i64 {
        self.issued_epoch_secs
    }

    #[must_use]
    pub const fn expires_at_epoch_secs(&self) -> i64 {
        self.expires_at_epoch_secs
    }

    #[must_use]
    pub const fn cap_binding(&self) -> Option<CapBinding> {
        self.cap_binding
    }

    #[must_use]
    pub const fn is_expired_at(&self, now_epoch_secs: i64) -> bool {
        now_epoch_secs < self.issued_epoch_secs || now_epoch_secs > self.expires_at_epoch_secs
    }

    /// Monotonically attenuate this linear permit for a delegated child actor or narrower scope.
    pub fn attenuate(
        self,
        narrow_uris: &[String],
        narrow_budget: BlastRadiusBudget,
        max_ttl_secs: i64,
        delegate_to: &str,
        clock: &dyn MonotonicClockPort,
    ) -> Result<Self, KernelGovernanceError> {
        let now = clock.now_epoch_secs();
        if self.is_expired_at(now) {
            return Err(KernelGovernanceError::PermitInvalid(format!(
                "kernel permit `{}` expired before attenuation",
                self.decision_id
            )));
        }
        if self.principal.delegation_depth >= MAX_DELEGATION_DEPTH {
            return Err(KernelGovernanceError::PermitInvalid(format!(
                "kernel permit `{}` exceeded max OCap delegation depth ({MAX_DELEGATION_DEPTH})",
                self.decision_id
            )));
        }
        if !narrow_budget.is_subsumed_by(&self.budget) {
            return Err(KernelGovernanceError::BudgetExceeded(format!(
                "kernel permit `{}` attenuation rejected: child budget exceeds parent ceiling",
                self.decision_id
            )));
        }
        let next_uris = if self.authorized_uris.is_empty() {
            narrow_uris.to_vec()
        } else {
            if narrow_uris.is_empty() {
                return Err(KernelGovernanceError::PermitInvalid(format!(
                    "kernel permit `{}` cannot widen scoped URIs to empty",
                    self.decision_id
                )));
            }
            for u in narrow_uris {
                if !self.authorized_uris.iter().any(|p| p == u) {
                    return Err(KernelGovernanceError::PermitInvalid(format!(
                        "kernel permit `{}` attenuation rejected: target `{u}` not in parent scope",
                        self.decision_id
                    )));
                }
            }
            narrow_uris.to_vec()
        };
        let clamped_ttl = max_ttl_secs.max(1);
        let next_expires = now
            .saturating_add(clamped_ttl)
            .min(self.expires_at_epoch_secs);
        let parent_id = self.principal.principal_id.clone();
        Ok(Self {
            decision_id: self.decision_id,
            op_id: self.op_id,
            trace_id: self.trace_id,
            action_name: self.action_name,
            tier: self.tier,
            policy_sha256: self.policy_sha256,
            issued_epoch_secs: self.issued_epoch_secs,
            expires_at_epoch_secs: next_expires,
            authorized_uris: next_uris,
            principal: PrincipalContext {
                principal_id: delegate_to.to_owned(),
                kind: self.principal.kind,
                session_id: self.principal.session_id,
                delegated_from: Some(parent_id),
                delegation_depth: self.principal.delegation_depth.saturating_add(1),
            },
            budget: narrow_budget,
            args_sha256: self.args_sha256,
            cap_binding: self.cap_binding,
            allow_empty_targets: self.allow_empty_targets && narrow_uris.is_empty(),
            _sealed: (),
        })
    }

    /// Consume this linear permit by value with full TOCTOU + Ring 0 capability liveness checks.
    pub fn consume_for_execution_checked(
        self,
        expected_action: &str,
        expected_args_sha256: Option<&str>,
        expected_uri: Option<&str>,
        clock: &dyn MonotonicClockPort,
        cap_check: Option<&dyn CapRevocationCheckPort>,
    ) -> Result<KernelConsumedReceipt, KernelGovernanceError> {
        if self.action_name != expected_action {
            return Err(KernelGovernanceError::PermitInvalid(format!(
                "kernel permit action mismatch: issued for `{}`, attempted `{expected_action}`",
                self.action_name
            )));
        }
        if let Some(ref bound) = self.args_sha256
            && expected_args_sha256 != Some(bound.as_str())
        {
            return Err(KernelGovernanceError::PermitInvalid(format!(
                "kernel permit `{}` TOCTOU args_sha256 mismatch",
                self.decision_id
            )));
        }
        if let Some(uri) = expected_uri {
            if self.authorized_uris.is_empty() {
                if !self.allow_empty_targets {
                    return Err(KernelGovernanceError::EmptyTargetScope {
                        action: self.action_name,
                    });
                }
            } else if !self.authorized_uris.iter().any(|u| u == uri) {
                return Err(KernelGovernanceError::PermitInvalid(format!(
                    "kernel permit `{}` TOCTOU target `{uri}` not in authorized_uris",
                    self.decision_id
                )));
            }
        }
        if let Some(binding) = self.cap_binding
            && let Some(checker) = cap_check
            && !checker.verify_cap_live(binding.cap_id, binding.generation, binding.rights_mask)
        {
            return Err(KernelGovernanceError::CapRevoked {
                cap_id: binding.cap_id,
                generation: binding.generation,
            });
        }
        let now = clock.now_epoch_secs();
        if self.is_expired_at(now) {
            return Err(KernelGovernanceError::PermitInvalid(format!(
                "kernel permit `{}` expired or clock-skewed before execution",
                self.decision_id
            )));
        }
        Ok(KernelConsumedReceipt {
            decision_id: self.decision_id,
            op_id: self.op_id,
            action_name: self.action_name,
            principal_id: self.principal.principal_id,
            consumed_epoch_secs: now,
        })
    }

    pub fn consume_for_execution(
        self,
        expected_action: &str,
        expected_args_sha256: Option<&str>,
        expected_uri: Option<&str>,
        clock: &dyn MonotonicClockPort,
    ) -> Result<KernelConsumedReceipt, KernelGovernanceError> {
        self.consume_for_execution_checked(
            expected_action,
            expected_args_sha256,
            expected_uri,
            clock,
            None,
        )
    }
}
