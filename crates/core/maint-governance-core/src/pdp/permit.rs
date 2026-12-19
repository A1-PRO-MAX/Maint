//! Sealed linear (non-`Clone`) [`KernelPermit`] with monotonic attenuation and
//! TOCTOU / Ring 0 capability liveness / policy-epoch / domain consumption checks.

use alloc::borrow::ToOwned;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use maint_primitives::AccessTier;

use super::ledger::KernelConsumedReceipt;
use super::types::{
    BlastRadiusBudget, CapBinding, CapRevocationCheckPort, KernelGovernanceError,
    MAX_DELEGATION_DEPTH, MonotonicClockPort, PrincipalContext, uri_within_prefix,
};

/// Process-wide count of permits dropped without being consumed or handed off.
static UNCONSUMED_DROPS: AtomicU64 = AtomicU64::new(0);

/// Read the cumulative count of linear permits dropped while still armed (zero panic).
#[must_use]
pub fn unconsumed_dropped_count() -> u64 {
    UNCONSUMED_DROPS.load(Ordering::Relaxed)
}

/// Sealed linear (non-`Clone`) capability token minted exclusively by [`super::KernelGovernancePdp`].
#[derive(Debug)]
#[must_use = "KernelPermit MUST be consumed via consume_for_execution_checked() or consume_for_dry_run() before dropping"]
pub struct KernelPermit {
    pub(super) decision_id: String,
    pub(super) op_id: String,
    pub(super) trace_id: String,
    pub(super) action_name: String,
    pub(super) tier: AccessTier,
    pub(super) policy_sha256: String,
    pub(super) policy_epoch: u64,
    pub(super) domain_id: u32,
    pub(super) manifest_id: u64,
    pub(super) issued_epoch_secs: i64,
    pub(super) expires_at_epoch_secs: i64,
    pub(super) authorized_uris: Vec<String>,
    pub(super) principal: PrincipalContext,
    pub(super) budget: BlastRadiusBudget,
    pub(super) args_sha256: Option<String>,
    pub(super) cap_binding: Option<CapBinding>,
    pub(super) allow_empty_targets: bool,
    pub(super) dry_run: bool,
    pub(super) consumed: bool,
    pub(super) _sealed: (),
}

impl Drop for KernelPermit {
    fn drop(&mut self) {
        if !self.consumed {
            UNCONSUMED_DROPS.fetch_add(1, Ordering::Relaxed);
        }
    }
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
    pub fn trace_id(&self) -> &str {
        &self.trace_id
    }

    #[must_use]
    pub fn action_name(&self) -> &str {
        &self.action_name
    }

    #[must_use]
    pub const fn tier(&self) -> AccessTier {
        self.tier
    }

    #[must_use]
    pub fn policy_sha256(&self) -> &str {
        &self.policy_sha256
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
    pub const fn policy_epoch(&self) -> u64 {
        self.policy_epoch
    }

    #[must_use]
    pub const fn domain_id(&self) -> u32 {
        self.domain_id
    }

    #[must_use]
    pub const fn manifest_id(&self) -> u64 {
        self.manifest_id
    }

    #[must_use]
    pub const fn is_dry_run(&self) -> bool {
        self.dry_run
    }

    #[must_use]
    pub const fn is_expired_at(&self, now_epoch_secs: i64) -> bool {
        now_epoch_secs < self.issued_epoch_secs || now_epoch_secs > self.expires_at_epoch_secs
    }

    /// Consume a `dry_run` plan-only permit without executing mutating side effects.
    pub fn consume_for_dry_run(
        mut self,
        expected_action: &str,
        clock: &dyn MonotonicClockPort,
    ) -> Result<KernelConsumedReceipt, KernelGovernanceError> {
        if self.consumed {
            return Err(KernelGovernanceError::PermitRejected {
                code: super::errors::GovernanceErrorCode::PermitAlreadyConsumed,
                detail: format!("kernel permit `{}` already consumed", self.decision_id),
            });
        }
        if self.action_name != expected_action {
            return Err(KernelGovernanceError::PermitRejected {
                code: super::errors::GovernanceErrorCode::PermitActionMismatch,
                detail: format!(
                    "kernel permit action mismatch: issued for `{}`, attempted `{expected_action}`",
                    self.action_name
                ),
            });
        }
        let now = clock.now_epoch_secs();
        if self.is_expired_at(now) {
            return Err(KernelGovernanceError::PermitRejected {
                code: super::errors::GovernanceErrorCode::PermitExpired,
                detail: format!(
                    "kernel permit `{}` expired before dry-run plan completion",
                    self.decision_id
                ),
            });
        }
        self.consumed = true;
        Ok(KernelConsumedReceipt {
            decision_id: core::mem::take(&mut self.decision_id),
            op_id: core::mem::take(&mut self.op_id),
            action_name: core::mem::take(&mut self.action_name),
            principal_id: core::mem::take(&mut self.principal.principal_id),
            consumed_epoch_secs: now,
        })
    }

    /// Monotonically attenuate this linear permit for a delegated child actor or narrower scope.
    ///
    /// Every child URI must be contained in the parent scope under canonical hierarchical
    /// prefix semantics (`uri_within_prefix`), and `policy_epoch`/`domain_id`/`manifest_id`
    /// are propagated unchanged so stale-policy checks remain anchored to the minting epoch.
    pub fn attenuate(
        mut self,
        narrow_uris: &[String],
        narrow_budget: BlastRadiusBudget,
        max_ttl_secs: i64,
        delegate_to: &str,
        clock: &dyn MonotonicClockPort,
    ) -> Result<Self, KernelGovernanceError> {
        if self.consumed {
            return Err(KernelGovernanceError::PermitRejected {
                code: super::errors::GovernanceErrorCode::PermitAlreadyConsumed,
                detail: format!("kernel permit `{}` already consumed", self.decision_id),
            });
        }
        if self.dry_run {
            return Err(KernelGovernanceError::DryRunNotExecutable {
                action: self.action_name.clone(),
            });
        }
        let now = clock.now_epoch_secs();
        if self.is_expired_at(now) {
            return Err(KernelGovernanceError::PermitInvalid(format!(
                "kernel permit `{}` expired before attenuation",
                self.decision_id
            )));
        }
        if self.principal.delegation_depth >= MAX_DELEGATION_DEPTH {
            return Err(KernelGovernanceError::PermitRejected {
                code: super::errors::GovernanceErrorCode::PermitDelegationDepthExceeded,
                detail: format!(
                    "kernel permit `{}` exceeded max OCap delegation depth ({MAX_DELEGATION_DEPTH})",
                    self.decision_id
                ),
            });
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
                if !self
                    .authorized_uris
                    .iter()
                    .any(|parent| uri_within_prefix(parent, u))
                {
                    return Err(KernelGovernanceError::PermitRejected {
                        code: super::errors::GovernanceErrorCode::PermitTargetOutOfScope,
                        detail: format!(
                            "kernel permit `{}` attenuation rejected: target `{u}` not contained in parent scope",
                            self.decision_id
                        ),
                    });
                }
            }
            narrow_uris.to_vec()
        };
        let clamped_ttl = max_ttl_secs.max(1);
        let next_expires = now
            .saturating_add(clamped_ttl)
            .min(self.expires_at_epoch_secs);
        let parent_principal = core::mem::take(&mut self.principal);
        let parent_id = parent_principal.principal_id;
        self.consumed = true;
        Ok(Self {
            decision_id: core::mem::take(&mut self.decision_id),
            op_id: core::mem::take(&mut self.op_id),
            trace_id: core::mem::take(&mut self.trace_id),
            action_name: core::mem::take(&mut self.action_name),
            tier: self.tier,
            policy_sha256: core::mem::take(&mut self.policy_sha256),
            policy_epoch: self.policy_epoch,
            domain_id: self.domain_id,
            manifest_id: self.manifest_id,
            issued_epoch_secs: self.issued_epoch_secs,
            expires_at_epoch_secs: next_expires,
            authorized_uris: next_uris,
            principal: PrincipalContext {
                principal_id: delegate_to.to_owned(),
                kind: parent_principal.kind,
                session_id: parent_principal.session_id,
                delegated_from: Some(parent_id),
                delegation_depth: parent_principal.delegation_depth.saturating_add(1),
            },
            budget: narrow_budget,
            args_sha256: self.args_sha256.take(),
            cap_binding: self.cap_binding,
            allow_empty_targets: self.allow_empty_targets && narrow_uris.is_empty(),
            dry_run: false,
            consumed: false,
            _sealed: (),
        })
    }

    /// Consume this linear permit by value with full TOCTOU, URI-scope, capability
    /// liveness, policy-epoch, and domain checks.
    // ALLOW_REASON: explicit kernel binding fields without wrapping structs
    #[allow(clippy::too_many_arguments)]
    pub fn consume_for_execution_checked(
        mut self,
        expected_action: &str,
        expected_args_sha256: Option<&str>,
        expected_uri: Option<&str>,
        clock: &dyn MonotonicClockPort,
        cap_check: Option<&dyn CapRevocationCheckPort>,
        expected_policy_epoch: u64,
        expected_domain_id: u32,
    ) -> Result<KernelConsumedReceipt, KernelGovernanceError> {
        if self.consumed {
            return Err(KernelGovernanceError::PermitRejected {
                code: super::errors::GovernanceErrorCode::PermitAlreadyConsumed,
                detail: format!("kernel permit `{}` already consumed", self.decision_id),
            });
        }
        if self.dry_run {
            return Err(KernelGovernanceError::DryRunNotExecutable {
                action: self.action_name.clone(),
            });
        }
        if self.action_name != expected_action {
            return Err(KernelGovernanceError::PermitRejected {
                code: super::errors::GovernanceErrorCode::PermitActionMismatch,
                detail: format!(
                    "kernel permit action mismatch: issued for `{}`, attempted `{expected_action}`",
                    self.action_name
                ),
            });
        }
        if let Some(ref bound) = self.args_sha256
            && !expected_args_sha256
                .is_some_and(|exp| maint_primitives::ct_eq_bytes(exp.as_bytes(), bound.as_bytes()))
        {
            return Err(KernelGovernanceError::PermitRejected {
                code: super::errors::GovernanceErrorCode::PermitArgsToctouMismatch,
                detail: format!(
                    "kernel permit `{}` TOCTOU args_sha256 mismatch",
                    self.decision_id
                ),
            });
        }
        if expected_policy_epoch != self.policy_epoch {
            return Err(KernelGovernanceError::StalePolicyEpoch {
                expected: expected_policy_epoch,
                actual: self.policy_epoch,
            });
        }
        if expected_domain_id != self.domain_id {
            return Err(KernelGovernanceError::PermitRejected {
                code: super::errors::GovernanceErrorCode::PermitDomainMismatch,
                detail: format!(
                    "kernel permit `{}` domain mismatch: expected {expected_domain_id}, permit {}",
                    self.decision_id, self.domain_id
                ),
            });
        }
        if let Some(binding) = self.cap_binding {
            let Some(checker) = cap_check else {
                return Err(KernelGovernanceError::PermitRejected {
                    code: super::errors::GovernanceErrorCode::PermitCapCheckRequired,
                    detail: format!(
                        "kernel permit `{}` requires a CapRevocationCheckPort for cap_binding",
                        self.decision_id
                    ),
                });
            };
            if !checker.verify_cap_live(binding.cap_id, binding.generation, binding.rights_mask) {
                return Err(KernelGovernanceError::CapRevoked {
                    cap_id: binding.cap_id,
                    generation: binding.generation,
                });
            }
        }
        if self.authorized_uris.is_empty() {
            if !self.allow_empty_targets {
                return Err(KernelGovernanceError::EmptyTargetScope {
                    action: self.action_name.clone(),
                });
            }
        } else {
            let Some(uri) = expected_uri else {
                return Err(KernelGovernanceError::PermitRejected {
                    code: super::errors::GovernanceErrorCode::PermitUriRequired,
                    detail: format!(
                        "kernel permit `{}` is scoped to {} URI(s); expected_uri is required",
                        self.decision_id,
                        self.authorized_uris.len()
                    ),
                });
            };
            if !self
                .authorized_uris
                .iter()
                .any(|parent| uri_within_prefix(parent, uri))
            {
                return Err(KernelGovernanceError::PermitRejected {
                    code: super::errors::GovernanceErrorCode::PermitTargetOutOfScope,
                    detail: format!(
                        "kernel permit `{}` TOCTOU target `{uri}` not contained in authorized_uris",
                        self.decision_id
                    ),
                });
            }
        }
        let now = clock.now_epoch_secs();
        if self.is_expired_at(now) {
            return Err(KernelGovernanceError::PermitRejected {
                code: super::errors::GovernanceErrorCode::PermitExpired,
                detail: format!(
                    "kernel permit `{}` expired or clock-skewed before execution",
                    self.decision_id
                ),
            });
        }
        self.consumed = true;
        Ok(KernelConsumedReceipt {
            decision_id: core::mem::take(&mut self.decision_id),
            op_id: core::mem::take(&mut self.op_id),
            action_name: core::mem::take(&mut self.action_name),
            principal_id: core::mem::take(&mut self.principal.principal_id),
            consumed_epoch_secs: now,
        })
    }
}
