//! Closed-set [`GovernanceErrorCode`], [`KernelPolicyDenial`], and typed [`KernelGovernanceError`].

use alloc::string::String;
use core::fmt;
use serde::{Deserialize, Serialize};

use super::types::ExposureTier;

/// Closed-set deterministic verdict/error code emitted across Ring 0 ABI, Ring 1 PDP, and MCP envelopes.
#[repr(u16)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum GovernanceErrorCode {
    Ok = 0,
    Cancelled = 1001,
    TierDenied = 1002,
    ApprovalRequired = 1003,
    PreconditionMismatch = 1004,
    BudgetExceeded = 1005,
    SafelistMissing = 1006,
    ProtectedTarget = 1007,
    InvalidPolicy = 1008,
    PermitActionMismatch = 1009,
    PermitArgsToctouMismatch = 1010,
    PermitTargetOutOfScope = 1011,
    PermitExpired = 1012,
    PermitDelegationDepthExceeded = 1013,
    PermitCapRevoked = 1014,
    IdempotencyConflict = 1015,
    AgentSubprocessDenied = 1016,
    LedgerFailClosed = 1017,
    ElicitationRequired = 1018,
    EmptyTargetScope = 1019,
    StalePolicyEpoch = 1020,
    PolicyDowngradeDenied = 1021,
    PolicyNoOp = 1022,
    PolicyEpochOverflow = 1023,
    ApprovalConflict = 1024,
    ApprovalExpired = 1025,
    ApprovalConsumed = 1026,
    ApprovalQueueFull = 1027,
    QuotaExceeded = 1028,
    PermitCapCheckRequired = 1029,
    PermitDomainMismatch = 1030,
    PermitUriRequired = 1031,
    PermitManifestMismatch = 1032,
    DryRunNotExecutable = 1033,
    PermitAlreadyConsumed = 1034,
}

impl GovernanceErrorCode {
    #[inline]
    #[must_use]
    pub const fn as_u16(self) -> u16 {
        self as u16
    }

    #[inline]
    #[must_use]
    pub const fn from_u16(raw: u16) -> Option<Self> {
        match raw {
            0 => Some(Self::Ok),
            1001 => Some(Self::Cancelled),
            1002 => Some(Self::TierDenied),
            1003 => Some(Self::ApprovalRequired),
            1004 => Some(Self::PreconditionMismatch),
            1005 => Some(Self::BudgetExceeded),
            1006 => Some(Self::SafelistMissing),
            1007 => Some(Self::ProtectedTarget),
            1008 => Some(Self::InvalidPolicy),
            1009 => Some(Self::PermitActionMismatch),
            1010 => Some(Self::PermitArgsToctouMismatch),
            1011 => Some(Self::PermitTargetOutOfScope),
            1012 => Some(Self::PermitExpired),
            1013 => Some(Self::PermitDelegationDepthExceeded),
            1014 => Some(Self::PermitCapRevoked),
            1015 => Some(Self::IdempotencyConflict),
            1016 => Some(Self::AgentSubprocessDenied),
            1017 => Some(Self::LedgerFailClosed),
            1018 => Some(Self::ElicitationRequired),
            1019 => Some(Self::EmptyTargetScope),
            1020 => Some(Self::StalePolicyEpoch),
            1021 => Some(Self::PolicyDowngradeDenied),
            1022 => Some(Self::PolicyNoOp),
            1023 => Some(Self::PolicyEpochOverflow),
            1024 => Some(Self::ApprovalConflict),
            1025 => Some(Self::ApprovalExpired),
            1026 => Some(Self::ApprovalConsumed),
            1027 => Some(Self::ApprovalQueueFull),
            1028 => Some(Self::QuotaExceeded),
            1029 => Some(Self::PermitCapCheckRequired),
            1030 => Some(Self::PermitDomainMismatch),
            1031 => Some(Self::PermitUriRequired),
            1032 => Some(Self::PermitManifestMismatch),
            1033 => Some(Self::DryRunNotExecutable),
            1034 => Some(Self::PermitAlreadyConsumed),
            _ => None,
        }
    }

    #[inline]
    #[must_use]
    pub const fn is_retryable(self) -> bool {
        matches!(self, Self::Cancelled | Self::LedgerFailClosed)
    }

    /// Canonical process exit code aligned with `MaintError::exit_code()` and contract docs.
    #[inline]
    #[must_use]
    pub const fn canonical_exit_code(self) -> i32 {
        match self {
            Self::Ok => maint_primitives::strings::EXIT_CODE_OK,
            Self::Cancelled => maint_primitives::strings::EXIT_CODE_CANCELLED,
            Self::ApprovalRequired
            | Self::TierDenied
            | Self::ProtectedTarget
            | Self::SafelistMissing
            | Self::AgentSubprocessDenied
            | Self::ElicitationRequired
            | Self::PermitCapRevoked
            | Self::PermitCapCheckRequired
            | Self::PolicyDowngradeDenied => maint_primitives::strings::EXIT_CODE_CRITICAL_OR_AUTH,
            Self::LedgerFailClosed => maint_primitives::strings::EXIT_CODE_RUNTIME_ERROR,
            _ => maint_primitives::strings::EXIT_CODE_INVALID_ARGS,
        }
    }
}

/// Structured denial emitted by a [`super::KernelPolicyPort`] implementation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KernelPolicyDenial {
    SafelistMissing(String),
    ProtectedTarget { uri: String },
    InvalidPolicy(String),
}

impl fmt::Display for KernelPolicyDenial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SafelistMissing(msg) | Self::InvalidPolicy(msg) => f.write_str(msg),
            Self::ProtectedTarget { uri } => write!(f, "protected target refused `{uri}`"),
        }
    }
}

/// Typed error returned by `#![no_std]` [`super::KernelGovernancePdp`] & [`super::KernelPermit`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KernelGovernanceError {
    ApprovalRequired {
        action: String,
    },
    TierDenied {
        action: String,
        required: ExposureTier,
        allowed: ExposureTier,
    },
    PolicyDenied(KernelPolicyDenial),
    PreconditionFailed(String),
    BudgetExceeded(String),
    AgentSubprocessDenied {
        action: String,
        requested_subprocesses: u32,
        allowed_subprocesses: u32,
    },
    CapRevoked {
        cap_id: u64,
        generation: u32,
    },
    EmptyTargetScope {
        action: String,
    },
    PermitInvalid(String),
    PermitRejected {
        code: GovernanceErrorCode,
        detail: String,
    },
    LedgerWriteFailed(String),
    StalePolicyEpoch {
        expected: u64,
        actual: u64,
    },
    PolicyDowngradeDenied(String),
    QuotaExceeded(String),
    DryRunNotExecutable {
        action: String,
    },
}

impl KernelGovernanceError {
    #[must_use]
    pub const fn error_code(&self) -> GovernanceErrorCode {
        match self {
            Self::ApprovalRequired { .. } => GovernanceErrorCode::ApprovalRequired,
            Self::TierDenied { .. } => GovernanceErrorCode::TierDenied,
            Self::PolicyDenied(KernelPolicyDenial::SafelistMissing(_)) => {
                GovernanceErrorCode::SafelistMissing
            }
            Self::PolicyDenied(KernelPolicyDenial::ProtectedTarget { .. }) => {
                GovernanceErrorCode::ProtectedTarget
            }
            Self::PolicyDenied(KernelPolicyDenial::InvalidPolicy(_)) => {
                GovernanceErrorCode::InvalidPolicy
            }
            Self::PreconditionFailed(_) => GovernanceErrorCode::PreconditionMismatch,
            Self::BudgetExceeded(_) => GovernanceErrorCode::BudgetExceeded,
            Self::AgentSubprocessDenied { .. } => GovernanceErrorCode::AgentSubprocessDenied,
            Self::CapRevoked { .. } => GovernanceErrorCode::PermitCapRevoked,
            Self::EmptyTargetScope { .. } => GovernanceErrorCode::EmptyTargetScope,
            Self::StalePolicyEpoch { .. } => GovernanceErrorCode::StalePolicyEpoch,
            Self::PolicyDowngradeDenied(_) => GovernanceErrorCode::PolicyDowngradeDenied,
            Self::QuotaExceeded(_) => GovernanceErrorCode::QuotaExceeded,
            Self::DryRunNotExecutable { .. } => GovernanceErrorCode::DryRunNotExecutable,
            Self::PermitRejected { code, .. } => *code,
            Self::PermitInvalid(_) => GovernanceErrorCode::PermitExpired,
            Self::LedgerWriteFailed(_) => GovernanceErrorCode::LedgerFailClosed,
        }
    }
}

impl fmt::Display for KernelGovernanceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ApprovalRequired { action } => {
                write!(
                    f,
                    "explicit approval required for mutating action `{action}`"
                )
            }
            Self::TierDenied {
                action,
                required,
                allowed,
            } => write!(
                f,
                "action `{action}` requires tier {} but session allows {}",
                required.as_str(),
                allowed.as_str()
            ),
            Self::PolicyDenied(d) => write!(f, "{d}"),
            Self::AgentSubprocessDenied {
                action,
                requested_subprocesses,
                allowed_subprocesses,
            } => write!(
                f,
                "non-interactive subprocess policy denied `{action}` (requested_subprocesses={requested_subprocesses}, allowed={allowed_subprocesses})"
            ),
            Self::CapRevoked { cap_id, generation } => {
                write!(
                    f,
                    "bound capability handle revoked (cap_id={cap_id}, gen={generation})"
                )
            }
            Self::EmptyTargetScope { action } => {
                write!(
                    f,
                    "destructive action `{action}` refused with empty target scope"
                )
            }
            Self::StalePolicyEpoch { expected, actual } => write!(
                f,
                "stale policy epoch: expected {expected}, permit/active epoch {actual}"
            ),
            Self::DryRunNotExecutable { action } => write!(
                f,
                "dry-run plan permit for `{action}` cannot be consumed for execution"
            ),
            Self::PreconditionFailed(msg)
            | Self::BudgetExceeded(msg)
            | Self::PermitInvalid(msg)
            | Self::LedgerWriteFailed(msg)
            | Self::PolicyDowngradeDenied(msg)
            | Self::QuotaExceeded(msg) => f.write_str(msg),
            Self::PermitRejected { detail, .. } => f.write_str(detail),
        }
    }
}
