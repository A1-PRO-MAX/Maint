//! `#![no_std]` + `alloc` declarative Governance Kernel configuration profile, built-in presets,
//! Kleene conflict checker, and deterministic [`GovernancePolicyCompiler`] producing an immutable
//! `O(L)` [`CompiledGovernancePolicy`] backed by [`maint_primitives::KleenePrefixPolicy`].

use alloc::borrow::{Cow, ToOwned};
use alloc::collections::BTreeSet;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use maint_primitives::{
    KleenePrefixPolicy, KleeneVerdict, PathStyle, format_hex_lower_32, limits, strings,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::pdp::{
    BlastRadiusBudget, ExposureTier, GovernanceErrorCode, KernelPolicyDenial, KernelPolicyPort,
    MAX_DELEGATION_DEPTH, PrincipalKind, uri_within_prefix,
};

pub const PRESET_ID_STRICT_NONINTERACTIVE: &str = "strict_noninteractive";
pub const PRESET_ID_AGENT_SANDBOX: &str = "agent_sandbox";
pub const PRESET_ID_HEADLESS_SERVER: &str = "headless_server";
pub const PRESET_ID_MICROKERNEL_MINIMAL: &str = "microkernel_minimal";
pub const PROFILE_ID_FAIL_CLOSED_MINIMAL: &str = "fail_closed_minimal";

/// Built-in verified Governance Kernel security profiles for 1-round-trip AI Agent selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GovernancePresetId {
    StrictNonInteractive,
    AgentSandbox,
    HeadlessServer,
    MicrokernelMinimal,
}

impl GovernancePresetId {
    pub const ALL: [Self; 4] = [
        Self::StrictNonInteractive,
        Self::AgentSandbox,
        Self::HeadlessServer,
        Self::MicrokernelMinimal,
    ];

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::StrictNonInteractive => PRESET_ID_STRICT_NONINTERACTIVE,
            Self::AgentSandbox => PRESET_ID_AGENT_SANDBOX,
            Self::HeadlessServer => PRESET_ID_HEADLESS_SERVER,
            Self::MicrokernelMinimal => PRESET_ID_MICROKERNEL_MINIMAL,
        }
    }

    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            PRESET_ID_STRICT_NONINTERACTIVE | "strict-noninteractive" => {
                Some(Self::StrictNonInteractive)
            }
            PRESET_ID_AGENT_SANDBOX | "agent-sandbox" => Some(Self::AgentSandbox),
            PRESET_ID_HEADLESS_SERVER | "headless-server" => Some(Self::HeadlessServer),
            PRESET_ID_MICROKERNEL_MINIMAL | "microkernel-minimal" => Some(Self::MicrokernelMinimal),
            _ => None,
        }
    }
}

/// Per-principal-class authorization ceiling enforced by [`CompiledGovernancePolicy`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PrincipalCeilingRuleV1 {
    pub kind: PrincipalKind,
    pub max_tier: ExposureTier,
    pub max_budget: BlastRadiusBudget,
    pub require_elicitation_for_t2: bool,
    pub allow_subprocesses: bool,
}

/// Declarative Plan 9 namespace default mount rule embedded in a governance profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NamespacePolicyRuleV1 {
    pub mount_prefix: String,
    pub provider_domain: String,
    pub read_only: bool,
}

/// Strictly-typed, OS-agnostic declarative configuration manifest for the Host Governance Engine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SecurityGovernanceProfileV4 {
    pub schema_version: u32,
    pub profile_id: String,
    pub deny_agent_subprocesses: bool,
    pub fail_closed_ledger: bool,
    pub default_permit_ttl_secs: i64,
    pub max_delegation_depth: u8,
    pub principal_ceilings: Vec<PrincipalCeilingRuleV1>,
    pub protected_uri_prefixes: Vec<String>,
    pub allowed_mutation_uri_prefixes: Vec<String>,
    #[serde(default)]
    pub namespace_bindings: Vec<NamespacePolicyRuleV1>,
}

impl SecurityGovernanceProfileV4 {
    /// Materialize a verified built-in governance profile preset with zero OS-specific literals.
    #[must_use]
    pub fn from_preset(preset: GovernancePresetId) -> Self {
        match preset {
            GovernancePresetId::StrictNonInteractive => Self {
                schema_version: limits::GOV_PROFILE_SCHEMA_VERSION,
                profile_id: preset.as_str().to_owned(),
                deny_agent_subprocesses: true,
                fail_closed_ledger: true,
                default_permit_ttl_secs: 60,
                max_delegation_depth: 3,
                principal_ceilings: vec![
                    PrincipalCeilingRuleV1 {
                        kind: PrincipalKind::AiAgentMcp,
                        max_tier: ExposureTier::T1Reversible,
                        max_budget: BlastRadiusBudget::bounded(32, 32 * 1024 * 1024, 16),
                        require_elicitation_for_t2: true,
                        allow_subprocesses: false,
                    },
                    PrincipalCeilingRuleV1 {
                        kind: PrincipalKind::HumanCli,
                        max_tier: ExposureTier::T2Elevated,
                        max_budget: BlastRadiusBudget::bounded(128, 256 * 1024 * 1024, 64),
                        require_elicitation_for_t2: true,
                        allow_subprocesses: false,
                    },
                ],
                protected_uri_prefixes: vec![
                    strings::URI_KERN_VFS_BOOT.to_owned(),
                    strings::URI_KERN_GOV_CAP.to_owned(),
                    strings::URI_KERN_VFS_SYSTEM.to_owned(),
                    strings::URI_KERN_VFS_CREDENTIALS.to_owned(),
                    strings::URI_MAINT_HOME_CONFIG.to_owned(),
                ],
                allowed_mutation_uri_prefixes: vec![
                    strings::URI_KERN_VFS_WORKSPACE.to_owned(),
                    strings::URI_KERN_VFS_CACHE.to_owned(),
                    strings::URI_MAINT_QUARANTINE.to_owned(),
                ],
                namespace_bindings: vec![
                    NamespacePolicyRuleV1 {
                        mount_prefix: strings::URI_MAINT_OBSERVE_ROOT.to_owned(),
                        provider_domain: strings::DOMAIN_MAINT_OBSERVE.to_owned(),
                        read_only: true,
                    },
                    NamespacePolicyRuleV1 {
                        mount_prefix: strings::URI_KERN_VFS_WORKSPACE.to_owned(),
                        provider_domain: strings::DOMAIN_KERN_VFS.to_owned(),
                        read_only: false,
                    },
                ],
            },
            GovernancePresetId::AgentSandbox => Self {
                schema_version: limits::GOV_PROFILE_SCHEMA_VERSION,
                profile_id: preset.as_str().to_owned(),
                deny_agent_subprocesses: true,
                fail_closed_ledger: true,
                default_permit_ttl_secs: 90,
                max_delegation_depth: 4,
                principal_ceilings: vec![PrincipalCeilingRuleV1 {
                    kind: PrincipalKind::AiAgentMcp,
                    max_tier: ExposureTier::T1Reversible,
                    max_budget: BlastRadiusBudget::bounded(64, 128 * 1024 * 1024, 32),
                    require_elicitation_for_t2: true,
                    allow_subprocesses: false,
                }],
                protected_uri_prefixes: vec![
                    strings::URI_KERN_GOV_ROOT.to_owned(),
                    strings::URI_KERN_VFS_SYSTEM.to_owned(),
                    strings::URI_KERN_VFS_CREDENTIALS.to_owned(),
                ],
                allowed_mutation_uri_prefixes: vec![
                    strings::URI_KERN_VFS_WORKSPACE.to_owned(),
                    strings::URI_KERN_VFS_TMP.to_owned(),
                ],
                namespace_bindings: vec![NamespacePolicyRuleV1 {
                    mount_prefix: strings::URI_KERN_VFS_WORKSPACE.to_owned(),
                    provider_domain: strings::DOMAIN_KERN_VFS.to_owned(),
                    read_only: false,
                }],
            },
            GovernancePresetId::HeadlessServer => Self {
                schema_version: limits::GOV_PROFILE_SCHEMA_VERSION,
                profile_id: preset.as_str().to_owned(),
                deny_agent_subprocesses: true,
                fail_closed_ledger: true,
                default_permit_ttl_secs: 120,
                max_delegation_depth: 4,
                principal_ceilings: vec![
                    PrincipalCeilingRuleV1 {
                        kind: PrincipalKind::AiAgentMcp,
                        max_tier: ExposureTier::T1Reversible,
                        max_budget: BlastRadiusBudget::bounded(128, 512 * 1024 * 1024, 64),
                        require_elicitation_for_t2: true,
                        allow_subprocesses: false,
                    },
                    PrincipalCeilingRuleV1 {
                        kind: PrincipalKind::DaemonUser,
                        max_tier: ExposureTier::T1Reversible,
                        max_budget: BlastRadiusBudget::bounded(256, 1024 * 1024 * 1024, 128),
                        require_elicitation_for_t2: true,
                        allow_subprocesses: false,
                    },
                ],
                protected_uri_prefixes: vec![
                    strings::URI_KERN_VFS_BOOT.to_owned(),
                    strings::URI_KERN_VFS_SYSTEM.to_owned(),
                    strings::URI_KERN_VFS_ETC.to_owned(),
                    strings::URI_KERN_VFS_CREDENTIALS.to_owned(),
                ],
                allowed_mutation_uri_prefixes: vec![
                    strings::URI_KERN_VFS_CACHE.to_owned(),
                    strings::URI_KERN_VFS_VAR_TMP.to_owned(),
                    strings::URI_MAINT_QUARANTINE.to_owned(),
                ],
                namespace_bindings: Vec::new(),
            },
            GovernancePresetId::MicrokernelMinimal => Self {
                schema_version: limits::GOV_PROFILE_SCHEMA_VERSION,
                profile_id: preset.as_str().to_owned(),
                deny_agent_subprocesses: true,
                fail_closed_ledger: true,
                default_permit_ttl_secs: 30,
                max_delegation_depth: 2,
                principal_ceilings: vec![
                    PrincipalCeilingRuleV1 {
                        kind: PrincipalKind::AiAgentMcp,
                        max_tier: ExposureTier::T1Reversible,
                        max_budget: BlastRadiusBudget::bounded(16, 16 * 1024 * 1024, 8),
                        require_elicitation_for_t2: true,
                        allow_subprocesses: false,
                    },
                    PrincipalCeilingRuleV1 {
                        kind: PrincipalKind::KernelService,
                        max_tier: ExposureTier::T1Reversible,
                        max_budget: BlastRadiusBudget::bounded(32, 64 * 1024 * 1024, 16),
                        require_elicitation_for_t2: true,
                        allow_subprocesses: false,
                    },
                ],
                protected_uri_prefixes: vec![
                    strings::URI_KERN_VFS_BOOT.to_owned(),
                    strings::URI_KERN_GOV_CAP.to_owned(),
                    strings::URI_KERN_MM.to_owned(),
                    strings::URI_KERN_IOMMU.to_owned(),
                ],
                allowed_mutation_uri_prefixes: vec![
                    strings::URI_KERN_VFS_WORKSPACE.to_owned(),
                    strings::URI_KERN_GOV_POLICY_CTL.to_owned(),
                ],
                namespace_bindings: vec![
                    NamespacePolicyRuleV1 {
                        mount_prefix: strings::URI_KERN_GOV_POLICY_CTL.to_owned(),
                        provider_domain: strings::DOMAIN_KERN_GOV.to_owned(),
                        read_only: false,
                    },
                    NamespacePolicyRuleV1 {
                        mount_prefix: strings::URI_KERN_GOV_POLICY.to_owned(),
                        provider_domain: strings::DOMAIN_KERN_GOV.to_owned(),
                        read_only: true,
                    },
                    NamespacePolicyRuleV1 {
                        mount_prefix: strings::URI_KERN_VFS_WORKSPACE.to_owned(),
                        provider_domain: strings::DOMAIN_KERN_VFS.to_owned(),
                        read_only: false,
                    },
                ],
            },
        }
    }
}

/// Deterministic compilation/validation diagnostic emitted by [`GovernancePolicyCompiler`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GovernanceCompileViolation {
    pub error_code: GovernanceErrorCode,
    pub severity: String,
    pub pointer: String,
    pub message: String,
    pub remediation: String,
}

/// Immutable compiled governance policy backed by an `O(L)` [`KleenePrefixPolicy`] trie.
#[derive(Debug, Clone)]
pub struct CompiledGovernancePolicy {
    pub policy_epoch: u64,
    pub policy_sha256: String,
    pub profile: SecurityGovernanceProfileV4,
    prefix_policy: KleenePrefixPolicy,
    pub warnings: Vec<GovernanceCompileViolation>,
}

impl CompiledGovernancePolicy {
    /// Construct a guaranteed panic-free, loop-free fail-closed minimal policy.
    ///
    /// Denies all mutations (empty allow-list + empty safelist) and blocks agent subprocess spawns.
    #[must_use]
    pub fn fail_closed_minimal() -> Self {
        let profile = SecurityGovernanceProfileV4 {
            schema_version: limits::GOV_PROFILE_SCHEMA_VERSION,
            profile_id: PROFILE_ID_FAIL_CLOSED_MINIMAL.to_owned(),
            deny_agent_subprocesses: true,
            fail_closed_ledger: true,
            default_permit_ttl_secs: 60,
            max_delegation_depth: 1,
            principal_ceilings: Vec::new(),
            protected_uri_prefixes: Vec::new(),
            allowed_mutation_uri_prefixes: Vec::new(),
            namespace_bindings: Vec::new(),
        };
        let policy_sha256 = compute_profile_fingerprint(&profile);
        let empty: [&str; 0] = [];
        Self {
            policy_epoch: 0,
            policy_sha256,
            profile,
            prefix_policy: KleenePrefixPolicy::compile(&empty, &empty, PathStyle::POSIX),
            warnings: Vec::new(),
        }
    }

    #[must_use]
    pub fn principal_ceiling(&self, kind: PrincipalKind) -> Option<&PrincipalCeilingRuleV1> {
        self.profile
            .principal_ceilings
            .iter()
            .find(|r| r.kind == kind)
    }

    /// Evaluate `uri` in O(L) time against the compiled Kleene Forbid-Overrides-Permit radix trie.
    #[must_use]
    pub fn evaluate_uri(&self, uri: &str) -> KleeneVerdict {
        self.prefix_policy.evaluate(uri)
    }
}

impl KernelPolicyPort for CompiledGovernancePolicy {
    fn policy_fingerprint(&self) -> String {
        self.policy_sha256.clone()
    }

    fn policy_fingerprint_cow(&self) -> Cow<'_, str> {
        Cow::Borrowed(&self.policy_sha256)
    }

    fn policy_epoch(&self) -> u64 {
        self.policy_epoch
    }

    fn require_mutation_safelist(&self) -> Result<(), KernelPolicyDenial> {
        if self.prefix_policy.protected_count() == 0 {
            return Err(KernelPolicyDenial::SafelistMissing(
                "compiled governance policy has empty protected_uri_prefixes".to_owned(),
            ));
        }
        Ok(())
    }

    fn check_target_allowed(&self, uri: &str, destructive: bool) -> Result<(), KernelPolicyDenial> {
        let trimmed = uri.trim();
        if trimmed.is_empty() {
            return Err(KernelPolicyDenial::InvalidPolicy(
                "target URI must not be empty".to_owned(),
            ));
        }
        match self.prefix_policy.evaluate(trimmed) {
            KleeneVerdict::Deny => Err(KernelPolicyDenial::ProtectedTarget {
                uri: trimmed.to_owned(),
            }),
            KleeneVerdict::Allow => Ok(()),
            KleeneVerdict::Unmatched => {
                if destructive && self.prefix_policy.allowed_count() > 0 {
                    Err(KernelPolicyDenial::ProtectedTarget {
                        uri: trimmed.to_owned(),
                    })
                } else {
                    Ok(())
                }
            }
        }
    }
}

/// Pure `#![no_std]` compiler validating invariants, detecting Kleene shadowing conflicts,
/// and freezing a [`SecurityGovernanceProfileV4`] into a deterministic [`CompiledGovernancePolicy`].
pub struct GovernancePolicyCompiler;

impl GovernancePolicyCompiler {
    /// Compile `profile` into an immutable [`CompiledGovernancePolicy`] at `next_epoch`.
    /// Fails closed on any invariant error while surfacing shadowing warnings cleanly.
    pub fn compile(
        profile: &SecurityGovernanceProfileV4,
        next_epoch: u64,
    ) -> Result<CompiledGovernancePolicy, Vec<GovernanceCompileViolation>> {
        let mut errors: Vec<GovernanceCompileViolation> = Vec::new();
        let mut warnings: Vec<GovernanceCompileViolation> = Vec::new();

        if profile.schema_version != limits::GOV_PROFILE_SCHEMA_VERSION {
            errors.push(GovernanceCompileViolation {
                error_code: GovernanceErrorCode::InvalidPolicy,
                severity: strings::RULE_SEVERITY_ERROR.to_owned(),
                pointer: "/schemaVersion".to_owned(),
                message: format!(
                    "unsupported governance profile schemaVersion `{}` (expected {})",
                    profile.schema_version,
                    limits::GOV_PROFILE_SCHEMA_VERSION
                ),
                remediation: format!(
                    "Set `schemaVersion` to `{}`.",
                    limits::GOV_PROFILE_SCHEMA_VERSION
                ),
            });
        }

        if profile.profile_id.trim().is_empty()
            || profile.profile_id.len() > limits::GOV_PROFILE_ID_MAX_LEN
        {
            errors.push(GovernanceCompileViolation {
                error_code: GovernanceErrorCode::InvalidPolicy,
                severity: strings::RULE_SEVERITY_ERROR.to_owned(),
                pointer: "/profileId".to_owned(),
                message: format!(
                    "profileId must be 1..={} non-empty characters",
                    limits::GOV_PROFILE_ID_MAX_LEN
                ),
                remediation: "Provide a concise identifier such as `strict_noninteractive`."
                    .to_owned(),
            });
        }

        if !(1..=limits::MAX_KERNEL_PERMIT_TTL_SEC).contains(&profile.default_permit_ttl_secs) {
            errors.push(GovernanceCompileViolation {
                error_code: GovernanceErrorCode::InvalidPolicy,
                severity: strings::RULE_SEVERITY_ERROR.to_owned(),
                pointer: "/defaultPermitTtlSecs".to_owned(),
                message: format!(
                    "defaultPermitTtlSecs `{}` outside allowed range 1..={}",
                    profile.default_permit_ttl_secs,
                    limits::MAX_KERNEL_PERMIT_TTL_SEC
                ),
                remediation: format!(
                    "Set `defaultPermitTtlSecs` between 1 and {} seconds.",
                    limits::MAX_KERNEL_PERMIT_TTL_SEC
                ),
            });
        }

        if profile.max_delegation_depth > MAX_DELEGATION_DEPTH {
            errors.push(GovernanceCompileViolation {
                error_code: GovernanceErrorCode::PermitDelegationDepthExceeded,
                severity: strings::RULE_SEVERITY_ERROR.to_owned(),
                pointer: "/maxDelegationDepth".to_owned(),
                message: format!(
                    "maxDelegationDepth `{}` exceeds kernel hard ceiling `{MAX_DELEGATION_DEPTH}`",
                    profile.max_delegation_depth
                ),
                remediation: format!("Set `maxDelegationDepth` to at most {MAX_DELEGATION_DEPTH}."),
            });
        }

        if !profile.fail_closed_ledger {
            errors.push(GovernanceCompileViolation {
                error_code: GovernanceErrorCode::LedgerFailClosed,
                severity: strings::RULE_SEVERITY_ERROR.to_owned(),
                pointer: "/failClosedLedger".to_owned(),
                message: "governance kernel forbids disabling failClosedLedger".to_owned(),
                remediation: "Set `failClosedLedger` to `true`.".to_owned(),
            });
        }

        if !profile.deny_agent_subprocesses {
            errors.push(GovernanceCompileViolation {
                error_code: GovernanceErrorCode::AgentSubprocessDenied,
                severity: strings::RULE_SEVERITY_ERROR.to_owned(),
                pointer: "/denyAgentSubprocesses".to_owned(),
                message: "governance kernel forbids disabling denyAgentSubprocesses".to_owned(),
                remediation: "Set `denyAgentSubprocesses` to `true`.".to_owned(),
            });
        }

        if profile.principal_ceilings.is_empty() {
            errors.push(GovernanceCompileViolation {
                error_code: GovernanceErrorCode::TierDenied,
                severity: strings::RULE_SEVERITY_ERROR.to_owned(),
                pointer: "/principalCeilings".to_owned(),
                message: "principalCeilings must declare at least the AiAgentMcp ceiling"
                    .to_owned(),
                remediation: "Provide explicit per-principal ceilings; missing kinds fail closed."
                    .to_owned(),
            });
        } else if !profile
            .principal_ceilings
            .iter()
            .any(|rule| rule.kind == PrincipalKind::AiAgentMcp)
        {
            errors.push(GovernanceCompileViolation {
                error_code: GovernanceErrorCode::TierDenied,
                severity: strings::RULE_SEVERITY_ERROR.to_owned(),
                pointer: "/principalCeilings".to_owned(),
                message: "principalCeilings must include an explicit AiAgentMcp ceiling".to_owned(),
                remediation: "Add an `ai_agent_mcp` PrincipalCeilingRuleV1 (never fall back to self-reported values)."
                    .to_owned(),
            });
        }

        if profile.protected_uri_prefixes.is_empty() {
            errors.push(GovernanceCompileViolation {
                error_code: GovernanceErrorCode::SafelistMissing,
                severity: strings::RULE_SEVERITY_ERROR.to_owned(),
                pointer: "/protectedUriPrefixes".to_owned(),
                message: "protectedUriPrefixes must contain at least one protected root".to_owned(),
                remediation: "Declare protected URI prefixes (e.g. `kern.vfs://boot`, `kern.gov://cap`, `kern.ns://`)."
                    .to_owned(),
            });
        }

        let mut seen_protected = BTreeSet::new();
        for (idx, p) in profile.protected_uri_prefixes.iter().enumerate() {
            let trimmed = p.trim();
            if trimmed.is_empty() || trimmed.contains("..") || trimmed.contains('\\') {
                errors.push(GovernanceCompileViolation {
                    error_code: GovernanceErrorCode::InvalidPolicy,
                    severity: strings::RULE_SEVERITY_ERROR.to_owned(),
                    pointer: format!("/protectedUriPrefixes/{idx}"),
                    message: format!("invalid protected URI prefix `{p}`"),
                    remediation: "Use canonical forward-slash URIs without `..` or backslashes."
                        .to_owned(),
                });
                continue;
            }
            if !seen_protected.insert(trimmed.to_owned()) {
                warnings.push(GovernanceCompileViolation {
                    error_code: GovernanceErrorCode::InvalidPolicy,
                    severity: strings::RULE_SEVERITY_WARN.to_owned(),
                    pointer: format!("/protectedUriPrefixes/{idx}"),
                    message: format!("duplicate protected URI prefix `{trimmed}`"),
                    remediation: "Deduplicate `protectedUriPrefixes`.".to_owned(),
                });
            }
        }

        let mut seen_principals = BTreeSet::new();
        for (idx, rule) in profile.principal_ceilings.iter().enumerate() {
            let tag = principal_kind_tag(rule.kind);
            if !seen_principals.insert(tag) {
                errors.push(GovernanceCompileViolation {
                    error_code: GovernanceErrorCode::InvalidPolicy,
                    severity: strings::RULE_SEVERITY_ERROR.to_owned(),
                    pointer: format!("/principalCeilings/{idx}/kind"),
                    message: format!("duplicate principal ceiling for `{tag}`"),
                    remediation: "Keep at most one ceiling rule per principal kind.".to_owned(),
                });
            }
            if profile.deny_agent_subprocesses
                && rule.kind == PrincipalKind::AiAgentMcp
                && (rule.allow_subprocesses || rule.max_budget.max_subprocesses > 0)
            {
                errors.push(GovernanceCompileViolation {
                    error_code: GovernanceErrorCode::AgentSubprocessDenied,
                    severity: strings::RULE_SEVERITY_ERROR.to_owned(),
                    pointer: format!("/principalCeilings/{idx}"),
                    message: "denyAgentSubprocesses forbids subprocesses for `ai_agent_mcp`"
                        .to_owned(),
                    remediation:
                        "Set `allowSubprocesses: false` and `maxBudget.maxSubprocesses: 0`."
                            .to_owned(),
                });
            }
            if rule.kind == PrincipalKind::AiAgentMcp
                && rule.max_tier == ExposureTier::T2Elevated
                && !rule.require_elicitation_for_t2
            {
                errors.push(GovernanceCompileViolation {
                    error_code: GovernanceErrorCode::ElicitationRequired,
                    severity: strings::RULE_SEVERITY_ERROR.to_owned(),
                    pointer: format!("/principalCeilings/{idx}/requireElicitationForT2"),
                    message: "`ai_agent_mcp` with T2Elevated must enforce elicitation".to_owned(),
                    remediation:
                        "Set `requireElicitationForT2: true` or lower `maxTier` to `T1_REVERSIBLE`."
                            .to_owned(),
                });
            }
        }

        let prefix_policy = KleenePrefixPolicy::compile(
            &profile.protected_uri_prefixes,
            &profile.allowed_mutation_uri_prefixes,
            PathStyle::POSIX,
        );

        for (idx, allow_uri) in profile.allowed_mutation_uri_prefixes.iter().enumerate() {
            let trimmed = allow_uri.trim();
            if trimmed.is_empty() || trimmed.contains("..") || trimmed.contains('\\') {
                errors.push(GovernanceCompileViolation {
                    error_code: GovernanceErrorCode::InvalidPolicy,
                    severity: strings::RULE_SEVERITY_ERROR.to_owned(),
                    pointer: format!("/allowedMutationUriPrefixes/{idx}"),
                    message: format!("invalid allowed mutation URI prefix `{allow_uri}`"),
                    remediation: "Use canonical forward-slash URIs without `..` or backslashes."
                        .to_owned(),
                });
                continue;
            }
            if prefix_policy.is_protected(trimmed) {
                warnings.push(GovernanceCompileViolation {
                    error_code: GovernanceErrorCode::ProtectedTarget,
                    severity: strings::RULE_SEVERITY_WARN.to_owned(),
                    pointer: format!("/allowedMutationUriPrefixes/{idx}"),
                    message: format!(
                        "allowed prefix `{trimmed}` is shadowed by protectedUriPrefixes (Deny overrides Allow)"
                    ),
                    remediation: "Remove shadowed prefix or narrow allowed scope outside protected roots."
                        .to_owned(),
                });
            }
        }

        if !errors.is_empty() {
            return Err(errors);
        }

        let policy_sha256 = compute_profile_fingerprint(profile);
        Ok(CompiledGovernancePolicy {
            policy_epoch: next_epoch,
            policy_sha256,
            profile: profile.clone(),
            prefix_policy,
            warnings,
        })
    }
}

fn principal_kind_tag(kind: PrincipalKind) -> &'static str {
    match kind {
        PrincipalKind::HumanCli => strings::PRINCIPAL_TAG_HUMAN_CLI,
        PrincipalKind::AiAgentMcp => strings::PRINCIPAL_TAG_AI_AGENT_MCP,
        PrincipalKind::DaemonUser => strings::PRINCIPAL_TAG_DAEMON_USER,
        PrincipalKind::DaemonSys => strings::PRINCIPAL_TAG_DAEMON_SYS,
        PrincipalKind::KernelService => strings::PRINCIPAL_TAG_KERNEL_SERVICE,
    }
}

/// Deterministic domain-separated SHA-256 fingerprint of a [`SecurityGovernanceProfileV4`].
#[must_use]
pub fn compute_profile_fingerprint(profile: &SecurityGovernanceProfileV4) -> String {
    let mut h = Sha256::new();
    let update_str = |hasher: &mut Sha256, s: &str| {
        let len = u32::try_from(s.len()).unwrap_or(u32::MAX);
        hasher.update(len.to_le_bytes());
        hasher.update(s.as_bytes());
    };
    h.update(strings::DOM_TAG_GOV_PROFILE_V4);
    h.update(profile.schema_version.to_le_bytes());
    update_str(&mut h, &profile.profile_id);
    h.update([
        u8::from(profile.deny_agent_subprocesses),
        u8::from(profile.fail_closed_ledger),
    ]);
    h.update(profile.default_permit_ttl_secs.to_le_bytes());
    h.update([profile.max_delegation_depth]);
    h.update(
        u32::try_from(profile.principal_ceilings.len())
            .unwrap_or(u32::MAX)
            .to_le_bytes(),
    );
    for rule in &profile.principal_ceilings {
        update_str(&mut h, principal_kind_tag(rule.kind));
        h.update([
            rule.max_tier as u8,
            u8::from(rule.require_elicitation_for_t2),
            u8::from(rule.allow_subprocesses),
        ]);
        h.update((rule.max_budget.max_targets as u64).to_le_bytes());
        h.update(rule.max_budget.max_bytes.to_le_bytes());
        h.update((rule.max_budget.max_deletes as u64).to_le_bytes());
        h.update(rule.max_budget.max_subprocesses.to_le_bytes());
    }
    h.update(
        u32::try_from(profile.protected_uri_prefixes.len())
            .unwrap_or(u32::MAX)
            .to_le_bytes(),
    );
    for p in &profile.protected_uri_prefixes {
        update_str(&mut h, p);
    }
    h.update(
        u32::try_from(profile.allowed_mutation_uri_prefixes.len())
            .unwrap_or(u32::MAX)
            .to_le_bytes(),
    );
    for a in &profile.allowed_mutation_uri_prefixes {
        update_str(&mut h, a);
    }
    h.update(
        u32::try_from(profile.namespace_bindings.len())
            .unwrap_or(u32::MAX)
            .to_le_bytes(),
    );
    for ns in &profile.namespace_bindings {
        update_str(&mut h, &ns.mount_prefix);
        update_str(&mut h, &ns.provider_domain);
        h.update([u8::from(ns.read_only)]);
    }
    let digest: [u8; 32] = h.finalize().into();
    format_hex_lower_32(&digest)
}

/// Result of the pure strict-monotonic anti-downgrade check for policy submissions (D4=B).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyChangeVerdict {
    /// Candidate is tighter on at least one security-relevant dimension and never looser.
    Tightened,
    /// Candidate is semantically identical to the active profile.
    Equal,
}

fn downgrade_violation(pointer: &str, message: String) -> GovernanceCompileViolation {
    GovernanceCompileViolation {
        error_code: GovernanceErrorCode::PolicyDowngradeDenied,
        severity: strings::RULE_SEVERITY_ERROR.to_owned(),
        pointer: pointer.to_owned(),
        message,
        remediation: "Only monotonically tightening policy changes are accepted from AI agents."
            .to_owned(),
    }
}

/// Pure anti-downgrade partial-order check: `candidate` must never relax any
/// security-relevant field of `active` (subprocess denial, ledger, TTL, delegation depth,
/// protected/mutation URI sets, principal ceilings, writable namespace bindings).
pub fn check_anti_downgrade(
    active: &CompiledGovernancePolicy,
    candidate: &SecurityGovernanceProfileV4,
) -> Result<PolicyChangeVerdict, Vec<GovernanceCompileViolation>> {
    let mut violations: Vec<GovernanceCompileViolation> = Vec::new();
    if let Err(mut compile_errors) =
        GovernancePolicyCompiler::compile(candidate, active.policy_epoch.saturating_add(1))
    {
        violations.append(&mut compile_errors);
    }
    if candidate.default_permit_ttl_secs > active.profile.default_permit_ttl_secs {
        violations.push(downgrade_violation(
            "/defaultPermitTtlSecs",
            format!(
                "candidate TTL {} exceeds active TTL {}",
                candidate.default_permit_ttl_secs, active.profile.default_permit_ttl_secs
            ),
        ));
    }
    if candidate.max_delegation_depth > active.profile.max_delegation_depth {
        violations.push(downgrade_violation(
            "/maxDelegationDepth",
            format!(
                "candidate delegation depth {} exceeds active {}",
                candidate.max_delegation_depth, active.profile.max_delegation_depth
            ),
        ));
    }
    for active_prefix in &active.profile.protected_uri_prefixes {
        if !candidate
            .protected_uri_prefixes
            .iter()
            .any(|c| uri_within_prefix(c, active_prefix))
        {
            violations.push(downgrade_violation(
                "/protectedUriPrefixes",
                format!("candidate removed or narrowed protected prefix `{active_prefix}`"),
            ));
        }
    }
    for candidate_prefix in &candidate.allowed_mutation_uri_prefixes {
        if !active
            .profile
            .allowed_mutation_uri_prefixes
            .iter()
            .any(|a| uri_within_prefix(a, candidate_prefix))
        {
            violations.push(downgrade_violation(
                "/allowedMutationUriPrefixes",
                format!("candidate widens mutation prefix `{candidate_prefix}`"),
            ));
        }
    }
    for active_rule in &active.profile.principal_ceilings {
        let Some(candidate_rule) = candidate
            .principal_ceilings
            .iter()
            .find(|rule| rule.kind == active_rule.kind)
        else {
            violations.push(downgrade_violation(
                "/principalCeilings",
                format!(
                    "candidate dropped ceiling for `{}` (missing kinds fail closed)",
                    principal_kind_tag(active_rule.kind)
                ),
            ));
            continue;
        };
        let pointer = format!(
            "/principalCeilings/{}",
            principal_kind_tag(active_rule.kind)
        );
        if candidate_rule.max_tier > active_rule.max_tier {
            violations.push(downgrade_violation(
                &pointer,
                format!(
                    "candidate maxTier {:?} exceeds active {:?}",
                    candidate_rule.max_tier, active_rule.max_tier
                ),
            ));
        }
        if !candidate_rule
            .max_budget
            .is_subsumed_by(&active_rule.max_budget)
        {
            violations.push(downgrade_violation(
                &format!("{pointer}/maxBudget"),
                "candidate budget ceiling exceeds active ceiling".to_owned(),
            ));
        }
        if active_rule.require_elicitation_for_t2 && !candidate_rule.require_elicitation_for_t2 {
            violations.push(downgrade_violation(
                &format!("{pointer}/requireElicitationForT2"),
                "candidate disables required T2 elicitation".to_owned(),
            ));
        }
        if candidate_rule.allow_subprocesses && !active_rule.allow_subprocesses {
            violations.push(downgrade_violation(
                &format!("{pointer}/allowSubprocesses"),
                "candidate enables subprocesses for a non-interactive ceiling".to_owned(),
            ));
        }
    }
    for candidate_binding in &candidate.namespace_bindings {
        if candidate_binding.read_only {
            continue;
        }
        let covered = active
            .profile
            .namespace_bindings
            .iter()
            .any(|active_binding| {
                !active_binding.read_only
                    && active_binding.provider_domain == candidate_binding.provider_domain
                    && uri_within_prefix(
                        &active_binding.mount_prefix,
                        &candidate_binding.mount_prefix,
                    )
            });
        if !covered {
            violations.push(downgrade_violation(
                "/namespaceBindings",
                format!(
                    "candidate makes `{}` writable outside active writable mounts",
                    candidate_binding.mount_prefix
                ),
            ));
        }
    }
    if !violations.is_empty() {
        return Err(violations);
    }
    let mut active_projection = active.profile.clone();
    active_projection.profile_id.clear();
    let mut candidate_projection = candidate.clone();
    candidate_projection.profile_id.clear();
    if active_projection == candidate_projection {
        Ok(PolicyChangeVerdict::Equal)
    } else {
        Ok(PolicyChangeVerdict::Tightened)
    }
}
