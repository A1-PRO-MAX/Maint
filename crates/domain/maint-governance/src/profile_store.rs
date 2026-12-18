//! Host file-backed declarative Governance Profile Store with atomic LKG rollback.
//!
//! Persists [`SecurityGovernanceProfileV4`] under `<out_dir>/state/governance-profile-lkg/`
//! via [`maint_data::LkgRingStore`], validates every candidate through
//! [`GovernancePolicyCompiler::compile`], enforces optimistic CAS `precondition_etag` checks,
//! and emits deterministic closed-set [`GovernanceErrorCode`] outcomes for AI Agents.

use maint_core::OutPaths;
use maint_core::config::GovernanceRuntimeCfg;
use maint_core::config::catalog::{DIR_GOVERNANCE_PROFILE_LKG, TARGET_ID_GOVERNANCE_PROFILE};
use maint_core::error::{MaintError, Result};
use maint_data::LkgRingStore;
use maint_governance_core::{
    CompiledGovernancePolicy, GovernanceCompileViolation, GovernanceErrorCode,
    GovernancePolicyCompiler, GovernancePresetId, SecurityGovernanceProfileV4,
    compute_profile_fingerprint,
};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

const GOV_PROFILE_TARGET_ID: &str = TARGET_ID_GOVERNANCE_PROFILE;

/// Persisted snapshot envelope combining monotonic `epoch`, SHA-256 fingerprint, and declarative profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StoredGovernanceProfileSnapshot {
    pub schema: u32,
    pub epoch: u64,
    pub profile_sha256: String,
    pub updated_utc: String,
    pub profile: SecurityGovernanceProfileV4,
}

/// Deterministic inspection result for `gov.inspect`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GovernanceProfileInspectView {
    pub ok: bool,
    pub error_code: GovernanceErrorCode,
    pub error_code_num: u16,
    pub policy_epoch: u64,
    pub policy_sha256: String,
    pub precondition_etag: String,
    pub materialized: bool,
    pub lkg_generations: usize,
    pub rule_count: usize,
    pub profile: SecurityGovernanceProfileV4,
}

/// Deterministic dry-run plan / apply / rollback outcome for `gov.plan_apply`, `gov.apply`, `gov.rollback`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GovernanceProfileApplyOutcome {
    pub ok: bool,
    pub error_code: GovernanceErrorCode,
    pub error_code_num: u16,
    pub dry_run: bool,
    pub mutated: bool,
    pub epoch_before: u64,
    pub epoch_after: u64,
    pub policy_sha256_before: String,
    pub policy_sha256_after: String,
    pub precondition_etag: String,
    pub rule_count: usize,
    pub violations: Vec<GovernanceCompileViolation>,
    pub message: String,
}

/// File-backed governance profile manager rooted at `<out_dir>`.
pub struct GovernanceProfileStore;

impl GovernanceProfileStore {
    fn ring_dir(out_dir: &Path) -> PathBuf {
        OutPaths::new(out_dir)
            .state_dir()
            .join(DIR_GOVERNANCE_PROFILE_LKG)
    }

    fn ring_with_gens(
        out_dir: &Path,
        generations: usize,
    ) -> LkgRingStore<StoredGovernanceProfileSnapshot> {
        LkgRingStore::in_dir(
            Self::ring_dir(out_dir),
            GOV_PROFILE_TARGET_ID,
            generations.max(2),
        )
    }

    fn count_lkg_generations(
        ring: &LkgRingStore<StoredGovernanceProfileSnapshot>,
        generations: usize,
    ) -> usize {
        (0..generations)
            .filter(|&idx| ring.generation_path(idx).is_file())
            .count()
    }

    fn load_or_default_with_cfg(
        out_dir: &Path,
        runtime_cfg: &GovernanceRuntimeCfg,
    ) -> (StoredGovernanceProfileSnapshot, bool, usize) {
        let generations = runtime_cfg.resolved_profile_lkg_generations();
        let ring = Self::ring_with_gens(out_dir, generations);
        let gens = Self::count_lkg_generations(&ring, generations);
        if let Some(snapshot) = ring.load_latest_valid() {
            return (snapshot, true, gens);
        }
        let preset = GovernancePresetId::parse(runtime_cfg.resolved_default_preset())
            .unwrap_or(GovernancePresetId::AgentSandbox);
        let default_profile = SecurityGovernanceProfileV4::from_preset(preset);
        let profile_sha256 = compute_profile_fingerprint(&default_profile);
        (
            StoredGovernanceProfileSnapshot {
                schema: maint_primitives::limits::GOV_RECORD_SCHEMA_VERSION,
                epoch: 0,
                profile_sha256,
                updated_utc: maint_core::now_iso_utc(),
                profile: default_profile,
            },
            false,
            gens,
        )
    }

    fn profile_rule_count(profile: &SecurityGovernanceProfileV4) -> usize {
        profile
            .protected_uri_prefixes
            .len()
            .saturating_add(profile.allowed_mutation_uri_prefixes.len())
            .saturating_add(profile.namespace_bindings.len())
    }

    /// Inspect active compiled governance profile using explicit runtime configuration.
    #[must_use]
    pub fn inspect_with_cfg(
        out_dir: &Path,
        runtime_cfg: &GovernanceRuntimeCfg,
    ) -> GovernanceProfileInspectView {
        let (snapshot, materialized, lkg_generations) =
            Self::load_or_default_with_cfg(out_dir, runtime_cfg);
        let compiled = GovernancePolicyCompiler::compile(&snapshot.profile, snapshot.epoch).ok();
        let sha = compiled
            .as_ref()
            .map(|compiled_policy| compiled_policy.policy_sha256.clone())
            .unwrap_or_else(|| snapshot.profile_sha256.clone());
        let rule_count = Self::profile_rule_count(&snapshot.profile);
        GovernanceProfileInspectView {
            ok: compiled.is_some(),
            error_code: if compiled.is_some() {
                GovernanceErrorCode::Ok
            } else {
                GovernanceErrorCode::InvalidPolicy
            },
            error_code_num: if compiled.is_some() {
                GovernanceErrorCode::Ok.as_u16()
            } else {
                GovernanceErrorCode::InvalidPolicy.as_u16()
            },
            policy_epoch: snapshot.epoch,
            policy_sha256: sha.clone(),
            precondition_etag: sha,
            materialized,
            lkg_generations,
            rule_count,
            profile: snapshot.profile,
        }
    }

    /// Compile and load the active [`CompiledGovernancePolicy`] for live PDP checks.
    pub fn load_compiled(out_dir: &Path) -> Result<CompiledGovernancePolicy> {
        let (snap, _, _) =
            Self::load_or_default_with_cfg(out_dir, &GovernanceRuntimeCfg::default());
        GovernancePolicyCompiler::compile(&snap.profile, snap.epoch).map_err(|violations| {
            MaintError::InvalidConfig(format!(
                "stored governance profile failed compilation ({} violations)",
                violations.len()
            ))
        })
    }

    /// Pure T0 dry-run compilation + CAS precondition check (`gov.plan_apply`) with runtime cfg.
    #[must_use]
    pub fn plan_apply_with_cfg(
        out_dir: &Path,
        candidate: &SecurityGovernanceProfileV4,
        expected_etag: Option<&str>,
        runtime_cfg: &GovernanceRuntimeCfg,
    ) -> GovernanceProfileApplyOutcome {
        let (current_snapshot, _, _) = Self::load_or_default_with_cfg(out_dir, runtime_cfg);
        let current_sha256 = compute_profile_fingerprint(&current_snapshot.profile);
        let current_rules = Self::profile_rule_count(&current_snapshot.profile);
        if let Some(expected_etag_str) = expected_etag
            && expected_etag_str.trim() != current_sha256
        {
            return GovernanceProfileApplyOutcome {
                ok: false,
                error_code: GovernanceErrorCode::PreconditionMismatch,
                error_code_num: GovernanceErrorCode::PreconditionMismatch.as_u16(),
                dry_run: true,
                mutated: false,
                epoch_before: current_snapshot.epoch,
                epoch_after: current_snapshot.epoch,
                policy_sha256_before: current_sha256.clone(),
                policy_sha256_after: current_sha256.clone(),
                precondition_etag: current_sha256,
                rule_count: current_rules,
                violations: Vec::new(),
                message: format!(
                    "preconditionEtag mismatch: expected `{expected_etag_str}`, current `{}`",
                    current_snapshot.profile_sha256
                ),
            };
        }
        let next_epoch = current_snapshot.epoch.saturating_add(1);
        match GovernancePolicyCompiler::compile(candidate, next_epoch) {
            Ok(compiled) => {
                let next_sha = compiled.policy_sha256.clone();
                GovernanceProfileApplyOutcome {
                    ok: true,
                    error_code: GovernanceErrorCode::Ok,
                    error_code_num: GovernanceErrorCode::Ok.as_u16(),
                    dry_run: true,
                    mutated: false,
                    epoch_before: current_snapshot.epoch,
                    epoch_after: next_epoch,
                    policy_sha256_before: current_sha256,
                    policy_sha256_after: next_sha.clone(),
                    precondition_etag: next_sha,
                    rule_count: Self::profile_rule_count(candidate),
                    violations: compiled.warnings,
                    message: "governance profile compiled cleanly (dry-run)".to_owned(),
                }
            }
            Err(violations) => GovernanceProfileApplyOutcome {
                ok: false,
                error_code: GovernanceErrorCode::InvalidPolicy,
                error_code_num: GovernanceErrorCode::InvalidPolicy.as_u16(),
                dry_run: true,
                mutated: false,
                epoch_before: current_snapshot.epoch,
                epoch_after: current_snapshot.epoch,
                policy_sha256_before: current_sha256.clone(),
                policy_sha256_after: current_sha256.clone(),
                precondition_etag: current_sha256,
                rule_count: current_rules,
                violations,
                message: "governance profile rejected by fail-closed compiler".to_owned(),
            },
        }
    }

    /// Atomic CAS commit with LKG ring snapshot (`gov.apply`) honoring [`GovernanceRuntimeCfg`].
    pub fn apply_with_cfg(
        out_dir: &Path,
        candidate: &SecurityGovernanceProfileV4,
        expected_etag: Option<&str>,
        dry_run: bool,
        approve: bool,
        runtime_cfg: &GovernanceRuntimeCfg,
    ) -> Result<GovernanceProfileApplyOutcome> {
        let mut plan = Self::plan_apply_with_cfg(out_dir, candidate, expected_etag, runtime_cfg);
        if !plan.ok {
            return Ok(plan);
        }
        if dry_run || !approve {
            if !dry_run && !approve {
                plan.ok = false;
                plan.error_code = GovernanceErrorCode::ApprovalRequired;
                plan.error_code_num = GovernanceErrorCode::ApprovalRequired.as_u16();
                plan.message = "gov.apply requires both dryRun=false and approve=true".to_owned();
            }
            return Ok(plan);
        }
        let generations = runtime_cfg.resolved_profile_lkg_generations();
        let ring = Self::ring_with_gens(out_dir, generations);
        let dir = Self::ring_dir(out_dir);
        std::fs::create_dir_all(&dir).map_err(|source| MaintError::IoPath {
            path: dir.clone(),
            source,
        })?;
        let next_snap = StoredGovernanceProfileSnapshot {
            schema: maint_primitives::limits::GOV_RECORD_SCHEMA_VERSION,
            epoch: plan.epoch_after,
            profile_sha256: plan.policy_sha256_after.clone(),
            updated_utc: maint_core::now_iso_utc(),
            profile: candidate.clone(),
        };
        let _ = ring.commit(&next_snap)?;
        plan.dry_run = false;
        plan.mutated = true;
        plan.message = format!(
            "governance profile committed atomically at epoch {}",
            plan.epoch_after
        );
        Ok(plan)
    }

    /// Atomic rollback to a prior LKG generation honoring [`GovernanceRuntimeCfg`].
    pub fn rollback_with_cfg(
        out_dir: &Path,
        generation: Option<usize>,
        dry_run: bool,
        approve: bool,
        runtime_cfg: &GovernanceRuntimeCfg,
    ) -> Result<GovernanceProfileApplyOutcome> {
        let (current_snapshot, _, _) = Self::load_or_default_with_cfg(out_dir, runtime_cfg);
        let current_sha256 = compute_profile_fingerprint(&current_snapshot.profile);
        let generations = runtime_cfg.resolved_profile_lkg_generations();
        let ring = Self::ring_with_gens(out_dir, generations);
        let target_idx = generation
            .unwrap_or(1)
            .clamp(1, generations.saturating_sub(1).max(1));
        let target_path = ring.generation_path(target_idx);
        if !target_path.is_file() {
            return Ok(GovernanceProfileApplyOutcome {
                ok: false,
                error_code: GovernanceErrorCode::PreconditionMismatch,
                error_code_num: GovernanceErrorCode::PreconditionMismatch.as_u16(),
                dry_run,
                mutated: false,
                epoch_before: current_snapshot.epoch,
                epoch_after: current_snapshot.epoch,
                policy_sha256_before: current_sha256.clone(),
                policy_sha256_after: current_sha256.clone(),
                precondition_etag: current_sha256,
                rule_count: Self::profile_rule_count(&current_snapshot.profile),
                violations: Vec::new(),
                message: format!("no LKG snapshot available at generation {target_idx}"),
            });
        }
        let raw = maint_core::read_utf8_no_bom(&target_path)?;
        let prev_snap: StoredGovernanceProfileSnapshot =
            maint_core::from_json_bytes(raw.as_bytes())?;
        Self::apply_with_cfg(
            out_dir,
            &prev_snap.profile,
            Some(&current_sha256),
            dry_run,
            approve,
            runtime_cfg,
        )
    }
}
