//! Host file-backed declarative Ring 1 Governance Profile Store with atomic LKG rollback.
//!
//! Persists [`GovernanceKernelProfileV1`] under `<out_dir>/state/governance-profile-lkg/`
//! via [`maint_data::LkgRingStore`], validates every candidate through
//! [`GovernancePolicyCompiler::compile`], enforces optimistic CAS `precondition_etag` checks,
//! and emits deterministic closed-set [`GovernanceErrorCode`] outcomes for AI Agents.

use maint_core::OutPaths;
use maint_core::error::{MaintError, Result};
use maint_data::LkgRingStore;
use maint_governance_core::{
    CompiledGovernancePolicy, GovernanceCompileViolation, GovernanceErrorCode,
    GovernanceKernelProfileV1, GovernancePolicyCompiler, GovernancePresetId,
    compute_profile_fingerprint,
};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

const GOV_PROFILE_TARGET_ID: &str = "governance-kernel-profile";
const GOV_PROFILE_LKG_GENERATIONS: usize = 8;

/// Persisted snapshot envelope combining monotonic `epoch`, SHA-256 fingerprint, and declarative profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StoredGovernanceProfileSnapshot {
    pub schema: u32,
    pub epoch: u64,
    pub profile_sha256: String,
    pub updated_utc: String,
    pub profile: GovernanceKernelProfileV1,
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
    pub profile: GovernanceKernelProfileV1,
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

/// File-backed Ring 1 governance profile manager rooted at `<out_dir>`.
pub struct GovernanceProfileStore;

impl GovernanceProfileStore {
    fn ring_dir(out_dir: &Path) -> PathBuf {
        OutPaths::new(out_dir)
            .state_dir()
            .join("governance-profile-lkg")
    }

    fn ring(out_dir: &Path) -> LkgRingStore<StoredGovernanceProfileSnapshot> {
        LkgRingStore::in_dir(
            Self::ring_dir(out_dir),
            GOV_PROFILE_TARGET_ID,
            GOV_PROFILE_LKG_GENERATIONS,
        )
    }

    fn count_lkg_generations(ring: &LkgRingStore<StoredGovernanceProfileSnapshot>) -> usize {
        (0..GOV_PROFILE_LKG_GENERATIONS)
            .filter(|&idx| ring.generation_path(idx).is_file())
            .count()
    }

    fn load_or_default(out_dir: &Path) -> (StoredGovernanceProfileSnapshot, bool, usize) {
        let ring = Self::ring(out_dir);
        let gens = Self::count_lkg_generations(&ring);
        if let Some(snap) = ring.load_latest_valid() {
            return (snap, true, gens);
        }
        let default_profile =
            GovernanceKernelProfileV1::from_preset(GovernancePresetId::AgentSandbox);
        let fp = compute_profile_fingerprint(&default_profile);
        (
            StoredGovernanceProfileSnapshot {
                schema: 1,
                epoch: 0,
                profile_sha256: fp,
                updated_utc: maint_core::now_iso_utc(),
                profile: default_profile,
            },
            false,
            gens,
        )
    }

    fn profile_rule_count(profile: &GovernanceKernelProfileV1) -> usize {
        profile
            .protected_uri_prefixes
            .len()
            .saturating_add(profile.allowed_mutation_uri_prefixes.len())
            .saturating_add(profile.namespace_bindings.len())
    }

    /// Inspect active compiled Ring 1 governance kernel profile and precondition ETag (`gov.inspect`).
    #[must_use]
    pub fn inspect(out_dir: &Path) -> GovernanceProfileInspectView {
        let (snap, materialized, lkg_generations) = Self::load_or_default(out_dir);
        let compiled = GovernancePolicyCompiler::compile(&snap.profile, snap.epoch).ok();
        let sha = compiled
            .as_ref()
            .map(|c| c.policy_sha256.clone())
            .unwrap_or_else(|| snap.profile_sha256.clone());
        let rule_count = Self::profile_rule_count(&snap.profile);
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
            policy_epoch: snap.epoch,
            policy_sha256: sha.clone(),
            precondition_etag: sha,
            materialized,
            lkg_generations,
            rule_count,
            profile: snap.profile,
        }
    }

    /// Compile and load the active [`CompiledGovernancePolicy`] for live PDP checks.
    pub fn load_compiled(out_dir: &Path) -> Result<CompiledGovernancePolicy> {
        let (snap, _, _) = Self::load_or_default(out_dir);
        GovernancePolicyCompiler::compile(&snap.profile, snap.epoch).map_err(|violations| {
            MaintError::InvalidConfig(format!(
                "stored governance profile failed compilation ({} violations)",
                violations.len()
            ))
        })
    }

    /// Pure T0 dry-run compilation + CAS precondition check (`gov.plan_apply`).
    #[must_use]
    pub fn plan_apply(
        out_dir: &Path,
        candidate: &GovernanceKernelProfileV1,
        expected_etag: Option<&str>,
    ) -> GovernanceProfileApplyOutcome {
        let (cur, _, _) = Self::load_or_default(out_dir);
        let cur_sha = compute_profile_fingerprint(&cur.profile);
        let cur_rules = Self::profile_rule_count(&cur.profile);
        if let Some(exp) = expected_etag
            && exp.trim() != cur_sha
        {
            return GovernanceProfileApplyOutcome {
                ok: false,
                error_code: GovernanceErrorCode::PreconditionMismatch,
                error_code_num: GovernanceErrorCode::PreconditionMismatch.as_u16(),
                dry_run: true,
                mutated: false,
                epoch_before: cur.epoch,
                epoch_after: cur.epoch,
                policy_sha256_before: cur_sha.clone(),
                policy_sha256_after: cur_sha.clone(),
                precondition_etag: cur_sha,
                rule_count: cur_rules,
                violations: Vec::new(),
                message: format!(
                    "preconditionEtag mismatch: expected `{exp}`, current `{}`",
                    cur.profile_sha256
                ),
            };
        }
        let next_epoch = cur.epoch.saturating_add(1);
        match GovernancePolicyCompiler::compile(candidate, next_epoch) {
            Ok(compiled) => {
                let next_sha = compiled.policy_sha256.clone();
                GovernanceProfileApplyOutcome {
                    ok: true,
                    error_code: GovernanceErrorCode::Ok,
                    error_code_num: GovernanceErrorCode::Ok.as_u16(),
                    dry_run: true,
                    mutated: false,
                    epoch_before: cur.epoch,
                    epoch_after: next_epoch,
                    policy_sha256_before: cur_sha,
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
                epoch_before: cur.epoch,
                epoch_after: cur.epoch,
                policy_sha256_before: cur_sha.clone(),
                policy_sha256_after: cur_sha.clone(),
                precondition_etag: cur_sha,
                rule_count: cur_rules,
                violations,
                message: "governance profile rejected by fail-closed compiler".to_owned(),
            },
        }
    }

    /// Atomic CAS commit with LKG ring snapshot (`gov.apply`).
    pub fn apply(
        out_dir: &Path,
        candidate: &GovernanceKernelProfileV1,
        expected_etag: Option<&str>,
        dry_run: bool,
        approve: bool,
    ) -> Result<GovernanceProfileApplyOutcome> {
        let mut plan = Self::plan_apply(out_dir, candidate, expected_etag);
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
        let ring = Self::ring(out_dir);
        let dir = Self::ring_dir(out_dir);
        std::fs::create_dir_all(&dir).map_err(|source| MaintError::IoPath {
            path: dir.clone(),
            source,
        })?;
        let next_snap = StoredGovernanceProfileSnapshot {
            schema: 1,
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

    /// Atomic rollback to a prior LKG generation (`generation = 1` defaults to immediately previous LKG).
    pub fn rollback(
        out_dir: &Path,
        generation: Option<usize>,
        dry_run: bool,
        approve: bool,
    ) -> Result<GovernanceProfileApplyOutcome> {
        let (cur, _, _) = Self::load_or_default(out_dir);
        let cur_sha = compute_profile_fingerprint(&cur.profile);
        let ring = Self::ring(out_dir);
        let target_idx = generation
            .unwrap_or(1)
            .clamp(1, GOV_PROFILE_LKG_GENERATIONS - 1);
        let target_path = ring.generation_path(target_idx);
        if !target_path.is_file() {
            return Ok(GovernanceProfileApplyOutcome {
                ok: false,
                error_code: GovernanceErrorCode::PreconditionMismatch,
                error_code_num: GovernanceErrorCode::PreconditionMismatch.as_u16(),
                dry_run,
                mutated: false,
                epoch_before: cur.epoch,
                epoch_after: cur.epoch,
                policy_sha256_before: cur_sha.clone(),
                policy_sha256_after: cur_sha.clone(),
                precondition_etag: cur_sha,
                rule_count: Self::profile_rule_count(&cur.profile),
                violations: Vec::new(),
                message: format!("no LKG snapshot available at generation {target_idx}"),
            });
        }
        let raw = maint_core::read_utf8_no_bom(&target_path)?;
        let prev_snap: StoredGovernanceProfileSnapshot =
            maint_core::from_json_bytes(raw.as_bytes())?;
        Self::apply(
            out_dir,
            &prev_snap.profile,
            Some(&cur_sha),
            dry_run,
            approve,
        )
    }
}
