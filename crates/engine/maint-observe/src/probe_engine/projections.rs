use crate::autogc_scan::AutoGcCandidate;
use crate::autogc_scan::rules::{CandidateSpec, build_candidate};
use crate::json_extract::AuditFinding;
use maint_core::config::catalog::{
    ACCESS_TIER_REVERSIBLE_LOCAL, ACTION_KIND_COMPACT_NTFS_PATHS, ACTION_KIND_NONE,
    ACTION_KIND_REMOVE_DIR, ACTION_KIND_REMOVE_PATHS_SIDECAR,
};
use maint_core::math::round_n;
use maint_core::{AutoGcPathRuleSpec, ProbeEvaluation, ProbeProjection, RegisteredRuleSpec};
use serde_json::json;
use std::path::Path;

/// Context for projecting a [`ProbeEvaluation`] + [`RegisteredRuleSpec`] into an [`AuditFinding`].
pub struct AuditFindingProjCtx {
    pub cleanable_eff: bool,
    pub running_lock: bool,
    pub fallback_recycle_root: String,
}

impl ProbeProjection<AuditFindingProjCtx> for RegisteredRuleSpec {
    type Output = AuditFinding;

    fn project(&self, eval: &ProbeEvaluation, ctx: &AuditFindingProjCtx) -> AuditFinding {
        let bytes = eval.matched_physical_bytes;
        AuditFinding {
            id: self.id.clone(),
            name: self.name.clone(),
            path: eval
                .resolved_path
                .clone()
                .unwrap_or_else(|| ctx.fallback_recycle_root.clone()),
            bytes,
            gb: round_n(bytes as f64 / 1_073_741_824.0, 2),
            mb: round_n(bytes as f64 / 1_048_576.0, 1),
            approval: self.approval.clone(),
            elevate: self.elevate,
            cleanable: ctx.cleanable_eff,
            running_lock: ctx.running_lock,
            note: self.note.clone(),
        }
    }
}

/// Context for projecting a [`ProbeEvaluation`] + [`AutoGcPathRuleSpec`] into an [`AutoGcCandidate`].
pub struct AutoGcCandProjCtx {
    pub allocated_id: String,
    pub watermark_ok: bool,
    pub locked: bool,
}

impl ProbeProjection<AutoGcCandProjCtx> for AutoGcPathRuleSpec {
    type Output = AutoGcCandidate;

    fn project(&self, eval: &ProbeEvaluation, ctx: &AutoGcCandProjCtx) -> AutoGcCandidate {
        let path_str = eval.resolved_path.as_deref().unwrap_or("");
        let safe_auto = self.safe_auto
            && !self.action_kind.eq_ignore_ascii_case("None")
            && self.action_tier == ACCESS_TIER_REVERSIBLE_LOCAL
            && !eval.is_protected
            && !ctx.locked
            && ctx.watermark_ok;
        let reason = if eval.is_protected {
            "Matched protected prefix; execution denied".to_owned()
        } else if !ctx.watermark_ok {
            format!(
                "Below trigger watermark ({}); observation only",
                self.trigger_watermark
            )
        } else if self.note.trim().is_empty() {
            format!(
                "Custom storage_reclaim path rule ({}, {} matched items)",
                self.id, eval.hit_count
            )
        } else {
            self.note.clone()
        };
        let samples: Vec<String> = eval.sample_targets.iter().map(|s| s.path.clone()).collect();
        let meta = if self.action_kind == ACTION_KIND_REMOVE_PATHS_SIDECAR
            || self.action_kind == ACTION_KIND_COMPACT_NTFS_PATHS
        {
            json!({
                "customRuleId": self.id,
                "pathCount": eval.victim_paths.len(),
                "samplePaths": samples,
                "sidecarRef": format!("autogc-paths.json#{}", ctx.allocated_id),
            })
        } else {
            json!({
                "customRuleId": self.id,
                "targetDir": path_str,
                "samplePaths": samples,
            })
        };

        build_candidate(CandidateSpec {
            id: ctx.allocated_id.clone(),
            category: &self.category,
            title: if self.title.trim().is_empty() {
                format!("Custom path: {}", self.id)
            } else {
                self.title.clone()
            },
            path: Path::new(path_str),
            total_bytes_for_display: eval.total_bytes.max(eval.matched_physical_bytes),
            reclaimable_bytes: eval.matched_physical_bytes,
            safe_auto,
            locked: ctx.locked,
            reason,
            action_kind: match self.action_kind.as_str() {
                "RemoveDir" => ACTION_KIND_REMOVE_DIR,
                "RemovePathsSidecar" => ACTION_KIND_REMOVE_PATHS_SIDECAR,
                "CompactNtfsPaths" => ACTION_KIND_COMPACT_NTFS_PATHS,
                _ => ACTION_KIND_NONE,
            },
            action_meta: meta,
        })
    }
}
