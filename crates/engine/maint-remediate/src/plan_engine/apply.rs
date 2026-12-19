use maint_core::UtcTimestamp;
use maint_core::config::catalog::FILE_ROLLBACK_JSON;
use maint_core::error::{MaintError, Result};
use maint_core::sync::write_atomic_utf8;
use maint_sessions::archive::{SealColdSessionOpts, seal_cold_session};
use maint_win32::move_to_quarantine_resilient;
use maint_win32::refs_clone::{RefsCloneOutcome, clone_file_extents_refs};
use maint_win32::wof::{
    DEFAULT_LZX_MIN_BYTES, WofAlgorithm, WofCompressOpts, compress_file_wof, compress_tree_wof,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::fs;
use std::path::{Path, PathBuf};

use super::builder::{PLAN_SCHEMA_VERSION, load_and_validate_plan, quarantine_root};
use super::sessions::parse_seal_action_id;
use super::{
    PLAN_KIND_LZX_COMPRESS, PLAN_KIND_NTFS_HARDLINK_DEDUP, PLAN_KIND_QUARANTINE_CLEAN,
    PLAN_KIND_REFS_CLONE_DEDUP, PLAN_KIND_SEAL_COLD_ARCHIVE, PLAN_KIND_XPRESS4K_COMPRESS,
};

fn default_rollback_kind() -> String {
    "quarantine".to_owned()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RollbackItem {
    #[serde(rename = "stepId")]
    pub step_id: String,
    #[serde(rename = "itemKind", default = "default_rollback_kind")]
    pub item_kind: String,
    #[serde(rename = "originalPath")]
    pub original_path: String,
    #[serde(rename = "quarantinedPath", default)]
    pub quarantined_path: String,
    #[serde(
        rename = "archiveId",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub archive_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RollbackReceipt {
    #[serde(rename = "schemaVersion")]
    pub schema_version: u32,
    #[serde(rename = "planId")]
    pub plan_id: String,
    #[serde(rename = "appliedAtUtc")]
    pub applied_at_utc: String,
    pub items: Vec<RollbackItem>,
}

/// Apply an approved plan by quarantining removable items, running WOF compression, deduplicating, or sealing cold archives.
pub fn apply_plan_file(
    plan_path: &Path,
    out_dir: &Path,
    dry_run: bool,
    approve: bool,
) -> Result<Value> {
    let (plan, policy) = load_and_validate_plan(plan_path)?;
    let effective_dry_run = dry_run || !approve;
    if !effective_dry_run {
        let step_targets: Vec<PathBuf> = plan
            .steps
            .iter()
            .map(|s| PathBuf::from(&s.target_path))
            .collect();
        let _receipt = crate::authorize_remediate_and_consume(
            None,
            &policy,
            Some(out_dir),
            &maint_governance::GovernanceRequest {
                op_id: &plan.plan_id,
                action_name: "plan.apply",
                required_tier: maint_core::AccessTier::ReversibleLocal,
                dry_run: false,
                approve: true,
                target_paths: &step_targets,
                requires_safelist: true,
                requires_delete_tree_guard: false,
            },
        )?;
    }
    let q_dir = quarantine_root(out_dir, &plan.plan_id);
    let mut rollback_items = Vec::new();
    let mut step_results = Vec::new();

    let apply_res: Result<()> = (|| {
        for step in &plan.steps {
            let target = Path::new(&step.target_path);
            if step.kind == PLAN_KIND_QUARANTINE_CLEAN {
                policy.ensure_safe_to_delete_tree(target)?;
            } else {
                policy.ensure_unprotected(target)?;
            }
            if !target.exists() {
                step_results.push(json!({
                    "stepId": step.step_id,
                    "status": "SKIPPED_MISSING",
                    "target": step.target_path,
                }));
                continue;
            }
            if effective_dry_run {
                step_results.push(json!({
                    "stepId": step.step_id,
                    "kind": step.kind,
                    "status": "DRYRUN",
                    "target": step.target_path,
                }));
                continue;
            }
            match step.kind.as_str() {
                PLAN_KIND_QUARANTINE_CLEAN => {
                    let dst = q_dir.join("items").join(&step.step_id);
                    let transfer = move_to_quarantine_resilient(target, &dst)?;
                    if transfer.moved_files > 0 || dst.exists() {
                        rollback_items.push(RollbackItem {
                            step_id: step.step_id.clone(),
                            item_kind: "quarantine".to_owned(),
                            original_path: step.target_path.clone(),
                            quarantined_path: dst.display().to_string(),
                            archive_id: String::new(),
                        });
                    }
                    if transfer.is_clean() {
                        step_results.push(json!({
                            "stepId": step.step_id,
                            "status": "QUARANTINED",
                            "target": step.target_path,
                            "quarantinedPath": dst.display().to_string(),
                        }));
                    } else {
                        let locked_samples: Vec<Value> = transfer
                            .skipped_locked
                            .iter()
                            .take(5)
                            .map(|l| {
                                json!({
                                    "path": l.path.display().to_string(),
                                    "osError": l.os_error,
                                    "lockingProcesses": l.locking_processes,
                                })
                            })
                            .collect();
                        step_results.push(json!({
                            "stepId": step.step_id,
                            "status": if transfer.moved_files > 0 {
                                "PARTIAL_QUARANTINED"
                            } else {
                                "SKIPPED_LOCKED"
                            },
                            "target": step.target_path,
                            "movedFiles": transfer.moved_files,
                            "lockedCount": transfer.skipped_locked.len(),
                            "lockedSamples": locked_samples,
                            "quarantinedPath": if dst.exists() {
                                Some(dst.display().to_string())
                            } else {
                                None
                            },
                        }));
                    }
                }
                PLAN_KIND_LZX_COMPRESS => {
                    if target.is_dir() {
                        let sum = compress_tree_wof(
                            target,
                            &WofCompressOpts {
                                min_bytes: 4096.max(DEFAULT_LZX_MIN_BYTES),
                                ..Default::default()
                            },
                        );
                        step_results.push(json!({
                            "stepId": step.step_id,
                            "status": "COMPRESSED",
                            "compressedFiles": sum.files_compressed,
                        }));
                    } else if target.is_file() {
                        let len = fs::metadata(target).map(|m| m.len()).unwrap_or(0);
                        let high_entropy = maint_win32::should_skip_wof_file_with_entropy(
                            target, len, 0, 4096, None,
                        );
                        let ok = if high_entropy {
                            false
                        } else {
                            compress_file_wof(target, WofAlgorithm::Lzx, None)?.compressed
                        };
                        step_results.push(json!({
                            "stepId": step.step_id,
                            "status": if ok { "COMPRESSED" } else { "SKIPPED_LZX" },
                        }));
                    } else {
                        step_results.push(json!({
                            "stepId": step.step_id,
                            "status": "SKIPPED_NON_FILE",
                        }));
                    }
                }
                PLAN_KIND_XPRESS4K_COMPRESS => {
                    if target.is_file() {
                        let len = fs::metadata(target).map(|m| m.len()).unwrap_or(0);
                        let ok = if maint_win32::should_skip_wof_file_with_entropy(
                            target, len, 0, 4096, None,
                        ) {
                            false
                        } else {
                            compress_file_wof(target, WofAlgorithm::Xpress4k, None)?.compressed
                        };
                        step_results.push(json!({
                            "stepId": step.step_id,
                            "status": if ok { "COMPRESSED_XPRESS4K" } else { "SKIPPED_WOF" },
                        }));
                    } else {
                        step_results.push(json!({
                            "stepId": step.step_id,
                            "status": "SKIPPED_NON_FILE",
                        }));
                    }
                }
                PLAN_KIND_SEAL_COLD_ARCHIVE => {
                    let (agent, session_id) = parse_seal_action_id(&step.action_id, &step.step_id);
                    let receipt = seal_cold_session(
                        &SealColdSessionOpts {
                            out_dir,
                            agent,
                            session_id,
                            sources: &[target.to_path_buf()],
                            cfg: &policy.session_governance.archive_vault,
                            remove_originals: true,
                            verify_after_seal: true,
                        },
                        |p| policy.is_protected_path(p),
                    )?;
                    rollback_items.push(RollbackItem {
                        step_id: step.step_id.clone(),
                        item_kind: "sealed_archive".to_owned(),
                        original_path: step.target_path.clone(),
                        quarantined_path: String::new(),
                        archive_id: receipt.archive_id.clone(),
                    });
                    step_results.push(json!({
                        "stepId": step.step_id,
                        "status": "SEALED",
                        "archiveId": receipt.archive_id,
                        "packPath": receipt.pack_path,
                        "rawBytes": receipt.raw_bytes,
                        "packedBytes": receipt.packed_bytes,
                        "dedupSavedBytes": receipt.dedup_saved_bytes,
                    }));
                }
                PLAN_KIND_REFS_CLONE_DEDUP => {
                    let src = Path::new(&step.action_id);
                    if policy.is_protected_path(src) {
                        return Err(MaintError::ProtectedPath {
                            path: step.action_id.clone(),
                        });
                    }
                    match clone_file_extents_refs(src, target)? {
                        RefsCloneOutcome::Cloned {
                            logical_bytes,
                            cluster_bytes,
                        } => {
                            step_results.push(json!({
                                "stepId": step.step_id,
                                "status": "CLONED",
                                "source": step.action_id,
                                "target": step.target_path,
                                "logicalBytes": logical_bytes,
                                "clusterBytes": cluster_bytes,
                            }));
                        }
                        RefsCloneOutcome::SkippedUnsupported(reason) => {
                            step_results.push(json!({
                                "stepId": step.step_id,
                                "status": "SKIPPED_REFS_CLONE",
                                "reason": reason,
                            }));
                        }
                    }
                }
                PLAN_KIND_NTFS_HARDLINK_DEDUP => {
                    let src = Path::new(&step.action_id);
                    if policy.is_protected_path(src) {
                        return Err(MaintError::ProtectedPath {
                            path: step.action_id.clone(),
                        });
                    }
                    match maint_win32::link_immutable_duplicate_ntfs(src, target)? {
                        maint_win32::NtfsImmutableLinkOutcome::Linked { saved_bytes } => {
                            step_results.push(json!({
                                "stepId": step.step_id,
                                "status": "HARDLINKED",
                                "source": step.action_id,
                                "target": step.target_path,
                                "savedBytes": saved_bytes,
                            }));
                        }
                        maint_win32::NtfsImmutableLinkOutcome::Skipped(reason) => {
                            step_results.push(json!({
                                "stepId": step.step_id,
                                "status": "SKIPPED_NTFS_HARDLINK",
                                "reason": reason,
                            }));
                        }
                    }
                }
                _ => {}
            }
        }
        Ok(())
    })();

    let receipt_path = q_dir.join(FILE_ROLLBACK_JSON);
    if !effective_dry_run && !rollback_items.is_empty() {
        let receipt = RollbackReceipt {
            schema_version: PLAN_SCHEMA_VERSION,
            plan_id: plan.plan_id.clone(),
            applied_at_utc: UtcTimestamp::now().to_rfc3339(),
            items: rollback_items,
        };
        let mut s = maint_core::to_pretty_json(&receipt)?;
        s.push('\n');
        write_atomic_utf8(&receipt_path, &s)?;
    }
    apply_res?;
    // Outbound CloudEvents HTTP push / DLQ moved out of `maint-observe` into `maint-bus` (Wave 2).

    Ok(json!({
        "ok": true,
        "planId": plan.plan_id,
        "dryRun": effective_dry_run,
        "stepCount": step_results.len(),
        "rollbackManifest": if !effective_dry_run && receipt_path.is_file() {
            Some(receipt_path.display().to_string())
        } else {
            None
        },
        "steps": step_results,
    }))
}
