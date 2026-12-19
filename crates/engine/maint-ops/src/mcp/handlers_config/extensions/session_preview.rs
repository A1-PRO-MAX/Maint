use super::super::super::*;
use super::super::{apply_session_policy_patch, merge_typed_component};
use super::ExtensionsArgs;
use maint_core::config::{SessionGovernanceCfg, SessionLifecyclePreset};
#[cfg(windows)]
use maint_remediate::sessions_pipeline::{SessionLifecycleOpts, run_session_lifecycle_tick};
use serde_json::json;

pub(super) fn list_session_presets(
    current_pol: &Policy,
    action: &str,
) -> std::result::Result<Value, DispatchErr> {
    let presets: Vec<Value> = [
        (
            SessionLifecyclePreset::DisabledReadOnly,
            "Read-only default: audit/distill only on explicit command; zero autonomous L1/L2/L4 mutations.",
        ),
        (
            SessionLifecyclePreset::DistillAndLzx,
            "Autonomous Dialogue-V3 distillation + lossless NTFS L1 WOF compaction + storage reclaim AI-zone sync + memory bridge sync.",
        ),
        (
            SessionLifecyclePreset::BalancedHygiene,
            "Distillation + lossless L1 WOF compaction + reversible L2 QuarantineClean of safe_auto session junk + memory bridge sync.",
        ),
        (
            SessionLifecyclePreset::FullLifecycleVault,
            "Full L1-L4 closed loop: distillation + L1 WOF + L2 QuarantineClean + fail-closed L4 FastCDC+Zstd .maintpack cold vault sealing.",
        ),
    ]
    .into_iter()
    .map(|(preset, desc)| {
        let sample = SessionGovernanceCfg::preset(&current_pol.session_governance, preset);
        json!({
            "id": preset.as_str(),
            "description": desc,
            "autogcDistillMode": sample.autogc_distill_mode,
            "autoLifecycle": sample.auto_lifecycle,
        })
    })
    .collect();
    Ok(json!({
        "ok": true,
        "action": action,
        "currentPreset": current_pol.session_governance.detected_lifecycle_preset(),
        "presets": presets,
    }))
}

pub(super) fn handle_preview_session_lifecycle(
    action: &str,
    parsed: &ExtensionsArgs,
    current_pol: &Policy,
    main_dir: &Path,
    home: &Path,
    out_dir: &Path,
) -> std::result::Result<Value, DispatchErr> {
    let mut preview_pol = current_pol.clone();
    let merge_objects = parsed.merge_objects.unwrap_or(true);
    if let Some(ref p_raw) = parsed.preset {
        let preset = SessionLifecyclePreset::parse(p_raw)?;
        preview_pol.session_governance =
            SessionGovernanceCfg::preset(&preview_pol.session_governance, preset);
    }
    if let Some(ref sp) = parsed.session_policy {
        apply_session_policy_patch(&mut preview_pol.session_governance, sp, merge_objects)?;
    }
    preview_pol.validate()?;
    #[cfg(windows)]
    {
        let agents_slice = parsed.agents.as_deref().unwrap_or(&[]);
        let reclaim_slice = parsed.reclaim_categories.as_deref().unwrap_or(&[]);
        let rep = run_session_lifecycle_tick(&SessionLifecycleOpts {
            main_dir,
            home,
            out_dir,
            policy: &preview_pol,
            dry_run: true,
            approve: false,
            lifecycle_auto: false,
            force_interval: true,
            skip_gateway: false,
            full_ledger_sync: false,
            skip_ledger_write: true,
            mode_override: None,
            target_agents: agents_slice,
            reclaim_categories: reclaim_slice,
            include_l1_compact: parsed.include_l1_compact,
            include_l4_seal: parsed.include_l4_seal,
            sync_memory_bridge: parsed.sync_memory_bridge,
            subagent_gc_mode_override: parsed.subagent_gc_mode.as_deref(),
            subagent_min_age_override: parsed.subagent_min_age_days,
            backfill_fts_limit: Some(0),
        })?;
        Ok(json!({
            "ok": rep.ok,
            "action": action,
            "dryRun": true,
            "persisted": false,
            "detectedPreset": preview_pol.session_governance.detected_lifecycle_preset(),
            "report": rep,
        }))
    }
    #[cfg(not(windows))]
    {
        let _ = (main_dir, home, out_dir);
        Ok(json!({
            "ok": true,
            "supported": false,
            "action": action,
            "dryRun": true,
            "persisted": false,
            "detectedPreset": preview_pol.session_governance.detected_lifecycle_preset(),
        }))
    }
}

pub(super) fn handle_preview_subagent_gc(
    action: &str,
    parsed: &ExtensionsArgs,
    current_pol: &Policy,
    main_dir: &Path,
    home: &Path,
    out_dir: &Path,
) -> std::result::Result<Value, DispatchErr> {
    let mut preview_pol = current_pol.clone();
    let merge_objects = parsed.merge_objects.unwrap_or(true);
    if let Some(patch) = parsed
        .subagent_gc_policy
        .as_ref()
        .or(parsed.config.as_ref())
    {
        preview_pol.session_governance.subagent_gc = merge_typed_component(
            &preview_pol.session_governance.subagent_gc,
            patch,
            merge_objects,
        )?;
    }
    if let Some(ref m) = parsed.subagent_gc_mode {
        preview_pol.session_governance.subagent_gc.mode = m.clone();
        preview_pol.session_governance.subagent_gc.enabled = m != "off";
    }
    if let Some(d) = parsed.subagent_min_age_days {
        preview_pol.session_governance.subagent_gc.min_age_days = d;
    }
    preview_pol.validate()?;
    #[cfg(windows)]
    {
        let agents_slice = parsed.agents.as_deref().unwrap_or(&[]);
        let rep = run_session_lifecycle_tick(&SessionLifecycleOpts {
            main_dir,
            home,
            out_dir,
            policy: &preview_pol,
            dry_run: true,
            approve: false,
            lifecycle_auto: false,
            force_interval: true,
            skip_gateway: true,
            full_ledger_sync: false,
            skip_ledger_write: true,
            mode_override: Some("audit"),
            target_agents: agents_slice,
            reclaim_categories: &[],
            include_l1_compact: Some(false),
            include_l4_seal: Some(false),
            sync_memory_bridge: Some(false),
            subagent_gc_mode_override: Some(
                preview_pol.session_governance.subagent_gc.resolved_mode(),
            ),
            subagent_min_age_override: parsed.subagent_min_age_days,
            backfill_fts_limit: Some(0),
        })?;
        Ok(json!({
            "ok": rep.ok,
            "action": action,
            "dryRun": true,
            "persisted": false,
            "subagentGcConfig": preview_pol.session_governance.subagent_gc,
            "subagentGcMode": rep.subagent_gc_mode,
            "subagentCandidateCount": rep.subagent_candidate_count,
            "subagentCandidateMb": rep.subagent_candidate_mb,
            "previewSubagentItems": rep.preview_subagent_items,
            "warnings": rep.warnings,
        }))
    }
    #[cfg(not(windows))]
    {
        let _ = (main_dir, home, out_dir);
        Ok(json!({
            "ok": true,
            "supported": false,
            "action": action,
            "dryRun": true,
            "persisted": false,
            "subagentGcConfig": preview_pol.session_governance.subagent_gc,
        }))
    }
}

pub(super) fn handle_probe_custom_markers(
    current_pol: &Policy,
    home: &Path,
) -> std::result::Result<Value, DispatchErr> {
    #[cfg(windows)]
    {
        let min_age = current_pol.autogc.resolved_dormant_min_age_days();
        let min_bytes = current_pol.autogc.resolved_dormant_artifact_min_mb() * 1_048_576;
        let (hits, gc_roots_cnt) = maint_remediate::autogc::evaluate_ecosystem_artifacts(
            current_pol,
            home,
            min_age,
            min_bytes,
            true,
        );
        let mapped: Vec<Value> = hits
            .into_iter()
            .map(|h| {
                json!({
                    "ecosystem": h.ecosystem,
                    "package": h.pkg_name,
                    "path": h.path.display().to_string(),
                    "logicalMb": ((h.logical_bytes as f64 / 1_048_576.0) * 10.0).round() / 10.0,
                    "reclaimableMb": ((h.effective_reclaimable_bytes as f64 / 1_048_576.0) * 10.0).round() / 10.0,
                    "ageDays": (h.age_days * 10.0).round() / 10.0,
                    "casHardlinked": h.cas_hardlinked,
                    "safeAuto": h.safe_auto,
                    "protectedBy": h.protected_by,
                    "reason": h.reason,
                })
            })
            .collect();
        Ok(json!({
            "ok": true,
            "action": "probe_custom_markers",
            "gcRootsProtected": gc_roots_cnt,
            "customMarkerCount": current_pol.custom_project_markers.len(),
            "count": mapped.len(),
            "artifacts": mapped,
        }))
    }
    #[cfg(not(windows))]
    {
        let _ = home;
        Ok(json!({
            "ok": true,
            "supported": false,
            "action": "probe_custom_markers",
            "customMarkerCount": current_pol.custom_project_markers.len(),
            "count": 0,
            "artifacts": [],
        }))
    }
}
