use super::super::super::*;
use super::ExtensionsArgs;
use maint_core::config::{AgentAdapterSpec, CustomCommandMeasureSpec, CustomProjectMarkerSpec};
use maint_core::error::MaintError;
use maint_core::json_val::from_json_value;

pub(super) fn apply_list_extension_mutation(
    action: &str,
    parsed: &ExtensionsArgs,
    simulated: &mut Policy,
    overlay_patches: &mut Vec<(&str, Value)>,
) -> std::result::Result<(), DispatchErr> {
    match action {
        "upsert_adapter" => {
            let av = parsed
                .adapter
                .as_ref()
                .ok_or_else(|| MaintError::InvalidConfig("missing `adapter` object".to_owned()))?;
            let spec: AgentAdapterSpec = from_json_value(av.clone())?;
            simulated
                .agent_adapters
                .retain(|a| !a.id.eq_ignore_ascii_case(&spec.id));
            simulated.agent_adapters.push(spec);
            overlay_patches.push((
                "agent_adapters",
                maint_core::to_json_value(&simulated.agent_adapters).map_err(MaintError::from)?,
            ));
        }
        "toggle_adapter" => {
            let id = parsed
                .id
                .as_deref()
                .ok_or_else(|| MaintError::InvalidConfig("missing adapter `id`".to_owned()))?;
            let enabled = parsed
                .enabled
                .ok_or_else(|| MaintError::InvalidConfig("missing `enabled` boolean".to_owned()))?;
            let mut found = false;
            for a in &mut simulated.agent_adapters {
                if a.id.eq_ignore_ascii_case(id) {
                    a.enabled = enabled;
                    found = true;
                }
            }
            if !found {
                return Err(MaintError::InvalidConfig(format!(
                    "unknown agent_adapters[].id `{id}`"
                ))
                .into());
            }
            overlay_patches.push((
                "agent_adapters",
                maint_core::to_json_value(&simulated.agent_adapters).map_err(MaintError::from)?,
            ));
        }
        "remove_adapter" => {
            let id = parsed
                .id
                .as_deref()
                .ok_or_else(|| MaintError::InvalidConfig("missing adapter `id`".to_owned()))?;
            simulated
                .agent_adapters
                .retain(|a| !a.id.eq_ignore_ascii_case(id));
            overlay_patches.push((
                "agent_adapters",
                maint_core::to_json_value(&simulated.agent_adapters).map_err(MaintError::from)?,
            ));
        }
        "upsert_custom_measure" => {
            let mv = parsed
                .measure
                .as_ref()
                .ok_or_else(|| MaintError::InvalidConfig("missing `measure` object".to_owned()))?;
            let spec: CustomCommandMeasureSpec = from_json_value(mv.clone())?;
            simulated
                .custom_measures
                .retain(|m| !m.id.eq_ignore_ascii_case(&spec.id));
            simulated.custom_measures.push(spec);
            overlay_patches.push((
                "custom_measures",
                maint_core::to_json_value(&simulated.custom_measures).map_err(MaintError::from)?,
            ));
        }
        "toggle_custom_measure" => {
            let id = parsed
                .id
                .as_deref()
                .ok_or_else(|| MaintError::InvalidConfig("missing measure `id`".to_owned()))?;
            let enabled = parsed
                .enabled
                .ok_or_else(|| MaintError::InvalidConfig("missing `enabled` boolean".to_owned()))?;
            let mut found = false;
            for m in &mut simulated.custom_measures {
                if m.id.eq_ignore_ascii_case(id) {
                    m.enabled = enabled;
                    found = true;
                }
            }
            if !found {
                return Err(MaintError::InvalidConfig(format!(
                    "unknown custom_measures[].id `{id}`"
                ))
                .into());
            }
            overlay_patches.push((
                "custom_measures",
                maint_core::to_json_value(&simulated.custom_measures).map_err(MaintError::from)?,
            ));
        }
        "remove_custom_measure" => {
            let id = parsed
                .id
                .as_deref()
                .ok_or_else(|| MaintError::InvalidConfig("missing measure `id`".to_owned()))?;
            simulated
                .custom_measures
                .retain(|m| !m.id.eq_ignore_ascii_case(id));
            overlay_patches.push((
                "custom_measures",
                maint_core::to_json_value(&simulated.custom_measures).map_err(MaintError::from)?,
            ));
        }
        "upsert_custom_marker" => {
            let mv = parsed.custom_marker.as_ref().ok_or_else(|| {
                MaintError::InvalidConfig("missing `customMarker` object".to_owned())
            })?;
            let spec: CustomProjectMarkerSpec = from_json_value(mv.clone())?;
            if spec.marker_file.trim().is_empty() || spec.artifact_dir.trim().is_empty() {
                return Err(MaintError::InvalidConfig(
                    "`customMarker` requires non-empty marker_file and artifact_dir".to_owned(),
                )
                .into());
            }
            simulated.custom_project_markers.retain(|m| {
                !(m.marker_file.eq_ignore_ascii_case(&spec.marker_file)
                    && m.artifact_dir.eq_ignore_ascii_case(&spec.artifact_dir))
            });
            simulated.custom_project_markers.push(spec);
            overlay_patches.push((
                "custom_project_markers",
                maint_core::to_json_value(&simulated.custom_project_markers)
                    .map_err(MaintError::from)?,
            ));
        }
        "remove_custom_marker" => {
            let id_raw = parsed.id.as_deref().ok_or_else(|| {
                MaintError::InvalidConfig(
                    "missing `id` (marker_file or kind) for remove_custom_marker".to_owned(),
                )
            })?;
            simulated.custom_project_markers.retain(|m| {
                !(m.marker_file.eq_ignore_ascii_case(id_raw) || m.kind.eq_ignore_ascii_case(id_raw))
            });
            overlay_patches.push((
                "custom_project_markers",
                maint_core::to_json_value(&simulated.custom_project_markers)
                    .map_err(MaintError::from)?,
            ));
        }
        "upsert_companion" => {
            let cv = parsed.companion.as_ref().ok_or_else(|| {
                MaintError::InvalidConfig("missing `companion` object".to_owned())
            })?;
            let spec: maint_core::config::CompanionSupervisorSpec = from_json_value(cv.clone())?;
            simulated
                .companion_supervisors
                .retain(|c| !c.id.eq_ignore_ascii_case(&spec.id));
            simulated.companion_supervisors.push(spec);
            overlay_patches.push((
                "companion_supervisors",
                maint_core::to_json_value(&simulated.companion_supervisors)
                    .map_err(MaintError::from)?,
            ));
        }
        "remove_companion" => {
            let id_raw = parsed.id.as_deref().ok_or_else(|| {
                MaintError::InvalidConfig("missing companion `id` for remove_companion".to_owned())
            })?;
            simulated
                .companion_supervisors
                .retain(|c| !c.id.eq_ignore_ascii_case(id_raw));
            overlay_patches.push((
                "companion_supervisors",
                maint_core::to_json_value(&simulated.companion_supervisors)
                    .map_err(MaintError::from)?,
            ));
        }
        _ => {}
    }
    Ok(())
}
