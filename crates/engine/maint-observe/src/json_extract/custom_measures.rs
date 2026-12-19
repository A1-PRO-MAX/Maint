use maint_core::config::Policy;
#[cfg(all(windows, not(feature = "zero-pty")))]
use maint_core::config::expand_env_vars;
#[cfg(all(windows, not(feature = "zero-pty")))]
use maint_win32::os_env::run_command_capture_in_cwd_bounded;
use serde::Serialize;
#[cfg(all(windows, not(feature = "zero-pty")))]
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CustomMeasureExecOutcome {
    pub id: String,
    pub label: String,
    pub zone_id: String,
    pub phase: String,
    pub status: String,
    pub exit_ok: bool,
    pub output_excerpt: String,
}

/// Safely execute enabled `policy.custom_measures` for `phase` (`probe`, `clean`, or `autogc`)
/// directly via `Command` (no shell wrapper), honoring dry-run & approval gates.
#[cfg(windows)]
#[must_use]
pub fn execute_custom_measures_for_phase(
    policy: &Policy,
    phase: &str,
    dry_run: bool,
    approve: bool,
) -> Vec<CustomMeasureExecOutcome> {
    let mut out = Vec::new();
    for spec in &policy.custom_measures {
        if !spec.enabled || !spec.phase.trim().eq_ignore_ascii_case(phase) {
            continue;
        }
        #[cfg(feature = "zero-pty")]
        {
            let _ = (dry_run, approve);
            out.push(CustomMeasureExecOutcome {
                id: spec.id.clone(),
                label: spec.label.clone(),
                zone_id: spec.zone_id.clone(),
                phase: phase.to_owned(),
                status: "BLOCKED_ZERO_PTY".to_owned(),
                exit_ok: false,
                output_excerpt: "external process spawn disabled under zero-pty profile".to_owned(),
            });
        }
        #[cfg(not(feature = "zero-pty"))]
        {
            if !dry_run && phase != "probe" && spec.requires_approve && !approve {
                out.push(CustomMeasureExecOutcome {
                    id: spec.id.clone(),
                    label: spec.label.clone(),
                    zone_id: spec.zone_id.clone(),
                    phase: phase.to_owned(),
                    status: "SKIPPED_NEEDS_APPROVE".to_owned(),
                    exit_ok: false,
                    output_excerpt: "requires explicit --approve / approve=true".to_owned(),
                });
                continue;
            }
            let raw_args: Vec<String> = if dry_run && !spec.dry_run_args.is_empty() {
                spec.dry_run_args
                    .iter()
                    .map(|a| expand_env_vars(a))
                    .collect()
            } else if dry_run && phase != "probe" {
                out.push(CustomMeasureExecOutcome {
                    id: spec.id.clone(),
                    label: spec.label.clone(),
                    zone_id: spec.zone_id.clone(),
                    phase: phase.to_owned(),
                    status: "DRYRUN".to_owned(),
                    exit_ok: true,
                    output_excerpt: format!("would run `{}`", spec.executable),
                });
                continue;
            } else {
                spec.args.iter().map(|a| expand_env_vars(a)).collect()
            };
            let arg_refs: Vec<&str> = raw_args.iter().map(String::as_str).collect();
            let exe_expanded = expand_env_vars(spec.executable.trim());
            let cwd_buf = (!spec.working_dir.trim().is_empty())
                .then(|| PathBuf::from(expand_env_vars(spec.working_dir.trim())))
                .filter(|p| p.is_dir());
            let timeout = std::time::Duration::from_secs(spec.timeout_sec.clamp(1, 120));
            match run_command_capture_in_cwd_bounded(
                &exe_expanded,
                &arg_refs,
                cwd_buf.as_deref(),
                None,
                timeout,
            ) {
                Some((ok, bytes)) => {
                    let text = String::from_utf8_lossy(&bytes);
                    let excerpt: String = text.trim().chars().take(240).collect();
                    out.push(CustomMeasureExecOutcome {
                        id: spec.id.clone(),
                        label: spec.label.clone(),
                        zone_id: spec.zone_id.clone(),
                        phase: phase.to_owned(),
                        status: if dry_run {
                            "DRYRUN_OK".to_owned()
                        } else if ok {
                            "EXECUTED".to_owned()
                        } else {
                            "FAILED".to_owned()
                        },
                        exit_ok: ok,
                        output_excerpt: excerpt,
                    });
                }
                None => {
                    out.push(CustomMeasureExecOutcome {
                        id: spec.id.clone(),
                        label: spec.label.clone(),
                        zone_id: spec.zone_id.clone(),
                        phase: phase.to_owned(),
                        status: "SKIPPED_NOT_FOUND_OR_TIMEOUT".to_owned(),
                        exit_ok: false,
                        output_excerpt: format!(
                            "executable `{exe_expanded}` unavailable or timed out"
                        ),
                    });
                }
            }
        }
    }
    out
}

#[cfg(not(windows))]
#[must_use]
pub fn execute_custom_measures_for_phase(
    _policy: &Policy,
    _phase: &str,
    _dry_run: bool,
    _approve: bool,
) -> Vec<CustomMeasureExecOutcome> {
    Vec::new()
}
