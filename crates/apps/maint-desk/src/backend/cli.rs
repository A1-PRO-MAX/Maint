//! Thin JSON CLI bridge for onboarding commands that are intentionally not MCP tools.

use super::mcp_worker::WorkerConfig;
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Resolved `maint.exe` and optional home/out overrides used for CLI-only onboarding steps.
#[derive(Debug, Clone)]
pub struct CliContext {
    exe: PathBuf,
    home: Option<PathBuf>,
    out_dir: Option<PathBuf>,
}

impl CliContext {
    #[must_use]
    pub fn from_worker_config(config: &WorkerConfig) -> Self {
        Self {
            exe: config.maint_exe.clone(),
            home: config.home.clone(),
            out_dir: config.out_dir.clone(),
        }
    }

    fn run_json(&self, args: &[&str]) -> Result<CliOutput, String> {
        let mut command = Command::new(&self.exe);
        if let Some(home) = &self.home {
            command.arg("--home").arg(home);
        }
        if let Some(out_dir) = &self.out_dir {
            command.arg("--out-dir").arg(out_dir);
        }
        command.args(["--format", "json"]).args(args);
        let output = command
            .output()
            .map_err(|error| format!("failed to run Maint CLI: {error}"))?;
        let stdout = String::from_utf8_lossy(&output.stdout);
        if stdout.trim().is_empty() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(format!(
                "Maint CLI `{}` produced no JSON (exit {}): {}",
                args.join(" "),
                output.status.code().unwrap_or(-1),
                stderr.trim()
            ));
        }
        let json: Value = serde_json::from_str(stdout.trim())
            .map_err(|error| format!("Maint CLI returned invalid JSON: {error}"))?;
        let ok = output.status.success() && json.get("ok").and_then(Value::as_bool).unwrap_or(true);
        Ok(CliOutput {
            ok,
            exit_code: output.status.code().unwrap_or(-1),
            json,
        })
    }

    /// Probe `capabilities`, then run read-only `config validate` / `config doctor` when initialized.
    pub fn probe(&self) -> Result<OnboardingProbe, String> {
        let capabilities = self.run_json(&["capabilities"])?;
        let json = &capabilities.json;
        let initialized = json
            .get("initialized")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let version = string_field(json, "version");
        let maint_home = string_field(json, "maintHome");
        let out_dir = string_field(json, "outDir");
        let platform = json
            .get("platform")
            .and_then(|value| value.get("id"))
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_owned();
        let degraded = json
            .get("capabilities")
            .and_then(|value| value.get("degradedOrSkipped"))
            .and_then(Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .filter_map(|item| {
                        let id = item.get("id").and_then(Value::as_str)?;
                        let reason = item.get("reason").and_then(Value::as_str).unwrap_or("");
                        Some(format!("{id}: {reason}"))
                    })
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        let legacy_v4_hint = !maint_home.is_empty() && legacy_v4_hint_at(Path::new(&maint_home));
        let validate = initialized.then(|| self.validate_check()).transpose()?;
        let doctor = initialized.then(|| self.doctor_check()).transpose()?;
        Ok(OnboardingProbe {
            initialized,
            version,
            maint_home,
            out_dir,
            platform,
            degraded,
            validate,
            doctor,
            legacy_v4_hint,
        })
    }

    /// Run `init --discover` with the currently configured home/out-dir (user-triggered only).
    pub fn initialize(&self) -> Result<CliOutput, String> {
        self.run_json(&["init", "--discover"])
    }

    /// Run one of the fixed read-only maintenance CLI subcommands for local diagnostics.
    pub fn debug_command(&self, command: DebugCommand) -> Result<CliOutput, String> {
        self.run_json(command.args())
    }

    fn validate_check(&self) -> Result<CliCheck, String> {
        let output = self.run_json(&["config", "validate"])?;
        let targets = output
            .json
            .get("results")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let failed = targets
            .iter()
            .filter(|item| !item.get("ok").and_then(Value::as_bool).unwrap_or(false))
            .count();
        let summary = if failed == 0 {
            format!("{}/{} targets valid", targets.len(), targets.len())
        } else {
            format!("{failed}/{} targets failed validation", targets.len())
        };
        Ok(CliCheck {
            ok: output.ok && failed == 0,
            summary,
        })
    }

    fn doctor_check(&self) -> Result<CliCheck, String> {
        let output = self.run_json(&["config", "doctor"])?;
        let issues = output
            .json
            .get("issueCount")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let remaining = output
            .json
            .get("remainingCount")
            .and_then(Value::as_u64)
            .unwrap_or(issues);
        Ok(CliCheck {
            ok: output.ok && issues == 0,
            summary: format!("{issues} issues, {remaining} remaining"),
        })
    }
}

/// Fixed diagnostic commands exposed by the Maint Desk debug page.
///
/// Arbitrary subcommands or extra arguments are intentionally not accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DebugCommand {
    Capabilities,
    Schema,
    QuickAudit,
    ConfigValidate,
    ConfigDoctor,
}

impl DebugCommand {
    pub const ALL: [Self; 5] = [
        Self::Capabilities,
        Self::Schema,
        Self::QuickAudit,
        Self::ConfigValidate,
        Self::ConfigDoctor,
    ];

    #[must_use]
    pub fn args(self) -> &'static [&'static str] {
        match self {
            Self::Capabilities => &["capabilities"],
            Self::Schema => &["schema"],
            Self::QuickAudit => &["audit", "--scope", "Quick"],
            Self::ConfigValidate => &["config", "validate"],
            Self::ConfigDoctor => &["config", "doctor"],
        }
    }
}

#[derive(Debug, Clone)]
pub struct CliOutput {
    pub ok: bool,
    pub exit_code: i32,
    pub json: Value,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliCheck {
    pub ok: bool,
    pub summary: String,
}

/// Snapshot consumed by the first-run wizard page.
#[derive(Debug, Clone)]
pub struct OnboardingProbe {
    pub initialized: bool,
    pub version: String,
    pub maint_home: String,
    pub out_dir: String,
    pub platform: String,
    pub degraded: Vec<String>,
    pub validate: Option<CliCheck>,
    pub doctor: Option<CliCheck>,
    pub legacy_v4_hint: bool,
}

fn string_field(value: &Value, key: &str) -> String {
    value
        .get(key)
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned()
}

fn legacy_v4_hint_at(home: &Path) -> bool {
    let Ok(raw) = std::fs::read_to_string(home.join(maint_core::config::catalog::REL_POLICY_JSON))
    else {
        return false;
    };
    let Ok(value) = serde_json::from_str::<Value>(&raw) else {
        return false;
    };
    value
        .get("version")
        .and_then(Value::as_str)
        .is_some_and(|version| version == "4" || version.starts_with("4."))
}
