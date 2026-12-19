use maint_core::config::{OutPaths, Policy, expand_env_vars};
use maint_core::error::Result;
use maint_core::sync::{read_json_no_bom, write_atomic_utf8};
use maint_observe::session_lifecycle::{SessionLifecycleState, invalidate_session_lifecycle_cache};
use serde::Serialize;
use serde_json::{Value, json};
use std::path::Path;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MemoryBridgeSyncOutcome {
    pub ok: bool,
    pub skipped: bool,
    pub status: String,
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub report: Option<Value>,
}

pub(super) fn save_session_lifecycle_state(
    out_dir: &Path,
    state: &SessionLifecycleState,
) -> Result<()> {
    let p = OutPaths::new(out_dir).session_lifecycle_state();
    let mut rec = state.clone();
    rec.schema = 1;
    let mut raw = serde_json::to_string(&rec)?;
    raw.push('\n');
    write_atomic_utf8(&p, &raw)?;
    invalidate_session_lifecycle_cache();
    Ok(())
}

/// Invoke `memory_bridge_sync.py` (`sync-memory-bridge`) with neutral path resolution & bounded insertion limits.
pub fn run_memory_bridge_sync(
    main_dir: &Path,
    out_dir: &Path,
    policy: &Policy,
    apply: bool,
    all_repos: bool,
    wake_gpu: bool,
    max_insert: usize,
) -> Result<MemoryBridgeSyncOutcome> {
    let script_opt = policy.resolved_memory_bridge_script(main_dir);
    let Some(script) = script_opt else {
        return Ok(MemoryBridgeSyncOutcome {
            ok: true,
            skipped: true,
            status: "SKIPPED".to_owned(),
            exit_code: 0,
            stdout: json!({"ok":true,"status":"SKIPPED","reason":"memory_bridge disabled or script missing"}).to_string(),
            stderr: String::new(),
            report: None,
        });
    };
    let py_raw = expand_env_vars(&policy.memory_bridge.python_bin);
    let py_trimmed = py_raw.trim();
    let py_cmd = if py_trimmed.is_empty() {
        "python".to_owned()
    } else {
        py_trimmed.to_owned()
    };
    let py_is_path = py_cmd.contains('\\') || py_cmd.contains('/');
    if py_is_path && !Path::new(&py_cmd).is_file() {
        return Ok(MemoryBridgeSyncOutcome {
            ok: true,
            skipped: true,
            status: "SKIPPED".to_owned(),
            exit_code: 0,
            stdout:
                json!({"ok":true,"status":"SKIPPED","reason":"memory_bridge python_bin missing"})
                    .to_string(),
            stderr: String::new(),
            report: None,
        });
    }
    let pol_p = maint_core::HomePaths::new(main_dir).policy();
    let mut cmd = maint_core::platform_ports()
        .process_spawn
        .command_hidden(py_cmd.as_ref());
    cmd.env("PYTHONUTF8", "1")
        .env("PYTHONIOENCODING", "utf-8")
        .arg(&script)
        .arg("--out-dir")
        .arg(out_dir)
        .arg("--policy-json")
        .arg(&pol_p)
        .arg("--max-insert")
        .arg(max_insert.max(1).to_string());
    if apply {
        cmd.arg("--apply");
    }
    if all_repos {
        cmd.arg("--all-repos");
    }
    if wake_gpu {
        cmd.arg("--wake-gpu");
    }
    let out = cmd.output()?;
    let (stdout_s, stderr_s) = (
        maint_core::kernel_probe_port().decode_cli_bytes(&out.stdout),
        maint_core::kernel_probe_port().decode_cli_bytes(&out.stderr),
    );
    let combined = if stderr_s.trim().is_empty() {
        stdout_s.clone()
    } else {
        format!("{stdout_s}\n[stderr]\n{stderr_s}")
    };
    let _ = write_atomic_utf8(
        &out_dir.join("logs").join("memory-bridge-sync-last.log"),
        &combined,
    );
    let rep_p = out_dir
        .join("analytics")
        .join("sessions")
        .join("memory-bridge-sync-latest.json");
    let rep = if out.status.success() && rep_p.is_file() {
        read_json_no_bom::<Value>(&rep_p).ok()
    } else {
        None
    };
    let code = out.status.code().unwrap_or(1);
    Ok(MemoryBridgeSyncOutcome {
        ok: out.status.success(),
        skipped: false,
        status: if out.status.success() {
            "OK".to_owned()
        } else {
            "FAILED".to_owned()
        },
        exit_code: code,
        stdout: stdout_s,
        stderr: stderr_s,
        report: rep,
    })
}
