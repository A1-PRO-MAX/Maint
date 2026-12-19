use maint_core::math::round_n;
use maint_win32::os_env::{decode_win_cli_bytes, run_command_capture_bounded};

const WSL_AUDIT_SH: &str = include_str!("../../../assets/wsl_audit.sh");

#[derive(Debug, Clone, Default)]
pub struct WslWorktreeEntry {
    pub name: String,
    pub bytes: u64,
    pub last_date: String,
    pub dirty: u64,
    pub merged: String,
    pub git_type: String,
    pub main_repo: String,
}

#[derive(Debug, Clone, Default)]
pub struct WslAuditSnapshot {
    pub used_gb: f64,
    pub dev_gb: f64,
    pub oc_mb: Option<f64>,
    pub oc_events: Option<u64>,
    pub worktrees: Vec<WslWorktreeEntry>,
    pub vscode_server_old_mb: f64,
}

/// Parse pipe- and newline-delimited metrics emitted by `wsl_audit.sh`.
#[must_use]
pub fn parse_wsl_audit_output(out_s: &str) -> Option<WslAuditSnapshot> {
    let mut used_gb: Option<f64> = None;
    let mut dev_gb = 0.0_f64;
    let mut oc_mb: Option<f64> = None;
    let mut oc_events: Option<u64> = None;
    let mut worktrees = Vec::new();
    let mut vscode_server_old_bytes = 0u64;

    for raw_line in out_s.lines() {
        let trimmed_line = raw_line.trim();
        if let Some(rest) = trimmed_line.strip_prefix("WT|") {
            let cols: Vec<&str> = rest.split('|').collect();
            if cols.len() >= 7 {
                worktrees.push(WslWorktreeEntry {
                    name: cols[0].trim().to_owned(),
                    bytes: cols[1].trim().parse::<u64>().unwrap_or(0),
                    last_date: cols[2].trim().to_owned(),
                    dirty: cols[3].trim().parse::<u64>().unwrap_or(0),
                    merged: cols[4].trim().to_owned(),
                    git_type: cols[5].trim().to_owned(),
                    main_repo: cols[6].trim().to_owned(),
                });
            }
            continue;
        }
        if let Some(rest) = trimmed_line.strip_prefix("WSL_VSC_OLD|") {
            let cols: Vec<&str> = rest.split('|').collect();
            if cols.len() >= 3 {
                vscode_server_old_bytes = vscode_server_old_bytes
                    .saturating_add(cols[2].trim().parse::<u64>().unwrap_or(0));
            }
            continue;
        }
        for field in raw_line.split('|') {
            let trimmed = field.trim();
            if let Some((k, v)) = trimmed.split_once('=') {
                let val_clean = v.trim().trim_end_matches(['G', 'g', 'B', 'b']);
                match k.trim() {
                    "WSL_USED_GB" => {
                        if let Ok(parsed) = val_clean.parse::<f64>() {
                            used_gb = Some(round_n(parsed, 2));
                        }
                    }
                    "DEV_BYTES" => {
                        if let Ok(bytes) = v.trim().parse::<f64>() {
                            dev_gb = round_n(bytes / 1_073_741_824.0, 2);
                        }
                    }
                    "WSL_OC_BYTES" => {
                        if let Ok(bytes) = v.trim().parse::<f64>() {
                            oc_mb = Some(round_n(bytes / 1_048_576.0, 1));
                        }
                    }
                    "WSL_OC_EVENT" => {
                        if let Ok(cnt) = v.trim().parse::<i64>() {
                            oc_events = u64::try_from(cnt).ok();
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    used_gb.map(|u| WslAuditSnapshot {
        used_gb: u,
        dev_gb,
        oc_mb,
        oc_events,
        worktrees,
        vscode_server_old_mb: round_n(vscode_server_old_bytes as f64 / 1_048_576.0, 1),
    })
}

fn shell_single_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

pub(in crate::audit) fn run_wsl_audit_script(
    distro: &str,
    wg: &maint_core::config::WslGovCfg,
) -> Option<WslAuditSnapshot> {
    let ws_joined = wg
        .workspace_roots
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(":");
    let db_joined = wg
        .agent_db_probes
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(":");
    let tmp_joined = wg
        .temp_patterns
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(":");
    let def_branch = if wg.default_branch.trim().is_empty() {
        "main"
    } else {
        wg.default_branch.trim()
    };
    let mut script = format!(
        "export MAINT_WSL_WORKSPACES={}\nexport MAINT_WSL_DB_PROBES={}\nexport MAINT_WSL_TEMP_PATTERNS={}\nexport MAINT_WSL_DEFAULT_BRANCH={}\n",
        shell_single_quote(&ws_joined),
        shell_single_quote(&db_joined),
        shell_single_quote(&tmp_joined),
        shell_single_quote(def_branch),
    );
    script.push_str(WSL_AUDIT_SH);
    let (_, raw_buf) = run_command_capture_bounded(
        maint_core::config::catalog::EXE_WSL,
        &["-d", distro, "--", "sh", "-s"],
        Some(script.as_bytes()),
        std::time::Duration::from_secs(
            maint_core::config::catalog::DEFAULT_WSL_NET_AUDIT_TIMEOUT_SEC,
        ),
    )?;
    let out_s = decode_win_cli_bytes(&raw_buf);
    parse_wsl_audit_output(&out_s)
}
