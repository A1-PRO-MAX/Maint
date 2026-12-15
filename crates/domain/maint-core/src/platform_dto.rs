//! Shared OS-agnostic platform DTOs promoted out of OS adapter crates (`maint-win32` / `maint-posix`).
//!
//! Enables `maint-observe`, `maint-remediate`, `maint-ops`, and future custom Rust-OS adapters
//! to exchange typed storage, telemetry, network, and scheduling snapshots without coupling to
//! any concrete OS FFI crate.

use serde::{Deserialize, Serialize};

/// Traversal backend selector for volume/directory scanning (`Auto` selects the fastest OS-native
/// index such as NTFS MFT FRN when privileged, transparently falling back to `WorkstealDirWalk`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VolumeScanBackend {
    #[default]
    Auto,
    MftUsnEnum,
    WorkstealDirWalk,
}

/// OS-neutral mounted volume / drive capacity summary (`drive` holds `"C:"` on Windows,
/// `"/"` / `"/home"` on POSIX, or `"sys://"` on custom Rust OSes).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VolumeSpaceInfo {
    pub drive: String,
    pub fs: String,
    pub size_gb: f64,
    pub free_gb: f64,
    pub free_pct: f64,
    pub used_pct: f64,
}

/// OS-neutral fast memory & commit telemetry snapshot.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct OsMemoryQuick {
    pub total_gb: f64,
    pub available_gb: f64,
    pub used_gb: f64,
    pub commit_gb: f64,
    pub commit_limit_gb: f64,
    pub commit_peak_gb: f64,
    pub commit_pct: f64,
    pub non_paged_gb: f64,
    pub paged_gb: f64,
    pub kernel_total_gb: f64,
    pub system_cache_gb: f64,
    pub handle_count: u32,
    pub process_count: u32,
    pub thread_count: u32,
    pub pagefile_alloc_mb: u64,
    pub pagefile_used_mb: u64,
}

/// OS-neutral listening TCP socket entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TcpListenerRow {
    pub local_addr: String,
    pub local_port: u16,
    pub pid: u32,
}

/// Transparent file compression capability state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileCompressionState {
    Uncompressed,
    Compressed,
    Unsupported,
}

/// Audit execution scope selector shared across CLI, MCP, and read-only audit runners.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuditScope {
    Quick,
    Full,
    Security,
    Network,
    Context,
}

impl AuditScope {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Quick => "Quick",
            Self::Full => "Full",
            Self::Security => "Security",
            Self::Network => "Network",
            Self::Context => "Context",
        }
    }
}

/// Remediation plan generation target selector shared across CLI, MCP, and `plan_engine`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlanTarget {
    Clean,
    Autogc,
    Dedup,
    Sessions,
    All,
}

impl PlanTarget {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Clean => "clean",
            Self::Autogc => "autogc",
            Self::Dedup => "dedup",
            Self::Sessions => "sessions",
            Self::All => "all",
        }
    }
}

/// Result row for isolated process-alias synchronization (portable DTO shared with OS adapters).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ProcessAliasSyncItem {
    pub source_exe: String,
    pub alias_exe: String,
    pub action: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// OS-neutral quick memory cache regime classifier when only instantaneous memory telemetry
/// (`available_gb`, `commit_pct`) is sampled without an active kernel counter delta window.
#[must_use]
pub fn quick_mem_cache_regime(
    available_gb: f64,
    cfg: &crate::config::RuntimeMonCfg,
) -> (bool, &'static str) {
    let nz = |v: f64, d: f64| if v > 0.0 { v } else { d };
    let sb_warn = nz(cfg.standby_warn_gb, 4.0);
    let sb_max_fz = nz(cfg.standby_squeeze_max_free_zero_gb, 2.0);
    let sb_max_av = nz(cfg.standby_squeeze_max_avail_gb, 8.0);
    let standby_squeezed = 0.0 < sb_warn && 0.0 < sb_max_fz && available_gb < sb_max_av;
    (standby_squeezed, "IDLE_NO_COPYREAD")
}
