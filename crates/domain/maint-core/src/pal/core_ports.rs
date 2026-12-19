use crate::error::Result;
use crate::utc_time::UtcTimestamp;
use std::path::{Path, PathBuf};

/// Named synchronization lock abstraction decoupling core logic from OS mutex primitives.
pub trait LockPort: Send + Sync {
    fn with_lock(
        &self,
        name: &str,
        timeout_ms: u32,
        action: &mut dyn FnMut() -> Result<()>,
    ) -> Result<()>;
}

/// Monotonic/wall-clock UTC source enabling deterministic replay in tests.
pub trait ClockPort: Send + Sync {
    fn now_utc(&self) -> UtcTimestamp;
}

/// Directory entry metadata exposed through [`FileSystemPort`] without leaking OS specifics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirEntryMeta {
    pub name: String,
    pub is_dir: bool,
    pub size_bytes: u64,
    pub modified_utc: UtcTimestamp,
    /// Optional physical on-disk footprint when available from kernel enumeration.
    pub physical_bytes: Option<u64>,
    /// Raw OS file attributes bitmask (`0` when synthesized in tests/POSIX).
    pub file_attributes: u32,
    /// 128-bit volume-local file identifier (`0` when unavailable).
    pub file_id_128: u128,
}

impl DirEntryMeta {
    #[must_use]
    pub fn simple(name: String, is_dir: bool, size_bytes: u64, modified_utc: UtcTimestamp) -> Self {
        Self {
            name,
            is_dir,
            size_bytes,
            modified_utc,
            physical_bytes: None,
            file_attributes: 0,
            file_id_128: 0,
        }
    }
}

/// Read-only filesystem metadata probe abstraction for testable cleaners and scanners.
pub trait FileSystemPort: Send + Sync {
    fn exists(&self, path: &Path) -> bool;
    fn is_dir(&self, path: &Path) -> bool;
    fn is_file(&self, path: &Path) -> bool;
    fn read_to_string(&self, path: &Path) -> Result<String>;
    fn read_dir_entries(&self, path: &Path) -> Result<Vec<DirEntryMeta>>;
}

/// Metadata entry yielded by [`KernelPathProbePort::walk_tree`].
#[derive(Debug, Clone, Copy)]
pub struct KernelEntryInfo<'a> {
    pub path: &'a Path,
    pub name: &'a str,
    pub is_dir: bool,
    pub is_compressed: bool,
    pub size_bytes: u64,
    pub physical_bytes: u64,
    pub modified_utc: Option<UtcTimestamp>,
}

/// Directory footprint summary returned by [`KernelPathProbePort::get_dir_stats`].
#[derive(Debug, Clone, Copy, Default)]
pub struct KernelDirStats {
    pub file_count: u64,
    pub logical_bytes: u64,
    pub physical_bytes: u64,
    pub max_write_ft: u64,
}

/// Physical file footprint summary returned by [`KernelPathProbePort::stat_file_physical`].
#[derive(Debug, Clone, Copy, Default)]
pub struct KernelFileStat {
    pub logical: u64,
    pub physical: u64,
    pub is_compressed: bool,
    pub mtime_secs: f64,
}

/// Platform-injected kernel filesystem/process helpers decoupling `maint-sessions` from OS-specific crates.
pub trait KernelPathProbePort: Send + Sync {
    fn is_file_locked(&self, path: &Path) -> bool;
    fn sqlite_has_active_sidecar(&self, db_path: &Path) -> bool;
    fn stat_file_physical(&self, path: &Path) -> KernelFileStat;
    fn get_dir_stats(&self, root: &Path, compute_physical: bool) -> KernelDirStats;
    fn filetime_to_utc(&self, filetime: u64) -> Option<UtcTimestamp>;
    fn decode_cli_bytes(&self, bytes: &[u8]) -> String;
    fn query_self_process_resources(&self) -> crate::platform_dto::SelfProcessResourceSnapshot {
        crate::platform_dto::SelfProcessResourceSnapshot::default()
    }
    fn run_command_capture_bounded(
        &self,
        program: &str,
        args: &[&str],
        timeout_ms: u32,
        max_bytes: usize,
    ) -> Option<(bool, Vec<u8>)>;
    fn walk_tree(
        &self,
        root: &Path,
        include_files: bool,
        max_depth: Option<u32>,
        visitor: &mut dyn FnMut(&KernelEntryInfo<'_>),
    );
}

/// Portable HTTP response payload returned through [`HttpClientPort`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpPortResponse {
    pub status: u32,
    pub body: Vec<u8>,
}

/// Platform-injected HTTP client abstraction decoupling telemetry/probe layers from WinHTTP FFI.
pub trait HttpClientPort: Send + Sync {
    fn request(
        &self,
        method: &str,
        url: &str,
        proxy_host_port: Option<&str>,
        extra_headers: Option<&str>,
        timeout_ms: i32,
        policy: &crate::config::HttpClientPolicyCfg,
    ) -> Result<HttpPortResponse>;

    fn post_json(
        &self,
        url: &str,
        proxy_host_port: Option<&str>,
        json_body: &str,
        extra_headers: Option<&str>,
        timeout_ms: i32,
        policy: &crate::config::HttpClientPolicyCfg,
    ) -> Result<HttpPortResponse>;

    /// Stream an HTTP(S) GET response incrementally (used for zero-polling reverse-SSE wakeups).
    fn stream_get(
        &self,
        _url: &str,
        _extra_headers: Option<&str>,
        _timeout_ms: i32,
        _policy: &crate::config::HttpClientPolicyCfg,
        _stop: &std::sync::atomic::AtomicBool,
        _on_chunk: &mut dyn FnMut(&[u8]) -> std::io::Result<bool>,
    ) -> Result<u32> {
        Err(crate::error::MaintError::Io(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "streaming HTTP GET not implemented by active HttpClientPort",
        )))
    }
}

/// Platform-injected process privilege probe decoupling OS-agnostic logic from Win32 token APIs.
pub trait PrivilegePort: Send + Sync {
    fn is_elevated(&self) -> bool;
}

/// Open, self-describing platform identity allowing any OS (Windows, POSIX, or a brand-new
/// custom Rust OS) to describe its identity and path semantics without closed enums.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlatformIdentity {
    pub id: &'static str,
    pub family: &'static str,
    pub is_native: bool,
    pub path_style: maint_primitives::PathStyle,
    pub exe_suffix: &'static str,
}

impl PlatformIdentity {
    pub const STD_FALLBACK: Self = Self {
        id: "std-fallback",
        family: "portable",
        is_native: false,
        path_style: maint_primitives::PathStyle::for_separator(std::path::MAIN_SEPARATOR),
        exe_suffix: std::env::consts::EXE_SUFFIX,
    };
}

/// Typed capability unavailability reason for progressive OS bring-up.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapabilityUnavailable {
    pub capability: &'static str,
    pub platform_id: &'static str,
    pub reason: String,
}

/// Typed return envelope for optional platform ports that may be unsupported on minimal/custom OSes.
#[derive(Debug)]
pub enum PortOutcome<T> {
    Ok(T),
    Unsupported(CapabilityUnavailable),
    Err(crate::error::MaintError),
}

/// OS CSPRNG entropy provider (decouples token/nonce generation from Win32 BCrypt / POSIX getrandom).
pub trait EntropyPort: Send + Sync {
    fn fill_csprng_bytes(&self, out: &mut [u8]) -> bool;
}

/// Transport-neutral pollable local IPC bus listener (Named Pipe on Win32, UDS on POSIX,
/// Capability IPC / Shared-Memory RingBuffer on custom Rust OSes).
pub trait IpcBusListener: Send {
    fn poll_accept_all(&mut self) -> Vec<u64>;
    fn poll_inbound_client_lines(&mut self) -> Vec<(u64, String)>;
    fn try_push_to_client(&mut self, client_id: u64, line: &str) -> bool;
    fn client_ids(&self) -> Vec<u64>;
    fn is_client_connected(&self) -> bool;
}

/// Factory port binding a local IPC bus endpoint by URI/path without hardcoding Pipe or Socket APIs.
pub trait IpcBusListenerPort: Send + Sync {
    fn bind(&self, endpoint: &str) -> Result<Box<dyn IpcBusListener>>;
    fn supported_schemes(&self) -> &'static [&'static str];
}

/// Platform-injected daemon status & reload control port decoupling Open Bus / Ops from Win32 IPC.
pub trait DaemonControlPort: Send + Sync {
    fn build_daemon_status_payload(&self, main_dir: &Path, out_dir: &Path) -> serde_json::Value;
    fn signal_reload(&self, _out_dir: &Path) -> PortOutcome<()> {
        PortOutcome::Unsupported(CapabilityUnavailable {
            capability: "daemon_reload",
            platform_id: super::platform_ports().identity.id,
            reason: "daemon reload signaling not implemented by active platform port".to_owned(),
        })
    }
    /// Signal the resident daemon wake handle (`NamedEvent` / IPC) for immediate out-of-sleep wakeup.
    fn signal_wake(&self, _wake_target: &str) -> PortOutcome<bool> {
        PortOutcome::Unsupported(CapabilityUnavailable {
            capability: "daemon_wake",
            platform_id: super::platform_ports().identity.id,
            reason: "daemon wake signaling not implemented by active platform port".to_owned(),
        })
    }
}

/// Platform-injected host path defaults, semantic anchor table, protected root declarations, and open IPC endpoint validation.
pub trait HostPathsPort: Send + Sync {
    fn default_data_dir(&self) -> PathBuf;
    fn default_system_root(&self) -> String {
        "/".to_owned()
    }
    fn user_dirs(&self) -> crate::discovery::HostUserDirs {
        let home = std::env::var("HOME")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .unwrap_or_default();
        let config_dir = std::env::var("XDG_CONFIG_HOME")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                if home.as_os_str().is_empty() {
                    PathBuf::new()
                } else {
                    home.join(".config")
                }
            });
        let data_dir = std::env::var("XDG_DATA_HOME")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                if home.as_os_str().is_empty() {
                    PathBuf::new()
                } else {
                    home.join(".local").join("share")
                }
            });
        let cache_dir = std::env::var("XDG_CACHE_HOME")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                if home.as_os_str().is_empty() {
                    PathBuf::new()
                } else {
                    home.join(".cache")
                }
            });
        crate::discovery::HostUserDirs {
            home,
            config_dir,
            data_dir,
            cache_dir,
        }
    }
    fn resolve_anchor_table(&self) -> crate::rules::HostAnchorTable {
        let u = self.user_dirs();
        let mut table = crate::rules::HostAnchorTable::new();
        table.set(
            crate::rules::SemanticAnchor::SystemRoot,
            PathBuf::from(self.default_system_root()),
        );
        table.set(
            crate::rules::SemanticAnchor::SystemTemp,
            std::env::temp_dir(),
        );
        table.set(crate::rules::SemanticAnchor::UserHome, u.home);
        table.set(crate::rules::SemanticAnchor::UserConfig, u.config_dir);
        table.set(crate::rules::SemanticAnchor::UserData, u.data_dir);
        table.set(crate::rules::SemanticAnchor::UserCache, u.cache_dir);
        table
    }
    fn protected_system_roots(&self) -> &'static [&'static str] {
        &[]
    }
    fn validate_ipc_endpoint(&self, endpoint: &str) -> Result<()> {
        super::validate_open_ipc_endpoint(endpoint)
    }
    fn restrict_secret_permissions(&self, _path: &Path) -> Result<()> {
        Ok(())
    }
}
