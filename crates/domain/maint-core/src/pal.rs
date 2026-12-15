use crate::error::{MaintError, Result};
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

/// Run `action` under the active platform's named lock (`LockPort::with_lock`), returning its typed value.
pub fn with_named_lock<T>(
    name: &str,
    timeout_ms: u32,
    action: impl FnOnce() -> Result<T>,
) -> Result<T> {
    let mut act = Some(action);
    let mut slot: Option<T> = None;
    platform_ports().lock.with_lock(name, timeout_ms, &mut || {
        if let Some(f) = act.take() {
            slot = Some(f()?);
        }
        Ok(())
    })?;
    slot.ok_or_else(|| MaintError::InvalidConfig("lock action did not execute".to_owned()))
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

/// Live OS filesystem adapter implementing [`FileSystemPort`].
#[derive(Debug, Default, Clone, Copy)]
pub struct StdFileSystemPort;

impl FileSystemPort for StdFileSystemPort {
    fn exists(&self, path: &Path) -> bool {
        path.exists()
    }

    fn is_dir(&self, path: &Path) -> bool {
        path.is_dir()
    }

    fn is_file(&self, path: &Path) -> bool {
        path.is_file()
    }

    fn read_to_string(&self, path: &Path) -> Result<String> {
        std::fs::read_to_string(path).map_err(|source| crate::error::MaintError::IoPath {
            path: path.to_path_buf(),
            source,
        })
    }

    fn read_dir_entries(&self, path: &Path) -> Result<Vec<DirEntryMeta>> {
        let rd = std::fs::read_dir(path).map_err(|source| crate::error::MaintError::IoPath {
            path: path.to_path_buf(),
            source,
        })?;
        let mut out = Vec::new();
        for ent in rd.flatten() {
            let ent_path = ent.path();
            let Ok(meta) = std::fs::symlink_metadata(&ent_path) else {
                continue;
            };
            if meta.file_type().is_symlink()
                || platform_ports().fs_volume.is_reparse_or_symlink(&ent_path)
            {
                continue;
            }
            let file_attributes = 0_u32;
            let modified_utc = meta
                .modified()
                .ok()
                .map(UtcTimestamp::from)
                .unwrap_or_else(UtcTimestamp::now);
            out.push(DirEntryMeta {
                name: ent.file_name().to_string_lossy().into_owned(),
                is_dir: meta.is_dir(),
                size_bytes: meta.len(),
                modified_utc,
                physical_bytes: None,
                file_attributes,
                file_id_128: 0,
            });
        }
        Ok(out)
    }
}

/// Default lock-free adapter for headless / single-process unit contexts.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopLockPort;

impl LockPort for NoopLockPort {
    fn with_lock(
        &self,
        _name: &str,
        _timeout_ms: u32,
        action: &mut dyn FnMut() -> Result<()>,
    ) -> Result<()> {
        action()
    }
}

/// Default wall-clock adapter backed by `UtcTimestamp::now()`.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClockPort;

impl ClockPort for SystemClockPort {
    fn now_utc(&self) -> UtcTimestamp {
        UtcTimestamp::now()
    }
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

/// Portable std-only fallback [`KernelPathProbePort`] (active on Linux/tests when no Win32 port is registered).
#[derive(Debug, Default, Clone, Copy)]
pub struct StdKernelPathProbePort;

impl KernelPathProbePort for StdKernelPathProbePort {
    fn is_file_locked(&self, _path: &Path) -> bool {
        false
    }

    fn sqlite_has_active_sidecar(&self, db_path: &Path) -> bool {
        let is_db = db_path
            .extension()
            .and_then(|s| s.to_str())
            .is_some_and(|ext| {
                ext.eq_ignore_ascii_case("db")
                    || ext.eq_ignore_ascii_case("sqlite")
                    || ext.eq_ignore_ascii_case("sqlite3")
            });
        if !is_db {
            return false;
        }
        let Some(fname) = db_path.file_name().and_then(|s| s.to_str()) else {
            return false;
        };
        let parent = db_path.parent().unwrap_or_else(|| Path::new("."));
        ["-wal", "-shm", "-journal"].iter().any(|suffix| {
            let p = parent.join(format!("{fname}{suffix}"));
            std::fs::metadata(p).is_ok_and(|m| m.len() > 0)
        })
    }

    fn stat_file_physical(&self, path: &Path) -> KernelFileStat {
        let Ok(meta) = std::fs::symlink_metadata(path) else {
            return KernelFileStat::default();
        };
        let mtime_secs = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map_or(0.0, |d| d.as_secs_f64());
        KernelFileStat {
            logical: meta.len(),
            physical: meta.len(),
            is_compressed: false,
            mtime_secs,
        }
    }

    fn get_dir_stats(&self, root: &Path, _compute_physical: bool) -> KernelDirStats {
        let mut out = KernelDirStats::default();
        let mut stack = vec![root.to_path_buf()];
        while let Some(dir) = stack.pop() {
            let Ok(rd) = std::fs::read_dir(&dir) else {
                continue;
            };
            for ent in rd.flatten() {
                let p = ent.path();
                let Ok(meta) = std::fs::symlink_metadata(&p) else {
                    continue;
                };
                if meta.file_type().is_symlink() {
                    continue;
                }
                if meta.is_dir() {
                    stack.push(p);
                } else {
                    out.file_count = out.file_count.saturating_add(1);
                    out.logical_bytes = out.logical_bytes.saturating_add(meta.len());
                    out.physical_bytes = out.physical_bytes.saturating_add(meta.len());
                }
            }
        }
        out
    }

    fn filetime_to_utc(&self, filetime: u64) -> Option<UtcTimestamp> {
        const TICKS_PER_SEC: i64 = 10_000_000;
        const EPOCH_DIFF_SECS: i64 = 11_644_473_600;
        if filetime == 0 {
            return None;
        }
        let ticks = i64::try_from(filetime).ok()?;
        let secs = ticks / TICKS_PER_SEC - EPOCH_DIFF_SECS;
        let nanos = u32::try_from((ticks % TICKS_PER_SEC) * 100).unwrap_or(0);
        UtcTimestamp::from_timestamp(secs, nanos)
    }

    fn decode_cli_bytes(&self, bytes: &[u8]) -> String {
        String::from_utf8_lossy(bytes).into_owned()
    }

    fn query_self_process_resources(&self) -> crate::platform_dto::SelfProcessResourceSnapshot {
        crate::platform_dto::SelfProcessResourceSnapshot::default()
    }

    fn run_command_capture_bounded(
        &self,
        _program: &str,
        _args: &[&str],
        _timeout_ms: u32,
        _max_bytes: usize,
    ) -> Option<(bool, Vec<u8>)> {
        None
    }

    fn walk_tree(
        &self,
        root: &Path,
        include_files: bool,
        max_depth: Option<u32>,
        visitor: &mut dyn FnMut(&KernelEntryInfo<'_>),
    ) {
        let mut stack = vec![(root.to_path_buf(), 0_u32)];
        while let Some((dir, depth)) = stack.pop() {
            if max_depth.is_some_and(|lim| depth >= lim) {
                continue;
            }
            let Ok(rd) = std::fs::read_dir(&dir) else {
                continue;
            };
            for ent in rd.flatten() {
                let p = ent.path();
                let Ok(meta) = std::fs::symlink_metadata(&p) else {
                    continue;
                };
                if meta.file_type().is_symlink() {
                    continue;
                }
                let name = ent.file_name().to_string_lossy().into_owned();
                let is_dir = meta.is_dir();
                let mtime = meta.modified().ok().map(UtcTimestamp::from);
                if is_dir {
                    visitor(&KernelEntryInfo {
                        path: &p,
                        name: &name,
                        is_dir: true,
                        is_compressed: false,
                        size_bytes: 0,
                        physical_bytes: 0,
                        modified_utc: mtime,
                    });
                    stack.push((p, depth.saturating_add(1)));
                } else if include_files {
                    visitor(&KernelEntryInfo {
                        path: &p,
                        name: &name,
                        is_dir: false,
                        is_compressed: false,
                        size_bytes: meta.len(),
                        physical_bytes: meta.len(),
                        modified_utc: mtime,
                    });
                }
            }
        }
    }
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

/// Portable std-only fallback [`HttpClientPort`] (returns `Unsupported` when no OS HTTP adapter is bound).
#[derive(Debug, Default, Clone, Copy)]
pub struct StdHttpClientPort;

impl HttpClientPort for StdHttpClientPort {
    fn request(
        &self,
        _method: &str,
        _url: &str,
        _proxy_host_port: Option<&str>,
        _extra_headers: Option<&str>,
        _timeout_ms: i32,
        _policy: &crate::config::HttpClientPolicyCfg,
    ) -> Result<HttpPortResponse> {
        Err(crate::error::MaintError::Io(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "no native HttpClientPort registered for current platform",
        )))
    }

    fn post_json(
        &self,
        _url: &str,
        _proxy_host_port: Option<&str>,
        _json_body: &str,
        _extra_headers: Option<&str>,
        _timeout_ms: i32,
        _policy: &crate::config::HttpClientPolicyCfg,
    ) -> Result<HttpPortResponse> {
        Err(crate::error::MaintError::Io(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "no native HttpClientPort registered for current platform",
        )))
    }
}

/// Platform-injected process privilege probe decoupling OS-agnostic logic from Win32 token APIs.
pub trait PrivilegePort: Send + Sync {
    fn is_elevated(&self) -> bool;
}

/// Portable std-only fallback [`PrivilegePort`] (fail-closed `false`).
#[derive(Debug, Default, Clone, Copy)]
pub struct StdPrivilegePort;

impl PrivilegePort for StdPrivilegePort {
    fn is_elevated(&self) -> bool {
        false
    }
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
    Err(MaintError),
}

/// OS CSPRNG entropy provider (decouples token/nonce generation from Win32 BCrypt / POSIX getrandom).
pub trait EntropyPort: Send + Sync {
    fn fill_csprng_bytes(&self, out: &mut [u8]) -> bool;
}

/// Portable fallback [`EntropyPort`] (returns `false`, signaling caller to apply deterministic fallback).
#[derive(Debug, Default, Clone, Copy)]
pub struct StdEntropyPort;

impl EntropyPort for StdEntropyPort {
    fn fill_csprng_bytes(&self, _out: &mut [u8]) -> bool {
        false
    }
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

/// Portable fallback [`IpcBusListenerPort`] reporting unsupported IPC binding.
#[derive(Debug, Default, Clone, Copy)]
pub struct StdIpcBusListenerPort;

impl IpcBusListenerPort for StdIpcBusListenerPort {
    fn bind(&self, endpoint: &str) -> Result<Box<dyn IpcBusListener>> {
        Err(MaintError::InvalidConfig(format!(
            "no native IpcBusListenerPort registered for endpoint `{endpoint}`"
        )))
    }

    fn supported_schemes(&self) -> &'static [&'static str] {
        &[]
    }
}

/// Platform-injected daemon status & reload control port decoupling Open Bus / Ops from Win32 IPC.
pub trait DaemonControlPort: Send + Sync {
    fn build_daemon_status_payload(&self, main_dir: &Path, out_dir: &Path) -> serde_json::Value;
    fn signal_reload(&self, _out_dir: &Path) -> PortOutcome<()> {
        PortOutcome::Unsupported(CapabilityUnavailable {
            capability: "daemon_reload",
            platform_id: platform_ports().identity.id,
            reason: "daemon reload signaling not implemented by active platform port".to_owned(),
        })
    }
    /// Signal the resident daemon wake handle (`NamedEvent` / IPC) for immediate out-of-sleep wakeup.
    fn signal_wake(&self, _wake_target: &str) -> PortOutcome<bool> {
        PortOutcome::Unsupported(CapabilityUnavailable {
            capability: "daemon_wake",
            platform_id: platform_ports().identity.id,
            reason: "daemon wake signaling not implemented by active platform port".to_owned(),
        })
    }
}

/// Portable fallback [`DaemonControlPort`] returning minimal structured status without OS FFI.
#[derive(Debug, Default, Clone, Copy)]
pub struct StdDaemonControlPort;

impl DaemonControlPort for StdDaemonControlPort {
    fn build_daemon_status_payload(&self, main_dir: &Path, out_dir: &Path) -> serde_json::Value {
        serde_json::json!({
            "ok": true,
            "platform": platform_ports().identity.id,
            "mainDir": main_dir.display().to_string(),
            "outDir": out_dir.display().to_string(),
            "sysDaemon": { "running": false, "pids": [] },
            "userDaemon": { "running": false, "pids": [] },
            "daemons": []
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
        validate_open_ipc_endpoint(endpoint)
    }
    fn restrict_secret_permissions(&self, _path: &Path) -> Result<()> {
        Ok(())
    }
}

/// Validate an open IPC endpoint string (Windows `\\.\pipe\Maint*`, POSIX `*.sock`, or open URI
/// schemes `pipe://`, `unix://`, `ipc://`, `chan://`, `ring://`), rejecting traversal & control chars.
pub fn validate_open_ipc_endpoint(endpoint: &str) -> Result<()> {
    let trimmed = endpoint.trim();
    if trimmed.is_empty() || trimmed.contains("..") || trimmed.chars().any(char::is_control) {
        return Err(MaintError::InvalidConfig(format!(
            "IPC endpoint contains empty/traversal/control characters: `{endpoint}`"
        )));
    }
    let low = trimmed.to_ascii_lowercase();
    let valid_win_pipe = low.starts_with(r"\\.\pipe\maint");
    let valid_uri = low.starts_with("pipe://")
        || low.starts_with("unix://")
        || low.starts_with("ipc://")
        || low.starts_with("chan://")
        || low.starts_with("ring://");
    let valid_sock = low.ends_with(".sock") && (trimmed.starts_with('/') || trimmed.contains('/'));
    if valid_win_pipe || valid_uri || valid_sock {
        return Ok(());
    }
    Err(MaintError::InvalidConfig(format!(
        "telemetry_digest.push.pipe_name must be `\\\\.\\pipe\\Maint*`, `*.sock`, or an open IPC URI (`pipe://`, `unix://`, `ipc://`, `chan://`, `ring://`; got `{trimmed}`)"
    )))
}

/// Portable std-only [`HostPathsPort`] resolving XDG / HOME cleanly without OS-specific env literals.
#[derive(Debug, Default, Clone, Copy)]
pub struct StdHostPathsPort;

impl HostPathsPort for StdHostPathsPort {
    fn default_data_dir(&self) -> PathBuf {
        if let Ok(xdg) = std::env::var("XDG_DATA_HOME")
            && !xdg.trim().is_empty()
        {
            return PathBuf::from(xdg).join("maint");
        }
        if let Ok(home) = std::env::var("HOME")
            && !home.trim().is_empty()
        {
            return PathBuf::from(home)
                .join(".local")
                .join("share")
                .join("maint");
        }
        std::env::temp_dir().join("maint")
    }
}

/// Platform profile metadata port supplying OS-specific path templates, protected lists, and release triple
/// so `maint-core` remains 100% free of hardcoded OS defaults.
pub trait PlatformProfilePort: Send + Sync {
    fn default_out_dir_expr(&self) -> &'static str {
        "$HOME/.local/share/maint"
    }
    fn default_network_root_expr(&self) -> &'static str {
        "$HOME/.local/share/maint/network"
    }
    fn default_ipc_endpoint(&self) -> &'static str {
        "unix:///tmp/maint-telemetry-v1.sock"
    }
    fn target_bundle_triple(&self) -> &'static str {
        "portable"
    }
    fn default_protected_user_prefixes(&self) -> &'static [&'static str] {
        &["~/Documents", "~/Downloads"]
    }
    fn shallow_system_roots(&self) -> &'static [&'static str] {
        &[]
    }
    fn protected_process_stems(&self) -> &'static [&'static str] {
        &["maint", "maint-dev", "maintd-user", "maintd-sys"]
    }
    fn compression_blocked_substrings(&self) -> &'static [&'static str] {
        &[
            "/node_modules/",
            "/.git/",
            "/.cargo/bin/",
            "/cargo/bin/",
            "/.rustup/toolchains/",
            "/rustup/toolchains/",
        ]
    }
    fn usn_noise_substrings(&self) -> &'static [&'static str] {
        &[
            "/cache_data",
            "/gpucache",
            "/dawngraphitecache",
            "/dawnwebgpucache",
            "/shadercache",
            "/code cache",
        ]
    }
    fn elevated_temp_paths(&self) -> &'static [&'static str] {
        &[]
    }
    fn elevated_update_paths(&self) -> &'static [&'static str] {
        &[]
    }
    fn elevated_gpu_cache_paths(&self) -> &'static [&'static str] {
        &[]
    }
    fn browser_policy_registry_keys(&self) -> &'static [&'static str] {
        &[]
    }
    fn default_blindspot_skip_names(&self) -> &'static [&'static str] {
        &["maint", ".cargo", ".rustup"]
    }
    /// Optional platform-native OS event log mirror (e.g. Win32 Event Log) invoked by [`crate::logging::write_maint_event_meta`].
    fn mirror_os_event_log(
        &self,
        _cfg: &crate::config::WinEventLogCfg,
        _ev: &crate::logging::MaintEvent<'_>,
    ) {
    }
}

/// Portable std-only fallback [`PlatformProfilePort`].
#[derive(Debug, Default, Clone, Copy)]
pub struct StdPlatformProfilePort;

impl PlatformProfilePort for StdPlatformProfilePort {}

/// Platform-injected built-in cleanup & probe rule catalog decoupling `maint-observe` from OS-specific rule tables.
pub trait PlatformRuleCatalogPort: Send + Sync {
    fn is_supported(&self) -> bool {
        false
    }
    fn builtin_clean_rules(&self) -> Vec<crate::rules::RegisteredRuleSpec> {
        Vec::new()
    }
    fn builtin_clean_rules_filtered(
        &self,
        _ov: Option<&crate::config::CleanCatalogOverrideCfg>,
    ) -> Vec<crate::rules::RegisteredRuleSpec> {
        self.builtin_clean_rules()
    }
}

/// Portable std-only fallback [`PlatformRuleCatalogPort`].
#[derive(Debug, Default, Clone, Copy)]
pub struct StdPlatformRuleCatalogPort;

impl PlatformRuleCatalogPort for StdPlatformRuleCatalogPort {}

/// Platform-injected subprocess spawning port (decouples hidden console / `CREATE_NO_WINDOW` from callers).
pub trait ProcessSpawnPort: Send + Sync {
    fn command_hidden(&self, program: &std::ffi::OsStr) -> std::process::Command {
        std::process::Command::new(program)
    }
    fn run_capture_bounded(
        &self,
        program: &str,
        args: &[&str],
        timeout_ms: u32,
        max_bytes: usize,
    ) -> Option<(bool, Vec<u8>)> {
        platform_ports()
            .kernel
            .run_command_capture_bounded(program, args, timeout_ms, max_bytes)
    }
}

/// Portable std-only [`ProcessSpawnPort`].
#[derive(Debug, Default, Clone, Copy)]
pub struct StdProcessSpawnPort;

impl ProcessSpawnPort for StdProcessSpawnPort {}

/// Optional Domain Port 1: Mounted volume discovery & safe filesystem mutations (readonly attr,
/// symlink/reparse detection, resilient cross-volume move, safe recursive removal).
pub trait FsVolumePort: Send + Sync {
    fn is_supported(&self) -> bool {
        false
    }
    fn query_fixed_volumes(&self) -> PortOutcome<Vec<crate::platform_dto::VolumeSpaceInfo>> {
        PortOutcome::Unsupported(CapabilityUnavailable {
            capability: "fs_volume.query_fixed_volumes",
            platform_id: platform_ports().identity.id,
            reason: "fixed volume enumeration not implemented by active platform port".to_owned(),
        })
    }
    fn query_drive_free_gb(&self, _drive: &str) -> PortOutcome<f64> {
        PortOutcome::Unsupported(CapabilityUnavailable {
            capability: "fs_volume.query_drive_free_gb",
            platform_id: platform_ports().identity.id,
            reason: "drive free-space query not implemented by active platform port".to_owned(),
        })
    }
    fn clear_readonly_attr(&self, _path: &Path) -> PortOutcome<bool> {
        PortOutcome::Unsupported(CapabilityUnavailable {
            capability: "fs_volume.clear_readonly_attr",
            platform_id: platform_ports().identity.id,
            reason: "platform-safe readonly attribute clearing not implemented by active port"
                .to_owned(),
        })
    }
    fn is_reparse_or_symlink(&self, path: &Path) -> bool {
        std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink())
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct StdFsVolumePort;
impl FsVolumePort for StdFsVolumePort {}

/// Optional Domain Port 2: Filesystem storage optimization (transparent compression WOF/btrfs/APFS,
/// CoW block cloning ReFS/FICLONE/clonefile, sparse hole punching, virtual disk compaction).
pub trait FsOptimizationPort: Send + Sync {
    fn is_supported(&self) -> bool {
        false
    }
    fn supports_cow_clone(&self, _path: &Path) -> bool {
        false
    }
    fn query_compression_state(&self, _path: &Path) -> crate::platform_dto::FileCompressionState {
        crate::platform_dto::FileCompressionState::Unsupported
    }
    fn clone_file_extents(&self, _src: &Path, _dst: &Path) -> PortOutcome<bool> {
        PortOutcome::Unsupported(CapabilityUnavailable {
            capability: "fs_optimization.cow_clone",
            platform_id: platform_ports().identity.id,
            reason: "CoW block cloning not supported by active platform port".to_owned(),
        })
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct StdFsOptimizationPort;
impl FsOptimizationPort for StdFsOptimizationPort {}

/// Optional Domain Port 3: Host memory, uptime, and system reliability telemetry.
pub trait HostTelemetryPort: Send + Sync {
    fn is_supported(&self) -> bool {
        false
    }
    fn query_os_memory_quick(&self) -> PortOutcome<crate::platform_dto::OsMemoryQuick> {
        PortOutcome::Unsupported(CapabilityUnavailable {
            capability: "host_telemetry.memory",
            platform_id: platform_ports().identity.id,
            reason: "OS memory telemetry not implemented by active platform port".to_owned(),
        })
    }
    fn query_uptime_secs(&self) -> PortOutcome<u64> {
        PortOutcome::Unsupported(CapabilityUnavailable {
            capability: "host_telemetry.uptime",
            platform_id: platform_ports().identity.id,
            reason: "OS uptime probe not implemented by active platform port".to_owned(),
        })
    }
    fn query_host_hardware_quick(&self) -> PortOutcome<crate::platform_dto::HostHardwareQuick> {
        PortOutcome::Unsupported(CapabilityUnavailable {
            capability: "host_telemetry.hardware",
            platform_id: platform_ports().identity.id,
            reason:
                "OS CPU/load/network hardware telemetry not implemented by active platform port"
                    .to_owned(),
        })
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct StdHostTelemetryPort;
impl HostTelemetryPort for StdHostTelemetryPort {}

/// Optional Domain Port 4: Process termination, QoS/priority control, and idle memory hints.
pub trait ProcessControlPort: Send + Sync {
    fn is_supported(&self) -> bool {
        false
    }
    fn terminate_pid(&self, _pid: u32) -> PortOutcome<bool> {
        PortOutcome::Unsupported(CapabilityUnavailable {
            capability: "process_control.terminate",
            platform_id: platform_ports().identity.id,
            reason: "process termination not implemented by active platform port".to_owned(),
        })
    }
    fn trim_current_process_idle_memory(&self) -> PortOutcome<()> {
        PortOutcome::Unsupported(CapabilityUnavailable {
            capability: "process_control.trim_idle_memory",
            platform_id: platform_ports().identity.id,
            reason: "process working-set trim hint not supported by active platform port"
                .to_owned(),
        })
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct StdProcessControlPort;
impl ProcessControlPort for StdProcessControlPort {}

/// Optional Domain Port 5: TCP listener enumeration and system timezone bias probing.
pub trait NetworkProbeAndConfigPort: Send + Sync {
    fn is_supported(&self) -> bool {
        false
    }
    fn query_tcp_listeners(&self) -> PortOutcome<Vec<crate::platform_dto::TcpListenerRow>> {
        PortOutcome::Unsupported(CapabilityUnavailable {
            capability: "network.tcp_listeners",
            platform_id: platform_ports().identity.id,
            reason: "TCP listener table probe not implemented by active platform port".to_owned(),
        })
    }
    fn current_tz_utc_bias_minutes(&self) -> PortOutcome<i32> {
        PortOutcome::Unsupported(CapabilityUnavailable {
            capability: "network.timezone_bias",
            platform_id: platform_ports().identity.id,
            reason: "OS timezone bias probe not implemented by active platform port".to_owned(),
        })
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct StdNetworkProbeAndConfigPort;
impl NetworkProbeAndConfigPort for StdNetworkProbeAndConfigPort {}

/// Optional Domain Port 6: Scheduled task listing, binary hygiene verification, and elevation.
pub trait TaskAndElevationPort: Send + Sync {
    fn is_supported(&self) -> bool {
        false
    }
    fn verify_stripped_binary(&self, _path: &Path) -> PortOutcome<bool> {
        PortOutcome::Unsupported(CapabilityUnavailable {
            capability: "admin.verify_stripped_binary",
            platform_id: platform_ports().identity.id,
            reason: "executable format verification not implemented by active platform port"
                .to_owned(),
        })
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct StdTaskAndElevationPort;
impl TaskAndElevationPort for StdTaskAndElevationPort {}

/// Identifies which concrete platform backend is currently bound in [`PlatformPorts`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PalBackendKind {
    StdFallback,
    Win32Native,
    Native(&'static str),
    TestDouble,
}

/// Unified zero-allocation bundle of platform-injected infrastructure ports
/// (4 required core ports for minimal custom Rust-OS bring-up + 8 optional domain ports).
#[derive(Clone, Copy)]
pub struct PlatformPorts {
    pub backend: PalBackendKind,
    pub identity: PlatformIdentity,
    pub clock: &'static dyn ClockPort,
    pub fs: &'static dyn FileSystemPort,
    pub kernel: &'static dyn KernelPathProbePort,
    pub lock: &'static dyn LockPort,
    pub http_client: &'static dyn HttpClientPort,
    pub privilege: &'static dyn PrivilegePort,
    pub entropy: &'static dyn EntropyPort,
    pub ipc_bus: &'static dyn IpcBusListenerPort,
    pub daemon_control: &'static dyn DaemonControlPort,
    pub host_paths: &'static dyn HostPathsPort,
    pub profile: &'static dyn PlatformProfilePort,
    pub rule_catalog: &'static dyn PlatformRuleCatalogPort,
    pub process_spawn: &'static dyn ProcessSpawnPort,
    pub fs_volume: &'static dyn FsVolumePort,
    pub fs_optimization: &'static dyn FsOptimizationPort,
    pub host_telemetry: &'static dyn HostTelemetryPort,
    pub process_control: &'static dyn ProcessControlPort,
    pub network_probe: &'static dyn NetworkProbeAndConfigPort,
    pub task_elevation: &'static dyn TaskAndElevationPort,
    pub submission_ring: &'static dyn crate::submission_ring::TypedSubmissionRingPort,
}

impl PlatformPorts {
    /// Self-describing capability summary published in MCP `server/discover` and `capabilities`.
    #[must_use]
    pub fn capability_summary(&self) -> serde_json::Value {
        serde_json::json!({
            "id": self.identity.id,
            "family": self.identity.family,
            "isNative": self.identity.is_native,
            "pathSeparator": self.identity.path_style.sep.to_string(),
            "caseSensitivePaths": self.identity.path_style.case_sensitive,
            "schemeAwarePaths": self.identity.path_style.scheme_aware,
            "exeSuffix": self.identity.exe_suffix,
            "ipcSchemes": self.ipc_bus.supported_schemes(),
            "domains": {
                "fsVolume": self.fs_volume.is_supported(),
                "fsOptimization": self.fs_optimization.is_supported(),
                "hostTelemetry": self.host_telemetry.is_supported(),
                "processControl": self.process_control.is_supported(),
                "networkProbe": self.network_probe.is_supported(),
                "taskAndElevation": self.task_elevation.is_supported(),
                "ruleCatalog": self.rule_catalog.is_supported(),
                "typedSubmissionRing": self.submission_ring.is_supported(),
            }
        })
    }
}

static KERNEL_PROBE_PORT: std::sync::OnceLock<&'static dyn KernelPathProbePort> =
    std::sync::OnceLock::new();
static PLATFORM_PORTS: std::sync::OnceLock<PlatformPorts> = std::sync::OnceLock::new();
static STD_KERNEL_PROBE_PORT: StdKernelPathProbePort = StdKernelPathProbePort;
static STD_CLOCK_PORT: SystemClockPort = SystemClockPort;
static STD_FS_PORT: StdFileSystemPort = StdFileSystemPort;
static STD_LOCK_PORT: NoopLockPort = NoopLockPort;
static STD_HTTP_CLIENT_PORT: StdHttpClientPort = StdHttpClientPort;
static STD_PRIVILEGE_PORT: StdPrivilegePort = StdPrivilegePort;
static STD_ENTROPY_PORT: StdEntropyPort = StdEntropyPort;
static STD_IPC_BUS_PORT: StdIpcBusListenerPort = StdIpcBusListenerPort;
static STD_DAEMON_CONTROL_PORT: StdDaemonControlPort = StdDaemonControlPort;
static STD_HOST_PATHS_PORT: StdHostPathsPort = StdHostPathsPort;
static STD_PROFILE_PORT: StdPlatformProfilePort = StdPlatformProfilePort;
static STD_RULE_CATALOG_PORT: StdPlatformRuleCatalogPort = StdPlatformRuleCatalogPort;
static STD_PROCESS_SPAWN_PORT: StdProcessSpawnPort = StdProcessSpawnPort;
static STD_FS_VOLUME_PORT: StdFsVolumePort = StdFsVolumePort;
static STD_FS_OPT_PORT: StdFsOptimizationPort = StdFsOptimizationPort;
static STD_HOST_TELEMETRY_PORT: StdHostTelemetryPort = StdHostTelemetryPort;
static STD_PROCESS_CONTROL_PORT: StdProcessControlPort = StdProcessControlPort;
static STD_NETWORK_PROBE_PORT: StdNetworkProbeAndConfigPort = StdNetworkProbeAndConfigPort;
static STD_TASK_ELEVATION_PORT: StdTaskAndElevationPort = StdTaskAndElevationPort;
static STD_SUBMISSION_RING_PORT: crate::submission_ring::StdTypedSubmissionRingPort =
    crate::submission_ring::StdTypedSubmissionRingPort;
static STD_PLATFORM_PORTS: PlatformPorts = PlatformPorts {
    backend: PalBackendKind::StdFallback,
    identity: PlatformIdentity::STD_FALLBACK,
    clock: &STD_CLOCK_PORT,
    fs: &STD_FS_PORT,
    kernel: &STD_KERNEL_PROBE_PORT,
    lock: &STD_LOCK_PORT,
    http_client: &STD_HTTP_CLIENT_PORT,
    privilege: &STD_PRIVILEGE_PORT,
    entropy: &STD_ENTROPY_PORT,
    ipc_bus: &STD_IPC_BUS_PORT,
    daemon_control: &STD_DAEMON_CONTROL_PORT,
    host_paths: &STD_HOST_PATHS_PORT,
    profile: &STD_PROFILE_PORT,
    rule_catalog: &STD_RULE_CATALOG_PORT,
    process_spawn: &STD_PROCESS_SPAWN_PORT,
    fs_volume: &STD_FS_VOLUME_PORT,
    fs_optimization: &STD_FS_OPT_PORT,
    host_telemetry: &STD_HOST_TELEMETRY_PORT,
    process_control: &STD_PROCESS_CONTROL_PORT,
    network_probe: &STD_NETWORK_PROBE_PORT,
    task_elevation: &STD_TASK_ELEVATION_PORT,
    submission_ring: &STD_SUBMISSION_RING_PORT,
};

/// Construct a [`PlatformPorts`] bundle populated with portable std defaults for any unoverridden ports.
#[must_use]
pub const fn default_std_platform_ports() -> PlatformPorts {
    STD_PLATFORM_PORTS
}

/// Register a platform-native [`KernelPathProbePort`] (e.g. `maint_win32::Win32KernelProbePort`) once at startup.
pub fn register_kernel_probe_port(port: &'static dyn KernelPathProbePort) {
    let _ = KERNEL_PROBE_PORT.set(port);
}

/// Register the complete platform-native [`PlatformPorts`] bundle once at startup.
pub fn register_platform_ports(ports: PlatformPorts) {
    let _ = KERNEL_PROBE_PORT.set(ports.kernel);
    let _ = PLATFORM_PORTS.set(ports);
}

/// Access the active [`PlatformPorts`] bundle (falls back cleanly to portable std ports).
#[must_use]
pub fn platform_ports() -> &'static PlatformPorts {
    PLATFORM_PORTS.get().unwrap_or(&STD_PLATFORM_PORTS)
}

/// True when any native platform PAL bundle (Windows, POSIX, or custom Rust OS) has been registered.
#[must_use]
pub fn is_native_pal_initialized() -> bool {
    PLATFORM_PORTS
        .get()
        .is_some_and(|p| p.identity.is_native || !matches!(p.backend, PalBackendKind::StdFallback))
        || KERNEL_PROBE_PORT.get().is_some()
}

/// Access the active [`KernelPathProbePort`] (falls back cleanly to [`StdKernelPathProbePort`]).
#[must_use]
pub fn kernel_probe_port() -> &'static dyn KernelPathProbePort {
    if let Some(p) = PLATFORM_PORTS.get() {
        return p.kernel;
    }
    KERNEL_PROBE_PORT
        .get()
        .copied()
        .unwrap_or(&STD_KERNEL_PROBE_PORT)
}

/// Access the active [`HttpClientPort`] (falls back cleanly to [`StdHttpClientPort`]).
#[must_use]
pub fn http_client_port() -> &'static dyn HttpClientPort {
    platform_ports().http_client
}

/// Access the active [`PrivilegePort`] (falls back cleanly to [`StdPrivilegePort`]).
#[must_use]
pub fn privilege_port() -> &'static dyn PrivilegePort {
    platform_ports().privilege
}
