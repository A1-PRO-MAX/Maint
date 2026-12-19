use crate::error::{MaintError, Result};
use crate::utc_time::UtcTimestamp;
use std::path::{Path, PathBuf};

use super::core_ports::{
    ClockPort, DaemonControlPort, DirEntryMeta, EntropyPort, FileSystemPort, HostPathsPort,
    HttpClientPort, HttpPortResponse, IpcBusListener, IpcBusListenerPort, KernelDirStats,
    KernelEntryInfo, KernelFileStat, KernelPathProbePort, LockPort, PrivilegePort,
};
use super::domain_ports::{
    FsOptimizationPort, FsVolumePort, HostTelemetryPort, NetworkProbeAndConfigPort,
    PlatformProfilePort, PlatformRuleCatalogPort, ProcessControlPort, ProcessSpawnPort,
    TaskAndElevationPort,
};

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
        std::fs::read_to_string(path).map_err(|source| MaintError::IoPath {
            path: path.to_path_buf(),
            source,
        })
    }

    fn read_dir_entries(&self, path: &Path) -> Result<Vec<DirEntryMeta>> {
        let rd = std::fs::read_dir(path).map_err(|source| MaintError::IoPath {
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
                || super::platform_ports()
                    .fs_volume
                    .is_reparse_or_symlink(&ent_path)
            {
                continue;
            }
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
                file_attributes: 0,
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
        Err(MaintError::Io(std::io::Error::new(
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
        Err(MaintError::Io(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "no native HttpClientPort registered for current platform",
        )))
    }
}

/// Portable std-only fallback [`PrivilegePort`] (fail-closed `false`).
#[derive(Debug, Default, Clone, Copy)]
pub struct StdPrivilegePort;

impl PrivilegePort for StdPrivilegePort {
    fn is_elevated(&self) -> bool {
        false
    }
}

/// Portable fallback [`EntropyPort`] (returns `false`, signaling caller to apply deterministic fallback).
#[derive(Debug, Default, Clone, Copy)]
pub struct StdEntropyPort;

impl EntropyPort for StdEntropyPort {
    fn fill_csprng_bytes(&self, _out: &mut [u8]) -> bool {
        false
    }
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

/// Portable fallback [`DaemonControlPort`] returning minimal structured status without OS FFI.
#[derive(Debug, Default, Clone, Copy)]
pub struct StdDaemonControlPort;

impl DaemonControlPort for StdDaemonControlPort {
    fn build_daemon_status_payload(&self, main_dir: &Path, out_dir: &Path) -> serde_json::Value {
        serde_json::json!({
            "ok": true,
            "platform": super::platform_ports().identity.id,
            "mainDir": main_dir.display().to_string(),
            "outDir": out_dir.display().to_string(),
            "sysDaemon": { "running": false, "pids": [] },
            "userDaemon": { "running": false, "pids": [] },
            "daemons": []
        })
    }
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

#[derive(Debug, Default, Clone, Copy)]
pub struct StdPlatformProfilePort;
impl PlatformProfilePort for StdPlatformProfilePort {}

#[derive(Debug, Default, Clone, Copy)]
pub struct StdPlatformRuleCatalogPort;
impl PlatformRuleCatalogPort for StdPlatformRuleCatalogPort {}

#[derive(Debug, Default, Clone, Copy)]
pub struct StdProcessSpawnPort;
impl ProcessSpawnPort for StdProcessSpawnPort {}

#[derive(Debug, Default, Clone, Copy)]
pub struct StdFsVolumePort;
impl FsVolumePort for StdFsVolumePort {}

#[derive(Debug, Default, Clone, Copy)]
pub struct StdFsOptimizationPort;
impl FsOptimizationPort for StdFsOptimizationPort {}

#[derive(Debug, Default, Clone, Copy)]
pub struct StdHostTelemetryPort;
impl HostTelemetryPort for StdHostTelemetryPort {}

#[derive(Debug, Default, Clone, Copy)]
pub struct StdProcessControlPort;
impl ProcessControlPort for StdProcessControlPort {}

#[derive(Debug, Default, Clone, Copy)]
pub struct StdNetworkProbeAndConfigPort;
impl NetworkProbeAndConfigPort for StdNetworkProbeAndConfigPort {}

#[derive(Debug, Default, Clone, Copy)]
pub struct StdTaskAndElevationPort;
impl TaskAndElevationPort for StdTaskAndElevationPort {}
