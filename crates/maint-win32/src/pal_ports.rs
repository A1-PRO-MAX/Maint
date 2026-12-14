//! Platform adapters implementing OS-agnostic [`maint_core`] PAL traits on Win32.

use crate::filesystem_ntfs::{
    DirVisitSink, KernelDirScanOpts, KernelEntryRef, filetime_to_datetime_utc,
    get_dir_stats_kernel_simple, is_file_locked, stat_file_physical, walk_kernel_tree_with,
};
use crate::os_env::{decode_win_cli_bytes, run_command_capture_bounded};
use crate::wof::sqlite_has_active_sidecar;
use maint_core::{
    KernelDirStats, KernelEntryInfo, KernelFileStat, KernelPathProbePort, UtcTimestamp,
};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

/// Concrete Win32 kernel filesystem & subprocess port registered at daemon/CLI startup.
#[derive(Debug, Default, Clone, Copy)]
pub struct Win32KernelProbePort;

/// Concrete Win32 HTTP(S) client port backed by `winhttp.dll`.
#[derive(Debug, Default, Clone, Copy)]
pub struct Win32HttpClientPort;

/// Concrete Win32 process elevation privilege port.
#[derive(Debug, Default, Clone, Copy)]
pub struct Win32PrivilegePort;

/// Concrete Win32 CSPRNG entropy port backed by `BCryptGenRandom`.
#[derive(Debug, Default, Clone, Copy)]
pub struct Win32EntropyPort;

/// Concrete Win32 Named Pipe local IPC bus listener factory port.
#[derive(Debug, Default, Clone, Copy)]
pub struct Win32IpcBusListenerPort;

/// Concrete Win32 daemon status & hot-reload control port.
#[derive(Debug, Default, Clone, Copy)]
pub struct Win32DaemonControlPort;

/// Concrete Win32 host path defaults & protected root port.
#[derive(Debug, Default, Clone, Copy)]
pub struct Win32HostPathsPort;

/// Concrete Win32 hidden-console subprocess spawning port (`CREATE_NO_WINDOW`).
#[derive(Debug, Default, Clone, Copy)]
pub struct Win32ProcessSpawnPort;

impl maint_core::EntropyPort for Win32EntropyPort {
    fn fill_csprng_bytes(&self, out: &mut [u8]) -> bool {
        crate::fill_csprng_bytes(out)
    }
}

impl maint_core::IpcBusListener for crate::TelemetryPipeListener {
    fn poll_accept_all(&mut self) -> Vec<u64> {
        crate::TelemetryPipeListener::poll_accept_all(self)
    }

    fn poll_inbound_client_lines(&mut self) -> Vec<(u64, String)> {
        crate::TelemetryPipeListener::poll_inbound_client_lines(self)
    }

    fn try_push_to_client(&mut self, client_id: u64, line: &str) -> bool {
        crate::TelemetryPipeListener::try_push_to_client(self, client_id, line)
    }

    fn client_ids(&self) -> Vec<u64> {
        crate::TelemetryPipeListener::client_ids(self)
    }

    fn is_client_connected(&self) -> bool {
        crate::TelemetryPipeListener::is_client_connected(self)
    }
}

impl maint_core::IpcBusListenerPort for Win32IpcBusListenerPort {
    fn bind(&self, endpoint: &str) -> maint_core::Result<Box<dyn maint_core::IpcBusListener>> {
        let pipe_name = endpoint.strip_prefix("pipe://").unwrap_or(endpoint);
        let srv = crate::TelemetryPipeListener::bind(pipe_name)?;
        Ok(Box::new(srv))
    }

    fn supported_schemes(&self) -> &'static [&'static str] {
        &["pipe", r"\\.\pipe\"]
    }
}

impl maint_core::DaemonControlPort for Win32DaemonControlPort {
    fn build_daemon_status_payload(&self, main_dir: &Path, out_dir: &Path) -> serde_json::Value {
        crate::build_daemon_status_payload(main_dir, out_dir)
    }

    fn signal_reload(&self, _out_dir: &Path) -> maint_core::PortOutcome<()> {
        let _ = crate::daemon_rt::signal_daemons_reload(&maint_core::Policy::default());
        maint_core::PortOutcome::Ok(())
    }
}

impl maint_core::HostPathsPort for Win32HostPathsPort {
    fn default_data_dir(&self) -> PathBuf {
        if let Ok(local) = std::env::var("LOCALAPPDATA")
            && !local.trim().is_empty()
        {
            return PathBuf::from(local).join("Maint");
        }
        PathBuf::from(crate::cached_system_root()).join("Maintenance")
    }
}

impl maint_core::ProcessSpawnPort for Win32ProcessSpawnPort {
    fn command_hidden(&self, program: &std::ffi::OsStr) -> std::process::Command {
        crate::hidden_command(program)
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct Win32FsVolumePort;

impl maint_core::FsVolumePort for Win32FsVolumePort {
    fn is_supported(&self) -> bool {
        true
    }

    fn query_fixed_volumes(&self) -> maint_core::PortOutcome<Vec<maint_core::VolumeSpaceInfo>> {
        maint_core::PortOutcome::Ok(crate::query_fixed_volumes())
    }

    fn query_drive_free_gb(&self, drive: &str) -> maint_core::PortOutcome<f64> {
        match crate::filesystem_ntfs::query_drive_free_gb(drive) {
            Some(gb) => maint_core::PortOutcome::Ok(gb),
            None => maint_core::PortOutcome::Err(maint_core::MaintError::Io(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("unable to query free space for volume `{drive}`"),
            ))),
        }
    }

    fn clear_readonly_attr(&self, path: &Path) -> maint_core::PortOutcome<bool> {
        use std::os::windows::fs::MetadataExt;
        let Ok(meta) = std::fs::symlink_metadata(path) else {
            return maint_core::PortOutcome::Ok(false);
        };
        let attrs = meta.file_attributes();
        if (attrs & 0x1) == 0 {
            return maint_core::PortOutcome::Ok(false);
        }
        crate::filesystem_ntfs::clear_readonly_attr(path, attrs);
        maint_core::PortOutcome::Ok(true)
    }

    fn is_reparse_or_symlink(&self, path: &Path) -> bool {
        std::fs::symlink_metadata(path).is_ok_and(|m| crate::metadata_is_reparse_or_symlink(&m))
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct Win32FsOptimizationPort;

impl maint_core::FsOptimizationPort for Win32FsOptimizationPort {
    fn is_supported(&self) -> bool {
        true
    }

    fn supports_cow_clone(&self, path: &Path) -> bool {
        crate::is_refs_volume_path(path)
    }

    fn query_compression_state(&self, path: &Path) -> maint_core::FileCompressionState {
        match crate::wof::query_wof_backing_state(path) {
            crate::wof::WofBackingState::WofBacked(_)
            | crate::wof::WofBackingState::OtherCompressedOrSparse => {
                maint_core::FileCompressionState::Compressed
            }
            crate::wof::WofBackingState::Uncompressed => {
                maint_core::FileCompressionState::Uncompressed
            }
        }
    }

    fn clone_file_extents(&self, src: &Path, dst: &Path) -> maint_core::PortOutcome<bool> {
        match crate::clone_file_extents_refs(src, dst) {
            Ok(_) => maint_core::PortOutcome::Ok(true),
            Err(e) => maint_core::PortOutcome::Err(e),
        }
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct Win32HostTelemetryPort;

impl maint_core::HostTelemetryPort for Win32HostTelemetryPort {
    fn is_supported(&self) -> bool {
        true
    }

    fn query_os_memory_quick(&self) -> maint_core::PortOutcome<maint_core::OsMemoryQuick> {
        match crate::query_os_memory_quick() {
            Ok(m) => maint_core::PortOutcome::Ok(m),
            Err(e) => maint_core::PortOutcome::Err(e),
        }
    }

    fn query_uptime_secs(&self) -> maint_core::PortOutcome<u64> {
        let (_, up_sec, _) = crate::query_os_boot_and_uptime();
        maint_core::PortOutcome::Ok(up_sec.max(0.0) as u64)
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct Win32ProcessControlPort;

impl maint_core::ProcessControlPort for Win32ProcessControlPort {
    fn is_supported(&self) -> bool {
        true
    }

    fn terminate_pid(&self, pid: u32) -> maint_core::PortOutcome<bool> {
        maint_core::PortOutcome::Ok(crate::terminate_process_pid(pid))
    }

    fn trim_current_process_idle_memory(&self) -> maint_core::PortOutcome<()> {
        let _ = crate::trim_current_process_idle_memory();
        maint_core::PortOutcome::Ok(())
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct Win32NetworkProbePort;

impl maint_core::NetworkProbeAndConfigPort for Win32NetworkProbePort {
    fn is_supported(&self) -> bool {
        true
    }

    fn query_tcp_listeners(&self) -> maint_core::PortOutcome<Vec<maint_core::TcpListenerRow>> {
        let rows = crate::query_tcp_listener_rows()
            .into_iter()
            .map(|r| maint_core::TcpListenerRow {
                local_addr: r.local_addr,
                local_port: r.local_port,
                pid: r.pid,
            })
            .collect();
        maint_core::PortOutcome::Ok(rows)
    }

    fn current_tz_utc_bias_minutes(&self) -> maint_core::PortOutcome<i32> {
        match crate::tz_lookup::query_current_tz_utc_bias_minutes() {
            Some(m) => maint_core::PortOutcome::Ok(m),
            None => maint_core::PortOutcome::Unsupported(maint_core::CapabilityUnavailable {
                capability: "network.timezone_bias",
                platform_id: maint_core::PlatformIdentity::WIN32_NATIVE.id,
                reason: "Win32 timezone bias query returned unavailable".to_owned(),
            }),
        }
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct Win32TaskAndElevationPort;

impl maint_core::TaskAndElevationPort for Win32TaskAndElevationPort {
    fn is_supported(&self) -> bool {
        true
    }

    fn verify_stripped_binary(&self, path: &Path) -> maint_core::PortOutcome<bool> {
        match crate::verify_stripped_pe32_plus(path) {
            Ok(_) => maint_core::PortOutcome::Ok(true),
            Err(e) => maint_core::PortOutcome::Err(e),
        }
    }
}

impl maint_core::HttpClientPort for Win32HttpClientPort {
    fn request(
        &self,
        method: &str,
        url: &str,
        proxy_host_port: Option<&str>,
        extra_headers: Option<&str>,
        timeout_ms: i32,
        policy: &maint_core::config::HttpClientPolicyCfg,
    ) -> maint_core::Result<maint_core::HttpPortResponse> {
        let resp = crate::network_win::winhttp_request_with_policy(
            method,
            url,
            proxy_host_port,
            extra_headers,
            timeout_ms,
            policy,
        )?;
        Ok(maint_core::HttpPortResponse {
            status: resp.status,
            body: resp.body,
        })
    }

    fn post_json(
        &self,
        url: &str,
        proxy_host_port: Option<&str>,
        json_body: &str,
        extra_headers: Option<&str>,
        timeout_ms: i32,
        policy: &maint_core::config::HttpClientPolicyCfg,
    ) -> maint_core::Result<maint_core::HttpPortResponse> {
        let resp = crate::network_win::winhttp_post_json(
            url,
            proxy_host_port,
            json_body,
            extra_headers,
            timeout_ms,
            policy,
        )?;
        Ok(maint_core::HttpPortResponse {
            status: resp.status,
            body: resp.body,
        })
    }
}

impl maint_core::PrivilegePort for Win32PrivilegePort {
    fn is_elevated(&self) -> bool {
        crate::os_env::is_current_process_admin()
    }
}

/// Process-wide static instances of Win32 PAL adapters.
pub static WIN32_KERNEL_PROBE_PORT: Win32KernelProbePort = Win32KernelProbePort;
static WIN32_KERNEL_FS_PORT: crate::filesystem_ntfs::Win32KernelFsPort =
    crate::filesystem_ntfs::Win32KernelFsPort;
static WIN32_LOCK_PORT: crate::sync::Win32LockPort = crate::sync::Win32LockPort;
static SYSTEM_CLOCK_PORT: maint_core::SystemClockPort = maint_core::SystemClockPort;
static WIN32_HTTP_CLIENT_PORT: Win32HttpClientPort = Win32HttpClientPort;
static WIN32_PRIVILEGE_PORT: Win32PrivilegePort = Win32PrivilegePort;
static WIN32_ENTROPY_PORT: Win32EntropyPort = Win32EntropyPort;
static WIN32_IPC_BUS_PORT: Win32IpcBusListenerPort = Win32IpcBusListenerPort;
static WIN32_DAEMON_CONTROL_PORT: Win32DaemonControlPort = Win32DaemonControlPort;
static WIN32_HOST_PATHS_PORT: Win32HostPathsPort = Win32HostPathsPort;
static WIN32_PROCESS_SPAWN_PORT: Win32ProcessSpawnPort = Win32ProcessSpawnPort;
static WIN32_FS_VOLUME_PORT: Win32FsVolumePort = Win32FsVolumePort;
static WIN32_FS_OPT_PORT: Win32FsOptimizationPort = Win32FsOptimizationPort;
static WIN32_HOST_TELEMETRY_PORT: Win32HostTelemetryPort = Win32HostTelemetryPort;
static WIN32_PROCESS_CONTROL_PORT: Win32ProcessControlPort = Win32ProcessControlPort;
static WIN32_NETWORK_PROBE_PORT: Win32NetworkProbePort = Win32NetworkProbePort;
static WIN32_TASK_ELEVATION_PORT: Win32TaskAndElevationPort = Win32TaskAndElevationPort;

/// Register Win32 kernel PAL ports into `maint_core` (idempotent).
pub fn init_win32_pal_ports() {
    maint_core::register_platform_ports(maint_core::PlatformPorts {
        backend: maint_core::PalBackendKind::Win32Native,
        identity: maint_core::PlatformIdentity::WIN32_NATIVE,
        clock: &SYSTEM_CLOCK_PORT,
        fs: &WIN32_KERNEL_FS_PORT,
        kernel: &WIN32_KERNEL_PROBE_PORT,
        lock: &WIN32_LOCK_PORT,
        http_client: &WIN32_HTTP_CLIENT_PORT,
        privilege: &WIN32_PRIVILEGE_PORT,
        entropy: &WIN32_ENTROPY_PORT,
        ipc_bus: &WIN32_IPC_BUS_PORT,
        daemon_control: &WIN32_DAEMON_CONTROL_PORT,
        host_paths: &WIN32_HOST_PATHS_PORT,
        process_spawn: &WIN32_PROCESS_SPAWN_PORT,
        fs_volume: &WIN32_FS_VOLUME_PORT,
        fs_optimization: &WIN32_FS_OPT_PORT,
        host_telemetry: &WIN32_HOST_TELEMETRY_PORT,
        process_control: &WIN32_PROCESS_CONTROL_PORT,
        network_probe: &WIN32_NETWORK_PROBE_PORT,
        task_elevation: &WIN32_TASK_ELEVATION_PORT,
    });
}

struct OwnedWalkEntry {
    path: PathBuf,
    name: String,
    is_dir: bool,
    is_compressed: bool,
    size_bytes: u64,
    physical_bytes: u64,
    modified_utc: Option<UtcTimestamp>,
}

struct CollectTreeSink {
    include_files: bool,
    out: Mutex<Vec<OwnedWalkEntry>>,
}

impl DirVisitSink for CollectTreeSink {
    type Local = Vec<OwnedWalkEntry>;

    fn should_enter_dir(&self, local: &mut Self::Local, entry: &KernelEntryRef<'_>) -> bool {
        let name = String::from_utf16_lossy(entry.name_u16);
        let full = entry.parent_dir.join(&name);
        let modified_utc =
            (entry.last_write_ft != 0).then(|| filetime_to_datetime_utc(entry.last_write_ft));
        local.push(OwnedWalkEntry {
            path: full,
            name,
            is_dir: true,
            is_compressed: false,
            size_bytes: 0,
            physical_bytes: 0,
            modified_utc,
        });
        true
    }

    fn on_file(&self, local: &mut Self::Local, entry: &KernelEntryRef<'_>) {
        if !self.include_files {
            return;
        }
        let name = String::from_utf16_lossy(entry.name_u16);
        let full = entry.parent_dir.join(&name);
        let modified_utc =
            (entry.last_write_ft != 0).then(|| filetime_to_datetime_utc(entry.last_write_ft));
        local.push(OwnedWalkEntry {
            path: full,
            name,
            is_dir: false,
            is_compressed: (entry.attributes & 0x800) != 0,
            size_bytes: entry.logical_eof,
            physical_bytes: entry.physical_bytes,
            modified_utc,
        });
    }

    fn merge(&self, locals: Vec<Self::Local>) {
        if let Ok(mut guard) = self.out.lock() {
            for batch in locals {
                guard.extend(batch);
            }
        }
    }
}

impl KernelPathProbePort for Win32KernelProbePort {
    fn is_file_locked(&self, path: &Path) -> bool {
        is_file_locked(path)
    }

    fn sqlite_has_active_sidecar(&self, db_path: &Path) -> bool {
        sqlite_has_active_sidecar(db_path)
    }

    fn stat_file_physical(&self, path: &Path) -> KernelFileStat {
        let st = stat_file_physical(path);
        KernelFileStat {
            logical: st.logical,
            physical: st.physical,
            is_compressed: st.is_compressed,
            mtime_secs: st.mtime_secs,
        }
    }

    fn get_dir_stats(&self, root: &Path, compute_physical: bool) -> KernelDirStats {
        let st = get_dir_stats_kernel_simple(root, compute_physical);
        KernelDirStats {
            file_count: st.file_count,
            logical_bytes: st.logical_bytes,
            physical_bytes: st.physical_bytes,
            max_write_ft: st.max_write_ft,
        }
    }

    fn filetime_to_utc(&self, filetime: u64) -> Option<UtcTimestamp> {
        (filetime != 0).then(|| filetime_to_datetime_utc(filetime))
    }

    fn decode_cli_bytes(&self, bytes: &[u8]) -> String {
        decode_win_cli_bytes(bytes)
    }

    fn run_command_capture_bounded(
        &self,
        program: &str,
        args: &[&str],
        timeout_ms: u32,
        max_bytes: usize,
    ) -> Option<(bool, Vec<u8>)> {
        let (ok, mut out) = run_command_capture_bounded(
            program,
            args,
            None,
            Duration::from_millis(u64::from(timeout_ms)),
        )?;
        if out.len() > max_bytes {
            out.truncate(max_bytes);
        }
        Some((ok, out))
    }

    fn walk_tree(
        &self,
        root: &Path,
        include_files: bool,
        max_depth: Option<u32>,
        visitor: &mut dyn FnMut(&KernelEntryInfo<'_>),
    ) {
        let sink = CollectTreeSink {
            include_files,
            out: Mutex::new(Vec::new()),
        };
        let (threads, bg_prio) = maint_core::active_guard_pool_hints();
        let opts = KernelDirScanOpts {
            max_depth: max_depth.map(|d| d as usize),
            ..KernelDirScanOpts::default()
        };
        walk_kernel_tree_with(root, opts, threads.min(4), bg_prio, &sink);
        if let Ok(entries) = sink.out.into_inner() {
            for e in entries {
                visitor(&KernelEntryInfo {
                    path: &e.path,
                    name: &e.name,
                    is_dir: e.is_dir,
                    is_compressed: e.is_compressed,
                    size_bytes: e.size_bytes,
                    physical_bytes: e.physical_bytes,
                    modified_utc: e.modified_utc,
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn win32_kernel_probe_port_probes_sandbox_files_and_trees() {
        init_win32_pal_ports();
        let Ok(tmp) = tempfile::tempdir() else {
            return;
        };
        let sub = tmp.path().join("nested");
        assert!(std::fs::create_dir_all(&sub).is_ok());
        let file_p = sub.join("sample.txt");
        assert!(std::fs::write(&file_p, b"hello-pal").is_ok());

        let port = &WIN32_KERNEL_PROBE_PORT;
        let st = port.stat_file_physical(&file_p);
        assert_eq!(st.logical, 9);
        assert!(!port.is_file_locked(&file_p));
        assert!(!port.sqlite_has_active_sidecar(&file_p));

        let dir_st = port.get_dir_stats(tmp.path(), false);
        assert_eq!(dir_st.file_count, 1);
        assert_eq!(dir_st.logical_bytes, 9);

        let mut seen = Vec::new();
        port.walk_tree(tmp.path(), true, Some(4), &mut |ent| {
            seen.push((ent.name.to_owned(), ent.is_dir));
        });
        assert!(seen.iter().any(|(n, is_dir)| n == "nested" && *is_dir));
        assert!(seen.iter().any(|(n, is_dir)| n == "sample.txt" && !*is_dir));

        assert!(port.filetime_to_utc(0).is_none());
        assert!(port.filetime_to_utc(133_000_000_000_000_000).is_some());
        assert_eq!(port.decode_cli_bytes(b"utf8-ok"), "utf8-ok");
    }
}
