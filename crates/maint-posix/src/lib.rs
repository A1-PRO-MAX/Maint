//! Zero-unsafe POSIX / Unix platform adapter implementing [`maint_core::PlatformPorts`].
//!
//! Demonstrates clean pluggable OS adaptation without modifying any OS-agnostic crate:
//! - `IpcBusListenerPort`: non-blocking Unix Domain Socket (`0600`) listener on `#[cfg(unix)]`.
//! - `EntropyPort`: `/dev/urandom` CSPRNG reader on `#[cfg(unix)]`.
//! - `HostPathsPort`: XDG / `$HOME/.local/share/maint` & POSIX protected roots.
//! - `ProcessSpawnPort`: standard UTF-8 `std::process::Command`.
//!
//! Compiles cleanly on both Unix and non-Unix hosts so workspace-wide checks never break.

#![forbid(unsafe_code)]

use maint_core::error::{MaintError, Result};
use maint_core::{
    DaemonControlPort, EntropyPort, HostPathsPort, IpcBusListener, IpcBusListenerPort,
    PalBackendKind, PlatformIdentity, PlatformPorts, PrivilegePort, ProcessSpawnPort,
    default_std_platform_ports, register_platform_ports,
};
use std::path::{Path, PathBuf};

/// Open [`PlatformIdentity`] for POSIX / Unix hosts.
pub const POSIX_PLATFORM_IDENTITY: PlatformIdentity = PlatformIdentity {
    id: "posix-native",
    family: "posix",
    is_native: true,
    path_style: maint_core::PathStyle::POSIX,
    exe_suffix: "",
};

#[derive(Debug, Default, Clone, Copy)]
pub struct PosixEntropyPort;

impl EntropyPort for PosixEntropyPort {
    fn fill_csprng_bytes(&self, out: &mut [u8]) -> bool {
        #[cfg(unix)]
        {
            use std::io::Read;
            if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
                return f.read_exact(out).is_ok();
            }
        }
        let _ = out;
        false
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct PosixPrivilegePort;

impl PrivilegePort for PosixPrivilegePort {
    fn is_elevated(&self) -> bool {
        #[cfg(unix)]
        {
            if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
                for line in status.lines() {
                    if let Some(rest) = line.strip_prefix("Uid:") {
                        let euid = rest.split_whitespace().nth(1);
                        return euid == Some("0");
                    }
                }
            }
        }
        false
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct PosixHostPathsPort;

const POSIX_PROTECTED_ROOTS: &[&str] = &[
    "/",
    "/bin",
    "/boot",
    "/dev",
    "/etc",
    "/home",
    "/lib",
    "/lib64",
    "/proc",
    "/root",
    "/sbin",
    "/sys",
    "/usr",
    "/var",
    "/System",
    "/Library",
    "/Applications",
];

impl HostPathsPort for PosixHostPathsPort {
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
        PathBuf::from("/var/lib/maint")
    }

    fn protected_system_roots(&self) -> &'static [&'static str] {
        POSIX_PROTECTED_ROOTS
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct PosixDaemonControlPort;

impl DaemonControlPort for PosixDaemonControlPort {
    fn build_daemon_status_payload(&self, main_dir: &Path, out_dir: &Path) -> serde_json::Value {
        serde_json::json!({
            "ok": true,
            "platform": POSIX_PLATFORM_IDENTITY.id,
            "family": POSIX_PLATFORM_IDENTITY.family,
            "mainDir": main_dir.display().to_string(),
            "outDir": out_dir.display().to_string(),
            "sysDaemon": { "running": false, "pids": [] },
            "userDaemon": { "running": false, "pids": [] },
            "daemons": []
        })
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct PosixProcessSpawnPort;

impl ProcessSpawnPort for PosixProcessSpawnPort {}

#[derive(Debug, Default, Clone, Copy)]
pub struct PosixFsVolumePort;

impl maint_core::FsVolumePort for PosixFsVolumePort {
    fn is_supported(&self) -> bool {
        true
    }

    fn clear_readonly_attr(&self, path: &Path) -> maint_core::PortOutcome<bool> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let Ok(meta) = std::fs::symlink_metadata(path) else {
                return maint_core::PortOutcome::Ok(false);
            };
            let mode = meta.permissions().mode();
            if (mode & 0o200) != 0 {
                return maint_core::PortOutcome::Ok(false);
            }
            let next = std::fs::Permissions::from_mode(mode | 0o200);
            return match std::fs::set_permissions(path, next) {
                Ok(()) => maint_core::PortOutcome::Ok(true),
                Err(source) => maint_core::PortOutcome::Err(MaintError::IoPath {
                    path: path.to_path_buf(),
                    source,
                }),
            };
        }
        #[cfg(not(unix))]
        {
            let _ = path;
            maint_core::PortOutcome::Unsupported(maint_core::CapabilityUnavailable {
                capability: "fs_volume.clear_readonly_attr",
                platform_id: POSIX_PLATFORM_IDENTITY.id,
                reason: "POSIX chmod requires Unix host".to_owned(),
            })
        }
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct PosixHostTelemetryPort;

impl maint_core::HostTelemetryPort for PosixHostTelemetryPort {
    fn is_supported(&self) -> bool {
        cfg!(unix)
    }

    fn query_os_memory_quick(&self) -> maint_core::PortOutcome<maint_core::OsMemoryQuick> {
        #[cfg(unix)]
        if let Ok(text) = std::fs::read_to_string("/proc/meminfo") {
            let mut total_kb = 0u64;
            let mut avail_kb = 0u64;
            for line in text.lines() {
                if let Some(rest) = line.strip_prefix("MemTotal:") {
                    total_kb = rest
                        .split_whitespace()
                        .next()
                        .and_then(|n| n.parse::<u64>().ok())
                        .unwrap_or(0);
                } else if let Some(rest) = line.strip_prefix("MemAvailable:") {
                    avail_kb = rest
                        .split_whitespace()
                        .next()
                        .and_then(|n| n.parse::<u64>().ok())
                        .unwrap_or(0);
                }
            }
            let total_gb = (total_kb as f64) / (1024.0 * 1024.0);
            let available_gb = (avail_kb as f64) / (1024.0 * 1024.0);
            return maint_core::PortOutcome::Ok(maint_core::OsMemoryQuick {
                total_gb,
                available_gb,
                used_gb: (total_gb - available_gb).max(0.0),
                ..Default::default()
            });
        }
        maint_core::PortOutcome::Unsupported(maint_core::CapabilityUnavailable {
            capability: "host_telemetry.memory",
            platform_id: POSIX_PLATFORM_IDENTITY.id,
            reason: "/proc/meminfo not available on this host".to_owned(),
        })
    }

    fn query_uptime_secs(&self) -> maint_core::PortOutcome<u64> {
        #[cfg(unix)]
        if let Ok(text) = std::fs::read_to_string("/proc/uptime")
            && let Some(secs) = text
                .split_whitespace()
                .next()
                .and_then(|s| s.parse::<f64>().ok())
        {
            return maint_core::PortOutcome::Ok(secs.max(0.0) as u64);
        }
        maint_core::PortOutcome::Unsupported(maint_core::CapabilityUnavailable {
            capability: "host_telemetry.uptime",
            platform_id: POSIX_PLATFORM_IDENTITY.id,
            reason: "/proc/uptime not available on this host".to_owned(),
        })
    }
}

#[cfg(unix)]
struct UdsClient {
    id: u64,
    stream: std::os::unix::net::UnixStream,
    buf: Vec<u8>,
}

#[cfg(unix)]
struct UdsBusListener {
    listener: std::os::unix::net::UnixListener,
    sock_path: PathBuf,
    next_id: u64,
    clients: Vec<UdsClient>,
}

#[cfg(unix)]
impl Drop for UdsBusListener {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.sock_path);
    }
}

#[cfg(unix)]
impl IpcBusListener for UdsBusListener {
    fn poll_accept_all(&mut self) -> Vec<u64> {
        let mut accepted = Vec::new();
        while let Ok((stream, _)) = self.listener.accept() {
            let _ = stream.set_nonblocking(true);
            let id = self.next_id;
            self.next_id = self.next_id.saturating_add(1);
            self.clients.push(UdsClient {
                id,
                stream,
                buf: Vec::with_capacity(512),
            });
            accepted.push(id);
            if self.clients.len() >= 16 {
                break;
            }
        }
        accepted
    }

    fn poll_inbound_client_lines(&mut self) -> Vec<(u64, String)> {
        use std::io::Read;
        let mut out = Vec::new();
        let mut tmp = [0u8; 1024];
        let mut dead = Vec::new();
        for c in &mut self.clients {
            match c.stream.read(&mut tmp) {
                Ok(0) => dead.push(c.id),
                Ok(n) => {
                    c.buf.extend_from_slice(&tmp[..n]);
                    while let Some(nl) = c.buf.iter().position(|&b| b == b'\n') {
                        let line = String::from_utf8_lossy(&c.buf[..nl]).trim().to_owned();
                        c.buf.drain(..=nl);
                        if !line.is_empty() {
                            out.push((c.id, line));
                        }
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(_) => dead.push(c.id),
            }
        }
        if !dead.is_empty() {
            self.clients.retain(|c| !dead.contains(&c.id));
        }
        out
    }

    fn try_push_to_client(&mut self, client_id: u64, line: &str) -> bool {
        use std::io::Write;
        let Some(c) = self.clients.iter_mut().find(|c| c.id == client_id) else {
            return false;
        };
        let payload = format!("{line}\n");
        c.stream.write_all(payload.as_bytes()).is_ok()
    }

    fn client_ids(&self) -> Vec<u64> {
        self.clients.iter().map(|c| c.id).collect()
    }

    fn is_client_connected(&self) -> bool {
        !self.clients.is_empty()
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct PosixIpcBusListenerPort;

impl IpcBusListenerPort for PosixIpcBusListenerPort {
    fn bind(&self, endpoint: &str) -> Result<Box<dyn IpcBusListener>> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let raw = endpoint.strip_prefix("unix://").unwrap_or(endpoint);
            let sock_path = PathBuf::from(raw);
            if let Some(parent) = sock_path.parent()
                && !parent.as_os_str().is_empty()
            {
                std::fs::create_dir_all(parent)?;
            }
            let _ = std::fs::remove_file(&sock_path);
            let listener = std::os::unix::net::UnixListener::bind(&sock_path)?;
            listener.set_nonblocking(true)?;
            let _ = std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o600));
            return Ok(Box::new(UdsBusListener {
                listener,
                sock_path,
                next_id: 1,
                clients: Vec::new(),
            }));
        }
        #[cfg(not(unix))]
        {
            Err(MaintError::InvalidConfig(format!(
                "PosixIpcBusListenerPort requires a Unix host (endpoint `{endpoint}`)"
            )))
        }
    }

    fn supported_schemes(&self) -> &'static [&'static str] {
        &["unix", ".sock"]
    }
}

static POSIX_ENTROPY: PosixEntropyPort = PosixEntropyPort;
static POSIX_PRIVILEGE: PosixPrivilegePort = PosixPrivilegePort;
static POSIX_HOST_PATHS: PosixHostPathsPort = PosixHostPathsPort;
static POSIX_DAEMON_CONTROL: PosixDaemonControlPort = PosixDaemonControlPort;
static POSIX_PROCESS_SPAWN: PosixProcessSpawnPort = PosixProcessSpawnPort;
static POSIX_IPC_BUS: PosixIpcBusListenerPort = PosixIpcBusListenerPort;
static POSIX_FS_VOLUME: PosixFsVolumePort = PosixFsVolumePort;
static POSIX_HOST_TELEMETRY: PosixHostTelemetryPort = PosixHostTelemetryPort;

/// Construct the [`PlatformPorts`] bundle for POSIX / Unix hosts.
#[must_use]
pub const fn posix_platform_ports() -> PlatformPorts {
    let mut ports = default_std_platform_ports();
    ports.backend = PalBackendKind::Native("posix-native");
    ports.identity = POSIX_PLATFORM_IDENTITY;
    ports.privilege = &POSIX_PRIVILEGE;
    ports.entropy = &POSIX_ENTROPY;
    ports.ipc_bus = &POSIX_IPC_BUS;
    ports.daemon_control = &POSIX_DAEMON_CONTROL;
    ports.host_paths = &POSIX_HOST_PATHS;
    ports.process_spawn = &POSIX_PROCESS_SPAWN;
    ports.fs_volume = &POSIX_FS_VOLUME;
    ports.host_telemetry = &POSIX_HOST_TELEMETRY;
    ports
}

/// Register POSIX platform ports into `maint_core` (idempotent).
pub fn init_posix_pal_ports() {
    register_platform_ports(posix_platform_ports());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn posix_ports_descriptor_is_open_and_self_describing() {
        let ports = posix_platform_ports();
        assert_eq!(ports.identity.id, "posix-native");
        assert_eq!(ports.identity.family, "posix");
        assert!(ports.identity.is_native);
        assert_eq!(ports.identity.exe_suffix, "");
        assert!(ports.ipc_bus.supported_schemes().contains(&"unix"));
        assert!(ports.host_paths.protected_system_roots().contains(&"/etc"));
    }
}
