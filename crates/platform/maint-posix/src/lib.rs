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

mod host_ports;
mod ipc_uds;
pub mod proc_probes;
mod rule_catalog;
mod telemetry_ports;

pub use host_ports::{
    PosixDaemonControlPort, PosixEntropyPort, PosixFsVolumePort, PosixHostPathsPort,
    PosixPlatformProfilePort, PosixPrivilegePort, PosixProcessSpawnPort,
    query_self_process_resources_posix,
};
pub use ipc_uds::PosixIpcBusListenerPort;
pub use rule_catalog::PosixRuleCatalogPort;
pub use telemetry_ports::{PosixHostTelemetryPort, PosixNetworkProbeAndConfigPort};

use maint_core::{
    PalBackendKind, PlatformIdentity, PlatformPorts, default_std_platform_ports,
    register_platform_ports,
};

/// Open [`PlatformIdentity`] for POSIX / Unix hosts.
pub const POSIX_PLATFORM_IDENTITY: PlatformIdentity = PlatformIdentity {
    id: "posix-native",
    family: "posix",
    is_native: true,
    path_style: maint_core::PathStyle::POSIX,
    exe_suffix: "",
};

static POSIX_ENTROPY: PosixEntropyPort = PosixEntropyPort;
static POSIX_PRIVILEGE: PosixPrivilegePort = PosixPrivilegePort;
static POSIX_HOST_PATHS: PosixHostPathsPort = PosixHostPathsPort;
static POSIX_PROFILE: PosixPlatformProfilePort = PosixPlatformProfilePort;
static POSIX_RULE_CATALOG: PosixRuleCatalogPort = PosixRuleCatalogPort;
static POSIX_DAEMON_CONTROL: PosixDaemonControlPort = PosixDaemonControlPort;
static POSIX_PROCESS_SPAWN: PosixProcessSpawnPort = PosixProcessSpawnPort;
static POSIX_IPC_BUS: PosixIpcBusListenerPort = PosixIpcBusListenerPort;
static POSIX_FS_VOLUME: PosixFsVolumePort = PosixFsVolumePort;
static POSIX_HOST_TELEMETRY: PosixHostTelemetryPort = PosixHostTelemetryPort;
static POSIX_NETWORK_PROBE: PosixNetworkProbeAndConfigPort = PosixNetworkProbeAndConfigPort;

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
    ports.profile = &POSIX_PROFILE;
    ports.rule_catalog = &POSIX_RULE_CATALOG;
    ports.process_spawn = &POSIX_PROCESS_SPAWN;
    ports.fs_volume = &POSIX_FS_VOLUME;
    ports.host_telemetry = &POSIX_HOST_TELEMETRY;
    ports.network_probe = &POSIX_NETWORK_PROBE;
    ports
}

/// Register POSIX platform ports into `maint_core` (idempotent).
pub fn init_posix_pal_ports() {
    register_platform_ports(posix_platform_ports());
}
