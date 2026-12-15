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

pub mod proc_probes;

use maint_core::error::{MaintError, Result};
#[cfg(unix)]
use maint_core::{
    AcceleratorOrPciSummary, BlockDeviceSummary, NetworkInterfaceSummary, SystemBoardIdentity,
};
use maint_core::{
    DaemonControlPort, EntropyPort, HostHardwareQuick, HostPathsPort, IpcBusListener,
    IpcBusListenerPort, NetworkProbeAndConfigPort, PalBackendKind, PlatformIdentity, PlatformPorts,
    PortOutcome, PrivilegePort, ProcessSpawnPort, TcpListenerRow, VolumeSpaceInfo,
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

    fn resolve_anchor_table(&self) -> maint_core::HostAnchorTable {
        let u = self.user_dirs();
        let mut table = maint_core::HostAnchorTable::new();
        table.set(maint_core::SemanticAnchor::SystemRoot, PathBuf::from("/"));
        table.set(
            maint_core::SemanticAnchor::SystemData,
            PathBuf::from("/var/lib"),
        );
        table.set(
            maint_core::SemanticAnchor::SystemTemp,
            PathBuf::from("/tmp"),
        );
        table.set(maint_core::SemanticAnchor::UserHome, u.home);
        table.set(maint_core::SemanticAnchor::UserConfig, u.config_dir);
        table.set(maint_core::SemanticAnchor::UserData, u.data_dir);
        table.set(maint_core::SemanticAnchor::UserCache, u.cache_dir);
        table
    }

    fn protected_system_roots(&self) -> &'static [&'static str] {
        POSIX_PROTECTED_ROOTS
    }

    fn restrict_secret_permissions(&self, path: &Path) -> Result<()> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
        }
        #[cfg(not(unix))]
        let _ = path;
        Ok(())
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
        cfg!(unix)
    }

    fn query_fixed_volumes(&self) -> PortOutcome<Vec<VolumeSpaceInfo>> {
        #[cfg(unix)]
        {
            let Ok(mountinfo) = std::fs::read_to_string("/proc/self/mountinfo") else {
                return PortOutcome::Unsupported(maint_core::CapabilityUnavailable {
                    capability: "fs_volume.query_fixed_volumes",
                    platform_id: POSIX_PLATFORM_IDENTITY.id,
                    reason: "/proc/self/mountinfo not available on this host".to_owned(),
                });
            };
            let entries = proc_probes::parse_proc_mountinfo(&mountinfo);
            let mut out = Vec::with_capacity(entries.len());
            for entry in entries {
                if let Ok(st) = rustix::fs::statvfs(entry.mount_point.as_str()) {
                    let frsize = st.f_frsize as f64;
                    let total_bytes = (st.f_blocks as f64) * frsize;
                    let avail_bytes = (st.f_bavail as f64) * frsize;
                    if total_bytes <= 0.0 {
                        continue;
                    }
                    let gib = 1024.0 * 1024.0 * 1024.0;
                    let size_gb = total_bytes / gib;
                    let free_gb = avail_bytes / gib;
                    let free_pct = ((avail_bytes / total_bytes) * 100.0).clamp(0.0, 100.0);
                    let used_pct = (100.0 - free_pct).clamp(0.0, 100.0);
                    out.push(VolumeSpaceInfo {
                        drive: entry.mount_point,
                        fs: entry.fs_type,
                        size_gb,
                        free_gb,
                        free_pct,
                        used_pct,
                    });
                }
            }
            PortOutcome::Ok(out)
        }
        #[cfg(not(unix))]
        PortOutcome::Unsupported(maint_core::CapabilityUnavailable {
            capability: "fs_volume.query_fixed_volumes",
            platform_id: POSIX_PLATFORM_IDENTITY.id,
            reason: "POSIX statvfs requires Unix host".to_owned(),
        })
    }

    fn query_drive_free_gb(&self, drive: &str) -> PortOutcome<f64> {
        #[cfg(unix)]
        {
            let target = if drive.trim().is_empty() {
                "/"
            } else {
                drive.trim()
            };
            if let Ok(st) = rustix::fs::statvfs(target) {
                let avail_bytes = (st.f_bavail as f64) * (st.f_frsize as f64);
                return PortOutcome::Ok(avail_bytes / (1024.0 * 1024.0 * 1024.0));
            }
            PortOutcome::Unsupported(maint_core::CapabilityUnavailable {
                capability: "fs_volume.query_drive_free_gb",
                platform_id: POSIX_PLATFORM_IDENTITY.id,
                reason: format!("statvfs failed for POSIX path `{target}`"),
            })
        }
        #[cfg(not(unix))]
        {
            let _ = drive;
            PortOutcome::Unsupported(maint_core::CapabilityUnavailable {
                capability: "fs_volume.query_drive_free_gb",
                platform_id: POSIX_PLATFORM_IDENTITY.id,
                reason: "POSIX statvfs requires Unix host".to_owned(),
            })
        }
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
            match std::fs::set_permissions(path, next) {
                Ok(()) => maint_core::PortOutcome::Ok(true),
                Err(source) => maint_core::PortOutcome::Err(MaintError::IoPath {
                    path: path.to_path_buf(),
                    source,
                }),
            }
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

    fn query_host_hardware_quick(&self) -> maint_core::PortOutcome<HostHardwareQuick> {
        #[cfg(unix)]
        {
            let cpu_info = std::fs::read_to_string("/proc/cpuinfo")
                .map(|t| proc_probes::parse_proc_cpuinfo_ext(&t))
                .unwrap_or_default();
            let (load_avg_1m, load_avg_5m, load_avg_15m) = std::fs::read_to_string("/proc/loadavg")
                .map(|t| proc_probes::parse_proc_loadavg(&t))
                .unwrap_or((0.0, 0.0, 0.0));
            let cpu_busy_pct = std::fs::read_to_string("/proc/stat")
                .ok()
                .and_then(|t| proc_probes::parse_proc_stat_cpu_totals(&t))
                .map_or(0.0, |cur| {
                    static LAST_CPU_TICKS: std::sync::OnceLock<
                        std::sync::Mutex<Option<(u64, u64)>>,
                    > = std::sync::OnceLock::new();
                    let cell = LAST_CPU_TICKS.get_or_init(|| std::sync::Mutex::new(None));
                    let mut guard = cell.lock().ok();
                    let prev = guard.as_ref().and_then(|g| **g);
                    if let Some(ref mut slot) = guard {
                        **slot = Some(cur);
                    }
                    proc_probes::compute_cpu_busy_pct_delta(prev, cur)
                });
            let net_raw = std::fs::read_to_string("/proc/net/dev").unwrap_or_default();
            let net_entries = proc_probes::parse_proc_net_dev_entries(&net_raw);
            let network_interfaces = scan_linux_network_interfaces(&net_entries);
            let (net_rx_bytes, net_tx_bytes) = if network_interfaces.is_empty() {
                proc_probes::parse_proc_net_dev(&net_raw)
            } else {
                network_interfaces.iter().fold((0u64, 0u64), |acc, nic| {
                    (
                        acc.0.saturating_add(nic.rx_bytes.unwrap_or(0)),
                        acc.1.saturating_add(nic.tx_bytes.unwrap_or(0)),
                    )
                })
            };
            let uptime_secs = match self.query_uptime_secs() {
                PortOutcome::Ok(v) => v,
                _ => 0,
            };
            let temp_celsius = read_linux_hwmon_max_celsius();
            let cpu_mhz = read_linux_cpu_mhz(cpu_info.mhz);
            let numa_nodes = scan_linux_numa_nodes();
            let system = scan_linux_system_identity();
            let block_devices = scan_linux_block_devices();
            let accelerators = scan_linux_accelerators();
            PortOutcome::Ok(HostHardwareQuick {
                cpu_model: cpu_info.model,
                logical_cores: cpu_info.logical_cores,
                physical_cores: cpu_info.physical_cores,
                cpu_arch: Some(std::env::consts::ARCH.to_owned()),
                cpu_mhz,
                numa_nodes,
                load_avg_1m,
                load_avg_5m,
                load_avg_15m,
                cpu_busy_pct,
                temp_celsius,
                net_rx_bytes,
                net_tx_bytes,
                uptime_secs,
                system,
                block_devices,
                network_interfaces,
                accelerators,
            })
        }
        #[cfg(not(unix))]
        PortOutcome::Unsupported(maint_core::CapabilityUnavailable {
            capability: "host_telemetry.hardware",
            platform_id: POSIX_PLATFORM_IDENTITY.id,
            reason: "/proc hardware telemetry requires Unix host".to_owned(),
        })
    }
}

#[cfg(unix)]
fn read_sysfs_clean(path: &Path) -> Option<String> {
    let raw = std::fs::read_to_string(path).ok()?;
    proc_probes::sanitize_sysfs_text(&raw)
}

#[cfg(unix)]
fn read_linux_cpu_mhz(proc_mhz: Option<f64>) -> Option<f64> {
    for rel in [
        "/sys/devices/system/cpu/cpu0/cpufreq/scaling_cur_freq",
        "/sys/devices/system/cpu/cpu0/cpufreq/cpuinfo_max_freq",
    ] {
        if let Some(txt) = read_sysfs_clean(Path::new(rel))
            && let Ok(khz) = txt.parse::<f64>()
            && khz.is_finite()
            && khz > 0.0
        {
            return Some(khz / 1000.0);
        }
    }
    proc_mhz
}

#[cfg(unix)]
fn scan_linux_numa_nodes() -> Option<u32> {
    let entries = std::fs::read_dir("/sys/devices/system/node").ok()?;
    let mut cnt = 0u32;
    for ent in entries.flatten().take(1024) {
        let name = ent.file_name();
        if proc_probes::is_numa_node_dir_name(&name.to_string_lossy()) && ent.path().is_dir() {
            cnt = cnt.saturating_add(1);
        }
    }
    (cnt > 0).then_some(cnt)
}

#[cfg(unix)]
fn scan_linux_system_identity() -> Option<SystemBoardIdentity> {
    let dmi = Path::new("/sys/class/dmi/id");
    let vendor = read_sysfs_clean(&dmi.join("sys_vendor"));
    let product_name = read_sysfs_clean(&dmi.join("product_name"))
        .or_else(|| read_sysfs_clean(Path::new("/proc/device-tree/model")));
    let bios_version = read_sysfs_clean(&dmi.join("bios_version"));
    if vendor.is_none() && product_name.is_none() && bios_version.is_none() {
        return None;
    }
    Some(SystemBoardIdentity {
        vendor,
        product_name,
        bios_version,
        arch: Some(std::env::consts::ARCH.to_owned()),
    })
}

#[cfg(unix)]
fn read_sysfs_dir_max_temp_c(hwmon_root: &Path) -> Option<f64> {
    let mut best: Option<f64> = None;
    let dirs = std::fs::read_dir(hwmon_root).ok()?;
    for dir in dirs.flatten() {
        let Ok(files) = std::fs::read_dir(dir.path()) else {
            continue;
        };
        for f in files.flatten() {
            let name_s = f.file_name();
            let name = name_s.to_string_lossy();
            if !(name.starts_with("temp") && name.ends_with("_input")) {
                continue;
            }
            if let Ok(raw) = std::fs::read_to_string(f.path())
                && let Ok(milli_c) = raw.trim().parse::<i64>()
                && (-40_000..=150_000).contains(&milli_c)
            {
                let c = (milli_c as f64) / 1000.0;
                best = Some(best.map_or(c, |cur| cur.max(c)));
            }
        }
    }
    best
}

#[cfg(unix)]
fn scan_linux_block_devices() -> Vec<BlockDeviceSummary> {
    const MAX_BLOCK_DEVICES: usize = 32;
    let Ok(rd) = std::fs::read_dir("/sys/class/block") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for ent in rd.flatten() {
        let path = ent.path();
        // Kernel creates `partition` sysfs attribute for slice nodes; skip slices cleanly without name prefixes.
        if path.join("partition").exists() {
            continue;
        }
        let Some(sectors) =
            read_sysfs_clean(&path.join("size")).and_then(|s| s.parse::<u64>().ok())
        else {
            continue;
        };
        if sectors == 0 {
            continue;
        }
        let name = ent.file_name().to_string_lossy().into_owned();
        let dev_dir = path.join("device");
        let model = read_sysfs_clean(&dev_dir.join("model"))
            .or_else(|| read_sysfs_clean(&path.join("model")));
        let bus = read_sysfs_clean(&dev_dir.join("transport")).or_else(|| {
            std::fs::read_link(dev_dir.join("subsystem"))
                .ok()
                .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
        });
        let rotational =
            read_sysfs_clean(&path.join("queue/rotational")).and_then(|v| match v.as_str() {
                "1" => Some(true),
                "0" => Some(false),
                _ => None,
            });
        let removable = read_sysfs_clean(&path.join("removable")).and_then(|v| match v.as_str() {
            "1" => Some(true),
            "0" => Some(false),
            _ => None,
        });
        let temp_celsius = read_sysfs_dir_max_temp_c(&dev_dir.join("hwmon"))
            .or_else(|| read_sysfs_dir_max_temp_c(&path.join("hwmon")));
        let size_gb = (sectors as f64) * 512.0 / (1024.0 * 1024.0 * 1024.0);
        out.push(BlockDeviceSummary {
            name,
            model,
            bus,
            size_gb,
            rotational,
            removable,
            temp_celsius,
        });
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out.truncate(MAX_BLOCK_DEVICES);
    out
}

#[cfg(unix)]
fn scan_linux_network_interfaces(
    net_entries: &[(String, u64, u64)],
) -> Vec<NetworkInterfaceSummary> {
    const ARPHRD_LOOPBACK: &str = "772";
    const MAX_NET_IFACES: usize = 32;
    let Ok(rd) = std::fs::read_dir("/sys/class/net") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for ent in rd.flatten() {
        let path = ent.path();
        if read_sysfs_clean(&path.join("type")).as_deref() == Some(ARPHRD_LOOPBACK) {
            continue;
        }
        let name = ent.file_name().to_string_lossy().into_owned();
        let state = read_sysfs_clean(&path.join("operstate")).unwrap_or_else(|| "unknown".into());
        let mac = read_sysfs_clean(&path.join("address"))
            .and_then(|s| proc_probes::normalize_non_zero_mac(&s));
        let speed_mbps = read_sysfs_clean(&path.join("speed"))
            .and_then(|s| s.parse::<i64>().ok())
            .filter(|&v| v > 0)
            .and_then(|v| u64::try_from(v).ok());
        let stats = net_entries
            .iter()
            .find(|(n, _, _)| n == &name)
            .map(|(_, rx, tx)| (*rx, *tx));
        let is_virtual = Some(!path.join("device").exists());
        out.push(NetworkInterfaceSummary {
            name,
            state,
            mac,
            speed_mbps,
            rx_bytes: stats.map(|s| s.0),
            tx_bytes: stats.map(|s| s.1),
            is_virtual,
        });
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out.truncate(MAX_NET_IFACES);
    out
}

#[cfg(unix)]
fn scan_linux_accelerators() -> Vec<AcceleratorOrPciSummary> {
    const MAX_PCI_DEVICES: usize = 48;
    let mut drm_vram_by_slot: std::collections::BTreeMap<String, u64> =
        std::collections::BTreeMap::new();
    if let Ok(drm_rd) = std::fs::read_dir("/sys/class/drm") {
        for ent in drm_rd.flatten() {
            let dev_dir = ent.path().join("device");
            let Ok(uevent) = std::fs::read_to_string(dev_dir.join("uevent")) else {
                continue;
            };
            let kvs = proc_probes::parse_sysfs_uevent_kv(&uevent);
            let slot_opt = kvs
                .iter()
                .find(|(k, _)| *k == "PCI_SLOT_NAME")
                .map(|(_, v)| (*v).to_owned());
            if let Some(slot) = slot_opt
                && let Some(bytes_str) = read_sysfs_clean(&dev_dir.join("mem_info_vram_total"))
                && let Ok(bytes) = bytes_str.parse::<u64>()
                && bytes > 0
            {
                drm_vram_by_slot.insert(slot, bytes / (1024 * 1024));
            }
        }
    }
    let Ok(rd) = std::fs::read_dir("/sys/bus/pci/devices") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for ent in rd.flatten() {
        let path = ent.path();
        let slot = ent.file_name().to_string_lossy().into_owned();
        let class_code = read_sysfs_clean(&path.join("class"));
        let vendor_id = read_sysfs_clean(&path.join("vendor"));
        let device_id = read_sysfs_clean(&path.join("device"));
        let driver = std::fs::read_to_string(path.join("uevent"))
            .ok()
            .and_then(|u| {
                proc_probes::parse_sysfs_uevent_kv(&u)
                    .into_iter()
                    .find(|(k, _)| *k == "DRIVER")
                    .map(|(_, v)| v.to_owned())
            });
        let memory_mb = drm_vram_by_slot.get(&slot).copied();
        out.push(AcceleratorOrPciSummary {
            slot,
            class_code,
            vendor_id,
            device_id,
            driver,
            name: None,
            memory_mb,
        });
    }
    out.sort_by(|a, b| a.slot.cmp(&b.slot));
    out.truncate(MAX_PCI_DEVICES);
    out
}

#[cfg(unix)]
fn read_linux_hwmon_max_celsius() -> Option<f64> {
    read_sysfs_dir_max_temp_c(Path::new("/sys/class/hwmon"))
}

#[derive(Debug, Default, Clone, Copy)]
pub struct PosixNetworkProbeAndConfigPort;

impl NetworkProbeAndConfigPort for PosixNetworkProbeAndConfigPort {
    fn is_supported(&self) -> bool {
        cfg!(unix)
    }

    fn query_tcp_listeners(&self) -> PortOutcome<Vec<TcpListenerRow>> {
        #[cfg(unix)]
        {
            let mut rows = Vec::new();
            if let Ok(t4) = std::fs::read_to_string("/proc/net/tcp") {
                rows.extend(proc_probes::parse_proc_net_tcp(&t4, false));
            }
            if let Ok(t6) = std::fs::read_to_string("/proc/net/tcp6") {
                rows.extend(proc_probes::parse_proc_net_tcp(&t6, true));
            }
            PortOutcome::Ok(rows)
        }
        #[cfg(not(unix))]
        PortOutcome::Unsupported(maint_core::CapabilityUnavailable {
            capability: "network.tcp_listeners",
            platform_id: POSIX_PLATFORM_IDENTITY.id,
            reason: "/proc/net/tcp requires Unix host".to_owned(),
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
            Ok(Box::new(UdsBusListener {
                listener,
                sock_path,
                next_id: 1,
                clients: Vec::new(),
            }))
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

/// Pure-Rust POSIX `/proc/self/status` + `/proc/self/fd` self-process resource probe.
#[must_use]
pub fn query_self_process_resources_posix() -> maint_core::platform_dto::SelfProcessResourceSnapshot
{
    let mut snap = maint_core::platform_dto::SelfProcessResourceSnapshot::default();
    if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
        for line in status.lines() {
            let parse_kb = |val: &str| -> u64 {
                val.split_whitespace()
                    .next()
                    .and_then(|n| n.parse::<u64>().ok())
                    .unwrap_or(0)
                    .saturating_mul(1024)
            };
            if let Some(rest) = line.strip_prefix("VmData:") {
                snap.private_bytes = parse_kb(rest);
            } else if let Some(rest) = line.strip_prefix("VmRSS:") {
                snap.working_set_bytes = parse_kb(rest);
            } else if let Some(rest) = line.strip_prefix("VmHWM:") {
                snap.peak_working_set_bytes = parse_kb(rest);
            }
        }
    }
    if let Ok(rd) = std::fs::read_dir("/proc/self/fd") {
        snap.handle_count = u32::try_from(rd.count()).unwrap_or(u32::MAX);
    }
    snap
}

#[derive(Debug, Default, Clone, Copy)]
pub struct PosixPlatformProfilePort;

impl maint_core::PlatformProfilePort for PosixPlatformProfilePort {
    fn target_bundle_triple(&self) -> &'static str {
        "linux-x64"
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct PosixRuleCatalogPort;

impl maint_core::PlatformRuleCatalogPort for PosixRuleCatalogPort {
    fn is_supported(&self) -> bool {
        true
    }

    fn builtin_clean_rules(&self) -> Vec<maint_core::RegisteredRuleSpec> {
        vec![
            maint_core::RegisteredRuleSpec {
                id: "A1".to_owned(),
                zone_id: maint_core::ZONE_OS_TEMP.to_owned(),
                name: "POSIX /tmp aged files".to_owned(),
                origin: Some(maint_core::PathOriginSpec::Anchor {
                    anchor: maint_core::SemanticAnchor::SystemTemp,
                    rel: String::new(),
                }),
                matcher: maint_core::RuleMatcherSpec::AgedEntries {
                    min_age_days: 7,
                    exclude_regex: String::new(),
                    stale_swap_vhdx_hours: None,
                },
                approval: "否".to_owned(),
                action_tier: maint_core::config::catalog::RULE_TIER_T1_USER_AUTO_SAFE.to_owned(),
                cleanable: true,
                min_report_bytes: 1_048_576,
                note: "Aged entries under POSIX SystemTemp".to_owned(),
                ..Default::default()
            },
            maint_core::RegisteredRuleSpec {
                id: "A3".to_owned(),
                zone_id: maint_core::ZONE_CACHES_BLINDSPOT.to_owned(),
                name: "XDG User Cache".to_owned(),
                origin: Some(maint_core::PathOriginSpec::Anchor {
                    anchor: maint_core::SemanticAnchor::UserCache,
                    rel: String::new(),
                }),
                matcher: maint_core::RuleMatcherSpec::DirSize,
                approval: "按R1".to_owned(),
                action_tier: maint_core::config::catalog::RULE_TIER_T2_CONFIRM.to_owned(),
                cleanable: false,
                min_report_bytes: 16 * 1_048_576,
                note: "XDG_CACHE_HOME footprint audit".to_owned(),
                ..Default::default()
            },
        ]
    }
}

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
