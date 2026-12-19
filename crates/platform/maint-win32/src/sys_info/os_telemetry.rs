use maint_core::math::round_n;
use maint_core::{TimeDelta, UtcTimestamp};
use windows_sys::Wdk::System::SystemInformation::{
    NtQuerySystemInformation, SYSTEM_INFORMATION_CLASS,
};
use windows_sys::Win32::System::SystemInformation::{GetSystemInfo, GetTickCount64, SYSTEM_INFO};
use winreg::RegKey;
use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ};

const SYSTEM_PAGEFILE_INFORMATION_CLASS: SYSTEM_INFORMATION_CLASS = 18;
const STATUS_INFO_LENGTH_MISMATCH: i32 = crate::constants::NT_STATUS_INFO_LENGTH_MISMATCH;

#[repr(C)]
struct UnicodeString {
    length: u16,
    maximum_length: u16,
    buffer: *mut u16,
}

#[repr(C)]
struct SystemPagefileInformation {
    next_entry_offset: u32,
    total_size: u32,
    total_in_use: u32,
    peak_usage: u32,
    page_file_name: UnicodeString,
}

/// Query boot UTC timestamp and system uptime via `GetTickCount64` (zero WMI overhead).
#[must_use]
pub fn query_os_boot_and_uptime() -> (UtcTimestamp, f64, f64) {
    // SAFETY: `GetTickCount64` has no pointer preconditions.
    let ms = unsafe { GetTickCount64() };
    let now = UtcTimestamp::now();
    let boot = now - TimeDelta::milliseconds(ms as i64);
    let up_min = round_n(ms as f64 / 60_000.0, 1);
    let up_hr = round_n(ms as f64 / 3_600_000.0, 2);
    (boot, up_min, up_hr)
}

/// Query OS page size in bytes cleanly via `GetSystemInfo`.
fn os_page_size_bytes() -> u64 {
    // SAFETY: `SYSTEM_INFO` POD struct zero-initialized before `GetSystemInfo`.
    let mut si: SYSTEM_INFO = unsafe { std::mem::zeroed() };
    // SAFETY: valid out-pointer to `SYSTEM_INFO`.
    unsafe { GetSystemInfo(&mut si) };
    u64::from(si.dwPageSize.max(4096))
}

/// Query live Windows pagefile `(current_used_mb, peak_used_mb)` natively via `NtQuerySystemInformation(18)`.
#[must_use]
pub fn query_pagefile_usage() -> (u64, u64) {
    let page_sz = os_page_size_bytes();
    let mut sz = 4096u32;
    let mut buf = vec![0u8; sz as usize];
    for _ in 0..4 {
        let mut needed = 0u32;
        // SAFETY: `buf` holds at least `sz` bytes.
        let st = unsafe {
            NtQuerySystemInformation(
                SYSTEM_PAGEFILE_INFORMATION_CLASS,
                buf.as_mut_ptr().cast(),
                sz,
                &mut needed,
            )
        };
        if st == STATUS_INFO_LENGTH_MISMATCH && needed > sz {
            sz = needed.saturating_add(1024);
            buf.resize(sz as usize, 0);
            continue;
        }
        if st < 0 {
            return (0, 0);
        }
        if needed == 0 || (needed as usize) < std::mem::size_of::<SystemPagefileInformation>() {
            return (0, 0);
        }
        let mut cur_pages = 0u64;
        let mut peak_pages = 0u64;
        let mut off = 0usize;
        while off + std::mem::size_of::<SystemPagefileInformation>() <= buf.len() {
            // SAFETY: bounds checked above against buffer length; read unaligned cleanly.
            let info = unsafe {
                std::ptr::read_unaligned(buf.as_ptr().add(off).cast::<SystemPagefileInformation>())
            };
            cur_pages += u64::from(info.total_in_use);
            peak_pages += u64::from(info.peak_usage);
            if info.next_entry_offset == 0 {
                break;
            }
            off = off.saturating_add(info.next_entry_offset as usize);
        }
        return (
            (cur_pages * page_sz) / 1_048_576,
            (peak_pages * page_sz) / 1_048_576,
        );
    }
    (0, 0)
}

#[must_use]
pub fn query_hiberboot_enabled() -> Option<u32> {
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let k = hklm
        .open_subkey(crate::constants::REG_SESSION_POWER_SUBKEY)
        .ok()?;
    k.get_value::<u32, _>("HiberbootEnabled").ok()
}

#[must_use]
pub fn query_sysmain_state() -> String {
    use crate::network_win::{WinServiceState, query_service_state};
    let svc = query_service_state("SysMain");
    let status = match svc {
        WinServiceState::Running => "Running",
        WinServiceState::Stopped => "Stopped",
        _ => svc.as_str(),
    };
    let start = RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey(crate::constants::REG_SYSMAIN_SERVICE_SUBKEY)
        .ok()
        .and_then(|k| k.get_value::<u32, _>("Start").ok())
        .map(|s| match s {
            2 => "Automatic",
            3 => "Manual",
            4 => "Disabled",
            _ => "Other",
        })
        .unwrap_or("Unknown");
    format!("{status}/{start}")
}

#[derive(Debug, Clone, Default)]
pub struct DefenderTelemetry {
    pub rtp_enabled: Option<bool>,
    pub dev_drive_protection: Option<bool>,
    pub scan_avg_cpu_factor: Option<u32>,
    pub exclusion_paths_count: Option<usize>,
    pub exclusion_procs_count: Option<usize>,
}

#[must_use]
pub fn query_defender_telemetry() -> DefenderTelemetry {
    use crate::constants::{
        REG_DEFENDER_EXCL_PATHS_SUBKEY, REG_DEFENDER_EXCL_PROCS_SUBKEY, REG_DEFENDER_RTP_SUBKEY,
        REG_DEFENDER_SCAN_SUBKEY,
    };
    let mut out = DefenderTelemetry::default();
    let mut registry_denied = false;
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    match hklm.open_subkey(REG_DEFENDER_RTP_SUBKEY) {
        Ok(rtp) => {
            let dis = rtp
                .get_value::<u32, _>("DisableRealtimeMonitoring")
                .unwrap_or(0);
            out.rtp_enabled = Some(dis == 0);
            if let Ok(dd) = rtp.get_value::<u32, _>("EnableDevDriveProtection") {
                out.dev_drive_protection = Some(dd != 0);
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => registry_denied = true,
        Err(_) => {}
    }
    match hklm.open_subkey(REG_DEFENDER_SCAN_SUBKEY) {
        Ok(sc) => {
            if let Ok(v) = sc.get_value::<u32, _>("AvgCPULoadFactor") {
                out.scan_avg_cpu_factor = Some(v);
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => registry_denied = true,
        Err(_) => {}
    }
    match hklm.open_subkey(REG_DEFENDER_EXCL_PATHS_SUBKEY) {
        Ok(ex) => out.exclusion_paths_count = Some(ex.enum_values().count()),
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => registry_denied = true,
        Err(_) => {}
    }
    match hklm.open_subkey(REG_DEFENDER_EXCL_PROCS_SUBKEY) {
        Ok(ep) => out.exclusion_procs_count = Some(ep.enum_values().count()),
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => registry_denied = true,
        Err(_) => {}
    }
    #[cfg(feature = "win32-admin-com")]
    if registry_denied && let Some(wmi) = crate::wmi_storage::query_defender_preference_wmi() {
        if out.rtp_enabled.is_none() {
            out.rtp_enabled = wmi.rtp_enabled;
        }
        if out.dev_drive_protection.is_none() {
            out.dev_drive_protection = wmi.dev_drive_protection;
        }
        if out.scan_avg_cpu_factor.is_none() {
            out.scan_avg_cpu_factor = wmi.scan_avg_cpu_factor;
        }
        if out.exclusion_paths_count.is_none() {
            out.exclusion_paths_count = wmi.exclusion_paths_count;
        }
        if out.exclusion_procs_count.is_none() {
            out.exclusion_procs_count = wmi.exclusion_procs_count;
        }
    }
    #[cfg(not(feature = "win32-admin-com"))]
    let _ = registry_denied;
    out
}

/// Read-only OS developer & servicing readiness signals (LongPaths, Developer Mode, Pending Reboot).
#[derive(Debug, Clone, Default)]
pub struct OsReadinessTelemetry {
    pub long_paths_enabled: Option<bool>,
    pub developer_mode_enabled: Option<bool>,
    pub pending_reboot: bool,
}

#[must_use]
pub fn is_pending_file_rename_nonempty(entries: &[String]) -> bool {
    entries.iter().any(|s| !s.trim().is_empty())
}

/// Probe Win32 long paths, Developer Mode, and CBS/Windows Update/Session Manager pending reboot flags.
#[must_use]
pub fn query_os_readiness_telemetry() -> OsReadinessTelemetry {
    use crate::constants::{
        REG_APPMODEL_UNLOCK_SUBKEY, REG_CBS_REBOOT_PENDING_SUBKEY, REG_FILESYSTEM_SUBKEY,
        REG_SESSION_MANAGER_SUBKEY, REG_WU_REBOOT_REQUIRED_SUBKEY,
    };
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let long_paths_enabled = hklm
        .open_subkey_with_flags(REG_FILESYSTEM_SUBKEY, KEY_READ)
        .ok()
        .and_then(|k| k.get_value::<u32, _>("LongPathsEnabled").ok())
        .map(|v| v != 0);
    let developer_mode_enabled = hklm
        .open_subkey_with_flags(REG_APPMODEL_UNLOCK_SUBKEY, KEY_READ)
        .ok()
        .and_then(|k| {
            k.get_value::<u32, _>("AllowDevelopmentWithoutDevLicense")
                .ok()
        })
        .map(|v| v != 0);
    let cbs_pending = hklm
        .open_subkey_with_flags(REG_CBS_REBOOT_PENDING_SUBKEY, KEY_READ)
        .is_ok();
    let wu_pending = hklm
        .open_subkey_with_flags(REG_WU_REBOOT_REQUIRED_SUBKEY, KEY_READ)
        .is_ok();
    let rename_pending = hklm
        .open_subkey_with_flags(REG_SESSION_MANAGER_SUBKEY, KEY_READ)
        .ok()
        .and_then(|k| {
            k.get_value::<Vec<String>, _>("PendingFileRenameOperations")
                .ok()
        })
        .is_some_and(|entries| is_pending_file_rename_nonempty(&entries));
    OsReadinessTelemetry {
        long_paths_enabled,
        developer_mode_enabled,
        pending_reboot: cbs_pending || wu_pending || rename_pending,
    }
}

/// Map canonical Windows Power Scheme GUIDs to concise human-readable scheme labels.
#[must_use]
pub fn canonical_power_scheme_label(guid: &str) -> std::borrow::Cow<'static, str> {
    let norm = guid.trim().trim_matches(['{', '}']);
    if norm.eq_ignore_ascii_case(crate::constants::POWER_SCHEME_BALANCED_GUID) {
        std::borrow::Cow::Borrowed("Balanced")
    } else if norm.eq_ignore_ascii_case(crate::constants::POWER_SCHEME_HIGH_PERF_GUID) {
        std::borrow::Cow::Borrowed("HighPerformance")
    } else if norm.eq_ignore_ascii_case(crate::constants::POWER_SCHEME_POWER_SAVER_GUID) {
        std::borrow::Cow::Borrowed("PowerSaver")
    } else if norm.eq_ignore_ascii_case(crate::constants::POWER_SCHEME_ULTIMATE_PERF_GUID) {
        std::borrow::Cow::Borrowed("UltimatePerformance")
    } else if !norm.is_empty() {
        std::borrow::Cow::Owned(format!("Custom({})", norm.to_ascii_lowercase()))
    } else {
        std::borrow::Cow::Borrowed("Unknown")
    }
}

/// Read the active Windows power scheme name without spawning `powercfg.exe` or COM.
#[must_use]
pub fn query_active_power_scheme_name() -> Option<String> {
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let root = hklm
        .open_subkey_with_flags(crate::constants::REG_POWER_SCHEMES_SUBKEY, KEY_READ)
        .ok()?;
    let guid: String = root.get_value("ActivePowerScheme").ok()?;
    if guid.trim().is_empty() {
        return None;
    }
    let label = canonical_power_scheme_label(&guid);
    if !label.starts_with("Custom(") {
        return Some(label.into_owned());
    }
    let sub_name = guid.trim().trim_matches(['{', '}']);
    if let Ok(sub) = root.open_subkey_with_flags(sub_name, KEY_READ)
        && let Ok(friendly) = sub.get_value::<String, _>("FriendlyName")
    {
        let trimmed = friendly.trim();
        if !trimmed.is_empty() && !trimmed.starts_with('@') {
            return Some(trimmed.to_owned());
        }
    }
    Some(label.into_owned())
}
