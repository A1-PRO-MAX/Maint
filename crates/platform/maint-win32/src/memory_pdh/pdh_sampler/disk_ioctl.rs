use super::PerfSnapshot;
use crate::os_env::with_wide_nul;
use maint_core::FastHashMap;

#[derive(Debug, Clone, Default)]
pub struct DiskRawSample {
    pub name: String,
    pub idle_100ns: i64,
    pub ts_100ns: u64,
    pub read_bytes: i64,
    pub write_bytes: i64,
    pub avg_read_ticks: i64,
    pub avg_read_base: i64,
    pub avg_write_ticks: i64,
    pub avg_write_base: i64,
    pub queue_len: i64,
}

/// Discover present online `PhysicalDriveN` indices via SetupAPI (`GUID_DEVINTERFACE_DISK` + `IOCTL_STORAGE_GET_DEVICE_NUMBER`).
#[must_use]
pub fn discover_physical_drive_indices() -> Vec<u32> {
    use windows_sys::Win32::Devices::DeviceAndDriverInstallation::{
        DIGCF_DEVICEINTERFACE, DIGCF_PRESENT, SP_DEVICE_INTERFACE_DATA,
        SP_DEVICE_INTERFACE_DETAIL_DATA_W, SetupDiDestroyDeviceInfoList,
        SetupDiEnumDeviceInterfaces, SetupDiGetClassDevsW, SetupDiGetDeviceInterfaceDetailW,
    };
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    };
    use windows_sys::Win32::System::IO::DeviceIoControl;
    use windows_sys::Win32::System::Ioctl::{
        GUID_DEVINTERFACE_DISK, IOCTL_STORAGE_GET_DEVICE_NUMBER, STORAGE_DEVICE_NUMBER,
    };

    // SAFETY: `SetupDiGetClassDevsW` enumerates active disk device interfaces into an HDEVINFO list.
    let h_dev = unsafe {
        SetupDiGetClassDevsW(
            &GUID_DEVINTERFACE_DISK,
            std::ptr::null(),
            std::ptr::null_mut(),
            DIGCF_PRESENT | DIGCF_DEVICEINTERFACE,
        )
    };
    if h_dev == -1 || h_dev == 0 {
        return (0..16).collect();
    }
    struct DevInfoGuard(windows_sys::Win32::Devices::DeviceAndDriverInstallation::HDEVINFO);
    impl Drop for DevInfoGuard {
        fn drop(&mut self) {
            // SAFETY: `self.0` was returned valid by `SetupDiGetClassDevsW`.
            unsafe {
                let _ = SetupDiDestroyDeviceInfoList(self.0);
            }
        }
    }
    let _guard = DevInfoGuard(h_dev);

    let mut out = Vec::new();
    let mut idx = 0u32;
    let mut detail_buf = vec![0u8; 1024];
    loop {
        let mut if_data = SP_DEVICE_INTERFACE_DATA {
            cbSize: std::mem::size_of::<SP_DEVICE_INTERFACE_DATA>() as u32,
            ..Default::default()
        };
        // SAFETY: `h_dev` valid, `if_data.cbSize` initialized.
        let ok = unsafe {
            SetupDiEnumDeviceInterfaces(
                h_dev,
                std::ptr::null(),
                &GUID_DEVINTERFACE_DISK,
                idx,
                &mut if_data,
            )
        };
        if ok == 0 {
            break;
        }
        idx = idx.saturating_add(1);
        let mut req_bytes = 0u32;
        // SAFETY: probe required buffer size for detail data.
        unsafe {
            SetupDiGetDeviceInterfaceDetailW(
                h_dev,
                &if_data,
                std::ptr::null_mut(),
                0,
                &mut req_bytes,
                std::ptr::null_mut(),
            );
        }
        let need = req_bytes as usize;
        if need < std::mem::size_of::<SP_DEVICE_INTERFACE_DETAIL_DATA_W>() || need > 16_384 {
            continue;
        }
        if detail_buf.len() < need {
            detail_buf.resize(need, 0);
        }
        detail_buf[..need].fill(0);
        // SAFETY: `detail_buf` is large enough for `SP_DEVICE_INTERFACE_DETAIL_DATA_W` and aligned as header writes `cbSize`.
        unsafe {
            let ptr = detail_buf
                .as_mut_ptr()
                .cast::<SP_DEVICE_INTERFACE_DETAIL_DATA_W>();
            (*ptr).cbSize = std::mem::size_of::<SP_DEVICE_INTERFACE_DETAIL_DATA_W>() as u32;
            if SetupDiGetDeviceInterfaceDetailW(
                h_dev,
                &if_data,
                ptr,
                req_bytes,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            ) == 0
            {
                continue;
            }
            let path_ptr = (&raw const (*ptr).DevicePath).cast::<u16>();
            let h = CreateFileW(
                path_ptr,
                0,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                std::ptr::null(),
                OPEN_EXISTING,
                0,
                std::ptr::null_mut(),
            );
            if h != INVALID_HANDLE_VALUE && !h.is_null() {
                let mut dev_num = STORAGE_DEVICE_NUMBER::default();
                let mut ret = 0u32;
                let got = DeviceIoControl(
                    h,
                    IOCTL_STORAGE_GET_DEVICE_NUMBER,
                    std::ptr::null(),
                    0,
                    (&raw mut dev_num).cast(),
                    std::mem::size_of::<STORAGE_DEVICE_NUMBER>() as u32,
                    &mut ret,
                    std::ptr::null_mut(),
                );
                crate::handles::close_raw_handle(h);
                if got != 0 && !out.contains(&dev_num.DeviceNumber) {
                    out.push(dev_num.DeviceNumber);
                }
            }
        }
    }
    out.sort_unstable();
    if out.is_empty() {
        (0..16).collect()
    } else {
        out
    }
}

pub(super) fn open_physical_drive_handles(
    indices: &[u32],
) -> Vec<(u32, crate::os_env::OwnedWinHandle)> {
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    };
    use windows_sys::Win32::System::IO::DeviceIoControl;
    use windows_sys::Win32::System::Ioctl::{DISK_PERFORMANCE, IOCTL_DISK_PERFORMANCE};

    let mut handles = Vec::new();
    for &idx in indices {
        let dev = format!("\\\\.\\PhysicalDrive{idx}");
        let h_opt = with_wide_nul(&dev, |wp| {
            // SAFETY: NUL-terminated device path opened with 0 data access for `IOCTL_DISK_PERFORMANCE`.
            let h = unsafe {
                CreateFileW(
                    wp,
                    0,
                    FILE_SHARE_READ | FILE_SHARE_WRITE,
                    std::ptr::null(),
                    OPEN_EXISTING,
                    0,
                    std::ptr::null_mut(),
                )
            };
            if h == INVALID_HANDLE_VALUE || h.is_null() {
                return None;
            }
            let mut dp = DISK_PERFORMANCE::default();
            let mut ret = 0u32;
            // SAFETY: probes whether `IOCTL_DISK_PERFORMANCE` is supported before caching handle.
            let ok = unsafe {
                DeviceIoControl(
                    h,
                    IOCTL_DISK_PERFORMANCE,
                    std::ptr::null(),
                    0,
                    (&raw mut dp).cast(),
                    std::mem::size_of::<DISK_PERFORMANCE>() as u32,
                    &mut ret,
                    std::ptr::null_mut(),
                )
            };
            if ok != 0 && ret as usize >= std::mem::size_of::<DISK_PERFORMANCE>() {
                Some(crate::os_env::OwnedWinHandle(h))
            } else {
                crate::handles::close_raw_handle(h);
                None
            }
        });
        if let Some(owned) = h_opt {
            handles.push((idx, owned));
        }
    }
    handles
}

pub(super) fn query_cached_disks_ioctl_into(
    handles: &[(u32, crate::os_env::OwnedWinHandle)],
    disks: &mut FastHashMap<String, DiskRawSample>,
) {
    use windows_sys::Win32::System::IO::DeviceIoControl;
    use windows_sys::Win32::System::Ioctl::{DISK_PERFORMANCE, IOCTL_DISK_PERFORMANCE};

    for (idx, owned) in handles {
        let mut dp = DISK_PERFORMANCE::default();
        let mut ret = 0u32;
        // SAFETY: `owned.0` is an open persistent `PhysicalDriveN` metadata handle; `dp` is `#[repr(C)]`.
        let ioctl_ok = unsafe {
            DeviceIoControl(
                owned.0,
                IOCTL_DISK_PERFORMANCE,
                std::ptr::null(),
                0,
                (&raw mut dp).cast(),
                std::mem::size_of::<DISK_PERFORMANCE>() as u32,
                &mut ret,
                std::ptr::null_mut(),
            )
        };
        if ioctl_ok != 0 && ret as usize >= std::mem::size_of::<DISK_PERFORMANCE>() {
            let name = idx.to_string();
            disks.insert(
                name.clone(),
                DiskRawSample {
                    name,
                    idle_100ns: dp.IdleTime,
                    ts_100ns: u64::try_from(dp.QueryTime).unwrap_or(0),
                    read_bytes: dp.BytesRead,
                    write_bytes: dp.BytesWritten,
                    avg_read_ticks: dp.ReadTime,
                    avg_read_base: i64::from(dp.ReadCount),
                    avg_write_ticks: dp.WriteTime,
                    avg_write_base: i64::from(dp.WriteCount),
                    queue_len: i64::from(dp.QueueDepth),
                },
            );
        }
    }
}

pub(super) fn fill_native_mem_quick(snap: &mut PerfSnapshot) {
    use windows_sys::Win32::Foundation::FILETIME;
    use windows_sys::Win32::System::ProcessStatus::{GetPerformanceInfo, PERFORMANCE_INFORMATION};
    use windows_sys::Win32::System::SystemInformation::{
        GetSystemTimeAsFileTime, GlobalMemoryStatusEx, MEMORYSTATUSEX,
    };

    let mut ms = MEMORYSTATUSEX {
        dwLength: std::mem::size_of::<MEMORYSTATUSEX>() as u32,
        ..Default::default()
    };
    // SAFETY: `dwLength` initialized to struct byte size.
    if unsafe { GlobalMemoryStatusEx(&mut ms) } != 0 {
        snap.avail_bytes = ms.ullAvailPhys as f64;
    }
    let mut pi = PERFORMANCE_INFORMATION {
        cb: std::mem::size_of::<PERFORMANCE_INFORMATION>() as u32,
        ..Default::default()
    };
    // SAFETY: `cb` initialized to struct byte size.
    if unsafe { GetPerformanceInfo(&mut pi, pi.cb) } != 0 && pi.PageSize > 0 {
        let ps = pi.PageSize as f64;
        snap.pool_nonpaged_bytes = pi.KernelNonpaged as f64 * ps;
        snap.pool_paged_bytes = pi.KernelPaged as f64 * ps;
        snap.sys_cache_res_bytes = pi.SystemCache as f64 * ps;
    }
    if snap.mem_ts_100ns == 0 {
        let mut ft = FILETIME::default();
        // SAFETY: valid stack `FILETIME`.
        unsafe { GetSystemTimeAsFileTime(&mut ft) };
        snap.mem_ts_100ns = ((ft.dwHighDateTime as u64) << 32) | (ft.dwLowDateTime as u64);
    }
}
