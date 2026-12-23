//! Lightweight local hardware sampling for the dashboard performance view.
//!
//! Sampling is driven by the UI only while the dashboard is visible and the
//! window is focused; this module does not start background services.

/// Hardware blocks / curves exposed by the dashboard chart.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum HardwareMetric {
    #[default]
    Cpu,
    Gpu,
    Memory,
    Disk,
}

impl HardwareMetric {
    pub const ALL: [Self; 4] = [Self::Cpu, Self::Gpu, Self::Memory, Self::Disk];

    #[must_use]
    pub fn unit(self) -> &'static str {
        match self {
            Self::Cpu | Self::Gpu => "%",
            Self::Memory => "GiB",
            Self::Disk => "MiB/s",
        }
    }
}

/// Latest local hardware reading plus details for the selected block.
#[derive(Debug, Clone, Default)]
pub struct HardwareSnapshot {
    pub cpu_pct: Option<f32>,
    pub cpu_name: String,
    pub cpu_cores: u32,
    pub cpu_logical: u32,
    pub cpu_max_mhz: u32,
    pub gpu_pct: Option<f32>,
    pub gpu_temp_c: Option<f32>,
    pub gpu_name: String,
    pub gpu_vram_used_mb: Option<u64>,
    pub gpu_vram_total_mb: Option<u64>,
    pub gpu_power_w: Option<f32>,
    pub memory_used_gib: Option<f32>,
    pub memory_total_gib: Option<f32>,
    pub memory_commit_pct: Option<f32>,
    pub memory_name: String,
    pub disk_used_gib: Option<f32>,
    pub disk_total_gib: Option<f32>,
    pub disk_free_gib: Option<f32>,
    pub disk_name: String,
    pub disk_read_mib_s: Option<f32>,
    pub disk_write_mib_s: Option<f32>,
}

impl HardwareSnapshot {
    #[must_use]
    pub fn value(&self, metric: HardwareMetric) -> Option<f32> {
        match metric {
            HardwareMetric::Cpu => self.cpu_pct,
            HardwareMetric::Gpu => self.gpu_pct,
            HardwareMetric::Memory => self.memory_used_gib,
            HardwareMetric::Disk => self.disk_used_gib,
        }
    }
}

#[derive(Default)]
pub struct HardwareSampler {
    #[cfg(windows)]
    previous_cpu: Option<maint_win32::NtCpuPerfTotals>,
    #[cfg(windows)]
    static_info: Option<StaticHardwareInfo>,
    #[cfg(windows)]
    disk_sampler: Option<maint_win32::PdhSampler>,
    #[cfg(windows)]
    disk_sampler_attempted: bool,
    #[cfg(windows)]
    previous_disks: std::collections::BTreeMap<String, DiskRateRaw>,
}

#[cfg(windows)]
#[derive(Debug, Default)]
struct StaticHardwareInfo {
    memory_name: String,
    disk_name: String,
}

#[cfg(windows)]
#[derive(Debug, Clone, Copy)]
struct DiskRateRaw {
    ts_100ns: u64,
    read_bytes: i64,
    write_bytes: i64,
}

impl HardwareSampler {
    pub fn reset(&mut self) {
        #[cfg(windows)]
        {
            self.previous_cpu = None;
            self.previous_disks.clear();
            self.disk_sampler = None;
            self.disk_sampler_attempted = false;
        }
    }

    pub fn sample(&mut self) -> HardwareSnapshot {
        #[cfg(windows)]
        {
            self.sample_windows()
        }
        #[cfg(not(windows))]
        {
            HardwareSnapshot::default()
        }
    }

    #[cfg(windows)]
    fn sample_windows(&mut self) -> HardwareSnapshot {
        let cpu_hw = maint_win32::query_cpu_hardware_info();
        let mut cpu_pct = None;
        if let Some(current) = maint_win32::query_cpu_perf_nt() {
            if let Some(previous) = self.previous_cpu {
                cpu_pct = cpu_utilization(previous, current);
            }
            self.previous_cpu = Some(current);
        }

        let memory = maint_win32::query_os_memory_quick().ok();
        let volumes = maint_win32::query_fixed_volumes();
        let system_drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".to_owned());
        let volume = volumes
            .iter()
            .find(|volume| {
                volume.drive.eq_ignore_ascii_case(&system_drive)
                    || volume
                        .drive
                        .trim_end_matches(['\\', '/'])
                        .eq_ignore_ascii_case(system_drive.trim_end_matches(['\\', '/']))
            })
            .or_else(|| volumes.first());
        let gpu = maint_win32::query_nvidia_nvml();
        let (disk_read_mib_s, disk_write_mib_s) = self.sample_disk_speeds();
        if self.static_info.is_none() {
            let disk_name = volume
                .and_then(|value| query_system_disk_name(value.size_gb))
                .unwrap_or_default();
            let memory_name = maint_win32::query_memory_hardware_name().unwrap_or_default();
            self.static_info = Some(StaticHardwareInfo {
                memory_name,
                disk_name,
            });
        }
        let memory_name = self
            .static_info
            .as_ref()
            .map(|info| info.memory_name.clone())
            .unwrap_or_default();
        let disk_name = self
            .static_info
            .as_ref()
            .map(|info| info.disk_name.clone())
            .unwrap_or_default();

        HardwareSnapshot {
            cpu_pct,
            cpu_name: cpu_hw.name,
            cpu_cores: cpu_hw.cores,
            cpu_logical: cpu_hw.logical_procs,
            cpu_max_mhz: cpu_hw.max_mhz,
            gpu_pct: gpu.as_ref().map(|value| value.gpu_util_pct as f32),
            gpu_temp_c: gpu.as_ref().map(|value| value.temp_c as f32),
            gpu_name: gpu
                .as_ref()
                .map(|value| value.name.clone())
                .unwrap_or_default(),
            gpu_vram_used_mb: gpu.as_ref().map(|value| value.vram_used_mb),
            gpu_vram_total_mb: gpu.as_ref().map(|value| value.vram_total_mb),
            gpu_power_w: gpu.as_ref().map(|value| value.power_w as f32),
            memory_used_gib: memory.as_ref().map(|value| value.used_gb as f32),
            memory_total_gib: memory.as_ref().map(|value| value.total_gb as f32),
            memory_commit_pct: memory.as_ref().map(|value| value.commit_pct as f32),
            memory_name,
            disk_used_gib: volume.map(|value| (value.size_gb - value.free_gb).max(0.0) as f32),
            disk_total_gib: volume.map(|value| value.size_gb as f32),
            disk_free_gib: volume.map(|value| value.free_gb as f32),
            disk_name,
            disk_read_mib_s,
            disk_write_mib_s,
        }
    }

    #[cfg(windows)]
    fn sample_disk_speeds(&mut self) -> (Option<f32>, Option<f32>) {
        if !self.disk_sampler_attempted {
            self.disk_sampler = maint_win32::PdhSampler::open_system_monitor(true).ok();
            self.disk_sampler_attempted = true;
        }
        let snapshot = match self.disk_sampler.as_ref() {
            Some(sampler) => match sampler.collect() {
                Ok(snapshot) => snapshot,
                Err(_) => {
                    self.previous_disks.clear();
                    return (None, None);
                }
            },
            None => return (None, None),
        };
        let mut read_bytes_per_sec = 0.0_f64;
        let mut write_bytes_per_sec = 0.0_f64;
        let mut have_rate = false;
        let mut current = std::collections::BTreeMap::new();
        for (name, disk) in &snapshot.disks {
            if let Some(previous) = self.previous_disks.get(name) {
                let elapsed_secs =
                    disk.ts_100ns.saturating_sub(previous.ts_100ns) as f64 / 10_000_000.0;
                if elapsed_secs > 0.0 {
                    let read_delta =
                        disk.read_bytes.saturating_sub(previous.read_bytes).max(0) as f64;
                    let write_delta =
                        disk.write_bytes.saturating_sub(previous.write_bytes).max(0) as f64;
                    read_bytes_per_sec += read_delta / elapsed_secs;
                    write_bytes_per_sec += write_delta / elapsed_secs;
                    have_rate = true;
                }
            }
            current.insert(
                name.clone(),
                DiskRateRaw {
                    ts_100ns: disk.ts_100ns,
                    read_bytes: disk.read_bytes,
                    write_bytes: disk.write_bytes,
                },
            );
        }
        self.previous_disks = current;
        if !have_rate {
            return (None, None);
        }
        const MIB: f64 = 1_048_576.0;
        (
            Some((read_bytes_per_sec / MIB) as f32),
            Some((write_bytes_per_sec / MIB) as f32),
        )
    }
}

#[cfg(windows)]
fn cpu_utilization(
    previous: maint_win32::NtCpuPerfTotals,
    current: maint_win32::NtCpuPerfTotals,
) -> Option<f32> {
    let elapsed = current.ts_100ns.saturating_sub(previous.ts_100ns) as f64;
    if elapsed <= 0.0 {
        return None;
    }
    let idle_delta = (current.idle_100ns - previous.idle_100ns).max(0) as f64;
    Some(((1.0 - idle_delta / elapsed).clamp(0.0, 1.0) * 100.0) as f32)
}

#[cfg(windows)]
fn query_system_disk_name(volume_size_gb: f64) -> Option<String> {
    let disks = maint_win32::query_physical_disks_health();
    let mut best: Option<&maint_win32::PhysicalDiskHealth> = None;
    let mut best_difference = f64::INFINITY;
    for disk in &disks {
        if disk.name.trim().is_empty() || disk.size_gb <= 0.0 {
            continue;
        }
        let difference = (disk.size_gb - volume_size_gb).abs();
        if difference < best_difference {
            best = Some(disk);
            best_difference = difference;
        }
    }
    let disk = best?;
    (best_difference <= (volume_size_gb * 0.1).max(8.0)).then(|| disk.name.trim().to_owned())
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn cpu_utilization_is_bounded_and_uses_idle_delta() {
        let previous = maint_win32::NtCpuPerfTotals {
            ts_100ns: 100,
            idle_100ns: 40,
            ..Default::default()
        };
        let current = maint_win32::NtCpuPerfTotals {
            ts_100ns: 200,
            idle_100ns: 70,
            ..Default::default()
        };
        let pct = cpu_utilization(previous, current);
        assert!(pct.is_some());
        if let Some(pct) = pct {
            assert!((pct - 70.0).abs() < 0.01, "pct={pct}");
        }
        assert!(cpu_utilization(current, previous).is_none());
        let zero = cpu_utilization(
            maint_win32::NtCpuPerfTotals::default(),
            maint_win32::NtCpuPerfTotals::default(),
        );
        assert!(zero.is_none());
    }
}
