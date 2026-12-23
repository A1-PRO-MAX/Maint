//! Local hardware sampler coverage for the performance dashboard.

use maint_desk::backend::HardwareSampler;
use std::time::Duration;

#[cfg(windows)]
#[test]
fn windows_hardware_sampler_reads_cpu_memory_disk_and_optional_gpu() {
    let mut sampler = HardwareSampler::default();
    let baseline = sampler.sample();
    std::thread::sleep(Duration::from_millis(150));
    let current = sampler.sample();
    assert!(current.memory_used_gib.is_some());
    assert!(current.memory_total_gib.is_some_and(|value| value > 0.0));
    assert!(current.disk_total_gib.is_some_and(|value| value > 0.0));
    assert!(current.disk_used_gib.is_some());
    assert!(current.cpu_pct.is_some());
    if let Some(pct) = current.cpu_pct {
        assert!((0.0..=100.0).contains(&pct), "cpu pct={pct}");
    }
    let _ = baseline;
    if !current.gpu_name.is_empty() {
        assert!(current.gpu_pct.is_some());
        assert!(current.gpu_temp_c.is_some());
    }
}

#[cfg(not(windows))]
#[test]
fn hardware_sampler_is_a_safe_noop_on_non_windows() {
    let mut sampler = HardwareSampler::default();
    let sample = sampler.sample();
    assert!(sample.cpu_pct.is_none());
    assert!(sample.memory_used_gib.is_none());
}
