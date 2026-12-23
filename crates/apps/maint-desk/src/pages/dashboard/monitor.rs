//! Visible/focused-only hardware sample history for the dashboard performance view.

use crate::backend::{HardwareMetric, HardwareSampler, HardwareSnapshot};
use std::collections::VecDeque;
use std::time::{Duration, Instant};

/// Keep one minute of samples at one sample per second.
pub const HISTORY_CAPACITY: usize = 60;
/// Sampling cadence while the dashboard is in the foreground.
pub const SAMPLE_INTERVAL: Duration = Duration::from_secs(1);

#[derive(Debug, Clone, Copy)]
pub struct HardwareSample {
    pub at: Instant,
    pub cpu_pct: Option<f32>,
    pub gpu_pct: Option<f32>,
    pub memory_used_gib: Option<f32>,
    pub disk_read_mib_s: Option<f32>,
    pub disk_write_mib_s: Option<f32>,
}

impl HardwareSample {
    fn from_snapshot(at: Instant, snapshot: &HardwareSnapshot) -> Self {
        Self {
            at,
            cpu_pct: snapshot.cpu_pct,
            gpu_pct: snapshot.gpu_pct,
            memory_used_gib: snapshot.memory_used_gib,
            disk_read_mib_s: snapshot.disk_read_mib_s,
            disk_write_mib_s: snapshot.disk_write_mib_s,
        }
    }

    #[must_use]
    pub fn value(self, metric: HardwareMetric) -> Option<f32> {
        match metric {
            HardwareMetric::Cpu => self.cpu_pct,
            HardwareMetric::Gpu => self.gpu_pct,
            HardwareMetric::Memory => self.memory_used_gib,
            HardwareMetric::Disk => None,
        }
    }
}

#[derive(Default)]
pub struct HardwareMonitorState {
    pub selected: HardwareMetric,
    pub latest: Option<HardwareSnapshot>,
    history: VecDeque<HardwareSample>,
    sampler: HardwareSampler,
    pub running: bool,
    pub generation: u64,
}

impl HardwareMonitorState {
    pub fn start(&mut self) -> u64 {
        self.generation = self.generation.wrapping_add(1);
        self.running = true;
        self.latest = None;
        self.history.clear();
        self.sampler.reset();
        self.generation
    }

    pub fn stop(&mut self) {
        self.running = false;
        self.generation = self.generation.wrapping_add(1);
        self.latest = None;
        self.history.clear();
        self.sampler.reset();
    }

    pub fn sample_and_push(&mut self, at: Instant) {
        let snapshot = self.sampler.sample();
        self.push_sample(at, &snapshot);
        self.latest = Some(snapshot);
    }

    pub fn push_sample(&mut self, at: Instant, snapshot: &HardwareSnapshot) {
        self.history
            .push_back(HardwareSample::from_snapshot(at, snapshot));
        while self.history.len() > HISTORY_CAPACITY {
            self.history.pop_front();
        }
    }

    /// The audit can provide a GPU temperature fallback when NVML is unavailable.
    pub fn record_audit_gpu_temperature(&mut self, temperature: Option<f32>) {
        if let Some(latest) = self.latest.as_mut()
            && latest.gpu_pct.is_none()
        {
            latest.gpu_temp_c = temperature;
        }
    }

    #[must_use]
    pub fn series(&self, metric: HardwareMetric) -> Vec<(Instant, f32)> {
        match metric {
            HardwareMetric::Disk => Vec::new(),
            _ => self.series_by(|sample| sample.value(metric)),
        }
    }

    #[must_use]
    pub fn disk_read_series(&self) -> Vec<(Instant, f32)> {
        self.series_by(|sample| sample.disk_read_mib_s)
    }

    #[must_use]
    pub fn disk_write_series(&self) -> Vec<(Instant, f32)> {
        self.series_by(|sample| sample.disk_write_mib_s)
    }

    fn series_by(&self, value: impl Fn(&HardwareSample) -> Option<f32>) -> Vec<(Instant, f32)> {
        self.history
            .iter()
            .filter_map(|sample| value(sample).map(|value| (sample.at, value)))
            .collect()
    }

    #[must_use]
    pub fn latest_value(&self, metric: HardwareMetric) -> Option<f32> {
        self.latest.as_ref().and_then(|value| value.value(metric))
    }

    #[must_use]
    pub fn sample_count(&self) -> usize {
        self.history.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::HardwareMetric;

    #[test]
    fn history_is_bounded_and_resets_on_start_stop() {
        let mut state = HardwareMonitorState::default();
        let started = state.start();
        assert_eq!(started, 1);
        assert!(state.running);
        let base = Instant::now();
        for index in 0..(HISTORY_CAPACITY + 5) {
            let snapshot = HardwareSnapshot {
                cpu_pct: Some(index as f32),
                ..HardwareSnapshot::default()
            };
            state.push_sample(base + Duration::from_secs(index as u64), &snapshot);
        }
        assert_eq!(state.sample_count(), HISTORY_CAPACITY);
        let cpu = state.series(HardwareMetric::Cpu);
        assert_eq!(cpu.len(), HISTORY_CAPACITY);
        assert_eq!(cpu.first().map(|point| point.1), Some(5.0));
        assert_eq!(cpu.last().map(|point| point.1), Some(64.0));
        state.stop();
        assert!(!state.running);
        assert_eq!(state.sample_count(), 0);
        assert_eq!(state.start(), 3);
    }

    #[test]
    fn audit_temperature_only_fills_missing_gpu_temperature() {
        let mut state = HardwareMonitorState {
            latest: Some(HardwareSnapshot {
                gpu_pct: Some(40.0),
                ..HardwareSnapshot::default()
            }),
            ..HardwareMonitorState::default()
        };
        state.record_audit_gpu_temperature(Some(48.0));
        assert_eq!(state.latest.as_ref().and_then(|s| s.gpu_temp_c), None);
        let mut fallback = HardwareMonitorState {
            latest: Some(HardwareSnapshot::default()),
            ..HardwareMonitorState::default()
        };
        fallback.record_audit_gpu_temperature(Some(48.0));
        assert_eq!(
            fallback.latest.as_ref().and_then(|s| s.gpu_temp_c),
            Some(48.0)
        );
        fallback.record_audit_gpu_temperature(Some(55.0));
        assert_eq!(
            fallback.latest.as_ref().and_then(|s| s.gpu_temp_c),
            Some(55.0)
        );
    }

    #[test]
    fn disk_history_exposes_independent_read_and_write_series() {
        let mut state = HardwareMonitorState::default();
        let base = Instant::now();
        for (index, (read, write)) in [(1.0, 8.0), (2.0, 4.0), (3.0, 0.0)].into_iter().enumerate() {
            state.push_sample(
                base + Duration::from_secs(index as u64),
                &HardwareSnapshot {
                    disk_read_mib_s: Some(read),
                    disk_write_mib_s: Some(write),
                    ..HardwareSnapshot::default()
                },
            );
        }
        let reads = state.disk_read_series();
        let writes = state.disk_write_series();
        assert_eq!(
            reads.iter().map(|(_, value)| *value).collect::<Vec<_>>(),
            vec![1.0, 2.0, 3.0]
        );
        assert_eq!(
            writes.iter().map(|(_, value)| *value).collect::<Vec<_>>(),
            vec![8.0, 4.0, 0.0]
        );
        assert!(state.series(HardwareMetric::Disk).is_empty());
    }
}
