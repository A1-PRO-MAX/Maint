//! Zero-dependency EWMA and two-sided CUSUM sequential change-point detection.
//!
//! Designed for OS-agnostic telemetry drift detection (memory commit creep, latency step shifts,
//! disk burn rate jumps) without storing unbounded history buffers.

use serde::{Deserialize, Serialize};

/// Snapshot emitted by [`EwmaTracker::observe`].
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq)]
pub struct EwmaState {
    pub mean: f64,
    pub std_dev: f64,
    pub z_score: f64,
    pub count: u64,
}

/// Exponentially Weighted Moving Average (EWMA) and variance tracker.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq)]
pub struct EwmaTracker {
    alpha: f64,
    mean: f64,
    variance: f64,
    count: u64,
}

impl Default for EwmaTracker {
    fn default() -> Self {
        Self::new(0.2)
    }
}

impl EwmaTracker {
    /// Construct an EWMA tracker with smoothing factor `alpha` clamped to `[1e-4, 1.0]`.
    #[must_use]
    pub fn new(alpha: f64) -> Self {
        let a = if alpha.is_finite() {
            alpha.clamp(1e-4, 1.0)
        } else {
            0.2
        };
        Self {
            alpha: a,
            mean: 0.0,
            variance: 0.0,
            count: 0,
        }
    }

    /// Observe a finite sample and update the EWMA mean/variance.
    pub fn observe(&mut self, value: f64) -> Option<EwmaState> {
        if !value.is_finite() {
            return None;
        }
        if self.count == 0 {
            self.mean = value;
            self.variance = 0.0;
            self.count = 1;
            return Some(EwmaState {
                mean: self.mean,
                std_dev: 0.0,
                z_score: 0.0,
                count: 1,
            });
        }
        let delta = value - self.mean;
        let prev_std = self.variance.max(0.0).sqrt();
        let z_score = if prev_std > 1e-9 {
            delta / prev_std
        } else {
            0.0
        };
        self.mean += self.alpha * delta;
        self.variance = (1.0 - self.alpha) * (self.variance + self.alpha * delta * delta);
        self.count = self.count.saturating_add(1);
        Some(EwmaState {
            mean: self.mean,
            std_dev: self.variance.max(0.0).sqrt(),
            z_score,
            count: self.count,
        })
    }

    /// Current EWMA mean, if at least one finite observation was recorded.
    #[inline]
    #[must_use]
    pub fn mean(&self) -> Option<f64> {
        (self.count > 0).then_some(self.mean)
    }

    /// Current EWMA standard deviation.
    #[inline]
    #[must_use]
    pub fn std_dev(&self) -> f64 {
        self.variance.max(0.0).sqrt()
    }

    /// Total finite observations processed.
    #[inline]
    #[must_use]
    pub fn count(&self) -> u64 {
        self.count
    }
}

/// Direction of a detected sequential regime shift.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ChangePointDirection {
    Upward,
    Downward,
}

/// Structured alert emitted when [`CusumDetector`] crosses its decision boundary `h`.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq)]
pub struct ChangePointAlert {
    pub index: usize,
    pub direction: ChangePointDirection,
    pub value: f64,
    pub baseline_mean: f64,
    pub baseline_std: f64,
    pub cusum_score: f64,
    pub z_score: f64,
}

/// Page's two-sided CUSUM (Cumulative Sum) sequential change-point detector.
///
/// Accumulates positive and negative standardized deviations beyond allowance `drift_k`:
/// - `S_pos[t] = max(0, S_pos[t-1] + z[t] - drift_k)`
/// - `S_neg[t] = max(0, S_neg[t-1] - z[t] - drift_k)`
///
/// Emits a [`ChangePointAlert`] when either accumulator exceeds `threshold_h`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CusumDetector {
    warmup_samples: usize,
    drift_k: f64,
    threshold_h: f64,
    min_std: f64,
    reset_on_alarm: bool,
    calibrated: bool,
    observed: usize,
    welford_mean: f64,
    welford_m2: f64,
    baseline_mean: f64,
    baseline_std: f64,
    pos_cusum: f64,
    neg_cusum: f64,
}

impl Default for CusumDetector {
    fn default() -> Self {
        Self::new(5, 0.5, 4.0)
    }
}

impl CusumDetector {
    /// Create a self-calibrating CUSUM detector that learns baseline `(mean, std)` from the first
    /// `warmup_samples` finite observations (minimum 2).
    #[must_use]
    pub fn new(warmup_samples: usize, drift_k: f64, threshold_h: f64) -> Self {
        Self {
            warmup_samples: warmup_samples.max(2),
            drift_k: if drift_k.is_finite() {
                drift_k.max(0.05)
            } else {
                0.5
            },
            threshold_h: if threshold_h.is_finite() {
                threshold_h.max(0.5)
            } else {
                4.0
            },
            min_std: 1e-3,
            reset_on_alarm: true,
            calibrated: false,
            observed: 0,
            welford_mean: 0.0,
            welford_m2: 0.0,
            baseline_mean: 0.0,
            baseline_std: 0.0,
            pos_cusum: 0.0,
            neg_cusum: 0.0,
        }
    }

    /// Create a pre-calibrated CUSUM detector with an explicit baseline mean and standard deviation.
    #[must_use]
    pub fn with_baseline(
        baseline_mean: f64,
        baseline_std: f64,
        drift_k: f64,
        threshold_h: f64,
    ) -> Self {
        let mut d = Self::new(2, drift_k, threshold_h);
        d.calibrated = true;
        d.baseline_mean = if baseline_mean.is_finite() {
            baseline_mean
        } else {
            0.0
        };
        d.baseline_std = if baseline_std.is_finite() {
            baseline_std.abs()
        } else {
            1.0
        };
        d
    }

    /// Override minimum standard deviation floor used to prevent division by near-zero noise.
    #[must_use]
    pub fn with_min_std(mut self, min_std: f64) -> Self {
        if min_std.is_finite() && min_std > 0.0 {
            self.min_std = min_std;
        }
        self
    }

    /// Feed a single observation and return a [`ChangePointAlert`] if a shift is detected.
    pub fn observe(&mut self, value: f64) -> Option<ChangePointAlert> {
        if !value.is_finite() {
            return None;
        }
        let idx = self.observed;
        self.observed = self.observed.saturating_add(1);

        if !self.calibrated {
            let n = self.observed as f64;
            let delta = value - self.welford_mean;
            self.welford_mean += delta / n;
            let delta2 = value - self.welford_mean;
            self.welford_m2 += delta * delta2;
            if self.observed >= self.warmup_samples {
                self.baseline_mean = self.welford_mean;
                let denom = (self.observed.saturating_sub(1)).max(1) as f64;
                self.baseline_std = (self.welford_m2 / denom).max(0.0).sqrt();
                self.calibrated = true;
            }
            return None;
        }

        let sigma = self
            .baseline_std
            .max(self.baseline_mean.abs() * 0.01)
            .max(self.min_std);
        let z = (value - self.baseline_mean) / sigma;

        self.pos_cusum = (self.pos_cusum + z - self.drift_k).max(0.0);
        self.neg_cusum = (self.neg_cusum - z - self.drift_k).max(0.0);

        if self.pos_cusum > self.threshold_h {
            let score = self.pos_cusum;
            if self.reset_on_alarm {
                self.pos_cusum = 0.0;
            }
            return Some(ChangePointAlert {
                index: idx,
                direction: ChangePointDirection::Upward,
                value,
                baseline_mean: self.baseline_mean,
                baseline_std: sigma,
                cusum_score: score,
                z_score: z,
            });
        }
        if self.neg_cusum > self.threshold_h {
            let score = self.neg_cusum;
            if self.reset_on_alarm {
                self.neg_cusum = 0.0;
            }
            return Some(ChangePointAlert {
                index: idx,
                direction: ChangePointDirection::Downward,
                value,
                baseline_mean: self.baseline_mean,
                baseline_std: sigma,
                cusum_score: score,
                z_score: z,
            });
        }
        None
    }

    /// Current positive and negative CUSUM accumulator scores.
    #[inline]
    #[must_use]
    pub fn scores(&self) -> (f64, f64) {
        (self.pos_cusum, self.neg_cusum)
    }

    /// Whether the warmup baseline has finished calibrating.
    #[inline]
    #[must_use]
    pub fn is_calibrated(&self) -> bool {
        self.calibrated
    }
}

/// Convenience helper: run a self-calibrating two-sided CUSUM pass over a slice of samples.
#[must_use]
pub fn detect_series_change_points(
    values: &[f64],
    warmup_samples: usize,
    drift_k: f64,
    threshold_h: f64,
) -> Vec<ChangePointAlert> {
    let mut detector = CusumDetector::new(warmup_samples, drift_k, threshold_h);
    let mut alerts = Vec::new();
    for &v in values {
        if let Some(alert) = detector.observe(v) {
            alerts.push(alert);
        }
    }
    alerts
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ewma_tracks_mean_and_ignores_non_finite() {
        let mut ewma = EwmaTracker::new(0.25);
        assert!(ewma.observe(f64::NAN).is_none());
        let first = ewma.observe(10.0);
        assert_eq!(first.map(|s| s.mean), Some(10.0));
        for _ in 0..30 {
            let _ = ewma.observe(20.0);
        }
        assert!((ewma.mean().unwrap_or(0.0) - 20.0).abs() < 0.05);
        assert_eq!(ewma.count(), 31);
    }

    #[test]
    fn cusum_has_zero_false_positives_on_stationary_series_and_detects_step_shifts() {
        let stationary = [
            50.0, 50.4, 49.7, 50.2, 49.9, 50.3, 49.8, 50.1, 50.0, 49.9, 50.2, 49.8,
        ];
        let no_alerts = detect_series_change_points(&stationary, 6, 0.5, 4.0);
        assert!(no_alerts.is_empty());

        let mut upward = vec![50.0, 50.5, 49.5, 50.2, 49.8, 50.1];
        upward.extend([56.0, 57.0, 58.0, 59.0]);
        let up_alerts = detect_series_change_points(&upward, 6, 0.5, 4.0);
        assert!(
            up_alerts
                .iter()
                .any(|a| a.direction == ChangePointDirection::Upward && a.index >= 6)
        );

        let mut downward = vec![80.0, 80.6, 79.4, 80.2, 79.8, 80.1];
        downward.extend([70.0, 69.0, 68.5, 68.0]);
        let down_alerts = detect_series_change_points(&downward, 6, 0.5, 4.0);
        assert!(
            down_alerts
                .iter()
                .any(|a| a.direction == ChangePointDirection::Downward && a.index >= 6)
        );
    }

    #[test]
    fn cusum_ignores_nan_and_inf_without_poisoning_state() {
        let mut d = CusumDetector::with_baseline(10.0, 1.0, 0.5, 4.0);
        assert!(d.observe(f64::NAN).is_none());
        assert!(d.observe(f64::INFINITY).is_none());
        assert_eq!(d.scores(), (0.0, 0.0));
        assert!(d.observe(10.2).is_none());
        let alert = d.observe(18.0);
        assert_eq!(
            alert.map(|a| a.direction),
            Some(ChangePointDirection::Upward)
        );
    }
}
