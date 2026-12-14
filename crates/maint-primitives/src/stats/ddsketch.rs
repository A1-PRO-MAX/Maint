//! Zero-dependency mergeable DDSketch quantile estimator with bounded relative error.
//!
//! Implements logarithmic bucket indexing (`gamma = (1 + alpha) / (1 - alpha)`) with sparse
//! `BTreeMap<i32, u64>` positive/negative stores, exact zero bucket, observed `[min, max]` clamping,
//! and lowest-magnitude bin collapsing to cap memory usage at `max_bins` while preserving tail accuracy.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Default relative accuracy bound (1%).
pub const DEFAULT_RELATIVE_ACCURACY: f64 = 0.01;
/// Default maximum number of sparse bins retained before lowest-magnitude collapsing.
pub const DEFAULT_MAX_BINS: usize = 2048;
/// Pure IEEE-754 exponentiation by squaring (deterministic across CPUs, OSes, and Miri without libm ULP jitter).
#[inline]
fn powi_exact(base: f64, exp: i32) -> f64 {
    if exp == 0 {
        return 1.0;
    }
    let mut n = exp.unsigned_abs();
    let mut b = base;
    let mut acc = 1.0_f64;
    while n > 0 {
        if (n & 1) != 0 {
            acc *= b;
        }
        n >>= 1;
        if n > 0 {
            b *= b;
        }
    }
    if exp < 0 { 1.0 / acc } else { acc }
}

/// Magnitude threshold below which values are folded into the zero bucket.
const MIN_INDEXABLE_ABS: f64 = 1e-9;
const MIN_BIN_INDEX: i32 = i32::MIN / 2;
const MAX_BIN_INDEX: i32 = i32::MAX / 2;

/// Mergeable streaming quantile sketch with guaranteed relative accuracy `alpha` across arbitrary scale.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DdSketch {
    relative_accuracy: f64,
    gamma: f64,
    inv_ln_gamma: f64,
    max_bins: usize,
    count: u64,
    zero_count: u64,
    sum: f64,
    min: Option<f64>,
    max: Option<f64>,
    pos_bins: BTreeMap<i32, u64>,
    neg_bins: BTreeMap<i32, u64>,
}

impl Default for DdSketch {
    fn default() -> Self {
        Self::new(DEFAULT_RELATIVE_ACCURACY)
    }
}

impl DdSketch {
    /// Create a new [`DdSketch`] with relative accuracy `alpha` clamped to `[1e-4, 0.5]`.
    #[must_use]
    pub fn new(relative_accuracy: f64) -> Self {
        Self::with_max_bins(relative_accuracy, DEFAULT_MAX_BINS)
    }

    /// Create a new [`DdSketch`] with explicit relative accuracy and bounded bin budget.
    #[must_use]
    pub fn with_max_bins(relative_accuracy: f64, max_bins: usize) -> Self {
        let alpha = if relative_accuracy.is_finite() {
            relative_accuracy.clamp(1e-4, 0.5)
        } else {
            DEFAULT_RELATIVE_ACCURACY
        };
        let gamma = (1.0 + alpha) / (1.0 - alpha);
        let inv_ln_gamma = 1.0 / gamma.ln();
        Self {
            relative_accuracy: alpha,
            gamma,
            inv_ln_gamma,
            max_bins: max_bins.max(8),
            count: 0,
            zero_count: 0,
            sum: 0.0,
            min: None,
            max: None,
            pos_bins: BTreeMap::new(),
            neg_bins: BTreeMap::new(),
        }
    }

    /// Configured relative accuracy parameter `alpha`.
    #[inline]
    #[must_use]
    pub fn relative_accuracy(&self) -> f64 {
        self.relative_accuracy
    }

    /// Total number of recorded finite observations.
    #[inline]
    #[must_use]
    pub fn count(&self) -> u64 {
        self.count
    }

    /// Whether no finite observations have been recorded yet.
    #[inline]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Exact minimum observed finite value.
    #[inline]
    #[must_use]
    pub fn min(&self) -> Option<f64> {
        self.min
    }

    /// Exact maximum observed finite value.
    #[inline]
    #[must_use]
    pub fn max(&self) -> Option<f64> {
        self.max
    }

    /// Sum of recorded observations.
    #[inline]
    #[must_use]
    pub fn sum(&self) -> f64 {
        self.sum
    }

    /// Arithmetic mean of recorded observations.
    #[inline]
    #[must_use]
    pub fn mean(&self) -> Option<f64> {
        if self.count == 0 {
            None
        } else {
            Some(self.sum / (self.count as f64))
        }
    }

    /// Number of active non-zero logarithmic bins currently allocated.
    #[inline]
    #[must_use]
    pub fn bin_count(&self) -> usize {
        self.pos_bins.len() + self.neg_bins.len()
    }

    /// Record a single finite observation (non-finite `NaN`/`Inf` values are ignored safely).
    #[inline]
    pub fn add(&mut self, value: f64) {
        self.add_weighted(value, 1);
    }

    /// Record a weighted finite observation.
    pub fn add_weighted(&mut self, value: f64, weight: u64) {
        if !value.is_finite() || weight == 0 {
            return;
        }
        self.count = self.count.saturating_add(weight);
        self.sum += value * (weight as f64);
        self.min = Some(self.min.map_or(value, |m| m.min(value)));
        self.max = Some(self.max.map_or(value, |m| m.max(value)));

        if value > MIN_INDEXABLE_ABS {
            let idx = self.key_for_positive(value);
            let entry = self.pos_bins.entry(idx).or_insert(0);
            *entry = entry.saturating_add(weight);
        } else if value < -MIN_INDEXABLE_ABS {
            let idx = self.key_for_positive(-value);
            let entry = self.neg_bins.entry(idx).or_insert(0);
            *entry = entry.saturating_add(weight);
        } else {
            self.zero_count = self.zero_count.saturating_add(weight);
        }
        self.collapse_if_needed();
    }

    /// Merge another [`DdSketch`] with matching relative accuracy into `self`.
    ///
    /// Returns `Err` if the two sketches were constructed with incompatible relative accuracies.
    pub fn merge(&mut self, other: &Self) -> Result<(), &'static str> {
        if (self.relative_accuracy - other.relative_accuracy).abs() > 1e-12 {
            return Err("cannot merge DdSketch instances with different relative_accuracy");
        }
        if other.is_empty() {
            return Ok(());
        }
        self.count = self.count.saturating_add(other.count);
        self.zero_count = self.zero_count.saturating_add(other.zero_count);
        self.sum += other.sum;
        if let Some(o_min) = other.min {
            self.min = Some(self.min.map_or(o_min, |m| m.min(o_min)));
        }
        if let Some(o_max) = other.max {
            self.max = Some(self.max.map_or(o_max, |m| m.max(o_max)));
        }
        for (&k, &w) in &other.pos_bins {
            let entry = self.pos_bins.entry(k).or_insert(0);
            *entry = entry.saturating_add(w);
        }
        for (&k, &w) in &other.neg_bins {
            let entry = self.neg_bins.entry(k).or_insert(0);
            *entry = entry.saturating_add(w);
        }
        self.collapse_if_needed();
        Ok(())
    }

    /// Estimate the `q`-quantile (`q` clamped to `[0.0, 1.0]`).
    ///
    /// Guarantees `|estimate - true_quantile| <= alpha * |true_quantile|` when bins have not
    /// collapsed past the queried rank, and always clamps to `[min, max]`.
    #[must_use]
    pub fn quantile(&self, q: f64) -> Option<f64> {
        if self.count == 0 {
            return None;
        }
        let q = if q.is_finite() {
            q.clamp(0.0, 1.0)
        } else {
            return None;
        };
        if q <= 0.0 {
            return self.min;
        }
        if q >= 1.0 {
            return self.max;
        }

        let target_rank = (q * (self.count.saturating_sub(1) as f64)).floor() as u64;
        let mut cumulative: u64 = 0;

        // Negative values in ascending numerical order: larger magnitude index = more negative.
        for (&k, &w) in self.neg_bins.iter().rev() {
            cumulative = cumulative.saturating_add(w);
            if cumulative > target_rank {
                return Some(self.clamp_to_bounds(-self.value_for_key(k)));
            }
        }

        cumulative = cumulative.saturating_add(self.zero_count);
        if cumulative > target_rank {
            return Some(self.clamp_to_bounds(0.0));
        }

        // Positive values in ascending numerical order.
        for (&k, &w) in &self.pos_bins {
            cumulative = cumulative.saturating_add(w);
            if cumulative > target_rank {
                return Some(self.clamp_to_bounds(self.value_for_key(k)));
            }
        }

        self.max
    }

    #[inline]
    fn key_for_positive(&self, positive: f64) -> i32 {
        let raw = (positive.ln() * self.inv_ln_gamma).ceil();
        if !raw.is_finite() {
            return MAX_BIN_INDEX;
        }
        let clamped = raw.clamp(f64::from(MIN_BIN_INDEX), f64::from(MAX_BIN_INDEX));
        clamped as i32
    }

    #[inline]
    fn value_for_key(&self, key: i32) -> f64 {
        2.0 * powi_exact(self.gamma, key) / (self.gamma + 1.0)
    }

    #[inline]
    fn clamp_to_bounds(&self, val: f64) -> f64 {
        let lo = self.min.unwrap_or(val);
        let hi = self.max.unwrap_or(val);
        val.clamp(lo, hi)
    }

    fn collapse_if_needed(&mut self) {
        while self.bin_count() > self.max_bins {
            if self.pos_bins.len() >= self.neg_bins.len() && self.pos_bins.len() >= 2 {
                collapse_lowest_bin(&mut self.pos_bins);
            } else if self.neg_bins.len() >= 2 {
                collapse_lowest_bin(&mut self.neg_bins);
            } else {
                break;
            }
        }
    }
}

fn collapse_lowest_bin(bins: &mut BTreeMap<i32, u64>) {
    let Some((_, lowest_weight)) = bins.pop_first() else {
        return;
    };
    if let Some(mut entry) = bins.first_entry() {
        let next_weight = entry.get_mut();
        *next_weight = next_weight.saturating_add(lowest_weight);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ddsketch_relative_error_stays_within_alpha_across_wide_dynamic_range() {
        let alpha = 0.01;
        let mut sketch = DdSketch::new(alpha);
        let mut raw = Vec::with_capacity(10_000);
        // Deterministic LCG spanning 6 orders of magnitude (log-like heavy tail).
        let mut state: u64 = 0x5EED_CAFE_1234_5678;
        for _ in 0..10_000 {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            let u = ((state >> 11) as f64) / ((1u64 << 53) as f64);
            let val = 10f64.powf(u * 6.0 - 1.0); // [0.1, 100_000.0]
            sketch.add(val);
            raw.push(val);
        }
        raw.sort_by(f64::total_cmp);

        for q in [0.50, 0.90, 0.95, 0.99, 0.999] {
            let idx = ((q * (raw.len() - 1) as f64).floor() as usize).min(raw.len() - 1);
            let exact = raw[idx];
            let est = sketch.quantile(q).unwrap_or(0.0);
            let rel_err = (est - exact).abs() / exact.max(1e-12);
            assert!(
                rel_err <= alpha + 1e-6,
                "q={q}: est={est}, exact={exact}, rel_err={rel_err} > alpha={alpha}"
            );
        }
        assert_eq!(sketch.count(), 10_000);
        assert_eq!(sketch.min(), raw.first().copied());
        assert_eq!(sketch.max(), raw.last().copied());
    }

    #[test]
    fn ddsketch_merge_is_exact_and_handles_negatives_zeros_and_non_finite() {
        let mut combined = DdSketch::new(0.01);
        let mut left = DdSketch::new(0.01);
        let mut right = DdSketch::new(0.01);

        for i in -200..=200 {
            let v = f64::from(i) * 0.5;
            combined.add(v);
            if i % 2 == 0 {
                left.add(v);
            } else {
                right.add(v);
            }
        }
        // Non-finite samples must be silently ignored.
        left.add(f64::NAN);
        right.add(f64::INFINITY);
        right.add(f64::NEG_INFINITY);

        assert!(left.merge(&right).is_ok());
        assert_eq!(left.count(), combined.count());
        assert_eq!(left.min(), combined.min());
        assert_eq!(left.max(), combined.max());
        for q in [0.0, 0.1, 0.25, 0.5, 0.75, 0.9, 1.0] {
            let lhs = left.quantile(q).unwrap_or(f64::NAN);
            let rhs = combined.quantile(q).unwrap_or(f64::NAN);
            assert!(
                (lhs - rhs).abs() <= 1e-12,
                "q={q}: left={lhs} vs combined={rhs}"
            );
        }

        let mismatched = DdSketch::new(0.05);
        assert!(left.merge(&mismatched).is_err());
    }

    #[test]
    fn ddsketch_collapsing_respects_max_bins_and_preserves_upper_tail() {
        let mut sketch = DdSketch::with_max_bins(0.01, 64);
        let mut raw = Vec::new();
        for i in 1..=2_000 {
            let v = f64::from(i) * f64::from(i);
            sketch.add(v);
            raw.push(v);
        }
        assert!(sketch.bin_count() <= 64);
        let exact_p99 = raw[1_979];
        let est_p99 = sketch.quantile(0.99).unwrap_or(0.0);
        let rel_err = (est_p99 - exact_p99).abs() / exact_p99;
        assert!(rel_err <= 0.02, "collapsed p99 rel_err={rel_err}");
    }
}
