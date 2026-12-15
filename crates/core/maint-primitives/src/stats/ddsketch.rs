//! Zero-dependency mergeable DDSketch quantile estimator with bounded relative error.
//!
//! Implements logarithmic bucket indexing (`gamma = (1 + alpha) / (1 - alpha)`) with sparse
//! `BTreeMap<i32, u64>` positive/negative stores, exact zero bucket, observed `[min, max]` clamping,
//! and lowest-magnitude bin collapsing to cap memory usage at `max_bins` while preserving tail accuracy.

use super::no_std_math::{ceil_f64, floor_f64, ln_f64};
use alloc::collections::BTreeMap;
use serde::{Deserialize, Serialize};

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
        let inv_ln_gamma = 1.0 / ln_f64(gamma);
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

        let target_rank = floor_f64(q * (self.count.saturating_sub(1) as f64)) as u64;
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
        let raw = ceil_f64(ln_f64(positive) * self.inv_ln_gamma);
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
