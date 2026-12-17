//! Adaptive statistical sampler for `os-bench` Schema v2:
//! - Calibrates batch iterations so every measurement window spans `>= 50 µs` (eliminating timer
//!   quantization noise on Windows QPC and Linux TSC).
//! - Runs 31 rounds for fast single-threaded paths (15 rounds for heavy/multi-thread >= 2 ms batches),
//!   computing sorted `p50`, `p95`, `p99`, and `iqr_ratio = (p75 - p25) / p50`.

use std::time::Instant;

use crate::alloc_counter::{begin_zero_alloc_window, end_zero_alloc_window};
use crate::envelope::MetricSample;

const MIN_WINDOW_NS: u128 = 50_000;
const HEAVY_BATCH_NS: u128 = 2_000_000;
const FAST_ROUNDS: usize = 31;
const HEAVY_ROUNDS: usize = 15;

pub(crate) fn measure_adaptive_rounds<F>(
    name: &'static str,
    base_iters: u64,
    target_max_ns: f64,
    mut body: F,
) -> MetricSample
where
    F: FnMut(u64) -> (u64, u64),
{
    let warm_iters = (base_iters / 8).max(1);
    let t_warm = Instant::now();
    let _ = body(warm_iters);
    let warm_ns = t_warm.elapsed().as_nanos().max(1);

    // Estimate full batch duration at `base_iters` and scale up only if below 50 µs minimum window.
    let est_batch_ns = (warm_ns.saturating_mul(u128::from(base_iters))) / u128::from(warm_iters);
    let eff_iters = if est_batch_ns < MIN_WINDOW_NS {
        let scale = MIN_WINDOW_NS.div_ceil(est_batch_ns.max(1)).min(16) as u64;
        base_iters.saturating_mul(scale.max(1))
    } else {
        base_iters
    };

    let rounds = if est_batch_ns >= HEAVY_BATCH_NS {
        HEAVY_ROUNDS
    } else {
        FAST_ROUNDS
    };

    let mut samples = [0.0f64; FAST_ROUNDS];
    let mut total_ok = 0u64;
    let mut total_err = 0u64;
    let mut total_allocs = 0u64;
    for slot in samples.iter_mut().take(rounds) {
        begin_zero_alloc_window();
        let t0 = Instant::now();
        let (ok, err) = body(eff_iters);
        let dt = t0.elapsed().as_nanos() as f64;
        let allocs = end_zero_alloc_window();
        *slot = dt / (eff_iters as f64);
        total_ok += ok;
        total_err += err;
        total_allocs += allocs;
    }

    let slice = &mut samples[..rounds];
    slice.sort_by(f64::total_cmp);
    let p25 = slice[rounds / 4];
    let p50 = slice[rounds / 2];
    let p75 = slice[(rounds * 3) / 4];
    let p95 = slice[((rounds * 95) / 100).min(rounds - 1)];
    let p99 = slice[rounds - 1];
    let iqr_ratio = (p75 - p25) / p50.max(0.01);

    MetricSample {
        name,
        p50_ns: p50,
        p95_ns: p95,
        p99_ns: p99,
        iqr_ratio,
        ok_count: total_ok,
        err_count: total_err,
        alloc_calls: total_allocs,
        target_max_ns,
    }
}
