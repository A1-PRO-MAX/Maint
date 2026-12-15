use std::alloc::{GlobalAlloc, Layout, System};
use std::hint::black_box;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

static BENCH_ALLOC_OPS: AtomicU64 = AtomicU64::new(0);
static BENCH_ALLOC_BYTES: AtomicU64 = AtomicU64::new(0);

struct BenchCountingAlloc;

// SAFETY: Delegates directly to `std::alloc::System` with identical layout invariants while counting allocations atomically.
unsafe impl GlobalAlloc for BenchCountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: Caller provides a valid non-zero layout for `System::alloc`.
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
            BENCH_ALLOC_OPS.fetch_add(1, Ordering::Relaxed);
            BENCH_ALLOC_BYTES.fetch_add(layout.size() as u64, Ordering::Relaxed);
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: Caller guarantees `ptr` was allocated by `System` with `layout`.
        unsafe { System.dealloc(ptr, layout) };
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: Caller provides a valid layout for `System::alloc_zeroed`.
        let ptr = unsafe { System.alloc_zeroed(layout) };
        if !ptr.is_null() {
            BENCH_ALLOC_OPS.fetch_add(1, Ordering::Relaxed);
            BENCH_ALLOC_BYTES.fetch_add(layout.size() as u64, Ordering::Relaxed);
        }
        ptr
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        // SAFETY: Caller guarantees `ptr` was allocated with `layout` and `new_size` is valid.
        let out = unsafe { System.realloc(ptr, layout, new_size) };
        if !out.is_null() {
            BENCH_ALLOC_OPS.fetch_add(1, Ordering::Relaxed);
            if new_size > layout.size() {
                BENCH_ALLOC_BYTES.fetch_add((new_size - layout.size()) as u64, Ordering::Relaxed);
            }
        }
        out
    }
}

#[global_allocator]
static BENCH_ALLOCATOR: BenchCountingAlloc = BenchCountingAlloc;

#[derive(Debug, Clone)]
pub struct BenchConfig {
    pub json: bool,
    pub quick: bool,
    pub filter: Option<String>,
}

impl BenchConfig {
    #[must_use]
    pub fn from_args() -> Self {
        let mut json = matches!(
            std::env::var("MAINT_BENCH_JSON").as_deref(),
            Ok("1") | Ok("true") | Ok("TRUE")
        );
        let mut quick = matches!(
            std::env::var("MAINT_BENCH_QUICK").as_deref(),
            Ok("1") | Ok("true") | Ok("TRUE")
        );
        let mut filter = None;
        let mut args = std::env::args().skip(1);
        while let Some(arg) = args.next() {
            match arg.as_str() {
                "--json" | "--jsonl" => json = true,
                "--quick" => quick = true,
                "--filter" => {
                    if let Some(val) = args.next() {
                        filter = Some(val);
                    }
                }
                "--bench" | "--nocapture" | "--exact" => {}
                other if !other.starts_with('-') && filter.is_none() => {
                    filter = Some(other.to_owned());
                }
                _ => {}
            }
        }
        Self {
            json,
            quick,
            filter,
        }
    }

    #[must_use]
    pub fn matches(&self, name: &str) -> bool {
        match &self.filter {
            Some(pat) if !pat.is_empty() => name.contains(pat.as_str()),
            _ => true,
        }
    }
}

#[derive(Debug, Clone)]
pub struct BenchResult {
    pub suite: &'static str,
    pub name: &'static str,
    pub samples: usize,
    pub batch_size: usize,
    pub min_us: f64,
    pub p50_us: f64,
    pub mean_us: f64,
    pub p95_us: f64,
    pub max_us: f64,
    pub ops_per_sec: f64,
    pub allocs_per_iter: f64,
    pub alloc_bytes_per_iter: f64,
}

pub struct BenchRunner {
    suite: &'static str,
    cfg: BenchConfig,
    results: Vec<BenchResult>,
}

impl BenchRunner {
    #[must_use]
    pub fn new(suite: &'static str) -> Self {
        let cfg = BenchConfig::from_args();
        if !cfg.json {
            println!("=== Bench Suite: {suite} ===");
            println!(
                "{:<42} {:>7} {:>10} {:>10} {:>10} {:>11} {:>9} {:>11}",
                "Benchmark",
                "Samples",
                "p50 (us)",
                "mean (us)",
                "p95 (us)",
                "ops/sec",
                "alloc/it",
                "bytes/it"
            );
        }
        Self {
            suite,
            cfg,
            results: Vec::new(),
        }
    }

    pub fn run<F, R>(&mut self, name: &'static str, warmup: usize, samples: usize, mut f: F)
    where
        F: FnMut() -> R,
    {
        self.run_batched(name, warmup, samples, 1, || {
            black_box(f());
        });
    }

    pub fn run_batched<F, R>(
        &mut self,
        name: &'static str,
        warmup: usize,
        samples: usize,
        batch_size: usize,
        mut f: F,
    ) where
        F: FnMut() -> R,
    {
        if !self.cfg.matches(name) {
            return;
        }
        let eff_warmup = if self.cfg.quick {
            warmup.clamp(1, 3)
        } else {
            warmup.max(1)
        };
        let eff_samples = if self.cfg.quick {
            (samples / 3).max(5)
        } else {
            samples.max(5)
        };
        let eff_batch = batch_size.max(1);

        for _ in 0..eff_warmup {
            for _ in 0..eff_batch {
                black_box(f());
            }
        }

        let mut timings_us = Vec::with_capacity(eff_samples);
        let ops_before = BENCH_ALLOC_OPS.load(Ordering::Relaxed);
        let bytes_before = BENCH_ALLOC_BYTES.load(Ordering::Relaxed);
        for _ in 0..eff_samples {
            let start = Instant::now();
            for _ in 0..eff_batch {
                black_box(f());
            }
            let elapsed: Duration = start.elapsed();
            let per_op_us = (elapsed.as_secs_f64() * 1_000_000.0) / (eff_batch as f64);
            timings_us.push(per_op_us);
        }
        let ops_after = BENCH_ALLOC_OPS.load(Ordering::Relaxed);
        let bytes_after = BENCH_ALLOC_BYTES.load(Ordering::Relaxed);
        let total_iters = (eff_samples * eff_batch) as f64;
        let allocs_per_iter = (ops_after.saturating_sub(ops_before) as f64) / total_iters;
        let alloc_bytes_per_iter = (bytes_after.saturating_sub(bytes_before) as f64) / total_iters;

        timings_us.sort_by(f64::total_cmp);
        let n = timings_us.len();
        let min_us = timings_us[0];
        let max_us = timings_us[n - 1];
        let sum: f64 = timings_us.iter().sum();
        let mean_us = sum / (n as f64);
        let p50_us = percentile_sorted(&timings_us, 0.50);
        let p95_us = percentile_sorted(&timings_us, 0.95);
        let ops_per_sec = if p50_us > 0.0 {
            1_000_000.0 / p50_us
        } else {
            0.0
        };

        let res = BenchResult {
            suite: self.suite,
            name,
            samples: n,
            batch_size: eff_batch,
            min_us,
            p50_us,
            mean_us,
            p95_us,
            max_us,
            ops_per_sec,
            allocs_per_iter,
            alloc_bytes_per_iter,
        };
        self.emit(&res);
        self.results.push(res);
    }

    fn emit(&self, r: &BenchResult) {
        if self.cfg.json {
            let obj = serde_json::json!({
                "v": 1,
                "suite": r.suite,
                "name": r.name,
                "samples": r.samples,
                "batchSize": r.batch_size,
                "minUs": round2(r.min_us),
                "p50Us": round2(r.p50_us),
                "meanUs": round2(r.mean_us),
                "p95Us": round2(r.p95_us),
                "maxUs": round2(r.max_us),
                "opsPerSec": round2(r.ops_per_sec),
                "allocsPerIter": round2(r.allocs_per_iter),
                "allocBytesPerIter": round2(r.alloc_bytes_per_iter),
            });
            println!("{obj}");
        } else {
            println!(
                "{:<42} {:>7} {:>10.2} {:>10.2} {:>10.2} {:>11.1} {:>9.2} {:>11.1}",
                r.name,
                r.samples,
                r.p50_us,
                r.mean_us,
                r.p95_us,
                r.ops_per_sec,
                r.allocs_per_iter,
                r.alloc_bytes_per_iter
            );
        }
    }

    #[must_use]
    pub fn results(&self) -> &[BenchResult] {
        &self.results
    }
}

#[must_use]
fn percentile_sorted(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    if sorted.len() == 1 {
        return sorted[0];
    }
    let idx = p.clamp(0.0, 1.0) * ((sorted.len() - 1) as f64);
    let lo = idx.floor() as usize;
    let hi = idx.ceil() as usize;
    if lo == hi {
        sorted[lo]
    } else {
        let frac = idx - (lo as f64);
        sorted[lo] * (1.0 - frac) + sorted[hi] * frac
    }
}

#[must_use]
fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}
