//! Schema v1 6D baseline envelope types, strict zero-dep JSON codec, and verification engine.

use std::fmt::Write as _;
use std::fs;
use std::path::Path;

#[derive(Debug, Clone)]
pub struct MetricSample {
    pub name: &'static str,
    pub p50_ns: f64,
    pub p95_ns: f64,
    pub p99_ns: f64,
    pub ok_count: u64,
    pub err_count: u64,
    pub alloc_calls: u64,
    pub target_max_ns: f64,
}

#[derive(Debug, Clone)]
pub struct MetricBaseline {
    pub name: String,
    pub baseline_ns: f64,
    pub warn_ns: f64,
    pub max_ns: f64,
    pub p95_ratio_warn: f64,
    pub max_allocs: u64,
}

#[derive(Debug, Clone)]
pub struct FootprintCheck {
    pub name: &'static str,
    pub actual_bytes: usize,
    pub actual_align: usize,
    pub exact_bytes: Option<usize>,
    pub max_bytes: Option<usize>,
    pub exact_align: Option<usize>,
}

#[derive(Debug, Clone)]
pub struct BinaryCheck {
    pub name: &'static str,
    pub rel_path: &'static str,
    pub max_bytes: u64,
    pub actual_bytes: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct FootprintBaseline {
    pub name: String,
    pub actual_bytes: usize,
    pub max_bytes: usize,
}

#[derive(Debug, Clone)]
pub struct BinaryBaseline {
    pub name: String,
    pub max_bytes: u64,
    pub recorded_bytes: u64,
}

pub fn build_baseline_json(
    samples: &[MetricSample],
    footprints: &[FootprintCheck],
    binaries: &[BinaryCheck],
    prev_metrics: Option<&[MetricBaseline]>,
) -> String {
    let mut out = String::from("{\n  \"schemaVersion\": 1,\n  \"metrics\": [\n");
    for (i, s) in samples.iter().enumerate() {
        let mut warn_ns = (s.p50_ns * 1.45).max(s.p50_ns + 6.0).min(s.target_max_ns);
        let mut max_ns = (s.p50_ns * 2.50).max(s.p50_ns + 18.0).max(s.target_max_ns);
        if let Some(prev) = prev_metrics.and_then(|list| list.iter().find(|m| m.name == s.name)) {
            warn_ns = warn_ns.min(prev.warn_ns);
            max_ns = max_ns.min(prev.max_ns);
        }
        let comma = if i + 1 < samples.len() { "," } else { "" };
        let _ = writeln!(
            out,
            "    {{\"name\": \"{}\", \"baselineNs\": {:.2}, \"warnNs\": {:.2}, \"maxNs\": {:.2}, \"p95RatioWarn\": 3.00, \"maxAllocs\": 0}}{comma}",
            s.name, s.p50_ns, warn_ns, max_ns
        );
    }
    out.push_str("  ],\n  \"footprints\": [\n");
    for (i, f) in footprints.iter().enumerate() {
        let comma = if i + 1 < footprints.len() { "," } else { "" };
        let eb = f.exact_bytes.unwrap_or(0);
        let mb = f.max_bytes.unwrap_or(0);
        let ea = f.exact_align.unwrap_or(0);
        let _ = writeln!(
            out,
            "    {{\"name\": \"{}\", \"actualBytes\": {}, \"actualAlign\": {}, \"exactBytes\": {}, \"maxBytes\": {}, \"exactAlign\": {}}}{comma}",
            f.name, f.actual_bytes, f.actual_align, eb, mb, ea
        );
    }
    out.push_str("  ],\n  \"binaries\": [\n");
    for (i, b) in binaries.iter().enumerate() {
        let comma = if i + 1 < binaries.len() { "," } else { "" };
        let actual = b.actual_bytes.unwrap_or(0);
        let _ = writeln!(
            out,
            "    {{\"name\": \"{}\", \"relPath\": \"{}\", \"maxBytes\": {}, \"recordedBytes\": {}}}{comma}",
            b.name, b.rel_path, b.max_bytes, actual
        );
    }
    out.push_str("  ]\n}\n");
    out
}

// ALLOW_REASON: Kept as unit-level parser helper for single-section checks while full snapshot parser lives in diff.rs
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn load_baseline_metrics(path: &Path) -> Result<Vec<MetricBaseline>, String> {
    let raw =
        fs::read_to_string(path).map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    let mut metrics = Vec::new();
    let mut in_metrics = false;
    for line in raw.lines() {
        let t = line.trim();
        if t.starts_with("\"metrics\"") {
            in_metrics = true;
            continue;
        }
        if in_metrics && t.starts_with(']') {
            break;
        }
        if !in_metrics || !t.starts_with('{') {
            continue;
        }
        let name = extract_str_field(t, "name")
            .ok_or_else(|| format!("missing name in baseline line: {t}"))?;
        let baseline_ns = extract_f64_field(t, "baselineNs")
            .ok_or_else(|| format!("missing baselineNs in: {t}"))?;
        let warn_ns =
            extract_f64_field(t, "warnNs").ok_or_else(|| format!("missing warnNs in: {t}"))?;
        let max_ns =
            extract_f64_field(t, "maxNs").ok_or_else(|| format!("missing maxNs in: {t}"))?;
        let p95_ratio_warn = extract_f64_field(t, "p95RatioWarn").unwrap_or(3.0);
        let max_allocs = extract_f64_field(t, "maxAllocs").unwrap_or(0.0) as u64;
        metrics.push(MetricBaseline {
            name,
            baseline_ns,
            warn_ns,
            max_ns,
            p95_ratio_warn,
            max_allocs,
        });
    }
    if metrics.is_empty() {
        return Err("baseline contains 0 metrics".to_owned());
    }
    Ok(metrics)
}

pub(crate) fn extract_str_field(line: &str, key: &str) -> Option<String> {
    let pat = format!("\"{key}\": \"");
    let start = line.find(&pat)? + pat.len();
    let rest = &line[start..];
    let end = rest.find('"')?;
    Some(rest[..end].to_owned())
}

pub(crate) fn extract_f64_field(line: &str, key: &str) -> Option<f64> {
    let pat = format!("\"{key}\": ");
    let start = line.find(&pat)? + pat.len();
    let rest = &line[start..];
    let end = rest
        .find(|c: char| !c.is_ascii_digit() && c != '.' && c != '-')
        .unwrap_or(rest.len());
    rest[..end].parse::<f64>().ok()
}

pub fn check_against_baseline(
    samples: &[MetricSample],
    baseline: &[MetricBaseline],
    footprints: &[FootprintCheck],
    binaries: &[BinaryCheck],
    require_binaries: bool,
) -> (Vec<String>, Vec<String>) {
    let mut warnings = Vec::new();
    let mut failures = Vec::new();

    for s in samples {
        if s.err_count != 0 || s.ok_count == 0 {
            failures.push(format!(
                "[HONEST_COUNT] {}: ok={} err={} (expected err==0, ok>0)",
                s.name, s.ok_count, s.err_count
            ));
        }
        let Some(b) = baseline.iter().find(|m| m.name == s.name) else {
            failures.push(format!(
                "[MISSING_BASELINE] metric `{}` missing from baseline",
                s.name
            ));
            continue;
        };
        if s.alloc_calls > b.max_allocs {
            failures.push(format!(
                "[ZERO_ALLOC] {}: alloc_calls={} > max_allocs={}",
                s.name, s.alloc_calls, b.max_allocs
            ));
        }
        if s.p50_ns > b.max_ns {
            failures.push(format!(
                "[LATENCY_MAX] {}: p50={:.2} ns > maxNs={:.2} ns (baseline={:.2} ns)",
                s.name, s.p50_ns, b.max_ns, b.baseline_ns
            ));
        } else if s.p50_ns > b.warn_ns {
            warnings.push(format!(
                "[LATENCY_WARN] {}: p50={:.2} ns > warnNs={:.2} ns (max={:.2} ns)",
                s.name, s.p50_ns, b.warn_ns, b.max_ns
            ));
        }
        if s.p50_ns > 0.1 {
            let ratio = s.p95_ns / s.p50_ns;
            if ratio > b.p95_ratio_warn {
                warnings.push(format!(
                    "[JITTER_WARN] {}: p95/p50={:.2}x > {:.2}x",
                    s.name, ratio, b.p95_ratio_warn
                ));
            }
        }
    }

    for f in footprints {
        if let Some(exact) = f.exact_bytes
            && f.actual_bytes != exact
        {
            failures.push(format!(
                "[FOOTPRINT] {}: size={} B != exact {} B",
                f.name, f.actual_bytes, exact
            ));
        }
        if let Some(max_b) = f.max_bytes
            && f.actual_bytes > max_b
        {
            failures.push(format!(
                "[FOOTPRINT] {}: size={} B > max {} B",
                f.name, f.actual_bytes, max_b
            ));
        }
        if let Some(al) = f.exact_align
            && f.actual_align != al
        {
            failures.push(format!(
                "[FOOTPRINT] {}: align={} B != exact {} B",
                f.name, f.actual_align, al
            ));
        }
    }

    for bin in binaries {
        match bin.actual_bytes {
            Some(sz) if sz > bin.max_bytes => {
                failures.push(format!(
                    "[BINARY_SIZE] {}: {} B > max {} B",
                    bin.name, sz, bin.max_bytes
                ));
            }
            None if require_binaries => {
                failures.push(format!(
                    "[BINARY_MISSING] {}: not found at {}",
                    bin.name, bin.rel_path
                ));
            }
            _ => {}
        }
    }
    (warnings, failures)
}
