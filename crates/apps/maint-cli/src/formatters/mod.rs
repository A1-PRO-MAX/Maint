pub mod audit;
pub mod context_telemetry;
pub mod logs;
pub mod memory_file_cache;
pub mod storage_reclaim;
#[cfg(feature = "telemetry-digest")]
pub mod telemetry_digest;

pub use audit::format_audit_markdown;
pub(crate) use context_telemetry::format_context_telemetry_markdown;
pub use logs::format_logs_markdown;
pub(crate) use memory_file_cache::format_memory_file_cache_markdown;
pub(crate) use storage_reclaim::format_storage_reclaim_markdown;
#[cfg(feature = "telemetry-digest")]
pub(crate) use telemetry_digest::format_telemetry_digest_markdown;

use std::fmt::Write;

pub(super) fn md_cell(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '|' => out.push_str("\\|"),
            '\r' | '\n' => out.push(' '),
            c => out.push(c),
        }
    }
    out
}

pub(super) fn fmt_opt_f64(val: Option<f64>, decimals: usize, suffix: &str) -> String {
    match val {
        Some(v) => format!("{v:.decimals$}{suffix}"),
        None => "-".to_owned(),
    }
}

pub(super) fn append_kv_table(out: &mut String, rows: &[(&str, String)]) {
    out.push_str("| Metric | Value |\n| :--- | :--- |\n");
    for (k, v) in rows {
        let _ = writeln!(out, "| {} | {} |", md_cell(k), md_cell(v));
    }
    out.push('\n');
}
