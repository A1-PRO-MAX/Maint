//! Entry point for `os-gates`: independent mechanical boundary verification for `os/`.
//!
//! Enforces all 11 locked gates (LD-1 through LD-7 + LD-W1/LD-W2 + Baseline):
//! 1. `OS_RING0_NO_CORE_OR_ALLOC`
//! 2. `OS_RING1_CORE_WHITELIST`
//! 3. `OS_MODULE_SIZE` (<= 450 lines/file, 0 unconditional dead_code, mandatory ALLOW_REASON)
//! 4. `OS_ZERO_UNSAFE_CORE`
//! 5. `OS_ARCH_SUBMODULE_UNSAFE_BUDGET` (+ mandatory safety proof comments on every unsafe item)
//! 6. `OS_NO_FLOAT_OR_SIMD_IN_RING0`
//! 7. `OS_ARCH_NEUTRALITY`
//! 8. `OS_KANI_UNWIND_AND_SHARD`
//! 9. `OS_NO_PROTOCOL_LEAK_IN_RING0`
//! 10. `OS_LAYER_DAG_STRICT`
//! 11. `OS_BASELINE_CONTRACT` (`os/benches/baseline.json` + `linux-reference.json` + 0-alloc invariant)

#![forbid(unsafe_code)]

mod arch_kani;
mod checks;

use std::env;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

fn locate_os_root() -> Result<PathBuf, String> {
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
    manifest
        .ancestors()
        .nth(3)
        .map(Path::to_path_buf)
        .ok_or_else(|| "unable to resolve os/ workspace root".to_owned())
}

fn main() -> ExitCode {
    let mode = env::args().nth(1).unwrap_or_else(|| "check-all".to_owned());
    if mode != "check-all" {
        eprintln!("usage: os-gates [check-all]");
        return ExitCode::from(2);
    }
    let os_root = match locate_os_root() {
        Ok(p) => p,
        Err(err) => {
            eprintln!("os-gates fatal: {err}");
            return ExitCode::from(2);
        }
    };
    let violations = checks::run_all_gates(&os_root);
    if violations.is_empty() {
        println!("os-gates: PASS (0 violations across all 11 boundary gates)");
        ExitCode::SUCCESS
    } else {
        for v in &violations {
            eprintln!("[{}] {}:{} — {}", v.code, v.file, v.line, v.message);
        }
        eprintln!("os-gates: FAIL ({} violation(s))", violations.len());
        ExitCode::from(1)
    }
}
