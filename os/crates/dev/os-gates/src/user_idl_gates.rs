//! Gates #15..#17:
//! - #15 `OS_USER_ALLOC_ISOLATION`: `os-alloc` must stay strictly out of Ring 0 / arch / boot /
//!   drivers / Ring 1, and confine `unsafe` solely to `global_shim.rs` (`<= 6` audited items).
//! - #16 `OS_IDL_SSOT_NO_HARDCODED_COMMANDS`: `os-console` must not reintroduce hardcoded
//!   `COMMAND_SPECS` tables; all verbs come dynamically from `os-svc-bus` SSOT.
//! - #17 `OS_ARCH_NO_RAW_MSR_OR_PORT_LITERALS`: `os-arch-x86_64` must centralize MSR and legacy
//!   port hex literals inside `cpu/msr.rs` / `cpu/syscall.rs`.

use std::fs;
use std::path::Path;

use crate::checks::{GateViolation, collect_rs_files, parse_normal_deps, rel_path};

const MAX_USER_ALLOC_SHIM_UNSAFE: usize = 6;

const FORBIDDEN_ARCH_RAW_LITERALS: &[&str] = &[
    "0x277",
    "0x6E0",
    "0x6e0",
    "0xC000_0080",
    "0xC000_0081",
    "0xC000_0082",
    "0xC000_0084",
    "0x0060",
    "0x0064",
    "0x0020",
    "0x0021",
    "0x00A0",
    "0x00A1",
    "0x00a0",
    "0x00a1",
];

pub(crate) fn check_user_alloc_idl_and_arch_literals(
    os_root: &Path,
    crates: &[(String, String, std::path::PathBuf)],
    out: &mut Vec<GateViolation>,
) {
    check_user_alloc_isolation(os_root, crates, out);
    check_console_idl_ssot(os_root, out);
    check_arch_no_raw_msr_or_port_literals(os_root, out);
}

fn check_user_alloc_isolation(
    os_root: &Path,
    crates: &[(String, String, std::path::PathBuf)],
    out: &mut Vec<GateViolation>,
) {
    for (tier, pkg, dir) in crates {
        if matches!(
            tier.as_str(),
            "kernel" | "arch" | "boot" | "drivers" | "ring1"
        ) {
            let cargo_p = dir.join("Cargo.toml");
            if let Ok(raw) = fs::read_to_string(&cargo_p) {
                let rel = rel_path(os_root, &cargo_p);
                for (line, dep, _) in parse_normal_deps(&raw) {
                    if dep == "os-alloc" {
                        out.push(GateViolation {
                            code: "OS_USER_ALLOC_ISOLATION",
                            file: rel.clone(),
                            line,
                            message: format!(
                                "Tier `{tier}` crate `{pkg}` must NEVER depend on CPL3 `os-alloc`."
                            ),
                        });
                    }
                }
            }
        }
    }

    let alloc_src = os_root.join("crates/user/os-alloc/src");
    if !alloc_src.is_dir() {
        return;
    }
    let mut shim_unsafe_count = 0usize;
    for file in collect_rs_files(&alloc_src) {
        let Ok(raw) = fs::read_to_string(&file) else {
            continue;
        };
        let rel = rel_path(os_root, &file);
        let is_shim = rel.ends_with("/global_shim.rs");
        let lines: Vec<&str> = raw.lines().collect();
        for (idx, line) in lines.iter().enumerate() {
            let t = line.trim();
            if t.starts_with("//") {
                continue;
            }
            let code = t.split("//").next().unwrap_or("");
            let is_unsafe_block_or_impl = code.contains("unsafe {") || code.contains("unsafe impl");
            let is_unsafe_fn = code.contains("unsafe fn");
            if is_unsafe_block_or_impl || is_unsafe_fn {
                if !is_shim {
                    out.push(GateViolation {
                        code: "OS_USER_ALLOC_ISOLATION",
                        file: rel.clone(),
                        line: idx + 1,
                        message: "Non-shim `os-alloc` modules must contain zero `unsafe` tokens."
                            .to_owned(),
                    });
                } else {
                    shim_unsafe_count += 1;
                    if is_unsafe_block_or_impl {
                        let start = idx.saturating_sub(3);
                        let has_safety = lines[start..=idx].iter().any(|l| l.contains("SAFETY:"));
                        if !has_safety {
                            out.push(GateViolation {
                                code: "OS_USER_ALLOC_ISOLATION",
                                file: rel.clone(),
                                line: idx + 1,
                                message: "`os-alloc/src/global_shim.rs` unsafe block/impl missing `// SAFETY:`."
                                    .to_owned(),
                            });
                        }
                    }
                }
            }
        }
    }
    if shim_unsafe_count > MAX_USER_ALLOC_SHIM_UNSAFE {
        out.push(GateViolation {
            code: "OS_USER_ALLOC_ISOLATION",
            file: "crates/user/os-alloc/src/global_shim.rs".to_owned(),
            line: 1,
            message: format!(
                "`os-alloc/src/global_shim.rs` unsafe item count {shim_unsafe_count} exceeds budget {MAX_USER_ALLOC_SHIM_UNSAFE}."
            ),
        });
    }
}

fn check_console_idl_ssot(os_root: &Path, out: &mut Vec<GateViolation>) {
    let console_src = os_root.join("crates/ring2/os-console/src");
    if !console_src.is_dir() {
        return;
    }
    for file in collect_rs_files(&console_src) {
        let Ok(raw) = fs::read_to_string(&file) else {
            continue;
        };
        let rel = rel_path(os_root, &file);
        for (idx, line) in raw.lines().enumerate() {
            let t = line.trim();
            if t.starts_with("//") {
                continue;
            }
            let code = t.split("//").next().unwrap_or("");
            if code.contains("const COMMAND_SPECS") || code.contains("static COMMAND_SPECS") {
                out.push(GateViolation {
                    code: "OS_IDL_SSOT_NO_HARDCODED_COMMANDS",
                    file: rel.clone(),
                    line: idx + 1,
                    message:
                        "Hardcoded `COMMAND_SPECS` table forbidden in `os-console`; resolve via `os-svc-bus` IDL SSOT."
                            .to_owned(),
                });
            }
        }
    }
}

fn check_arch_no_raw_msr_or_port_literals(os_root: &Path, out: &mut Vec<GateViolation>) {
    let arch_src = os_root.join("crates/arch/os-arch-x86_64/src");
    if !arch_src.is_dir() {
        return;
    }
    for file in collect_rs_files(&arch_src) {
        let rel = rel_path(os_root, &file);
        if rel.ends_with("/cpu/msr.rs") || rel.ends_with("/cpu/syscall.rs") {
            continue;
        }
        let Ok(raw) = fs::read_to_string(&file) else {
            continue;
        };
        for (idx, line) in raw.lines().enumerate() {
            let t = line.trim();
            if t.starts_with("//") {
                continue;
            }
            let code = t.split("//").next().unwrap_or("");
            for lit in FORBIDDEN_ARCH_RAW_LITERALS {
                if code.contains(lit) {
                    out.push(GateViolation {
                        code: "OS_ARCH_NO_RAW_MSR_OR_PORT_LITERALS",
                        file: rel.clone(),
                        line: idx + 1,
                        message: format!(
                            "Raw x86 MSR/port hex literal `{lit}` forbidden outside `cpu/msr.rs` and `cpu/syscall.rs`."
                        ),
                    });
                }
            }
        }
    }
}
