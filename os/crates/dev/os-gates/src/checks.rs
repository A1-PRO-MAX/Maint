//! Implementation of the 8 mechanical boundary gates for the independent `os/` workspace.

use std::fs;
use std::path::{Path, PathBuf};

pub const MAX_MODULE_LINES: usize = 450;

#[derive(Debug)]
pub struct GateViolation {
    pub code: &'static str,
    pub file: String,
    pub line: usize,
    pub message: String,
}

pub fn run_all_gates(os_root: &Path) -> Vec<GateViolation> {
    let mut out = Vec::new();
    let crates_root = os_root.join("crates");
    if !crates_root.is_dir() {
        return out;
    }
    let crates = discover_crates(&crates_root);
    for (tier, pkg, dir) in &crates {
        check_manifest_boundaries(os_root, tier, pkg, dir, &mut out);
        check_crate_sources(os_root, tier, pkg, dir, &mut out);
    }
    crate::arch_kani::check_arch_submodule_unsafe_budgets(os_root, &mut out);
    crate::arch_kani::check_kani_unwind_and_shards(os_root, &mut out);
    out
}

fn discover_crates(crates_root: &Path) -> Vec<(String, String, PathBuf)> {
    let mut list = Vec::new();
    let Ok(tiers) = fs::read_dir(crates_root) else {
        return list;
    };
    for t_ent in tiers.flatten() {
        let t_path = t_ent.path();
        if !t_path.is_dir() {
            continue;
        }
        let tier = t_ent.file_name().to_string_lossy().into_owned();
        let Ok(pkgs) = fs::read_dir(&t_path) else {
            continue;
        };
        for p_ent in pkgs.flatten() {
            let p_path = p_ent.path();
            if p_path.is_dir() && p_path.join("Cargo.toml").is_file() {
                let pkg = p_ent.file_name().to_string_lossy().into_owned();
                list.push((tier.clone(), pkg, p_path));
            }
        }
    }
    list.sort();
    list
}

fn parse_normal_deps(cargo_toml: &str) -> Vec<(usize, String, String)> {
    let mut deps = Vec::new();
    let mut in_deps = false;
    for (idx, raw) in cargo_toml.lines().enumerate() {
        let t = raw.trim();
        if t.starts_with('[') {
            in_deps = t == "[dependencies]"
                || (t.starts_with("[target.") && t.ends_with(".dependencies]"));
            continue;
        }
        if !in_deps || t.is_empty() || t.starts_with('#') {
            continue;
        }
        let key = t.split(['=', '.', ' ']).next().map(str::trim).unwrap_or("");
        if !key.is_empty() {
            deps.push((idx + 1, key.to_owned(), t.to_owned()));
        }
    }
    deps
}

fn is_ring1_core_whitelisted(pkg: &str) -> bool {
    matches!(pkg, "os-svc-governance" | "os-svc-storage" | "os-svc-audit")
}

fn is_allowed_host_core_crate(dep: &str) -> bool {
    matches!(
        dep,
        "maint-primitives" | "maint-data-core" | "maint-governance-core"
    )
}

fn check_manifest_boundaries(
    os_root: &Path,
    tier: &str,
    pkg: &str,
    dir: &Path,
    out: &mut Vec<GateViolation>,
) {
    let cargo_p = dir.join("Cargo.toml");
    let Ok(raw) = fs::read_to_string(&cargo_p) else {
        return;
    };
    let rel = rel_path(os_root, &cargo_p);
    let deps = parse_normal_deps(&raw);
    for (line, dep, full) in deps {
        if dep.starts_with("maint-") || full.contains("../crates/") {
            if matches!(tier, "boot" | "arch" | "kernel") {
                out.push(GateViolation {
                    code: "OS_RING0_NO_CORE_OR_ALLOC",
                    file: rel.clone(),
                    line,
                    message: format!(
                        "Ring 0 / boot / arch crate `{pkg}` must NEVER depend on host crate `{dep}`."
                    ),
                });
            } else if tier == "ring1" {
                if !is_ring1_core_whitelisted(pkg) || !is_allowed_host_core_crate(&dep) {
                    out.push(GateViolation {
                        code: "OS_RING1_CORE_WHITELIST",
                        file: rel.clone(),
                        line,
                        message: format!(
                            "Ring 1 crate `{pkg}` cannot depend on `{dep}`; only whitelisted Ring 1 governance services may read-only reuse `crates/core/*`."
                        ),
                    });
                }
            } else if tier != "dev" {
                out.push(GateViolation {
                    code: "OS_RING1_CORE_WHITELIST",
                    file: rel.clone(),
                    line,
                    message: format!(
                        "Crate `{pkg}` in tier `{tier}` must not depend on host crate `{dep}`."
                    ),
                });
            }
        }
        if pkg == "os-tcb" && dep != "os-abi" {
            out.push(GateViolation {
                code: "OS_RING0_NO_CORE_OR_ALLOC",
                file: rel.clone(),
                line,
                message: format!("`os-tcb` may only depend on `os-abi`, found `{dep}`."),
            });
        }
        if pkg == "os-abi" {
            out.push(GateViolation {
                code: "OS_RING0_NO_CORE_OR_ALLOC",
                file: rel.clone(),
                line,
                message: format!("`os-abi` must stay zero-dependency, found `{dep}`."),
            });
        }
    }
}

fn check_crate_sources(
    os_root: &Path,
    tier: &str,
    pkg: &str,
    dir: &Path,
    out: &mut Vec<GateViolation>,
) {
    let src_dir = dir.join("src");
    if !src_dir.is_dir() {
        return;
    }
    let zero_unsafe_crate = !matches!(tier, "arch" | "boot");
    let scan_unsafe_tokens = zero_unsafe_crate && pkg != "os-gates";
    let governed_size = tier != "dev";
    let zero_alloc_ring0 = matches!(pkg, "os-abi" | "os-tcb" | "os-ring1-services");
    let arch_neutral_crate = matches!(tier, "kernel" | "ring1") || pkg == "os-rescue-core";
    let no_float_ring0 = matches!(pkg, "os-abi" | "os-tcb" | "os-ring1-services");

    let root_rs = if src_dir.join("lib.rs").is_file() {
        src_dir.join("lib.rs")
    } else {
        src_dir.join("main.rs")
    };
    if let Ok(root_src) = fs::read_to_string(&root_rs) {
        let rel = rel_path(os_root, &root_rs);
        if zero_unsafe_crate && !root_src.contains("#![forbid(unsafe_code)]") {
            out.push(GateViolation {
                code: "OS_ZERO_UNSAFE_CORE",
                file: rel.clone(),
                line: 1,
                message: format!("Crate `{pkg}` must declare `#![forbid(unsafe_code)]`."),
            });
        }
        if zero_alloc_ring0 && !root_src.contains("#![no_std]") {
            out.push(GateViolation {
                code: "OS_RING0_NO_CORE_OR_ALLOC",
                file: rel.clone(),
                line: 1,
                message: format!("Crate `{pkg}` must be `#![no_std]`."),
            });
        }
        if zero_alloc_ring0 && root_src.contains("extern crate alloc") {
            out.push(GateViolation {
                code: "OS_RING0_NO_CORE_OR_ALLOC",
                file: rel,
                line: 1,
                message: format!("Zero-alloc crate `{pkg}` must not link `extern crate alloc`."),
            });
        }
    }

    let files = collect_rs_files(&src_dir);
    for file in files {
        let Ok(raw) = fs::read_to_string(&file) else {
            continue;
        };
        let rel = rel_path(os_root, &file);
        let lines: Vec<&str> = raw.lines().collect();
        if governed_size && lines.len() > MAX_MODULE_LINES {
            out.push(GateViolation {
                code: "OS_MODULE_SIZE",
                file: rel.clone(),
                line: lines.len(),
                message: format!(
                    "File `{rel}` has {} lines (ceiling {MAX_MODULE_LINES}).",
                    lines.len()
                ),
            });
        }
        let is_boot_handoff = rel.ends_with("boot_handoff.rs") || rel.ends_with("boot_info.rs");
        for (idx, line) in lines.iter().enumerate() {
            let t = line.trim();
            if t.starts_with("//") {
                continue;
            }
            if t.starts_with("#[allow(dead_code)]") || t.starts_with("#![allow(dead_code)]") {
                out.push(GateViolation {
                    code: "OS_MODULE_SIZE",
                    file: rel.clone(),
                    line: idx + 1,
                    message: "Unconditional `#[allow(dead_code)]` is forbidden.".to_owned(),
                });
            }
            if t.starts_with("#[allow(") {
                let start = idx.saturating_sub(2);
                let has_reason = lines[start..idx]
                    .iter()
                    .any(|prev| prev.contains("ALLOW_REASON:"));
                if !has_reason {
                    out.push(GateViolation {
                        code: "OS_MODULE_SIZE",
                        file: rel.clone(),
                        line: idx + 1,
                        message: "`#[allow(...)]` must carry a preceding `// ALLOW_REASON:`."
                            .to_owned(),
                    });
                }
            }
            if scan_unsafe_tokens && (t.contains("unsafe {") || t.contains("unsafe fn")) {
                out.push(GateViolation {
                    code: "OS_ZERO_UNSAFE_CORE",
                    file: rel.clone(),
                    line: idx + 1,
                    message: format!("Forbidden `unsafe` token inside `{pkg}`."),
                });
            }
            if zero_alloc_ring0
                && (t.contains("use alloc::") || t.contains("use std::") || t.contains("panic!("))
            {
                out.push(GateViolation {
                    code: "OS_RING0_NO_CORE_OR_ALLOC",
                    file: rel.clone(),
                    line: idx + 1,
                    message: format!("Forbidden `alloc`/`std`/`panic!` inside `{pkg}`."),
                });
            }
            if no_float_ring0
                && (t.contains("core::arch::")
                    || t.contains("std::arch::")
                    || t.contains(".split_once(")
                    || t.contains(": f32")
                    || t.contains(": f64")
                    || t.contains("-> f32")
                    || t.contains("-> f64")
                    || t.contains("as f32")
                    || t.contains("as f64"))
            {
                out.push(GateViolation {
                    code: "OS_NO_FLOAT_OR_SIMD_IN_RING0",
                    file: rel.clone(),
                    line: idx + 1,
                    message: "Soft-float/SIMD/arch-intrinsic token forbidden in Ring 0/1 core."
                        .to_owned(),
                });
            }
            if arch_neutral_crate && !is_boot_handoff {
                let low = t.to_ascii_lowercase();
                for leak in [
                    "pml4", "cr3", "lapic", "ioapic", "swapgs", "sysret", "rdrand", "rdseed",
                    "0x3f8",
                ] {
                    if low.contains(leak) {
                        out.push(GateViolation {
                            code: "OS_ARCH_NEUTRALITY",
                            file: rel.clone(),
                            line: idx + 1,
                            message: format!(
                                "Arch-specific token `{leak}` leaked into arch-neutral crate `{pkg}`."
                            ),
                        });
                    }
                }
            }
        }
    }
}

pub(crate) fn collect_rs_files(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(cur) = stack.pop() {
        let Ok(rd) = fs::read_dir(&cur) else {
            continue;
        };
        for ent in rd.flatten() {
            let p = ent.path();
            if p.is_dir() {
                stack.push(p);
            } else if p.extension().and_then(|e| e.to_str()) == Some("rs") {
                out.push(p);
            }
        }
    }
    out.sort();
    out
}

pub(crate) fn rel_path(root: &Path, p: &Path) -> String {
    p.strip_prefix(root)
        .unwrap_or(p)
        .to_string_lossy()
        .replace('\\', "/")
}
