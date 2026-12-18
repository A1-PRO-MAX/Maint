//! Gates #20 & #21:
//! - #20 `OS_NO_JARGON_OR_DUMMY_SECRETS`: forbids third-party theme brand names, marketing/phase
//!   jargon, and hardcoded dummy hex nonces/salts in non-dev production `src/`.
//! - #21 `OS_COLOR_ISOLATION_STRICT`: enforces strict physical separation of Ring 1 trusted
//!   palettes, approval cards, and supervisor authorities out of Ring 2 `os-console`/`os-console-bin`.

use std::fs;
use std::path::Path;

use crate::checks::{GateViolation, collect_rs_files, rel_path};

const FORBIDDEN_BRAND_AND_JARGON: &[(&str, &str)] = &[
    ("Catppuccin", "third-party theme brand `Catppuccin`"),
    ("catppuccin", "third-party theme brand `catppuccin`"),
    ("Agnoster", "third-party prompt brand `Agnoster`"),
    ("agnoster", "third-party prompt brand `agnoster`"),
    ("Oh-My-Posh", "third-party shell brand `Oh-My-Posh`"),
    ("PSReadLine", "third-party shell brand `PSReadLine`"),
    ("SOTA", "non-engineering buzzword `SOTA`"),
    ("NextGen", "non-engineering buzzword `NextGen`"),
];

const FORBIDDEN_DUMMY_SECRETS: &[(&str, &str)] = &[
    ("[0x11; 32]", "hardcoded dummy hash `[0x11; 32]`"),
    ("[0x22; 32]", "hardcoded dummy hash `[0x22; 32]`"),
    ("[0x33; 32]", "hardcoded dummy hash `[0x33; 32]`"),
    ("[0x44; 16]", "hardcoded dummy nonce `[0x44; 16]`"),
    ("0x5A17_9001", "hardcoded dummy salt `0x5A17_9001`"),
    ("0xC0DE_BEEF", "hardcoded dummy seed `0xC0DE_BEEF`"),
];

const FORBIDDEN_IN_RING2_CONSOLE: &[(&str, &str)] = &[
    ("TrustedPaletteV2", "Ring 1 exclusive `TrustedPaletteV2`"),
    ("TrustedColorSlot", "Ring 1 exclusive `TrustedColorSlot`"),
    (
        "ApprovalCardOverlay",
        "Ring 1 exclusive `ApprovalCardOverlay`",
    ),
    ("ApprovalAuthority", "Ring 1 exclusive `ApprovalAuthority`"),
    (
        "ApprovalProxyQueue",
        "Ring 1 exclusive `ApprovalProxyQueue`",
    ),
    (
        "sys_input_focus_bump",
        "Ring 1 exclusive focus bump syscall (except live selfcheck escalation probe)",
    ),
];

pub(crate) fn check_jargon_secrets_and_color_isolation(
    os_root: &Path,
    crates: &[(String, String, std::path::PathBuf)],
    out: &mut Vec<GateViolation>,
) {
    for (tier, pkg, dir) in crates {
        if tier == "dev" {
            continue;
        }
        let src_dir = dir.join("src");
        if !src_dir.is_dir() {
            continue;
        }
        let is_ring2_console = pkg == "os-console" || pkg == "os-console-bin";
        for file in collect_rs_files(&src_dir) {
            let Ok(raw) = fs::read_to_string(&file) else {
                continue;
            };
            let rel = rel_path(os_root, &file);
            for (idx, line) in raw.lines().enumerate() {
                let t = line.trim();
                let code = t.split("//").next().unwrap_or("");

                for (pat, desc) in FORBIDDEN_BRAND_AND_JARGON {
                    if code.contains(pat) {
                        out.push(GateViolation {
                            code: "OS_NO_JARGON_OR_DUMMY_SECRETS",
                            file: rel.clone(),
                            line: idx + 1,
                            message: format!(
                                "Forbidden {desc} in production code `{pkg}`; use neutral technical naming."
                            ),
                        });
                    }
                }
                for (pat, desc) in FORBIDDEN_DUMMY_SECRETS {
                    if code.contains(pat) {
                        out.push(GateViolation {
                            code: "OS_NO_JARGON_OR_DUMMY_SECRETS",
                            file: rel.clone(),
                            line: idx + 1,
                            message: format!(
                                "Forbidden {desc} in production code `{pkg}`; derive from hardware entropy or measured inputs."
                            ),
                        });
                    }
                }
                if is_ring2_console {
                    for (pat, desc) in FORBIDDEN_IN_RING2_CONSOLE {
                        if *pat == "sys_input_focus_bump" && pkg == "os-console-bin" {
                            // `os-console-bin` intentionally probes Ring 0 denial during selfcheck.
                            continue;
                        }
                        if code.contains(pat) {
                            out.push(GateViolation {
                                code: "OS_COLOR_ISOLATION_STRICT",
                                file: rel.clone(),
                                line: idx + 1,
                                message: format!(
                                    "Forbidden {desc} inside unprivileged Ring 2 crate `{pkg}`."
                                ),
                            });
                        }
                    }
                }
            }
        }
    }
}
