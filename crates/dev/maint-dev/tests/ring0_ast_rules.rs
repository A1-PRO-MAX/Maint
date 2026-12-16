//! Pass/fail fixture tests for Ring0 AST-grep boundary rules.
//!
//! Each rule from `.ast-grep/rules/` is executed against a violating Rust fixture
//! (must produce a non-zero exit) and a clean fixture (must exit zero). The test
//! isolates fixtures in the system temp directory so deliberate violations never
//! pollute the repository-wide AST-grep scan.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

struct RuleFixture {
    rule: &'static str,
    fail_path: &'static str,
    fail_src: &'static str,
    pass_path: &'static str,
    pass_src: &'static str,
}

const FIXTURES: &[RuleFixture] = &[
    RuleFixture {
        rule: "no-alloc-in-ring0-core.yml",
        fail_path: "crates/experimental/maint-ring0-tcb/src/probe.rs",
        fail_src: "extern crate alloc;\n",
        pass_path: "crates/experimental/maint-ring0-abi/src/probe.rs",
        pass_src: "pub const CLEAN: u32 = 1;\n",
    },
    RuleFixture {
        rule: "no-std-serdes-in-ring0-wire-proto.yml",
        fail_path: "crates/experimental/maint-ring0-wire-proto/src/probe.rs",
        fail_src: "use serde_json::Value;\n",
        pass_path: "crates/experimental/maint-ring0-wire-proto/src/probe.rs",
        pass_src: "pub const CLEAN: u32 = 1;\n",
    },
    RuleFixture {
        rule: "no-rustos-legacy-identifiers.yml",
        fail_path: "crates/experimental/maint-ring0-abi/src/probe.rs",
        fail_src: "pub const RUSTOS_LEGACY: u32 = 0;\n",
        pass_path: "crates/experimental/maint-ring0-abi/src/probe.rs",
        pass_src: "pub const RING0_CLEAN: u32 = 0;\n",
    },
    RuleFixture {
        rule: "no-unaudited-unsafe-in-ring0-arch.yml",
        fail_path: "crates/platform/maint-ring0-arch-x86_64/src/probe.rs",
        fail_src: "#[allow(clippy::undocumented_unsafe_blocks)]\npub fn probe() {}\n",
        pass_path: "crates/platform/maint-ring0-arch-x86_64/src/probe.rs",
        pass_src: "pub fn probe() {}\n",
    },
    RuleFixture {
        rule: "no-unconsumed-governance-permit.yml",
        fail_path: "crates/core/maint-governance-core/src/probe.rs",
        fail_src: "pub fn probe() { let _gov_permit = authorize(); }\n",
        pass_path: "crates/core/maint-governance-core/src/probe.rs",
        pass_src: "pub fn probe() { let permit = authorize(); consume(permit); }\n",
    },
    RuleFixture {
        rule: "no-experimental-ring0-in-prod.yml",
        fail_path: "crates/domain/maint-core/src/probe.rs",
        fail_src: "pub fn probe() { let _ = maint_ring0_abi::RING0_ABI_VERSION; }\n",
        pass_path: "crates/platform/maint-ring0-arch-x86_64/src/probe.rs",
        pass_src: "pub fn probe() { let _ = maint_ring0_abi::RING0_ABI_VERSION; }\n",
    },
    RuleFixture {
        rule: "no-experimental-ring0-in-prod.yml",
        fail_path: "crates/domain/maint-core/src/probe_ring1.rs",
        fail_src: "pub fn probe() { let _ = maint_ring1_services::RING1_SERVICES_VERSION; }\n",
        pass_path: "crates/domain/maint-core/src/probe_ring1_clean.rs",
        pass_src: "pub const CLEAN: u32 = 1;\n",
    },
    RuleFixture {
        rule: "no-alloc-in-tcb.yml",
        fail_path: "crates/experimental/maint-ring0-tcb/src/probe.rs",
        fail_src: "extern crate alloc;\n",
        pass_path: "crates/experimental/maint-ring0-tcb/src/probe.rs",
        pass_src: "pub const CLEAN: u32 = 1;\n",
    },
    RuleFixture {
        rule: "no-heap-alloc-in-tcb.yml",
        fail_path: "crates/experimental/maint-ring0-tcb/src/probe.rs",
        fail_src: "pub fn probe() { let _items = vec![1u8]; }\n",
        pass_path: "crates/experimental/maint-ring0-tcb/src/probe.rs",
        pass_src: "pub fn probe() -> [u8; 1] { [1u8] }\n",
    },
    RuleFixture {
        rule: "no-std-in-tcb.yml",
        fail_path: "crates/experimental/maint-ring0-tcb/src/probe.rs",
        fail_src: "use std::vec::Vec;\n",
        pass_path: "crates/experimental/maint-ring0-tcb/src/probe.rs",
        pass_src: "pub const CLEAN: u32 = 1;\n",
    },
    RuleFixture {
        rule: "no-std-time-in-tcb.yml",
        fail_path: "crates/experimental/maint-ring0-tcb/src/probe.rs",
        fail_src: "pub fn probe() { let _ = std::time::Instant::now(); }\n",
        pass_path: "crates/experimental/maint-ring0-tcb/src/probe.rs",
        pass_src: "pub fn probe() -> u64 { 1 }\n",
    },
    RuleFixture {
        rule: "no-serde-json-in-wire-proto.yml",
        fail_path: "crates/experimental/maint-ring0-wire-proto/src/probe.rs",
        fail_src: "use serde_json::Value;\n",
        pass_path: "crates/experimental/maint-ring0-wire-proto/src/probe.rs",
        pass_src: "pub const CLEAN: u32 = 1;\n",
    },
    RuleFixture {
        rule: "no-host-arch-import-in-abi.yml",
        fail_path: "crates/experimental/maint-ring0-abi/src/probe.rs",
        fail_src: "use std::vec::Vec;\n",
        pass_path: "crates/experimental/maint-ring0-abi/src/probe.rs",
        pass_src: "pub const CLEAN: u32 = 1;\n",
    },
    RuleFixture {
        rule: "no-unsafe-in-tcb.yml",
        fail_path: "crates/experimental/maint-ring0-tcb/src/probe.rs",
        fail_src: "pub fn probe() { unsafe { core::hint::unreachable_unchecked(); } }\n",
        pass_path: "crates/experimental/maint-ring0-tcb/src/probe.rs",
        pass_src: "pub fn probe() -> u32 { 1 }\n",
    },
    RuleFixture {
        rule: "no-unsafe-outside-win32.yml",
        fail_path: "crates/experimental/maint-ring0-abi/src/probe.rs",
        fail_src: "pub fn probe() { unsafe { core::hint::unreachable_unchecked(); } }\n",
        pass_path: "crates/platform/maint-ring0-arch-x86_64/src/probe.rs",
        pass_src: "pub fn probe() { unsafe { core::hint::unreachable_unchecked(); } }\n",
    },
    RuleFixture {
        rule: "no-ring0-wire-in-prod.yml",
        fail_path: "crates/domain/maint-core/src/probe.rs",
        fail_src: "use maint_ring0_wire::Legacy;\n",
        pass_path: "crates/domain/maint-core/src/probe.rs",
        pass_src: "pub const CLEAN: u32 = 1;\n",
    },
    RuleFixture {
        rule: "no-simd-or-float-in-ring0.yml",
        fail_path: "crates/experimental/maint-ring0-tcb/src/probe.rs",
        fail_src: "pub fn probe(x: f64) -> f64 { x }\n",
        pass_path: "crates/experimental/maint-ring0-tcb/src/probe.rs",
        pass_src: "pub fn probe(x: u64) -> u64 { x }\n",
    },
    RuleFixture {
        rule: "no-simd-or-float-in-ring0.yml",
        fail_path: "crates/experimental/maint-ring1-services/src/probe_split.rs",
        fail_src: "pub fn probe(s: &str) -> Option<(&str, &str)> { s.split_once(':') }\n",
        pass_path: "crates/experimental/maint-ring1-services/src/probe_split.rs",
        pass_src: "pub fn probe(s: &[u8]) -> Option<usize> { s.iter().position(|&b| b == b':') }\n",
    },
];

fn ast_grep_available() -> bool {
    Command::new("ast-grep")
        .arg("--version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

fn unique_case_dir(tag: usize) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    std::env::temp_dir().join(format!(
        "maint_ring0_ast_fixture_{}_{}_{}",
        std::process::id(),
        nanos,
        tag
    ))
}

fn write_fixture(root: &Path, rel: &str, src: &str) -> bool {
    let path = root.join(rel);
    let Some(parent) = path.parent() else {
        return false;
    };
    fs::create_dir_all(parent).is_ok() && fs::write(&path, src).is_ok()
}

#[test]
fn ring0_ast_rules_reject_violations_and_accept_clean_fixtures() {
    if !ast_grep_available() {
        return;
    }
    let Some(repo_root) = Path::new(env!("CARGO_MANIFEST_DIR")).ancestors().nth(3) else {
        return;
    };
    assert!(repo_root.join(".ast-grep").is_dir());
    for (idx, fixture) in FIXTURES.iter().enumerate() {
        let rule_path = repo_root.join(".ast-grep").join("rules").join(fixture.rule);
        assert!(
            rule_path.is_file(),
            "missing rule file {}",
            rule_path.display()
        );

        let fail_root = unique_case_dir(idx * 2);
        let pass_root = unique_case_dir(idx * 2 + 1);
        assert!(
            write_fixture(&fail_root, fixture.fail_path, fixture.fail_src),
            "write fail fixture for {}",
            fixture.rule
        );
        assert!(
            write_fixture(&pass_root, fixture.pass_path, fixture.pass_src),
            "write pass fixture for {}",
            fixture.rule
        );

        let fail_out = Command::new("ast-grep")
            .arg("scan")
            .arg("--rule")
            .arg(&rule_path)
            .arg("--error")
            .arg("--report-style")
            .arg("short")
            .arg(fixture.fail_path)
            .current_dir(&fail_root)
            .output();
        let pass_out = Command::new("ast-grep")
            .arg("scan")
            .arg("--rule")
            .arg(&rule_path)
            .arg("--error")
            .arg("--report-style")
            .arg("short")
            .arg(fixture.pass_path)
            .current_dir(&pass_root)
            .output();

        let _ = fs::remove_dir_all(&fail_root);
        let _ = fs::remove_dir_all(&pass_root);

        assert!(
            fail_out.is_ok(),
            "ast-grep fail run failed for {}",
            fixture.rule
        );
        assert!(
            pass_out.is_ok(),
            "ast-grep pass run failed for {}",
            fixture.rule
        );
        let (Ok(out), Ok(pass)) = (fail_out, pass_out) else {
            return;
        };
        assert!(
            !out.status.success(),
            "rule {} failed to flag violating fixture {} (stdout: {}, stderr: {})",
            fixture.rule,
            fixture.fail_path,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            pass.status.success(),
            "rule {} false-positive on clean fixture {} (stdout: {}, stderr: {})",
            fixture.rule,
            fixture.pass_path,
            String::from_utf8_lossy(&pass.stdout),
            String::from_utf8_lossy(&pass.stderr)
        );
    }
}
