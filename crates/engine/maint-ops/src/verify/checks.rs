use super::{contains_dev_path_leak, contains_self_test, run_cmd_capture};
use maint_core::config::catalog;
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

fn collect_ps1_files_recursive(dir: &Path, hits: &mut Vec<String>) {
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    for ent in rd.flatten() {
        let p = ent.path();
        if p.is_dir() {
            let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if !matches!(name, ".git" | ".deploy-backup") {
                collect_ps1_files_recursive(&p, hits);
            }
        } else if p
            .extension()
            .and_then(|s| s.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("ps1"))
        {
            hits.push(p.display().to_string());
        }
    }
}

pub(super) fn verify_layout_pe_and_configs(
    home: &Path,
    check: &mut dyn FnMut(bool, String),
) -> (
    Option<maint_core::SemVer3>,
    Option<String>,
    BTreeMap<String, String>,
) {
    let hp = maint_core::HomePaths::new(home);
    let bin_dir = hp.bin_dir();
    let maint_exe = hp.maint_exe();
    let user_exe = hp.user_daemon_exe();
    let sys_exe = hp.sys_daemon_exe();

    check(
        maint_exe.is_file(),
        format!("Missing Rust CLI: {}", maint_exe.display()),
    );
    check(
        user_exe.is_file(),
        format!("Missing Rust User Daemon: {}", user_exe.display()),
    );
    check(
        sys_exe.is_file(),
        format!("Missing Rust Sys Daemon: {}", sys_exe.display()),
    );
    check(
        !home.join("tests").exists(),
        format!(
            "Production home must NOT contain tests\\: {}",
            home.join("tests").display()
        ),
    );
    let mut pdbs = Vec::new();
    maint_win32::collect_pdb_files_in(home, false, &mut pdbs);
    check(
        pdbs.is_empty(),
        format!(
            "Production home must contain zero .pdb files: {}",
            pdbs.join(", ")
        ),
    );

    let leftover_sync: Vec<String> = fs::read_dir(&bin_dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| {
            let n = e.file_name().to_string_lossy().into_owned();
            let low = n.to_ascii_lowercase();
            (low.ends_with(".old-sync") || low.ends_with(".tmp-sync")).then_some(n)
        })
        .collect();
    check(
        leftover_sync.is_empty(),
        format!(
            "Residual sync artifacts in bin: {}",
            leftover_sync.join(", ")
        ),
    );
    check(
        !bin_dir.join(catalog::BIN_MAINT_DEV_EXE).exists(),
        format!(
            "Production bin\\ must NOT contain developer binary {}",
            catalog::BIN_MAINT_DEV_EXE
        ),
    );
    check(
        !home.join("Invoke-Audit.ps1").exists(),
        "Retired wrapper Invoke-Audit.ps1 still exists in production home".to_owned(),
    );
    check(
        !home.join("actions").exists(),
        "Retired wrapper directory actions\\ still exists in production home".to_owned(),
    );

    for bin in [&maint_exe, &user_exe, &sys_exe] {
        match maint_win32::verify_stripped_pe32_plus(bin) {
            Ok(_) => check(true, format!("PE32+ clean: {}", bin.display())),
            Err(e) => check(
                false,
                format!("PE verification failed for {}: {e}", bin.display()),
            ),
        }
        if bin.is_file() {
            match maint_win32::verify_prod_pe_hygiene(bin, *bin != maint_exe) {
                Ok(()) => check(
                    true,
                    format!("PE test-marker hygiene clean: {}", bin.display()),
                ),
                Err(e) => check(false, e.to_string()),
            }
        }
    }

    let daemon_test_flag = maint_win32::self_test_marker_needle();
    if maint_exe.is_file() {
        let probe_self = &daemon_test_flag[2..];
        let probe_flat = [&daemon_test_flag[2..6], &daemon_test_flag[7..11]].concat();
        let help = run_cmd_capture(&maint_exe, &["--help"]);
        check(
            help.as_ref()
                .is_ok_and(|(c, t)| *c == 0 && !contains_self_test(t)),
            "Production maint --help leaked internal test command".to_owned(),
        );
        let doh_help = run_cmd_capture(&maint_exe, &["doh", "--help"]);
        check(
            doh_help
                .as_ref()
                .is_ok_and(|(c, t)| *c == 0 && !contains_self_test(t)),
            "Production maint doh --help leaked internal test command".to_owned(),
        );
        for (args, label) in [
            (&[probe_self][..], "stripped test route"),
            (&["doh", probe_flat.as_str()][..], "stripped doh test route"),
            (
                &["release", "--help"][..],
                "release --help (stripped dev-ops domain)",
            ),
            (
                &["bench", "--help"][..],
                "bench --help (stripped dev-ops domain)",
            ),
            (
                &["changelog", "--help"][..],
                "changelog --help (stripped dev-ops domain)",
            ),
            (
                &["compat", "--help"][..],
                "compat --help (stripped dev-ops domain)",
            ),
            (
                &["git", "--help"][..],
                "git --help (stripped dev-ops domain)",
            ),
        ] {
            let probe = run_cmd_capture(&maint_exe, args);
            check(
                probe.as_ref().is_ok_and(|(c, _)| *c == 30),
                format!(
                    "Production maint {label} should exit 30, got {:?}",
                    probe.map(|(c, _)| c)
                ),
            );
        }
        let deploy_help = run_cmd_capture(&maint_exe, &["deploy", "--help"]);
        check(
            deploy_help
                .as_ref()
                .is_ok_and(|(c, t)| *c == 0 && !t.contains("--run-bench")),
            "Production maint deploy --help leaked dev-ops --run-bench flag".to_owned(),
        );
    }
    if user_exe.is_file() {
        let uhelp = run_cmd_capture(&user_exe, &["--help"]);
        check(
            uhelp
                .as_ref()
                .is_ok_and(|(c, t)| *c == 0 && !contains_self_test(t)),
            "Production maintd-user --help leaked stripped test flag".to_owned(),
        );
        let ust = run_cmd_capture(&user_exe, &[daemon_test_flag.as_str()]);
        check(
            ust.as_ref().is_ok_and(|(c, _)| *c == 2),
            format!(
                "Production maintd-user stripped test flag should exit 2, got {:?}",
                ust.map(|(c, _)| c)
            ),
        );
    }
    if sys_exe.is_file() && maint_win32::is_current_process_admin() {
        let shelp = run_cmd_capture(&sys_exe, &["--help"]);
        check(
            shelp
                .as_ref()
                .is_ok_and(|(c, t)| *c == 0 && !contains_self_test(t)),
            "Production maintd-sys --help leaked stripped test flag".to_owned(),
        );
        let sst = run_cmd_capture(&sys_exe, &[daemon_test_flag.as_str()]);
        check(
            sst.as_ref().is_ok_and(|(c, _)| *c == 2),
            format!(
                "Production maintd-sys stripped test flag should exit 2, got {:?}",
                sst.map(|(c, _)| c)
            ),
        );
    }

    let mut ps_files = Vec::new();
    collect_ps1_files_recursive(home, &mut ps_files);
    check(
        ps_files.is_empty(),
        format!(
            "Production home must contain zero .ps1 scripts: {}",
            ps_files.join(", ")
        ),
    );

    for cfg_name in catalog::CORE_CONFIG_FILES {
        let fp = home.join(catalog::REL_CONFIG_DIR).join(cfg_name);
        let parsed = maint_core::sync::read_json_no_bom::<Value>(&fp).ok();
        check(
            parsed.is_some(),
            format!("Missing or invalid JSON: {}", fp.display()),
        );
    }
    let build_manifest_fp = home.join(catalog::REL_BUILD_MANIFEST);
    let parsed_bm = maint_core::sync::read_json_no_bom::<Value>(&build_manifest_fp).ok();
    check(
        parsed_bm.is_some(),
        format!("Missing or invalid JSON: {}", build_manifest_fp.display()),
    );

    let leak_extra = maint_core::config::Policy::load_from_main_dir(home)
        .map(|p| p.release_leak_substrings)
        .unwrap_or_default();
    for core_rel in [
        catalog::REL_POLICY_JSON,
        catalog::REL_NETWORK_JSON,
        catalog::REL_LOGGING_POLICY_JSON,
    ] {
        let raw = fs::read_to_string(home.join(core_rel)).unwrap_or_default();
        check(
            !contains_dev_path_leak(&raw, &leak_extra),
            format!(
                "{core_rel} must stay machine-agnostic (no host paths or personal/vendor literals)"
            ),
        );
    }

    let mut manifest_version: Option<maint_core::SemVer3> = None;
    let mut manifest_git_commit: Option<String> = None;
    let mut manifest_shas: BTreeMap<String, String> = BTreeMap::new();
    if let Ok(mv) = maint_core::sync::read_json_no_bom::<Value>(
        &bin_dir.join(catalog::FILE_BUILD_MANIFEST_JSON),
    ) {
        check(
            mv.get("sourceWorkspace").is_none() || mv.get("sourceWorkspace") == Some(&Value::Null),
            "maint-build-manifest.json must omit dev sourceWorkspace".to_owned(),
        );
        let ver_parsed = mv
            .get("version")
            .and_then(Value::as_str)
            .and_then(|s| maint_core::SemVer3::parse_strict(s).ok());
        check(
            ver_parsed.is_some(),
            "maint-build-manifest.json must declare a strict three-part SemVer version".to_owned(),
        );
        manifest_version = ver_parsed;
        manifest_git_commit = mv
            .get("gitCommit")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned);
        if let Some(files_obj) = mv.get("files").and_then(Value::as_object) {
            for (k, v) in files_obj {
                if let Some(s) = v.get("sha256").and_then(Value::as_str) {
                    manifest_shas.insert(k.clone(), s.to_owned());
                }
            }
        }
    }
    (manifest_version, manifest_git_commit, manifest_shas)
}

pub(super) fn verify_manifest_binaries_and_releases(
    home: &Path,
    manifest_version: Option<maint_core::SemVer3>,
    manifest_git_commit: Option<&str>,
    manifest_shas: &BTreeMap<String, String>,
    check: &mut dyn FnMut(bool, String),
) {
    let Some(expected_ver) = manifest_version else {
        return;
    };
    let hp = maint_core::HomePaths::new(home);
    let maint_exe = hp.maint_exe();
    let user_exe = hp.user_daemon_exe();
    let sys_exe = hp.sys_daemon_exe();
    let leak_extra = maint_core::config::Policy::load_from_main_dir(home)
        .map(|p| p.release_leak_substrings)
        .unwrap_or_default();

    let expected_str = expected_ver.to_string();
    for (label, bin, is_admin_only) in [
        (catalog::BIN_MAINT_EXE, &maint_exe, false),
        (catalog::BIN_MAINTD_USER_EXE, &user_exe, false),
        (catalog::BIN_MAINTD_SYS_EXE, &sys_exe, true),
    ] {
        if !bin.is_file() {
            continue;
        }
        let expected_level = if is_admin_only {
            "requireAdministrator"
        } else {
            "asInvoker"
        };
        let lvl_res = maint_win32::verify_pe_execution_level(bin, expected_level);
        check(
            lvl_res.is_ok(),
            format!(
                "{label} UAC manifest check failed: {}",
                lvl_res.err().map(|e| e.to_string()).unwrap_or_default()
            ),
        );
        let pe_ver = maint_win32::read_pe_file_version(bin);
        check(
            pe_ver.as_deref() == Some(expected_str.as_str()),
            format!(
                "{label} PE FileVersion must match manifest version {expected_str}, got {:?}",
                pe_ver
            ),
        );
        if let Some(expected_sha) = manifest_shas.get(label) {
            let disk_sha = maint_core::sha256_hex_file(bin).ok().map(|(s, _)| s);
            check(
                disk_sha.as_deref() == Some(expected_sha.as_str()),
                format!(
                    "{label} on-disk SHA-256 `{:?}` mismatches manifest `{expected_sha}`",
                    disk_sha
                ),
            );
        }
        if !is_admin_only || maint_win32::is_current_process_admin() {
            let ver_probe = run_cmd_capture(bin, &["--version"]);
            let ver_ok = ver_probe.as_ref().is_ok_and(|(c, txt)| {
                *c == 0
                    && txt
                        .split_whitespace()
                        .last()
                        .is_some_and(|tok| tok == expected_str)
            });
            check(
                ver_ok,
                format!(
                    "{label} --version must match manifest version {expected_str}, got {:?}",
                    ver_probe.map(|(c, t)| (c, t.trim().to_owned()))
                ),
            );
        }
    }

    let rel_dir = hp.releases_dir();
    let ledger_p = hp.deployments_ledger();
    if ledger_p.is_file() {
        let parsed_ledger = maint_core::sync::read_utf8_no_bom(&ledger_p)
            .map_err(|e| e.to_string())
            .and_then(|raw| maint_core::parse_deployment_ledger(&raw).map_err(|e| e.to_string()));
        match parsed_ledger {
            Ok(entries) => {
                check(
                    !entries.is_empty(),
                    "releases\\deployments.jsonl must not be empty when present".to_owned(),
                );
                if let Some(last) = entries.last() {
                    check(
                        last.version == expected_str,
                        format!(
                            "deployments.jsonl latest version `{}` != manifest version `{expected_str}`",
                            last.version
                        ),
                    );
                    if let Some(mg) = manifest_git_commit {
                        check(
                            last.source_git_commit == mg,
                            format!(
                                "deployments.jsonl latest sourceGitCommit `{}` != manifest gitCommit `{mg}`",
                                last.source_git_commit
                            ),
                        );
                    }
                    let shas_match = manifest_shas
                        .iter()
                        .all(|(bin_name, sha)| last.artifact_sha256s.get(bin_name) == Some(sha));
                    check(
                        shas_match,
                        "deployments.jsonl latest binary SHA-256 fingerprints must match maint-build-manifest.json"
                            .to_owned(),
                    );
                }
            }
            Err(e) => check(
                false,
                format!("releases\\deployments.jsonl parse failed: {e}"),
            ),
        }

        let cur_dossier = rel_dir.join(format!("v{expected_str}.md"));
        check(
            cur_dossier.is_file(),
            format!("Missing deployed version dossier {}", cur_dossier.display()),
        );
        for rel_doc in [cur_dossier, rel_dir.join(catalog::FILE_README_MD)] {
            if rel_doc.is_file() {
                let raw = fs::read_to_string(&rel_doc).unwrap_or_default();
                check(
                    !contains_dev_path_leak(&raw, &leak_extra)
                        && !maint_core::contains_local_file_uri(&raw),
                    format!(
                        "Deployed release doc {} leaked dev paths or file:/// URIs",
                        rel_doc.display()
                    ),
                );
            }
        }
    }
}
