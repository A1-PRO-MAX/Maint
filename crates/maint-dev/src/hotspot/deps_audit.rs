//! Dependency duplication, unused dependency (`cargo-shear`), and Cargo default-feature bloat inspection.

use maint_ops::deploy::resolve_repo_root;
use maint_win32::hidden_command;
use serde::Serialize;
use serde_json::Value;

#[derive(Debug, Clone)]
pub struct DepsHotspotOpts {
    pub with_shear: bool,
    pub with_tree: bool,
    pub with_features: bool,
}

impl Default for DepsHotspotOpts {
    fn default() -> Self {
        Self {
            with_shear: true,
            with_tree: true,
            with_features: true,
        }
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DefaultFeatureCandidate {
    pub package: String,
    pub dependency: String,
    pub optional: bool,
    pub uses_default_features: bool,
    pub enabled_features: Vec<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DepsHotspotReport {
    pub ok: bool,
    pub schema: u32,
    pub duplicate_crate_lines: Vec<String>,
    pub shear_report: Option<Value>,
    pub default_feature_candidates: Vec<DefaultFeatureCandidate>,
    pub warnings: Vec<String>,
}

pub fn run_hotspot_deps(opts: &DepsHotspotOpts) -> anyhow::Result<DepsHotspotReport> {
    let root = resolve_repo_root()?;
    let mut warnings = Vec::new();
    let mut duplicate_crate_lines = Vec::new();

    if opts.with_tree {
        let out = hidden_command("cargo")
            .current_dir(&root)
            .args([
                "tree", "-d", "--locked", "--edges", "normal", "--depth", "0",
            ])
            .output()?;
        let stdout = String::from_utf8_lossy(&out.stdout);
        for line in stdout.lines() {
            let trimmed = line.trim();
            if !trimmed.is_empty() && !trimmed.starts_with('[') {
                duplicate_crate_lines.push(trimmed.to_owned());
            }
        }
    }

    let mut shear_report = None;
    if opts.with_shear {
        match hidden_command("cargo")
            .current_dir(&root)
            .args(["shear", "--locked", "--format", "json"])
            .output()
        {
            Ok(out) => {
                let raw = String::from_utf8_lossy(&out.stdout);
                if let Ok(val) = serde_json::from_str::<Value>(raw.trim()) {
                    shear_report = Some(val);
                } else if !out.status.success() {
                    warnings.push(format!(
                        "cargo shear reported findings/error: {}",
                        String::from_utf8_lossy(&out.stderr).trim()
                    ));
                }
            }
            Err(e) => warnings.push(format!("cargo-shear unavailable: {e}")),
        }
    }

    let mut default_feature_candidates = Vec::new();
    if opts.with_features {
        let meta_out = hidden_command("cargo")
            .current_dir(&root)
            .args(["metadata", "--format-version", "1", "--locked", "--no-deps"])
            .output()?;
        if meta_out.status.success() {
            if let Ok(meta) = serde_json::from_slice::<Value>(&meta_out.stdout) {
                if let Some(pkgs) = meta.get("packages").and_then(Value::as_array) {
                    for pkg in pkgs {
                        let pkg_name = pkg
                            .get("name")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_owned();
                        let Some(deps) = pkg.get("dependencies").and_then(Value::as_array) else {
                            continue;
                        };
                        for dep in deps {
                            let uses_default = dep
                                .get("uses_default_features")
                                .and_then(Value::as_bool)
                                .unwrap_or(true);
                            if !uses_default {
                                continue;
                            }
                            let dep_name = dep
                                .get("name")
                                .and_then(Value::as_str)
                                .unwrap_or("")
                                .to_owned();
                            let kind = dep.get("kind").and_then(Value::as_str);
                            if kind.is_some() || dep_name.starts_with("maint-") {
                                continue;
                            }
                            let optional = dep
                                .get("optional")
                                .and_then(Value::as_bool)
                                .unwrap_or(false);
                            let enabled_features = dep
                                .get("features")
                                .and_then(Value::as_array)
                                .map(|arr| {
                                    arr.iter()
                                        .filter_map(|v| v.as_str().map(str::to_owned))
                                        .collect()
                                })
                                .unwrap_or_default();
                            default_feature_candidates.push(DefaultFeatureCandidate {
                                package: pkg_name.clone(),
                                dependency: dep_name,
                                optional,
                                uses_default_features: uses_default,
                                enabled_features,
                            });
                        }
                    }
                }
            }
        }
    }

    Ok(DepsHotspotReport {
        ok: true,
        schema: 1,
        duplicate_crate_lines,
        shear_report,
        default_feature_candidates,
        warnings,
    })
}
