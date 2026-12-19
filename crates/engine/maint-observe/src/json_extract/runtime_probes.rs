#[cfg(all(windows, feature = "full-scanners"))]
use maint_core::FastHashSet;
use maint_core::config::AutoGcCfg;
use maint_core::math::round_n;
#[cfg(all(windows, feature = "full-scanners"))]
use maint_win32::filesystem_ntfs::{
    DirVisitSink, KernelDirScanOpts, KernelEntryRef, get_physical_file_size, walk_kernel_tree_with,
};
#[cfg(windows)]
use maint_win32::network_win::is_loopback_http_reachable;
use serde_json::Value;
#[cfg(all(windows, feature = "full-scanners"))]
use serde_json::json;
use std::collections::BTreeMap;
#[cfg(all(windows, feature = "full-scanners"))]
use std::path::Path;
use std::path::PathBuf;

/// Discover container and WSL2 `.vhdx` virtual disks plus the largest WSL2 store candidate.
#[cfg(all(windows, feature = "full-scanners"))]
pub fn discover_host_vhdx_and_largest_wsl(
    localapp: &str,
) -> (Vec<Value>, Option<(PathBuf, f64, f64)>) {
    let mut seen = FastHashSet::default();
    let mut out: Vec<(u64, Value)> = Vec::new();
    let mut best_wsl: Option<(PathBuf, u64, u64)> = None;
    let mut inspect_file = |kind: &str, p: PathBuf, track_best_wsl: bool| {
        if !p.is_file() {
            return;
        }
        let key = p.to_string_lossy().to_ascii_lowercase();
        if !seen.insert(key) {
            return;
        }
        let log_b = p.metadata().map(|m| m.len()).unwrap_or(0);
        let phy_b = get_physical_file_size(&p).unwrap_or(log_b);
        if track_best_wsl && best_wsl.as_ref().is_none_or(|b| log_b > b.1) {
            best_wsl = Some((p.clone(), log_b, phy_b));
        }
        let log_gb = round_n(log_b as f64 / 1_073_741_824.0, 2);
        let phy_gb = round_n(phy_b as f64 / 1_073_741_824.0, 2);
        out.push((
            phy_b,
            json!({
                "kind": kind,
                "path": p.display().to_string(),
                "logicalGb": log_gb,
                "physicalGb": phy_gb,
                "isSparse": phy_b < ((log_b as f64 * 0.96) as u64),
            }),
        ));
    };

    let base = Path::new(localapp);
    for (kind, rel) in [
        ("docker_desktop_data", r"Docker\wsl\disk\docker_data.vhdx"),
        ("docker_wsl_data", r"Docker\wsl\data\ext4.vhdx"),
    ] {
        inspect_file(kind, base.join(rel), false);
    }
    for vhdx in maint_win32::list_wsl_distro_vhdx_paths() {
        inspect_file("wsl_lxss", vhdx, true);
    }
    for (kind, sub, depth, track_best) in [
        ("wsl2", "wsl", 3usize, true),
        ("wsl_store_pkg", "Packages", 3usize, true),
    ] {
        let root = base.join(sub);
        if root.is_dir() {
            struct Ext4VhdxSink {
                out: std::sync::Mutex<Vec<PathBuf>>,
            }
            impl DirVisitSink for Ext4VhdxSink {
                type Local = Vec<PathBuf>;
                fn on_file(&self, local: &mut Self::Local, entry: &KernelEntryRef<'_>) {
                    if entry.name_eq_ascii_icase("ext4.vhdx") {
                        local.push(entry.full_path());
                    }
                }
                fn merge(&self, locals: Vec<Self::Local>) {
                    if let Ok(mut g) = self.out.lock() {
                        for batch in locals {
                            g.extend(batch);
                        }
                    }
                }
            }
            let sink = Ext4VhdxSink {
                out: std::sync::Mutex::new(Vec::new()),
            };
            walk_kernel_tree_with(
                &root,
                KernelDirScanOpts {
                    max_depth: Some(depth.saturating_sub(1)),
                    ..Default::default()
                },
                1,
                false,
                &sink,
            );
            if let Ok(files) = sink.out.into_inner() {
                for p in files {
                    inspect_file(kind, p, track_best);
                }
            }
        }
    }
    out.sort_by_key(|a| std::cmp::Reverse(a.0));
    let largest_wsl = best_wsl.map(|(p, l, ph)| {
        (
            p,
            round_n(l as f64 / 1_073_741_824.0, 2),
            round_n(ph as f64 / 1_073_741_824.0, 2),
        )
    });
    (out.into_iter().map(|(_, v)| v).collect(), largest_wsl)
}

#[cfg(not(all(windows, feature = "full-scanners")))]
#[must_use]
pub fn discover_host_vhdx_and_largest_wsl(
    _localapp: &str,
) -> (Vec<Value>, Option<(PathBuf, f64, f64)>) {
    (Vec::new(), None)
}

/// Unified runtime process-family normalization shared across `audit` and `governor`,
/// checking `custom` (`Policy.process_families`) before neutral OS/toolchain built-in families.
#[must_use]
pub fn classify_process_family_with<'a>(
    raw_name: &'a str,
    custom: &'a BTreeMap<String, String>,
) -> &'a str {
    let base = raw_name.strip_suffix(".exe").unwrap_or(raw_name);
    let mut stack_buf = [0u8; 64];
    let mut heap_low: Option<String> = None;
    let low_str: &str = if base.len() <= stack_buf.len() {
        for (dst, &src) in stack_buf.iter_mut().zip(base.as_bytes().iter()) {
            *dst = src.to_ascii_lowercase();
        }
        std::str::from_utf8(&stack_buf[..base.len()]).unwrap_or("")
    } else {
        heap_low.insert(base.to_ascii_lowercase()).as_str()
    };

    if !custom.is_empty() {
        if let Some(mapped) = custom.get(low_str).or_else(|| custom.get(raw_name))
            && !mapped.trim().is_empty()
        {
            return mapped.trim();
        }
        if let Some((_, mapped)) = custom.iter().find(|(k, v)| {
            !v.trim().is_empty() && k.trim().trim_end_matches(".exe").eq_ignore_ascii_case(base)
        }) {
            return mapped.trim();
        }
    }
    match low_str {
        "vmmem" | "vmmemwsl" => "WSL2",
        "docker" | "dockerd" | "com.docker.backend" | "com.docker.build" => "Docker",
        "podman" | "podman-machine" => "Podman",
        "rust-analyzer" | "rust-analyzer-proc-macro-srv" | "cargo" | "rustc" | "sccache" => {
            "RustToolchain"
        }
        "llama-server" => "LocalInference",
        _ => base,
    }
}

/// Shared guard recognizing live Rust-analyzer `proc-macro-srv*` temporary folders.
#[must_use]
pub fn is_proc_macro_temp_dir(name: &str, is_dir: bool) -> bool {
    is_dir
        && name
            .as_bytes()
            .get(..14)
            .is_some_and(|p| p.eq_ignore_ascii_case(b"proc-macro-srv"))
}

/// Parse external local inference `/health` metrics across snake_case and camelCase schemas.
pub fn parse_inference_health_metrics(hv: &Value) -> (u64, usize, f64, f64) {
    // INTEROP_EXTERNAL: external local inference server /health payload accepts snake_case and camelCase keys.
    let active_req = hv
        .get("active_requests")
        .or_else(|| hv.get("activeRequests"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    // INTEROP_EXTERNAL: external inference server loaded model list.
    let loaded_cnt = hv
        .get("loaded_models")
        .or_else(|| hv.get("loadedModels"))
        .and_then(Value::as_array)
        .map_or_else(
            || {
                let emb = hv
                    .get("embed_ready")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let rnk = hv
                    .get("rerank_ready")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                usize::from(emb) + usize::from(rnk)
            },
            Vec::len,
        );
    // INTEROP_EXTERNAL: external inference server idle duration.
    let idle_sec = hv
        .get("idle_sec")
        .or_else(|| hv.get("idleSec"))
        .and_then(Value::as_f64)
        .unwrap_or(0.0);
    // INTEROP_EXTERNAL: external inference server VRAM allocation metric.
    let vram_mb = hv
        .get("vram_allocated_mb")
        .or_else(|| hv.get("vramMb"))
        .and_then(Value::as_f64)
        .unwrap_or(0.0);
    (active_req, loaded_cnt, idle_sec, vram_mb)
}

/// Outcome of probing a configured inference health endpoint.
pub enum InferenceProbeError {
    /// Loopback port not listening or transport timed out / refused.
    Unreachable,
    /// Endpoint returned a non-2xx HTTP status code.
    HttpStatus(u32),
    /// Endpoint responded 2xx but payload was not valid JSON.
    InvalidJson,
}

/// Normalize configured inference endpoint URL (strip trailing `/` and `/health`), returning `None` when unconfigured.
#[must_use]
pub fn resolve_inference_base_url(endpoint: &str) -> Option<String> {
    let trimmed = endpoint.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    let base = if lower.ends_with("/health") {
        &trimmed[..trimmed.len() - 7]
    } else {
        trimmed
    };
    let clean = base.trim_end_matches('/');
    (!clean.is_empty()).then(|| clean.to_owned())
}

/// Probe `<base_url>/health` after fast loopback port pre-check to avoid Windows ~2s TCP SYN stall on closed localhost ports.
pub fn probe_inference_health(
    base_url: &str,
    timeout_ms: i32,
) -> std::result::Result<Value, InferenceProbeError> {
    let health_url = format!("{base_url}/health");
    #[cfg(windows)]
    if !is_loopback_http_reachable(&health_url) {
        return Err(InferenceProbeError::Unreachable);
    }
    let resp = maint_core::http_client_port()
        .request(
            "GET",
            &health_url,
            None,
            None,
            timeout_ms,
            &maint_core::config::HttpClientPolicyCfg::default(),
        )
        .map_err(|_| InferenceProbeError::Unreachable)?;
    if !(200..300).contains(&resp.status) {
        return Err(InferenceProbeError::HttpStatus(resp.status));
    }
    maint_core::from_json_bytes::<Value>(&resp.body).map_err(|_| InferenceProbeError::InvalidJson)
}

/// Evaluate Dev Drive watermark level against configured `gb` or volume-`pct` thresholds.
#[must_use]
pub fn evaluate_dev_watermark(
    dev_free_gb: Option<f64>,
    dev_size_gb: Option<f64>,
    cfg: &AutoGcCfg,
) -> &'static str {
    let Some(free_gb) = dev_free_gb else {
        return "GREEN";
    };
    if cfg.normalized_watermark_mode() == "pct"
        && let Some(size_gb) = dev_size_gb.filter(|&s| s > 0.0)
    {
        let free_pct = (free_gb / size_gb) * 100.0;
        let red_pct = cfg.resolved_watermark_red_pct();
        let yellow_pct = cfg.resolved_watermark_yellow_pct().max(red_pct);
        return if free_pct < red_pct {
            "RED"
        } else if free_pct < yellow_pct {
            "YELLOW"
        } else {
            "GREEN"
        };
    }
    let red = cfg.resolved_watermark_red_gb();
    let yellow = cfg.resolved_watermark_yellow_gb().max(red);
    if free_gb < red {
        "RED"
    } else if free_gb < yellow {
        "YELLOW"
    } else {
        "GREEN"
    }
}

/// Evaluate watched non-system data drives (`watched_data_drives`), returning `(min_free_gb, watermark)`.
#[must_use]
pub fn evaluate_watched_data_drives(
    vols: &[maint_core::VolumeSpaceInfo],
    cfg: &AutoGcCfg,
) -> (Option<f64>, &'static str) {
    let drives = cfg.resolved_watched_data_drives();
    if drives.is_empty() {
        return (None, "GREEN");
    }
    let mut min_free: Option<f64> = None;
    for drv in drives {
        let free_opt = vols
            .iter()
            .find(|v| {
                v.drive
                    .trim_end_matches(['\\', '/'])
                    .eq_ignore_ascii_case(&drv)
            })
            .map(|v| v.free_gb)
            .or_else(|| {
                match maint_core::platform_ports()
                    .fs_volume
                    .query_drive_free_gb(&drv)
                {
                    maint_core::PortOutcome::Ok(gb) => Some(gb),
                    maint_core::PortOutcome::Err(_) => None,
                    maint_core::PortOutcome::Unsupported(_) => {
                        #[cfg(windows)]
                        {
                            maint_win32::filesystem_ntfs::query_drive_free_gb(&drv)
                        }
                        #[cfg(not(windows))]
                        {
                            None
                        }
                    }
                }
            });
        if let Some(fg) = free_opt {
            min_free = Some(min_free.map_or(fg, |cur| cur.min(fg)));
        }
    }
    let Some(min_gb) = min_free else {
        return (None, "GREEN");
    };
    let red = cfg.resolved_data_drive_red_gb();
    let yellow = cfg.resolved_data_drive_yellow_gb().max(red);
    let wm = if min_gb < red {
        "RED"
    } else if min_gb < yellow {
        "YELLOW"
    } else {
        "GREEN"
    };
    (Some(round_n(min_gb, 2)), wm)
}
