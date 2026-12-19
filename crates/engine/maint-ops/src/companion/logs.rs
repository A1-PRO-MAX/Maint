use super::{AppLogPruneReport, CompanionLogClusterRow};
use maint_core::config::{CompanionSupervisorSpec, Policy};
use maint_win32::write_third_party_component_log_file_only;
use std::collections::{HashMap, VecDeque};
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

fn glob_name_matches(pattern: &str, name: &str) -> bool {
    let p_low = pattern.to_ascii_lowercase();
    let n_low = name.to_ascii_lowercase();
    if p_low == "*" || p_low == n_low {
        return true;
    }
    let parts: Vec<&str> = p_low.split('*').collect();
    if parts.len() == 1 {
        return n_low == p_low;
    }
    let mut rest = n_low.as_str();
    for (idx, part) in parts.iter().enumerate() {
        if part.is_empty() {
            continue;
        }
        if idx == 0 {
            if let Some(after) = rest.strip_prefix(part) {
                rest = after;
            } else {
                return false;
            }
        } else if idx + 1 == parts.len() {
            return rest.ends_with(part);
        } else if let Some(pos) = rest.find(part) {
            rest = &rest[pos + part.len()..];
        } else {
            return false;
        }
    }
    true
}

pub(super) fn expand_safe_app_log_glob(pattern: &str) -> Vec<PathBuf> {
    let clean = pattern.trim();
    if clean.is_empty() || clean.contains("..") {
        return Vec::new();
    }
    let p = Path::new(clean);
    let Some(parent) = p.parent() else {
        return Vec::new();
    };
    let Some(file_pat) = p.file_name().and_then(|s| s.to_str()) else {
        return Vec::new();
    };
    let Ok(rd) = std::fs::read_dir(parent) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for ent in rd.flatten().take(128) {
        let ep = ent.path();
        if !ep.is_file() {
            continue;
        }
        if let Some(name) = ep.file_name().and_then(|s| s.to_str())
            && glob_name_matches(file_pat, name)
        {
            out.push(ep);
        }
    }
    out.sort();
    out.truncate(8);
    out
}

pub(super) fn read_redacted_tail(
    path: &Path,
    max_lines: usize,
    redact_user_paths: bool,
) -> Vec<String> {
    let Ok(f) = File::open(path) else {
        return Vec::new();
    };
    let cap = max_lines.clamp(1, 500);
    let mut ring: VecDeque<String> = VecDeque::with_capacity(cap);
    let reader = BufReader::new(f);
    for line in reader.lines().map_while(std::result::Result::ok) {
        if ring.len() >= cap {
            ring.pop_front();
        }
        ring.push_back(
            maint_core::logging::clean_log_message(&line, redact_user_paths).into_owned(),
        );
    }
    ring.into_iter().collect()
}

fn normalize_error_signature(line: &str) -> Option<String> {
    let trimmed = line.trim();
    let is_alert = trimmed.contains("[ERROR]")
        || trimmed.contains("[WARN")
        || trimmed.contains("[CRITICAL]")
        || trimmed.contains(" [E] ")
        || trimmed.contains("[ERR]");
    if !is_alert {
        return None;
    }
    let body = if let Some(rest) = trimmed.strip_prefix('[') {
        rest.split_once(']').map_or(trimmed, |(_, r)| r.trim())
    } else if trimmed.len() > 21 && trimmed.as_bytes().get(4) == Some(&b'-') {
        trimmed.split_once(' ').map_or(trimmed, |(_, r)| r.trim())
    } else {
        trimmed
    };
    let mut out = String::with_capacity(body.len().min(120));
    let mut digit_run = 0usize;
    let mut run_buf = String::new();
    for ch in body.chars() {
        if out.len() >= 115 {
            out.push_str("...");
            break;
        }
        if ch.is_ascii_digit() {
            digit_run += 1;
            run_buf.push(ch);
        } else {
            if digit_run >= 4 {
                out.push_str("<ID>");
            } else if digit_run > 0 {
                out.push_str(&run_buf);
            }
            digit_run = 0;
            run_buf.clear();
            out.push(ch);
        }
    }
    if digit_run >= 4 {
        out.push_str("<ID>");
    } else if !run_buf.is_empty() && out.len() < 118 {
        out.push_str(&run_buf);
    }
    Some(out)
}

pub(super) fn collect_error_clusters(
    paths: &[PathBuf],
    redact_user_paths: bool,
) -> Vec<CompanionLogClusterRow> {
    let mut counts: HashMap<String, (usize, String)> = HashMap::new();
    for path in paths {
        for raw in read_redacted_tail(path, 500, redact_user_paths) {
            if let Some(sig) = normalize_error_signature(&raw) {
                let entry = counts.entry(sig).or_insert((0, raw.clone()));
                entry.0 += 1;
                entry.1 = raw;
            }
        }
    }
    let mut rows: Vec<CompanionLogClusterRow> = counts
        .into_iter()
        .map(
            |(signature, (count, latest_sample))| CompanionLogClusterRow {
                signature,
                count,
                latest_sample,
            },
        )
        .collect();
    rows.sort_by(|a, b| {
        b.count
            .cmp(&a.count)
            .then_with(|| a.signature.cmp(&b.signature))
    });
    rows.truncate(20);
    rows
}

fn is_safe_prunable_app_log(path: &Path, main_dir: &Path, out_dir: &Path, policy: &Policy) -> bool {
    if !path.is_file() {
        return false;
    }
    if policy.is_protected_path(path) || maint_core::rules::is_shallow_system_root(path) {
        return false;
    }
    let raw_norm = path
        .to_string_lossy()
        .replace('\\', "/")
        .to_ascii_lowercase();
    for posix_sys in [
        "/etc/",
        "/usr/",
        "/var/log/",
        "/bin/",
        "/sbin/",
        "/lib/",
        "/system/",
        "/boot/",
    ] {
        if raw_norm.starts_with(posix_sys) {
            return false;
        }
    }
    let norm = maint_core::config::normalize_win_path(path).to_ascii_lowercase();
    let sys_drive = policy.resolved_system_drive().to_ascii_lowercase();
    let win_prefix = format!(r"{sys_drive}\windows\");
    let pf_prefix = format!(r"{sys_drive}\program files\");
    let pf86_prefix = format!(r"{sys_drive}\program files (x86)\");
    let out_logs_prefix = format!(
        r"{}\",
        maint_core::config::normalize_win_path(
            &out_dir.join(maint_core::config::catalog::DIR_LOGS)
        )
        .to_ascii_lowercase()
    );
    let main_logs_prefix = format!(
        r"{}\",
        maint_core::config::normalize_win_path(
            &main_dir.join(maint_core::config::catalog::DIR_LOGS)
        )
        .to_ascii_lowercase()
    );
    if norm.starts_with(&win_prefix)
        || norm.starts_with(&pf_prefix)
        || norm.starts_with(&pf86_prefix)
        || norm.starts_with(&out_logs_prefix)
        || norm.starts_with(&main_logs_prefix)
    {
        return false;
    }
    let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
        return false;
    };
    let nlow = name.to_ascii_lowercase();
    nlow.ends_with(".log") || nlow.contains(".log.")
}

pub(super) fn prune_app_logs_for_specs(
    main_dir: &Path,
    out_dir: &Path,
    specs: &[&CompanionSupervisorSpec],
    dry_run: bool,
) -> AppLogPruneReport {
    let mut rep = AppLogPruneReport::default();
    let now = SystemTime::now();
    let plane = maint_core::config_plane::global_config_plane_pool()
        .snapshot_for(main_dir)
        .ok();
    let fallback_policy = Policy::default();
    let policy_ref = plane
        .as_ref()
        .map_or(&fallback_policy, |s| s.policy.as_ref());
    let global_ret = plane
        .as_ref()
        .map(|s| s.observability.app_log_retention.clone())
        .unwrap_or_default();
    for spec in specs {
        let ret = match spec.app_log_retention {
            Some(ref r) => r.clone(),
            None => global_ret.clone(),
        };
        if !ret.enabled {
            continue;
        }
        let keep = ret.resolved_keep_latest_files();
        let max_age = Duration::from_secs(u64::from(ret.resolved_max_age_days()) * 86_400);
        let mut files: Vec<(SystemTime, u64, PathBuf)> = Vec::new();
        for g in &spec.app_log_globs {
            for fp in expand_safe_app_log_glob(g) {
                if !is_safe_prunable_app_log(&fp, main_dir, out_dir, policy_ref) {
                    continue;
                }
                if let Ok(meta) = fp.metadata() {
                    let mtime = meta.modified().unwrap_or(now);
                    files.push((mtime, meta.len(), fp));
                }
            }
        }
        files.sort_by_key(|a| std::cmp::Reverse(a.0));
        rep.scanned += files.len();
        let mut spec_pruned = 0usize;
        for (_, size_b, fp) in files.into_iter().skip(keep) {
            let age = fp
                .metadata()
                .ok()
                .and_then(|m| m.modified().ok())
                .and_then(|mt| now.duration_since(mt).ok())
                .unwrap_or_default();
            if age < max_age {
                continue;
            }
            if dry_run {
                rep.pruned += 1;
                rep.reclaimed_bytes = rep.reclaimed_bytes.saturating_add(size_b);
                rep.files.push(format!("DRYRUN:{}", fp.display()));
                spec_pruned += 1;
            } else if std::fs::remove_file(&fp).is_ok() {
                rep.pruned += 1;
                rep.reclaimed_bytes = rep.reclaimed_bytes.saturating_add(size_b);
                rep.files.push(fp.display().to_string());
                spec_pruned += 1;
            }
        }
        if !dry_run && spec_pruned > 0 {
            write_third_party_component_log_file_only(
                main_dir,
                out_dir,
                &spec.resolved_log_file_stem(),
                &spec.resolved_log_component(),
                "INFO",
                &format!(
                    "companion={} pruned_stale_app_logs={spec_pruned} keep={keep}",
                    spec.id
                ),
            );
        }
    }
    rep
}
