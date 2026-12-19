use maint_core::FastHashSet;
use maint_core::UtcTimestamp;
use maint_core::config::Policy;
use maint_core::math::{percent_decode, round_n};
use maint_observe::storage_reclaim::{ReclaimLedgerItem, reclaim_clean_category_name, volume_key};
use maint_win32::filesystem_ntfs::{
    DirVisitSink, KernelDirScanOpts, KernelEntryRef, get_dir_stats_kernel, is_file_locked,
    remove_tree_safe, walk_kernel_tree_with,
};
use maint_win32::memory_pdh::ProcessTableSoA;
use maint_win32::query_locking_processes;
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use super::{CleanActionResult, CleanOpts};

pub(super) fn compile_cached_regex(pat: &str) -> Option<maint_core::CompiledRegex> {
    let clean = pat.trim();
    if clean.is_empty() {
        return None;
    }
    maint_core::global_regex_pool().get_or_compile(clean).ok()
}

/// Decode a local IDE `file:///` URI (`file:///c%3A/...`) into a Windows `PathBuf`, ignoring remote/virtual URIs.
#[must_use]
pub fn decode_vscode_file_uri(uri: &str) -> Option<PathBuf> {
    let trimmed = uri.trim();
    let prefix = trimmed.get(..8)?;
    if !prefix.eq_ignore_ascii_case("file:///") {
        return None;
    }
    let decoded = percent_decode(&trimmed[8..]);
    let rel = decoded.trim_start_matches('/');
    let win_p = rel.replace('/', "\\");
    let b = win_p.as_bytes();
    if b.len() < 2 || !b[0].is_ascii_alphabetic() || b[1] != b':' {
        return None;
    }
    if b.len() > 2 && b[2] != b'\\' {
        return None;
    }
    Some(PathBuf::from(win_p))
}

pub(super) fn dir_or_file_bytes(p: &Path) -> u64 {
    get_dir_stats_kernel(
        p,
        KernelDirScanOpts {
            compute_physical: false,
            probe_wof_physical: false,
            dedup_hardlinks: true,
            ..Default::default()
        },
    )
    .logical_bytes
}

struct LockedFileProbeSink {
    filter_probe_exts: bool,
    capture_path: bool,
    found: std::sync::atomic::AtomicBool,
    hit: std::sync::Mutex<Option<PathBuf>>,
}

impl DirVisitSink for LockedFileProbeSink {
    type Local = Option<PathBuf>;
    const NEEDS_PARENT_DIR: bool = false;
    fn should_enter_dir(&self, _local: &mut Self::Local, _entry: &KernelEntryRef<'_>) -> bool {
        !self.found.load(std::sync::atomic::Ordering::Relaxed)
    }
    fn on_file(&self, local: &mut Self::Local, entry: &KernelEntryRef<'_>) {
        if self.found.load(std::sync::atomic::Ordering::Relaxed) {
            return;
        }
        if self.filter_probe_exts && !has_lock_probe_ext_u16(entry.name_u16) {
            return;
        }
        let p = entry.materialize_child_path();
        if is_file_locked(&p) {
            if self.capture_path {
                *local = Some(p);
            }
            self.found.store(true, std::sync::atomic::Ordering::Relaxed);
        }
    }
    fn merge(&self, locals: Vec<Self::Local>) {
        if !self.capture_path {
            return;
        }
        if let Ok(mut g) = self.hit.lock()
            && g.is_none()
        {
            *g = locals.into_iter().flatten().next();
        }
    }
}

pub(super) fn is_dir_locked(dir: &Path) -> bool {
    if !dir.is_dir() {
        return false;
    }
    let pm_exe = dir.join(maint_core::config::catalog::EXE_RUST_ANALYZER_PROC_MACRO_SRV);
    if pm_exe.is_file() && is_file_locked(&pm_exe) {
        return true;
    }
    let sink = LockedFileProbeSink {
        filter_probe_exts: true,
        capture_path: false,
        found: std::sync::atomic::AtomicBool::new(false),
        hit: std::sync::Mutex::new(None),
    };
    walk_kernel_tree_with(
        dir,
        KernelDirScanOpts {
            max_depth: Some(2),
            ..Default::default()
        },
        1,
        false,
        &sink,
    );
    sink.found.load(std::sync::atomic::Ordering::Relaxed)
}

pub(super) fn append_line(log_file: &Path, line: &str) {
    let ts = UtcTimestamp::now().to_hms();
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(log_file) {
        let _ = writeln!(f, "[{ts}] {line}");
    }
}

fn has_lock_probe_ext_u16(name_u16: &[u16]) -> bool {
    let Some(dot_pos) = name_u16.iter().rposition(|&c| c == b'.' as u16) else {
        return false;
    };
    let ext = &name_u16[dot_pos + 1..];
    fn eq_ascii_u16(a: &[u16], b: &[u8]) -> bool {
        a.len() == b.len()
            && a.iter()
                .zip(b.iter())
                .all(|(&x, &y)| u8::try_from(x).is_ok_and(|c| c.eq_ignore_ascii_case(&y)))
    }
    eq_ascii_u16(ext, b"exe")
        || eq_ascii_u16(ext, b"dll")
        || eq_ascii_u16(ext, b"vhdx")
        || eq_ascii_u16(ext, b"lock")
        || eq_ascii_u16(ext, b"pid")
}

#[doc(hidden)]
pub fn gc_drive_key_from_canonical(canon_before: Option<&Path>, fallback_str: &str) -> String {
    if let Some(cp) = canon_before {
        let norm = maint_core::config::normalize_win_path(cp);
        if !norm.is_empty() {
            return volume_key(&norm, "");
        }
    }
    volume_key(fallback_str, "")
}

pub(super) fn self_record_external_clean(
    ctx: &mut CleanRunCtx<'_>,
    id: &str,
    target_str: &str,
    drv: &str,
    freed_mb: f64,
) {
    let cn = reclaim_clean_category_name(id, target_str);
    ctx.tot_mb += freed_mb;
    *ctx.by_drive.entry(drv.to_owned()).or_insert(0.0) += freed_mb;
    *ctx.by_cat.entry(cn.clone()).or_insert(0.0) += freed_mb;
    ctx.items.push(ReclaimLedgerItem {
        id: id.to_owned(),
        category: cn,
        volume_id: drv.to_owned(),
        mib: freed_mb,
        target: target_str.to_owned(),
    });
}

#[inline]
pub(super) fn expand_clean_adapter_path(raw: &str, home: &str) -> PathBuf {
    maint_core::expand_home_and_env(raw, Path::new(home))
}

pub(super) struct CleanRunCtx<'a> {
    pub policy: &'a Policy,
    pub protected_trie: std::sync::Arc<maint_core::config::PathPrefixTrie>,
    pub opts: &'a CleanOpts<'a>,
    pub log_buf: String,
    pub dry_run: bool,
    pub is_cargo: bool,
    pub home: &'a str,
    pub localapp: &'a str,
    pub appdata: &'a str,
    pub temp_dir: &'a Path,
    pub env: &'a maint_core::HostPathEnv,
    pub reg_rules: &'a [maint_core::RegisteredRuleSpec],
    pub effective_adapters: &'a [maint_core::config::AgentAdapterSpec],
    pub procs: &'a ProcessTableSoA,
    pub running_lower: &'a FastHashSet<String>,
    pub sys_drv: &'a str,
    pub dev_drv_opt: Option<&'a str>,
    pub by_drive: BTreeMap<String, f64>,
    pub by_cat: BTreeMap<String, f64>,
    pub items: Vec<ReclaimLedgerItem>,
    pub actions: Vec<CleanActionResult>,
    pub seen_targets: FastHashSet<String>,
    pub tot_mb: f64,
}

impl<'a> CleanRunCtx<'a> {
    pub(super) fn log_line(&mut self, line: &str) {
        use std::fmt::Write as _;
        let ts = UtcTimestamp::now().to_hms();
        let _ = writeln!(self.log_buf, "[{ts}] {line}");
    }

    pub(super) fn remove_safe(&mut self, cur_cat: &str, target: &Path, contents_only: bool) {
        self.remove_safe_with_known(cur_cat, target, None, contents_only);
    }

    pub(super) fn remove_safe_with_known(
        &mut self,
        cur_cat: &str,
        target: &Path,
        known_bytes: Option<u64>,
        contents_only: bool,
    ) {
        if target.as_os_str().is_empty() || (known_bytes.is_none() && !target.exists()) {
            return;
        }
        let seen_key = maint_core::config::normalize_win_path(target).to_ascii_lowercase();
        if !seen_key.is_empty() && !self.seen_targets.insert(seen_key) {
            return;
        }
        if self.protected_trie.contains_or_is_descendant(target) {
            self.log_line(&format!("REFUSED_PROTECTED: {}", target.display()));
            return;
        }
        let b_bytes = known_bytes.unwrap_or_else(|| dir_or_file_bytes(target));
        let b_mb = round_n(b_bytes as f64 / 1_048_576.0, 2);
        if b_bytes == 0 {
            return;
        }
        let target_str = target.display().to_string();
        if self.dry_run {
            self.log_line(&format!("DRYRUN {b_mb:>8.1} MB  {target_str}"));
            self.actions.push(CleanActionResult {
                category: cur_cat.to_owned(),
                target: target_str,
                before_mb: b_mb,
                after_mb: b_mb,
                freed_mb: 0.0,
                skipped: 0,
                status: "DRYRUN".to_owned(),
            });
            return;
        }
        let canon_before = fs::canonicalize(target).ok();
        let res = remove_tree_safe(self.policy, target, contents_only);
        let a_bytes = dir_or_file_bytes(target);
        let a_mb = round_n(a_bytes as f64 / 1_048_576.0, 2);
        let freed_bytes = b_bytes.saturating_sub(a_bytes);
        let freed_mb = round_n(freed_bytes as f64 / 1_048_576.0, 2);
        let skipped = res.unwrap_or(1) as usize;
        self.log_line(&format!(
            "RESULT {b_mb:>8.1} -> {a_mb:>8.1} MB (skipped={skipped})  {target_str}"
        ));
        if skipped > 0 && self.policy.clean_behavior.query_lock_owners {
            let lock_probe_target = if target.is_file() {
                Some(target.to_path_buf())
            } else if target.is_dir() {
                let sink = LockedFileProbeSink {
                    filter_probe_exts: false,
                    capture_path: true,
                    found: std::sync::atomic::AtomicBool::new(false),
                    hit: std::sync::Mutex::new(None),
                };
                walk_kernel_tree_with(
                    target,
                    KernelDirScanOpts {
                        max_depth: Some(1),
                        ..Default::default()
                    },
                    1,
                    false,
                    &sink,
                );
                sink.hit.into_inner().ok().flatten()
            } else {
                None
            };
            if let Some(ref lp) = lock_probe_target {
                let owners = query_locking_processes(lp, 4);
                if !owners.is_empty() {
                    let desc: Vec<String> = owners
                        .iter()
                        .map(|o| format!("{}:{}", o.pid, o.app_name))
                        .collect();
                    self.log_line(&format!(
                        "LOCK_OWNER {} [{}]",
                        lp.display(),
                        desc.join(", ")
                    ));
                }
            }
        }
        if freed_mb > 0.0 {
            let drv = gc_drive_key_from_canonical(canon_before.as_deref(), &target_str);
            let cn = reclaim_clean_category_name(cur_cat, &target_str);
            self.tot_mb += freed_mb;
            *self.by_drive.entry(drv.clone()).or_insert(0.0) += freed_mb;
            *self.by_cat.entry(cn.clone()).or_insert(0.0) += freed_mb;
            self.items.push(ReclaimLedgerItem {
                id: cur_cat.to_owned(),
                category: cn,
                volume_id: drv,
                mib: freed_mb,
                target: target_str.clone(),
            });
        }
        self.actions.push(CleanActionResult {
            category: cur_cat.to_owned(),
            target: target_str,
            before_mb: b_mb,
            after_mb: a_mb,
            freed_mb,
            skipped,
            status: "EXECUTED".to_owned(),
        });
    }
}
