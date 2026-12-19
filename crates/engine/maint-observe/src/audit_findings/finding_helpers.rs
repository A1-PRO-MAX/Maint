use super::ZoneBuckets;
use crate::clean_catalog::CleanRuleApproval;
use crate::json_extract::AuditFinding;
use maint_core::FastHashMap;
use maint_core::config::Policy;
use maint_core::config::catalog::ACCESS_TIER_READ_ONLY;
use maint_core::math::{bytes_to_gb, bytes_to_mb};
use maint_core::rules::{ZONE_AI_AGENTS, ZONE_CACHES_BLINDSPOT};
use maint_win32::filesystem_ntfs::get_dir_stats_kernel_simple;
use std::path::{Path, PathBuf};

#[derive(Default)]
struct DirStatsSessionState {
    depth: usize,
    entries: FastHashMap<(u64, bool), (PathBuf, u64)>,
}

#[inline]
fn path_hash_icase(p: &Path) -> u64 {
    let bytes = p.as_os_str().as_encoded_bytes();
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        h ^= u64::from(b.to_ascii_lowercase());
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h ^ ((bytes.len() as u64) << 40)
}

static DIR_STATS_SESSION_CACHE: std::sync::OnceLock<std::sync::RwLock<DirStatsSessionState>> =
    std::sync::OnceLock::new();

pub(super) struct DirStatsSessionGuard;

impl DirStatsSessionGuard {
    pub(super) fn enter() -> Self {
        let lock = DIR_STATS_SESSION_CACHE
            .get_or_init(|| std::sync::RwLock::new(DirStatsSessionState::default()));
        if let Ok(mut g) = lock.write() {
            g.depth = g.depth.saturating_add(1);
        }
        Self
    }
}

impl Drop for DirStatsSessionGuard {
    fn drop(&mut self) {
        if let Some(lock) = DIR_STATS_SESSION_CACHE.get()
            && let Ok(mut g) = lock.write()
        {
            g.depth = g.depth.saturating_sub(1);
            if g.depth == 0 {
                g.entries.clear();
                if g.entries.capacity() > 1024 {
                    g.entries.shrink_to(256);
                }
            }
        }
    }
}

pub(super) fn dir_stats_session_cached(
    p: &Path,
    use_phys: bool,
    compute: impl FnOnce() -> u64,
) -> u64 {
    if let Some(lock) = DIR_STATS_SESSION_CACHE.get() {
        let key = (path_hash_icase(p), use_phys);
        let p_bytes = p.as_os_str().as_encoded_bytes();
        let mut cache_active = false;
        if let Ok(g) = lock.read()
            && g.depth > 0
        {
            cache_active = true;
            if let Some((cached_path, cached_val)) = g.entries.get(&key)
                && cached_path
                    .as_os_str()
                    .as_encoded_bytes()
                    .eq_ignore_ascii_case(p_bytes)
            {
                return *cached_val;
            }
        }
        if !cache_active {
            return compute();
        }
        let val = compute();
        if let Ok(mut g) = lock.write()
            && g.depth > 0
        {
            g.entries.insert(key, (p.to_path_buf(), val));
        }
        return val;
    }
    compute()
}

pub(super) fn dir_finding_bytes(p: &Path, use_phys: bool) -> u64 {
    if !p.exists() {
        return 0;
    }
    dir_stats_session_cached(p, use_phys, || {
        let st = get_dir_stats_kernel_simple(p, use_phys);
        if use_phys && st.physical_bytes > 0 {
            st.physical_bytes
        } else {
            st.logical_bytes
        }
    })
}

pub(super) struct FindingInput<'a> {
    pub id: &'a str,
    pub name: &'a str,
    pub path: &'a Path,
    pub bytes: u64,
    pub approval: &'a str,
    pub elevate: bool,
    pub cleanable: bool,
    pub running_lock: bool,
    pub note: &'a str,
}

pub(super) fn make_finding(f: FindingInput<'_>) -> AuditFinding {
    AuditFinding {
        id: f.id.to_owned(),
        name: f.name.to_owned(),
        path: f.path.display().to_string(),
        bytes: f.bytes,
        gb: bytes_to_gb(f.bytes, 2),
        mb: bytes_to_mb(f.bytes, 1),
        approval: f.approval.to_owned(),
        elevate: f.elevate,
        cleanable: f.cleanable,
        running_lock: f.running_lock,
        note: f.note.to_owned(),
    }
}

pub(super) fn collect_agent_store_zone(
    policy: &Policy,
    env: &maint_core::HostPathEnv,
    main_dir: Option<&Path>,
    by_zone: &mut ZoneBuckets,
) {
    let home_dir = env.home().unwrap_or_else(|| Path::new(""));
    let roam_app = maint_core::host_user_dirs().config_dir;
    let effective_adapters = crate::discovery::resolve_effective_adapters_for_home(
        Some(policy),
        home_dir,
        &roam_app,
        main_dir,
    );
    let report_only_tag = CleanRuleApproval::ReportOnly.as_str();
    for ad in &effective_adapters {
        if !ad.enabled || ad.db_rel.trim().is_empty() {
            continue;
        }
        for raw_sp in &ad.store_paths {
            let base = maint_core::expand_home_and_env(raw_sp, home_dir);
            for rel in ad.db_rel.split('|') {
                let r = rel.trim();
                if r.is_empty() {
                    continue;
                }
                let db_p = base.join(r);
                if db_p.is_file() {
                    let b = db_p.metadata().map(|m| m.len()).unwrap_or(0);
                    let label = format!("Agent Store {} ({})", ad.id, r);
                    by_zone.push(
                        ZONE_AI_AGENTS,
                        make_finding(FindingInput {
                            id: "agents.protected_store",
                            name: &label,
                            path: &db_p,
                            bytes: b,
                            approval: report_only_tag,
                            elevate: false,
                            cleanable: false,
                            running_lock: false,
                            note: "Protected conversation store (read-only)",
                        }),
                    );
                }
            }
        }
    }
}

pub(super) fn collect_dangling_reparse_zone(
    policy: &Policy,
    home_dir: &Path,
    user_data_dir: &Path,
    by_zone: &mut ZoneBuckets,
) {
    let mut dangling_hits = Vec::new();
    for probe_dir in [home_dir.join("Desktop"), user_data_dir.join("Programs")] {
        for hit in maint_win32::find_dangling_reparse_points(&probe_dir, 2, 16) {
            if !policy.is_protected_path(&hit) {
                dangling_hits.push(hit);
            }
        }
    }
    if !dangling_hits.is_empty() {
        let preview: Vec<String> = dangling_hits
            .iter()
            .take(4)
            .map(|p| p.display().to_string())
            .collect();
        let note = format!(
            "Detected {} dangling NTFS symlink/junction target(s) ({ACCESS_TIER_READ_ONLY}): {}",
            dangling_hits.len(),
            preview.join("; ")
        );
        by_zone.push(
            ZONE_CACHES_BLINDSPOT,
            make_finding(FindingInput {
                id: "fs.dangling_reparse",
                name: "Dangling Symbolic Links / Junctions",
                path: &dangling_hits[0],
                bytes: 0,
                approval: CleanRuleApproval::ReportOnly.as_str(),
                elevate: false,
                cleanable: false,
                running_lock: false,
                note: &note,
            }),
        );
    }
}
