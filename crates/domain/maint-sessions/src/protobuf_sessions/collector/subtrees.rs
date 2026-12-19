use super::super::brain::{BrainWalkResult, agy_brain_walk};
use super::super::protobuf_db::{
    AgentCandidates, AgyDbMetrics, STATIC_ASSET_DIRS, cached_dir_stats, dir_stats_full,
    inspect_agy_db_with_spec, is_uuid_name, stat_file_ntfs,
};
use super::AntigravityCollectCtx;
use crate::catalog::{BrainWalkCacheEntry, DbCacheEntry};
use maint_core::FastHashMap;
use maint_core::math::round_n;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

pub(super) struct ScannedUuid {
    pub uid: String,
    pub b_path: Option<PathBuf>,
    pub db_path: Option<PathBuf>,
    pub b_stat: BrainWalkResult,
    pub db_l: u64,
    pub db_p: u64,
    pub db_comp: bool,
    pub db_mt: f64,
    pub wal_l: u64,
    pub db_m: AgyDbMetrics,
    pub new_bw_cache: Option<(String, DbCacheEntry)>,
    pub new_db_cache: Option<(String, DbCacheEntry)>,
}

pub(super) struct SubtreeAgeLimits {
    pub tf_days: f64,
    pub chunks_days: f64,
    pub media_days: f64,
    pub shard_days: f64,
    pub sub_days: f64,
    pub comp_days: f64,
}

impl SubtreeAgeLimits {
    pub(super) fn from_ctx(ctx: &AntigravityCollectCtx<'_>) -> Self {
        let cfg = ctx.policy_cfg;
        let pos_or = |v: u32, d: f64| if v > 0 { f64::from(v) } else { d };
        Self {
            tf_days: pos_or(cfg.transcript_full_prune_days, 7.0),
            chunks_days: pos_or(cfg.logs_chunks_prune_days, ctx.hot_days as f64),
            media_days: pos_or(cfg.brain_media_prune_days, 7.0),
            shard_days: pos_or(cfg.sysgen_shard_prune_days, 14.0),
            sub_days: pos_or(cfg.subagent_archived_days, 7.0),
            comp_days: pos_or(cfg.ntfs_compress_after_days, 3.0),
        }
    }
}

pub(super) struct SubtreeCollectState<'a> {
    pub sc: &'a ScannedUuid,
    pub sm: &'a super::super::brain::AgySummaryMeta,
    pub is_hot: bool,
    pub is_sub: bool,
    pub has_distill: bool,
    pub age_days: f64,
    pub now_ts: f64,
}

pub(super) fn collect_subtree_reclaim_candidates(
    st: &SubtreeCollectState<'_>,
    limits: &SubtreeAgeLimits,
    cands: &mut AgentCandidates,
    tf_seen: &mut HashSet<String>,
) {
    let &SubtreeCollectState {
        sc,
        sm,
        is_hot,
        is_sub,
        has_distill,
        age_days,
        now_ts,
    } = st;
    let Some(ref bp) = sc.b_path else { return };
    for (tp, _, tp_phys) in &sc.b_stat.scratch_targets {
        cands.scratch_dirs.push(tp.clone());
        cands.scratch_bytes += *tp_phys;
    }
    if !is_hot && age_days >= 3.0 {
        for (sp, _, sp_phys) in &sc.b_stat.brain_scratch_dirs {
            cands.brain_scratch_dirs.push(sp.clone());
            cands.brain_scratch_bytes += *sp_phys;
            if is_sub && !sm.pinned {
                cands.subagent_artifact_paths.push(sp.clone());
                cands.subagent_artifact_bytes += *sp_phys;
            }
        }
    }
    if age_days >= limits.tf_days
        && !is_hot
        && let (Some(tf), Some(tj)) = (&sc.b_stat.tr_full, &sc.b_stat.tr_json)
        && tj.1 > 0
    {
        cands.tf_files.push(tf.0.clone());
        cands.tf_bytes += tf.2;
        tf_seen.insert(tf.0.clone());
        if is_sub && !sm.pinned {
            cands.subagent_artifact_paths.push(tf.0.clone());
            cands.subagent_artifact_bytes += tf.2;
        }
    }
    if age_days >= limits.chunks_days
        && !is_hot
        && (sc.b_stat.tr_json.as_ref().is_some_and(|t| t.1 > 0)
            || sc.b_stat.tr_full.as_ref().is_some_and(|t| t.1 > 0)
            || has_distill)
    {
        for (cp, _, cp_phys, _) in &sc.b_stat.chunks_dirs {
            cands.logs_chunks_dirs.push(cp.clone());
            cands.logs_chunks_bytes += *cp_phys;
            if is_sub && !sm.pinned {
                cands.subagent_artifact_paths.push(cp.clone());
                cands.subagent_artifact_bytes += *cp_phys;
            }
        }
    }
    if !is_hot {
        for (mp, mp_phys, mmt) in &sc.b_stat.media_files {
            if (now_ts - *mmt) / 86_400.0 >= limits.media_days {
                cands.brain_media_files.push(mp.clone());
                cands.brain_media_bytes += *mp_phys;
            }
        }
    }
    if age_days >= limits.shard_days && (has_distill || is_sub || sm.archived) && !is_hot {
        for (sp, _, sp_phys) in &sc.b_stat.shard_dirs {
            cands.shard_dirs.push(sp.clone());
            cands.shard_bytes += *sp_phys;
            if is_sub && !sm.pinned {
                cands.subagent_artifact_paths.push(sp.clone());
                cands.subagent_artifact_bytes += *sp_phys;
            }
        }
    }
    if is_sub && !sm.pinned && !is_hot && age_days >= limits.sub_days {
        let logs_dir = bp.join(".system_generated").join("logs");
        if logs_dir.is_dir() && has_distill {
            let ls = crate::protobuf_sessions::dir_stats_full(&logs_dir, false);
            if ls.physical > 0 {
                cands
                    .subagent_artifact_paths
                    .push(logs_dir.display().to_string());
                cands.subagent_artifact_bytes += ls.physical;
            }
        }
    }
    if age_days >= limits.sub_days
        && (is_sub || sm.archived)
        && !sm.pinned
        && !is_hot
        && (sc.db_l > 0 || sc.b_stat.logical > 0)
    {
        if let Some(ref dp) = sc.db_path {
            cands.sub_arch_paths.push(dp.display().to_string());
            cands.sub_arch_bytes += sc.db_p;
        }
        cands.sub_arch_paths.push(bp.display().to_string());
        cands.sub_arch_bytes += sc.b_stat.physical;
    }
}

pub(super) struct UuidScanEnv<'a> {
    pub brain_dirs: &'a HashMap<String, PathBuf>,
    pub conv_dbs: &'a HashMap<String, (PathBuf, u64, u64)>,
    pub conv_dir_ref: &'a Path,
    pub collect_subtrees: bool,
    pub cache_snapshot: &'a FastHashMap<String, DbCacheEntry>,
    pub agent_name: &'a str,
    pub now_ts: f64,
    pub wire_map: Option<&'a maint_core::config::session_cfg::ProtobufWireMapSpec>,
}

pub(super) fn scan_single_uuid_store(uid: &String, env: &UuidScanEnv<'_>) -> ScannedUuid {
    let b_path = env.brain_dirs.get(uid).cloned();
    let db_entry = env.conv_dbs.get(uid);
    let db_path = db_entry.map(|x| x.0.clone());
    let wal_l = db_path
        .as_ref()
        .and_then(|_| std::fs::metadata(env.conv_dir_ref.join(format!("{uid}.db-wal"))).ok())
        .map(|m| m.len())
        .unwrap_or(0);

    let mut b_sig = String::new();
    if let Some(ref bp) = b_path {
        let mns = |p: &Path| -> u64 {
            std::fs::metadata(p)
                .ok()
                .and_then(|m| m.modified().ok())
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_nanos() as u64)
                .unwrap_or(0)
        };
        b_sig = format!(
            "{}:{}:{}",
            mns(bp),
            mns(&bp.join(".system_generated").join("logs")),
            mns(&bp.join("scratch"))
        );
    }
    let bw_ck = format!("bw:{}:{uid}", env.agent_name);
    let mut new_bw_cache = None;
    let b_stat = if let Some(ref bp) = b_path {
        let hit = env
            .cache_snapshot
            .get(&bw_ck)
            .and_then(DbCacheEntry::as_brain_walk)
            .filter(|cb| !b_sig.is_empty() && cb.sig == b_sig && (env.now_ts - cb.ts) < 21_600.0)
            .map(|cb| cb.st.clone());
        match hit {
            Some(h) => h,
            None => {
                let bw = agy_brain_walk(bp, env.collect_subtrees);
                if !b_sig.is_empty() {
                    new_bw_cache = Some((
                        bw_ck,
                        DbCacheEntry::BrainWalk(Box::new(BrainWalkCacheEntry {
                            sig: b_sig,
                            ts: round_n(env.now_ts, 1),
                            st: bw.clone(),
                        })),
                    ));
                }
                bw
            }
        }
    } else {
        BrainWalkResult::default()
    };

    let (db_l, db_p, db_comp, db_mt) = if let Some(ref dp) = db_path {
        stat_file_ntfs(dp)
    } else {
        (0, 0, false, 0.0)
    };
    let mut new_db_cache = None;
    let db_m = if let (Some(dp), Some((_, _, mns))) = (&db_path, db_entry) {
        let stem_low = dp
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        let ck = format!("{}:{stem_low}", env.agent_name);
        let cached = env
            .cache_snapshot
            .get(&ck)
            .and_then(DbCacheEntry::as_agy_db)
            .filter(|m| m.mtime_ns == *mns && m.size == db_l)
            .cloned();
        match cached {
            Some(m) => m,
            None => {
                let m = inspect_agy_db_with_spec(dp, *mns, db_l, env.wire_map);
                new_db_cache = Some((ck, DbCacheEntry::AgyDb(Box::new(m.clone()))));
                m
            }
        }
    } else {
        AgyDbMetrics::default()
    };

    ScannedUuid {
        uid: uid.clone(),
        b_path,
        db_path,
        b_stat,
        db_l,
        db_p,
        db_comp,
        db_mt,
        wal_l,
        db_m,
        new_bw_cache,
        new_db_cache,
    }
}

pub(super) struct DiscoveredProtobufTree {
    pub other_l: u64,
    pub other_p: u64,
    pub other_f: u64,
    pub other_c: u64,
    pub brain_dirs: HashMap<String, PathBuf>,
    pub conv_dbs: HashMap<String, (PathBuf, u64, u64)>,
    pub all_uuids: Vec<String>,
    pub cands: AgentCandidates,
}

pub(super) fn discover_protobuf_tree(
    ctx: &mut AntigravityCollectCtx<'_>,
    brain_dir: &Path,
    conv_dir: &Path,
    now_ts: f64,
) -> DiscoveredProtobufTree {
    let (mut other_l, mut other_p, mut other_f, mut other_c) = (0u64, 0u64, 0u64, 0u64);
    if let Ok(rd) = std::fs::read_dir(ctx.base_dir) {
        for ent in rd.flatten() {
            let p = ent.path();
            let Ok(meta) = std::fs::symlink_metadata(&p) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            let nm = ent.file_name().to_string_lossy().into_owned();
            if nm == "brain" || nm == "conversations" {
                continue;
            }
            if meta.is_dir() {
                let st = if STATIC_ASSET_DIRS.contains(&nm.as_str()) {
                    cached_dir_stats(
                        &p,
                        ctx.db_cache,
                        &format!("static:{}:{nm}", ctx.agent_name),
                        now_ts,
                        true,
                    )
                } else {
                    dir_stats_full(&p, false)
                };
                other_l += st.logical;
                other_p += st.physical;
                other_f += st.files;
                other_c += st.compressed_files;
            } else if meta.is_file() {
                let (l, p_s, c, _) = stat_file_ntfs(&p);
                other_l += l;
                other_p += p_s;
                other_f += 1;
                other_c += u64::from(c);
            }
        }
    }

    let mut brain_dirs: HashMap<String, PathBuf> = HashMap::new();
    if let Ok(rd) = std::fs::read_dir(brain_dir) {
        for ent in rd.flatten() {
            let p = ent.path();
            if !p.is_dir() {
                continue;
            }
            let nm = ent.file_name().to_string_lossy().into_owned();
            if is_uuid_name(&nm) {
                brain_dirs.insert(nm.to_ascii_lowercase(), p);
            } else {
                let st = dir_stats_full(&p, false);
                other_l += st.logical;
                other_p += st.physical;
                other_f += st.files;
                other_c += st.compressed_files;
            }
        }
    }

    let mut conv_dbs: HashMap<String, (PathBuf, u64, u64)> = HashMap::new();
    let mut cands = AgentCandidates::default();
    let mut raw_conv_sidecars: Vec<(String, PathBuf, u64)> = Vec::new();
    if let Ok(rd) = std::fs::read_dir(conv_dir) {
        for ent in rd.flatten() {
            let p = ent.path();
            let Ok(meta) = std::fs::symlink_metadata(&p) else {
                continue;
            };
            if !meta.is_file() || meta.file_type().is_symlink() {
                continue;
            }
            let nm = ent.file_name().to_string_lossy().into_owned();
            if let Some(stem) = nm.strip_suffix(".db") {
                if is_uuid_name(stem) {
                    let mtime_ns = meta
                        .modified()
                        .ok()
                        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                        .map(|d| d.as_nanos() as u64)
                        .unwrap_or(0);
                    conv_dbs.insert(stem.to_ascii_lowercase(), (p, meta.len(), mtime_ns));
                    continue;
                }
            } else {
                for sfx in [".db-wal", ".db-shm", ".db-journal"] {
                    if let Some(stem) = nm.strip_suffix(sfx)
                        && is_uuid_name(stem)
                    {
                        let (l, _, _, _) = stat_file_ntfs(&p);
                        raw_conv_sidecars.push((
                            stem.to_ascii_lowercase(),
                            p.clone(),
                            l.max(meta.len()),
                        ));
                        break;
                    }
                }
            }
            let (l, p_s, c, _) = stat_file_ntfs(&p);
            other_l += l;
            other_p += p_s;
            other_f += 1;
            other_c += u64::from(c);
        }
    }
    for (stem_low, sc_path, sc_bytes) in raw_conv_sidecars {
        if !conv_dbs.contains_key(&stem_low)
            && !maint_core::kernel_probe_port().is_file_locked(&sc_path)
        {
            cands.orphan_wal_files.push(sc_path.display().to_string());
            cands.orphan_wal_bytes += sc_bytes;
        }
    }

    let mut all_uuids: Vec<String> = brain_dirs
        .keys()
        .chain(conv_dbs.keys())
        .cloned()
        .collect::<HashSet<_>>()
        .into_iter()
        .collect();
    all_uuids.sort();
    DiscoveredProtobufTree {
        other_l,
        other_p,
        other_f,
        other_c,
        brain_dirs,
        conv_dbs,
        all_uuids,
        cands,
    }
}
