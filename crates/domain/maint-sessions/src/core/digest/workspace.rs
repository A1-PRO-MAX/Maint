use super::super::redact::for_each_win_path;
use maint_core::config::{Policy, WorkspaceAliasCfg, expand_env_vars};
use maint_core::logging::parse_utc_datetime as parse_utc_flex;
use maint_core::math::percent_decode;
use serde_json::Value;
use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock};

#[derive(Debug, Clone)]
pub struct WorkspaceNormCfg {
    pub aliases: Vec<WorkspaceAliasCfg>,
    pub code_roots: Vec<String>,
    pub extra_roots: Vec<String>,
    pub worktree_prefixes: Vec<String>,
    pub code_root_depth: usize,
}

impl Default for WorkspaceNormCfg {
    fn default() -> Self {
        Self {
            aliases: Vec::new(),
            code_roots: Vec::new(),
            extra_roots: Vec::new(),
            worktree_prefixes: Vec::new(),
            code_root_depth: 2,
        }
    }
}

struct PreparedNormCfg {
    aliases: Vec<(String, String, String)>,
    extra_roots: Vec<(String, String, String)>,
    code_roots: Vec<(String, String, String, String)>,
}

fn norm_cfg_hash(cfg: &WorkspaceNormCfg) -> u64 {
    let mut h = 14_695_981_039_346_656_037_u64;
    let mut mix = |s: &str| {
        for &b in s.as_bytes() {
            h ^= u64::from(b);
            h = h.wrapping_mul(1_099_511_628_211);
        }
        h ^= 0xff;
        h = h.wrapping_mul(1_099_511_628_211);
    };
    for a in &cfg.aliases {
        mix(&a.from);
        mix(&a.to);
    }
    mix("EXTRA");
    for e in &cfg.extra_roots {
        mix(e);
    }
    mix("CODE");
    for c in &cfg.code_roots {
        mix(c);
    }
    h
}

fn get_prepared_norm(cfg: &WorkspaceNormCfg) -> Arc<PreparedNormCfg> {
    static CACHE: OnceLock<Mutex<maint_core::pool::BoundedLruCache<u64, Arc<PreparedNormCfg>>>> =
        OnceLock::new();
    let key = norm_cfg_hash(cfg);
    let pool = CACHE.get_or_init(|| Mutex::new(maint_core::pool::BoundedLruCache::new(8)));
    if let Ok(mut guard) = pool.lock()
        && let Some(hit) = guard.get(&key)
    {
        return hit;
    }
    let aliases = cfg
        .aliases
        .iter()
        .filter_map(|a| {
            let fl = decode_uri_or_path(&a.from)
                .replace('\\', "/")
                .trim_end_matches('/')
                .to_ascii_lowercase();
            (!fl.is_empty()).then(|| {
                let fl_slash = format!("{fl}/");
                (fl, fl_slash, decode_uri_or_path(&a.to))
            })
        })
        .collect();
    let extra_roots = cfg
        .extra_roots
        .iter()
        .filter_map(|er| {
            let clean = decode_uri_or_path(er);
            let kl = clean
                .replace('\\', "/")
                .trim_end_matches('/')
                .to_ascii_lowercase();
            (!kl.is_empty()).then(|| {
                let kl_slash = format!("{kl}/");
                (kl, kl_slash, clean)
            })
        })
        .collect();
    let code_roots = cfg
        .code_roots
        .iter()
        .filter_map(|cr| {
            let cont_clean = decode_uri_or_path(cr);
            let cont_slash = cont_clean
                .replace('\\', "/")
                .trim_end_matches('/')
                .to_owned();
            if cont_slash.is_empty() {
                return None;
            }
            let low = cont_slash.to_ascii_lowercase();
            let low_slash = format!("{low}/");
            let pfx = format!("{cont_slash}/");
            let back = cont_slash.replace('/', "\\");
            Some((low_slash, pfx, cont_slash, back))
        })
        .collect();
    let prep = Arc::new(PreparedNormCfg {
        aliases,
        extra_roots,
        code_roots,
    });
    if let Ok(mut guard) = pool.lock() {
        guard.insert(key, Arc::clone(&prep));
    }
    prep
}

impl WorkspaceNormCfg {
    /// Build workspace normalization rules strictly from `Policy` and resolved runtime directories.
    #[must_use]
    pub fn from_policy(policy: &Policy, main_dir: &Path, out_dir: &Path) -> Self {
        let mut extra_roots = Vec::new();
        for raw in &policy.extra_workspace_roots {
            let ex = expand_env_vars(raw);
            if !ex.trim().is_empty() {
                extra_roots.push(ex);
            }
        }
        for p in [main_dir, out_dir] {
            let s = p.display().to_string();
            if !s.trim().is_empty() {
                extra_roots.push(s);
            }
        }
        if let Ok(plane) = maint_core::global_config_plane_pool().snapshot_for(main_dir)
            && (plane.network.profile.enabled || plane.network.is_ports_configured())
        {
            let setup = plane.network.resolved_proxy_setup_dir_in(main_dir);
            if setup.exists() {
                extra_roots.push(setup.display().to_string());
            }
        }
        let mut aliases: Vec<WorkspaceAliasCfg> = policy
            .workspace_aliases
            .iter()
            .filter(|a| !a.from.trim().is_empty() && !a.to.trim().is_empty())
            .map(|a| WorkspaceAliasCfg {
                from: expand_env_vars(&a.from),
                to: expand_env_vars(&a.to),
            })
            .collect();
        aliases.sort_by_key(|a| std::cmp::Reverse(a.from.len()));
        let mut worktree_prefixes: Vec<String> = Vec::new();
        if let Ok(cat) = maint_core::cached_agent_catalog(main_dir) {
            for ad in &cat.adapters {
                for wt in &ad.worktree_dirs {
                    let norm = expand_env_vars(wt)
                        .trim()
                        .trim_start_matches("~/")
                        .trim_start_matches("~\\")
                        .replace('\\', "/")
                        .trim_matches('/')
                        .to_ascii_lowercase();
                    if !norm.is_empty() {
                        let needle = format!("/{norm}/");
                        if !worktree_prefixes.contains(&needle) {
                            worktree_prefixes.push(needle);
                        }
                    }
                }
            }
        }
        Self {
            aliases,
            code_roots: policy
                .code_roots
                .iter()
                .map(|r| expand_env_vars(r))
                .filter(|s| !s.trim().is_empty())
                .collect(),
            extra_roots,
            worktree_prefixes,
            code_root_depth: 2,
        }
    }

    fn is_candidate_path(&self, low_slash: &str) -> bool {
        let prep = get_prepared_norm(self);
        if prep
            .aliases
            .iter()
            .any(|(fl, fl_s, _)| low_slash == fl || low_slash.starts_with(fl_s.as_str()))
        {
            return true;
        }
        if prep
            .extra_roots
            .iter()
            .any(|(kl, kl_s, _)| low_slash == kl || low_slash.starts_with(kl_s.as_str()))
        {
            return true;
        }
        prep.code_roots
            .iter()
            .any(|(low_s, _, _, _)| low_slash.starts_with(low_s.as_str()))
    }
}

#[inline]
#[must_use]
pub fn parse_ts_i64(n: i64) -> f64 {
    let f = n as f64;
    if f > 1e12 { f / 1000.0 } else { f }
}

#[must_use]
pub fn parse_ts_str(s: &str) -> f64 {
    let st = s.trim();
    if st.is_empty() || st.starts_with("0001-01-01") {
        return 0.0;
    }
    if let Ok(num) = st.parse::<f64>() {
        return if num > 1e12 { num / 1000.0 } else { num };
    }
    parse_utc_flex(st)
        .map(|d| d.timestamp() as f64 + (d.timestamp_subsec_nanos() as f64 / 1e9))
        .unwrap_or(0.0)
}

#[must_use]
pub fn parse_ts_flex(raw_opt: Option<&Value>) -> f64 {
    let Some(v) = raw_opt else { return 0.0 };
    if let Some(n) = v.as_f64() {
        return if n > 1e12 { n / 1000.0 } else { n };
    }
    let Some(s) = v.as_str() else { return 0.0 };
    parse_ts_str(s)
}

#[must_use]
pub fn decode_uri_or_path(raw: &str) -> String {
    if raw.is_empty() {
        return String::new();
    }
    let mut u = raw.trim().trim_matches('"').trim_matches('\'').to_owned();
    if let Some(stripped) = u.strip_prefix(r"\\?\") {
        u = stripped.to_owned();
    }
    if u.get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case("file:///"))
    {
        u = percent_decode(&u[8..]);
    }
    u = u.replace('/', "\\").trim_end_matches('\\').to_owned();
    let bytes = u.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        let lower_drv = (bytes[0] as char).to_ascii_lowercase();
        u = format!("{lower_drv}{}", &u[1..]);
    }
    u
}

#[must_use]
pub fn normalize_to_repo_root_with(path_str: &str, cfg: &WorkspaceNormCfg) -> String {
    let p = decode_uri_or_path(path_str);
    if p.is_empty() {
        return String::new();
    }
    let p_slash = p.replace('\\', "/");
    let low = p_slash.to_ascii_lowercase();
    let worktree_tail = if cfg.worktree_prefixes.is_empty() {
        low.split_once("/worktrees/").map(|(_, t)| t)
    } else {
        cfg.worktree_prefixes
            .iter()
            .find_map(|pfx| low.split_once(pfx.as_str()).map(|(_, t)| t))
            .or_else(|| low.split_once("/worktrees/").map(|(_, t)| t))
    };
    if let Some(tail) = worktree_tail {
        let seg = tail.trim_start_matches('/').split('/').next().unwrap_or("");
        if !seg.is_empty() {
            let max_depth = cfg.code_root_depth.clamp(1, 4);
            for cr in &cfg.code_roots {
                let base = Path::new(cr);
                let cand = base.join(seg);
                if cand.is_dir() {
                    return cand.display().to_string();
                }
                if max_depth > 1 {
                    let mut frontier = vec![base.to_path_buf()];
                    for _ in 1..max_depth {
                        let mut next_frontier = Vec::new();
                        for dir in &frontier {
                            if let Ok(rd) = std::fs::read_dir(dir) {
                                for ent in rd.flatten() {
                                    let p = ent.path();
                                    if !p.is_dir() {
                                        continue;
                                    }
                                    let sub = p.join(seg);
                                    if sub.is_dir() {
                                        return sub.display().to_string();
                                    }
                                    next_frontier.push(p);
                                }
                            }
                        }
                        if next_frontier.is_empty() {
                            break;
                        }
                        frontier = next_frontier;
                    }
                }
            }
            return format!("(worktree:{seg})");
        }
    }
    let prep = get_prepared_norm(cfg);
    for (fl, fl_s, to_clean) in &prep.aliases {
        if low == *fl || low.starts_with(fl_s.as_str()) {
            return to_clean.clone();
        }
    }
    for (kl, kl_s, clean) in &prep.extra_roots {
        if low == *kl || low.starts_with(kl_s.as_str()) {
            return clean.clone();
        }
    }
    for (_, cont_pfx, _, cont_back) in &prep.code_roots {
        if p_slash
            .get(..cont_pfx.len())
            .is_some_and(|pref| pref.eq_ignore_ascii_case(cont_pfx))
        {
            let rest = p_slash[cont_pfx.len()..].trim_start_matches('/');
            let seg = rest.split('/').next().unwrap_or("");
            if !seg.is_empty() && !seg.starts_with('.') {
                return format!("{cont_back}\\{seg}");
            }
        }
    }
    p
}

#[must_use]
pub fn infer_workspace_from_texts_with(
    texts: &[String],
    explicit: &[String],
    cfg: &WorkspaceNormCfg,
) -> (String, Vec<String>) {
    infer_workspace_from_text_slices_with(&[texts], explicit, cfg)
}

#[must_use]
pub fn infer_workspace_from_text_slices_with(
    groups: &[&[String]],
    explicit: &[String],
    cfg: &WorkspaceNormCfg,
) -> (String, Vec<String>) {
    let mut counts: HashMap<String, usize> = HashMap::new();
    let mut all_raw: Vec<String> = Vec::new();
    for e in explicit {
        let d = decode_uri_or_path(e);
        if !d.is_empty() {
            all_raw.push(d.clone());
            let r = normalize_to_repo_root_with(&d, cfg);
            if !r.is_empty() {
                *counts.entry(r).or_insert(0) += 10;
            }
        }
    }
    for text in groups.iter().flat_map(|g| g.iter()).take(40) {
        for_each_win_path(text, |raw_path| {
            let cand = decode_uri_or_path(raw_path);
            let low = cand.replace('\\', "/").to_ascii_lowercase();
            if cfg.is_candidate_path(&low) {
                let r = normalize_to_repo_root_with(&cand, cfg);
                if !r.is_empty() {
                    *counts.entry(r).or_insert(0) += 1;
                }
            }
        });
    }
    let best = counts
        .into_iter()
        .max_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.cmp(&b.0)))
        .map(|(k, _)| k)
        .unwrap_or_else(|| "(no-workspace)".to_owned());
    (best, all_raw)
}
