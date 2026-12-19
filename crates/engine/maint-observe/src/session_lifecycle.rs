use maint_core::config::{OutPaths, Policy, SessionLifecyclePreset};
use maint_core::logging::parse_utc_datetime as parse_utc_flex;
use maint_core::math::round_n;
use maint_core::sync::read_json_no_bom;
use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
#[serde(rename_all = "camelCase")]
pub struct SessionLifecycleState {
    pub schema: u32,
    pub last_run_utc: Option<String>,
    pub last_mode: String,
    pub last_preset: String,
    pub last_status: String,
    pub last_duration_ms: u64,
    pub last_distilled_new: usize,
    pub last_distilled_total: usize,
    pub last_l1_compressed_files: u64,
    pub last_l1_saved_mb: f64,
    pub last_l2_reclaimed_count: usize,
    pub last_l2_reclaimed_mb: f64,
    pub last_l4_sealed_count: usize,
    pub last_l4_saved_mb: f64,
    pub last_subagent_reclaimed_count: usize,
    pub last_subagent_reclaimed_mb: f64,
    pub last_fts_backfilled: usize,
    pub last_memory_bridge_sync_utc: Option<String>,
    pub last_memory_bridge_ok: Option<bool>,
    pub next_eligible_utc: Option<String>,
    pub last_warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionLifecycleDueStatus {
    pub enabled: bool,
    pub due: bool,
    pub memory_bridge_due: bool,
    pub subagent_gc_enabled: bool,
    pub subagent_gc_mode: String,
    pub preset: String,
    pub mode: String,
    pub interval_hours: f64,
    pub hours_since_last_run: Option<f64>,
    pub hours_until_next_run: f64,
    pub last_run_utc: Option<String>,
    pub next_eligible_utc: Option<String>,
    pub state_path: String,
    pub state: SessionLifecycleState,
}

struct CachedLifecycleState {
    path: std::path::PathBuf,
    mtime_ns: u128,
    len: u64,
    state: SessionLifecycleState,
}

fn lifecycle_state_cache() -> &'static std::sync::Mutex<Option<CachedLifecycleState>> {
    static CACHE: std::sync::OnceLock<std::sync::Mutex<Option<CachedLifecycleState>>> =
        std::sync::OnceLock::new();
    CACHE.get_or_init(|| std::sync::Mutex::new(None))
}

#[must_use]
pub fn load_session_lifecycle_state(out_dir: &Path) -> SessionLifecycleState {
    let p = OutPaths::new(out_dir).session_lifecycle_state();
    if let Ok(meta) = std::fs::metadata(&p) {
        let mtime_ns = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map_or(0, |d| d.as_nanos());
        let len = meta.len();
        if let Some(hit) = lifecycle_state_cache().lock().ok().and_then(|g| {
            g.as_ref()
                .filter(|c| c.path == p && c.mtime_ns == mtime_ns && c.len == len)
                .map(|c| c.state.clone())
        }) {
            return hit;
        }
        let parsed =
            read_json_no_bom::<SessionLifecycleState>(&p).unwrap_or(SessionLifecycleState {
                schema: 1,
                ..Default::default()
            });
        if let Ok(mut w) = lifecycle_state_cache().lock() {
            *w = Some(CachedLifecycleState {
                path: p,
                mtime_ns,
                len,
                state: parsed.clone(),
            });
        }
        return parsed;
    }
    SessionLifecycleState {
        schema: 1,
        ..Default::default()
    }
}

pub fn invalidate_session_lifecycle_cache() {
    if let Ok(mut w) = lifecycle_state_cache().lock() {
        *w = None;
    }
}

fn hours_since_iso(ts: Option<&str>, now: maint_core::UtcTimestamp) -> Option<f64> {
    let raw = ts?.trim();
    if raw.is_empty() {
        return None;
    }
    let dt = parse_utc_flex(raw)?;
    Some((now - dt).num_seconds().max(0) as f64 / 3600.0)
}

/// Pure read-only evaluation of whether periodic session lifecycle & memory-bridge sync are due under `Policy`.
#[must_use]
pub fn evaluate_session_lifecycle_due(
    out_dir: &Path,
    policy: &Policy,
) -> SessionLifecycleDueStatus {
    let lc = &policy.session_governance.auto_lifecycle;
    let sg = &policy.session_governance.subagent_gc;
    let any_enabled = lc.enabled || sg.enabled;
    let iv_h = lc.resolved_interval_hours();
    let bridge_iv_h = lc.resolved_memory_bridge_sync_interval_hours();
    let state_path = OutPaths::new(out_dir).session_lifecycle_state();
    let state = load_session_lifecycle_state(out_dir);
    let now = maint_core::UtcTimestamp::now();
    let hours_since = hours_since_iso(state.last_run_utc.as_deref(), now);
    let due = any_enabled && hours_since.is_none_or(|h| h >= iv_h);
    let hours_until = if !any_enabled {
        0.0
    } else {
        match hours_since {
            Some(h) if h < iv_h => round_n(iv_h - h, 2),
            _ => 0.0,
        }
    };
    let bridge_since = hours_since_iso(state.last_memory_bridge_sync_utc.as_deref(), now);
    let memory_bridge_due = lc.enabled
        && lc.auto_sync_memory_bridge
        && policy.memory_bridge_active()
        && bridge_since.is_none_or(|h| h >= bridge_iv_h);
    let next_utc = if !any_enabled {
        None
    } else {
        match state
            .last_run_utc
            .as_deref()
            .and_then(parse_utc_flex)
            .map(|dt| dt + maint_core::TimeDelta::seconds((iv_h * 3600.0).round() as i64))
        {
            Some(t) => Some(t.to_iso_z()),
            None => Some(now.to_iso_z()),
        }
    };
    let preset = if policy.session_governance.auto_lifecycle.enabled {
        policy.session_governance.detected_lifecycle_preset()
    } else {
        SessionLifecyclePreset::DisabledReadOnly.as_str()
    };
    SessionLifecycleDueStatus {
        enabled: any_enabled,
        due,
        memory_bridge_due,
        subagent_gc_enabled: sg.enabled,
        subagent_gc_mode: sg.resolved_mode().to_owned(),
        preset: preset.to_owned(),
        mode: lc.resolved_mode().to_owned(),
        interval_hours: iv_h,
        hours_since_last_run: hours_since.map(|h| round_n(h, 2)),
        hours_until_next_run: hours_until,
        last_run_utc: state.last_run_utc.clone(),
        next_eligible_utc: next_utc,
        state_path: state_path.display().to_string(),
        state,
    }
}
