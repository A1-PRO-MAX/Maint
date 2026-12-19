use super::trend_types::{McSpikeRawRow, McThresholds};
use super::types::McSpikeRecord;
use crate::json_extract::{val_f64, val_str};
use maint_core::OptF32;
use maint_core::UtcTimestamp;
use maint_core::logging::parse_utc_datetime as parse_utc_flex;
use std::path::Path;

pub(super) fn read_and_build_spike_records(
    resource_spikes_path: &Path,
    cutoff_utc: UtcTimestamp,
    cfg: &McThresholds,
) -> Vec<McSpikeRecord> {
    let raw_spike = maint_core::store::RollingStore::<McSpikeRawRow>::new(resource_spikes_path, 0)
        .read_tail_until(10_000, |v| {
            v.ts.as_deref()
                .and_then(parse_utc_flex)
                .is_some_and(|dt| dt < cutoff_utc)
        });
    let mut all_spikes: Vec<McSpikeRecord> = Vec::new();
    for sp in raw_spike {
        let Some(dt) = sp.ts.as_deref().and_then(parse_utc_flex) else {
            continue;
        };
        let Some(mem) = sp.mem else { continue };
        let rt_list = mem.top_runtime;
        let top_arr: Vec<String> = rt_list
            .iter()
            .take(3)
            .map(|r| {
                let fnm = val_str(r, "family").unwrap_or_default();
                let pm = val_f64(r, "privMb").unwrap_or(0.0).round() as i64;
                format!("{fnm}({pm}MiB)")
            })
            .collect();
        let s_hit = mem.copy_hit_delta_pct;
        let s_io = mem
            .top_io3
            .into_iter()
            .take(2)
            .collect::<Vec<_>>()
            .join(", ");
        let sp_com = mem.commit_pct.unwrap_or(0.0);
        let sp_sb = mem.standby_gb;
        let sp_free = mem.free_gb;
        let sp_rep = mem.repurposed_sec;
        let sp_benign = sp_sb.is_some_and(|s| s >= cfg.cold_sb_min_gib)
            && sp_free.is_none_or(|f| f >= cfg.cold_sb_min_gib)
            && sp_com < cfg.commit_warn_pct
            && sp_rep.is_none_or(|r| r < cfg.rep_thrash_lim);
        all_spikes.push(McSpikeRecord {
            ts: dt.to_iso_z().into_boxed_str(),
            dt,
            day: dt.to_ymd().into_boxed_str(),
            hour_key: dt.to_hour_key().into_boxed_str(),
            source: sp
                .source
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "audit".to_owned())
                .into_boxed_str(),
            triggers: sp
                .triggers
                .into_iter()
                .map(String::into_boxed_str)
                .collect(),
            used_gib: mem.used_gb.unwrap_or(0.0) as f32,
            commit_pct: sp_com as f32,
            standby_gib: OptF32::from_opt(sp_sb),
            free_gib: OptF32::from_opt(sp_free),
            pages_in_sec: OptF32::from_opt(mem.pages_in_sec),
            copy_hit_pct: OptF32::from_opt(s_hit),
            soft_hit_pct: OptF32::from_opt(mem.soft_hit_pct),
            repurposed_sec: OptF32::from_opt(sp_rep),
            regime: mem.regime.unwrap_or_default().into_boxed_str(),
            is_benign_cold: sp_benign,
            top_procs: top_arr.join(", ").into_boxed_str(),
            top_io: s_io.into_boxed_str(),
            top_raw: rt_list.into_boxed_slice(),
        });
    }
    if !all_spikes.is_sorted_by_key(|s| s.dt) {
        all_spikes.sort_unstable_by_key(|s| s.dt);
    }
    all_spikes
}
