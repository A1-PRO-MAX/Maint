use super::{PerfSnapshot, compute_gpu_engine_max_pct};
use maint_core::config::RuntimeMonCfg;
use maint_core::math::round_n;

#[derive(Debug, Clone, Default)]
pub struct MemCacheDelta {
    pub window_sec: f64,
    pub available_gb: f64,
    pub standby_gb: f64,
    pub standby_normal_gb: f64,
    pub standby_core_mb: f64,
    pub standby_squeezed: bool,
    pub modified_mb: f64,
    pub free_zero_gb: f64,
    pub sys_cache_mb: f64,
    pub pages_input_per_sec: f64,
    pub pages_output_per_sec: f64,
    pub page_reads_per_sec: f64,
    pub trans_faults_per_sec: f64,
    pub cache_faults_per_sec: f64,
    pub demand_zero_per_sec: f64,
    pub repurposed_per_sec: f64,
    pub soft_fault_active: bool,
    pub soft_fault_hit_pct: Option<f64>,
    pub soft_fault_boot_pct: Option<f64>,
    pub copy_read_active: bool,
    pub copy_read_ops_per_sec: f64,
    pub copy_read_hit_delta_pct: Option<f64>,
    pub copy_read_hit_pct: Option<f64>,
    pub copy_read_boot_pct: Option<f64>,
    pub cpu_util_pct: Option<f64>,
    pub write_copies_per_sec: f64,
    pub pool_nonpaged_mb: f64,
    pub pool_paged_mb: f64,
    pub gpu_dedicated_mb: f64,
    pub gpu_shared_mb: f64,
    pub gpu_engine_max_pct: Option<f64>,
    pub cache_regime: String,
}

/// Exact parity with `Get-MaintPerfOsMemoryCacheDelta` + `Get-MaintCacheRegime`.
#[must_use]
pub fn compute_mem_cache_delta(
    t0: &PerfSnapshot,
    t1: &PerfSnapshot,
    free_gb: f64,
    commit_pct: f64,
    cfg: &RuntimeMonCfg,
) -> MemCacheDelta {
    let g = 1073741824.0_f64;
    let m = 1048576.0_f64;
    let standby_gb = round_n(
        (t1.standby_norm_bytes + t1.standby_res_bytes + t1.standby_core_bytes) / g,
        2,
    );
    let standby_normal_gb = round_n(t1.standby_norm_bytes / g, 2);
    let standby_core_mb = round_n(t1.standby_core_bytes / m, 1);
    let modified_mb = round_n(t1.modified_bytes / m, 1);
    let free_zero_gb = round_n(t1.free_zero_bytes / g, 2);
    let available_gb = round_n(t1.avail_bytes / g, 2);
    let sys_cache_mb = round_n(t1.sys_cache_res_bytes / m, 1);

    let b_trans = t1.transition_faults as f64;
    let b_pr = t1.page_reads as f64;
    let soft_fault_boot_pct = if (b_trans + b_pr) > 0.0 {
        Some(round_n((b_trans / (b_trans + b_pr)) * 100.0, 1))
    } else {
        None
    };

    let win_sec = if t1.mem_ts_100ns > t0.mem_ts_100ns {
        (t1.mem_ts_100ns - t0.mem_ts_100ns) as f64 / 10_000_000.0
    } else {
        0.0
    };

    let (
        mut pages_in_sec,
        mut pages_out_sec,
        mut page_reads_sec,
        mut trans_sec,
        mut cache_f_sec,
        mut dz_sec,
        mut rep_sec,
        mut wcopy_sec,
    ) = (0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0);
    let mut soft_active = false;
    let mut soft_hit_pct = None;

    if win_sec > 0.05 {
        let d_pin = (t1.pages_input - t0.pages_input).max(0) as f64;
        let d_pout = (t1.pages_output - t0.pages_output).max(0) as f64;
        let d_pr = (t1.page_reads - t0.page_reads).max(0) as f64;
        let d_tr = (t1.transition_faults - t0.transition_faults).max(0) as f64;
        let d_cf = (t1.cache_faults - t0.cache_faults).max(0) as f64;
        let d_dz = (t1.demand_zero_faults - t0.demand_zero_faults).max(0) as f64;
        let d_rep = (t1.repurposed_pages - t0.repurposed_pages).max(0) as f64;
        let d_wc = (t1.write_copies - t0.write_copies).max(0) as f64;

        pages_in_sec = round_n(d_pin / win_sec, 1);
        pages_out_sec = round_n(d_pout / win_sec, 1);
        page_reads_sec = round_n(d_pr / win_sec, 1);
        trans_sec = round_n(d_tr / win_sec, 1);
        cache_f_sec = round_n(d_cf / win_sec, 1);
        dz_sec = round_n(d_dz / win_sec, 1);
        rep_sec = round_n(d_rep / win_sec, 1);
        wcopy_sec = round_n(d_wc / win_sec, 1);

        if (d_tr + d_pr) >= 5.0 {
            soft_active = true;
            soft_hit_pct = Some(round_n(
                ((d_tr / (d_tr + d_pr)) * 100.0).clamp(0.0, 100.0),
                1,
            ));
        }
    }
    let cpu_util_pct = if t1.cpu_ts_100ns > t0.cpu_ts_100ns {
        let dt_100ns = (t1.cpu_ts_100ns - t0.cpu_ts_100ns) as f64;
        Some(round_n(
            (100.0 * (1.0 - (t1.proc_time - t0.proc_time).max(0) as f64 / dt_100ns))
                .clamp(0.0, 100.0),
            1,
        ))
    } else {
        None
    };

    let copy_read_boot_pct = if t1.copy_read_base > 0 {
        Some(round_n(
            (t1.copy_read_hits as f64 / t1.copy_read_base as f64) * 100.0,
            1,
        ))
    } else {
        None
    };

    let mut copy_read_active = false;
    let mut copy_ops_sec = 0.0;
    let mut copy_hit_delta_pct = None;
    let copy_hit_pct;
    let d_ch = (t1.copy_read_hits - t0.copy_read_hits) as f64;
    let d_ch_b = (t1.copy_read_base - t0.copy_read_base) as f64;
    if d_ch_b > 0.0 {
        copy_read_active = true;
        let val = round_n(((d_ch / d_ch_b) * 100.0).clamp(0.0, 100.0), 1);
        copy_hit_delta_pct = Some(val);
        copy_hit_pct = Some(val);
        if win_sec > 0.05 {
            copy_ops_sec = round_n(d_ch_b / win_sec, 1);
        }
    } else {
        copy_hit_pct = copy_read_boot_pct;
    }

    let sb_warn = nz(cfg.standby_warn_gb, 4.0);
    let sb_max_fz = nz(cfg.standby_squeeze_max_free_zero_gb, 2.0);
    let sb_max_av = nz(cfg.standby_squeeze_max_avail_gb, 8.0);
    let cm_pages = nz(cfg.cache_miss_pages_warn, 5000.0);
    let cm_sev = nz(cfg.cache_miss_severe_pages, 15000.0);
    let cm_floor = if cfg.cache_miss_copy_hit_floor_pct > 0.0 {
        cfg.cache_miss_copy_hit_floor_pct
    } else {
        5.0
    };
    let soft_warn = nz(cfg.soft_fault_warn_pct, 80.0);
    let rep_thrash = nz(cfg.repurpose_thrash_per_sec, 5000.0);
    let cold_sb_min = nz(cfg.cold_media_standby_min_gb, 8.0);
    let sb_pin = nz(cfg.standby_pages_in_warn, 500.0);
    let copy_warn = nz(cfg.copy_hit_warn_pct, 70.0);

    let tot_gb = {
        static TOTAL_GB: std::sync::OnceLock<f64> = std::sync::OnceLock::new();
        *TOTAL_GB.get_or_init(|| {
            if let Ok(mem) = super::super::os_cpu::query_os_memory_quick()
                && mem.total_gb > 0.5
            {
                return mem.total_gb;
            }
            32.0
        })
    };
    let press_free_lim = (tot_gb * 0.12).clamp(1.5, 6.0);
    let tight_free_lim = (tot_gb * 0.20).clamp(2.5, 10.0);
    let cold_free_lim = (tot_gb * 0.24).clamp(3.0, 12.0);
    let cold_fz_lim = (tot_gb * 0.12).clamp(1.5, 6.0);

    let sb_squeezed = standby_gb < sb_warn && free_zero_gb < sb_max_fz && free_gb < sb_max_av;
    let under_pressure = free_gb < press_free_lim || commit_pct >= 80.0 || sb_squeezed;
    let standby_tight = standby_gb < cold_sb_min && free_gb < tight_free_lim;
    let ample_standby = standby_gb >= cold_sb_min && free_gb >= cold_sb_min && commit_pct < 80.0;
    let cold_no_pressure =
        free_gb >= cold_free_lim && commit_pct < 55.0 && free_zero_gb >= cold_fz_lim;
    let severe_copy_miss = !cold_no_pressure
        && !ample_standby
        && copy_read_active
        && copy_hit_delta_pct.is_some_and(|v| v <= cm_floor)
        && pages_in_sec >= cm_sev;

    let is_rep_thrash = rep_sec >= rep_thrash
        && (sb_squeezed
            || ((under_pressure || standby_tight) && soft_hit_pct.is_some_and(|s| s < soft_warn)));
    let is_hard_fault = pages_in_sec >= cm_pages && (under_pressure || severe_copy_miss);

    let cache_regime = if is_rep_thrash {
        "REPURPOSE_THRASH"
    } else if is_hard_fault {
        "HARD_FAULT_BURST"
    } else if sb_squeezed && pages_in_sec >= sb_pin {
        "STANDBY_SQUEEZE"
    } else if rep_sec >= rep_thrash {
        "WORKLOAD_ALLOC_BURST"
    } else if pages_in_sec >= cm_pages && ample_standby {
        "COLD_MEDIA_LOAD"
    } else if copy_read_active && copy_hit_delta_pct.is_some_and(|v| v < copy_warn) {
        if copy_ops_sec >= 20.0 {
            "COLD_SCAN_LOW_HIT"
        } else {
            "LOW_VOL_COLD_READ"
        }
    } else if !copy_read_active && pages_in_sec < sb_pin {
        "IDLE_NO_COPYREAD"
    } else {
        "HEALTHY_WARM"
    }
    .to_owned();

    MemCacheDelta {
        window_sec: round_n(win_sec, 3),
        available_gb,
        standby_gb,
        standby_normal_gb,
        standby_core_mb,
        standby_squeezed: sb_squeezed,
        modified_mb,
        free_zero_gb,
        sys_cache_mb,
        pages_input_per_sec: pages_in_sec,
        pages_output_per_sec: pages_out_sec,
        page_reads_per_sec: page_reads_sec,
        trans_faults_per_sec: trans_sec,
        cache_faults_per_sec: cache_f_sec,
        demand_zero_per_sec: dz_sec,
        repurposed_per_sec: rep_sec,
        soft_fault_active: soft_active,
        soft_fault_hit_pct: soft_hit_pct,
        soft_fault_boot_pct,
        copy_read_active,
        copy_read_ops_per_sec: copy_ops_sec,
        copy_read_hit_delta_pct: copy_hit_delta_pct,
        copy_read_hit_pct: copy_hit_pct,
        copy_read_boot_pct,
        cpu_util_pct,
        write_copies_per_sec: wcopy_sec,
        pool_nonpaged_mb: round_n(t1.pool_nonpaged_bytes / m, 1),
        pool_paged_mb: round_n(t1.pool_paged_bytes / m, 1),
        gpu_dedicated_mb: round_n(t1.gpu_dedicated_bytes as f64 / m, 1),
        gpu_shared_mb: round_n(t1.gpu_shared_bytes as f64 / m, 1),
        gpu_engine_max_pct: compute_gpu_engine_max_pct(t0, t1),
        cache_regime,
    }
}

#[inline]
fn nz(v: f64, fallback: f64) -> f64 {
    if v > 0.0 { v } else { fallback }
}
