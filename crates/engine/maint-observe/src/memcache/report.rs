use super::analytics::get_maint_mem_cache_analytics;
use super::types::{BuiltMemCacheReport, McInsight};
use maint_core::error::Result;
use maint_core::limits::{
    MEMCACHE_AGENT_SUMMARY_MAX_CHARS, MEMCACHE_DEFAULT_HOURLY_ROWS, MEMCACHE_DEFAULT_SPIKE_LIMIT,
};
use maint_core::sync::write_atomic_utf8_no_sync;
use serde::Serialize;
use serde_json::Value;
use std::borrow::Cow;
use std::fmt::Write as _;
use std::path::Path;

struct OptF64Fmt(Option<f64>, &'static str);

impl std::fmt::Display for OptF64Fmt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.0 {
            Some(v) => write!(f, "{v}{}", self.1),
            None => f.write_str("-"),
        }
    }
}

fn fmt_opt(v: Option<f64>, suffix: &'static str) -> OptF64Fmt {
    OptF64Fmt(v, suffix)
}

/// Write `reports\mem-cache-trend-latest.{json,md}` (`Build-MaintMemCacheReport`).
pub fn build_maint_mem_cache_report(
    out_dir: &Path,
    main_dir: &Path,
    hours: i64,
    live_sample: Option<&Value>,
) -> Result<BuiltMemCacheReport> {
    let analytics = get_maint_mem_cache_analytics(
        out_dir,
        main_dir,
        hours,
        MEMCACHE_DEFAULT_SPIKE_LIMIT,
        live_sample,
    )?;
    let outp = maint_core::OutPaths::new(out_dir);
    let rep_dir = outp.reports_dir();
    if !rep_dir.exists() {
        std::fs::create_dir_all(&rep_dir)?;
    }
    let json_path = outp.memcache_trend_latest();
    let md_path = outp.memcache_trend_latest_md();
    write_atomic_utf8_no_sync(&json_path, &serde_json::to_string(&analytics)?)?;

    let s = &analytics.summary;
    let sl = &analytics.slopes;
    let mut md = String::with_capacity(8192);
    let _ = writeln!(
        md,
        "# 内存缓存命中率与运行时内存趋势分析报告 (v{} · UTC)",
        analytics.schema_version
    );
    let _ = writeln!(
        md,
        "- 生成时间：{} ｜ 裁决：**{}** ｜ 观测窗口：**{}h**（窗内 **{}** 点 / 总台账 **{}** 点 ｜ 口径 `{}`）",
        analytics.generated_at,
        analytics.verdict,
        analytics.window_hours,
        s.window_samples,
        s.total_trend_samples,
        s.active_hit_basis
    );
    let _ = writeln!(md, "- 契约与口径：`{}`\n", analytics.contract);
    md.push_str("## 1. 核心缓存与内存运行态指标 (Executive KPIs)\n");
    md.push_str("| 维度 | 当前最新 | 窗内均值 | 极值 / 分位 | 趋势斜率 & 跑道预测 | 健康判定 |\n");
    md.push_str("|---|---:|---:|---|---|---|\n");

    let copy_health = if s.avg_active_copy_hit_pct.is_none_or(|v| v >= 70.0) {
        "NORMAL"
    } else {
        "LOW_HIT"
    };
    let _ = write!(md, "| **File-Cache CopyRead** | `{}` (", s.latest_regime);
    match s.latest_boot_copy_hit_pct {
        Some(v) => {
            let _ = write!(md, "开机累计 {v}%");
        }
        None => md.push('-'),
    }
    md.push_str(") | ");
    match s.avg_active_copy_hit_pct {
        Some(v) => {
            let _ = write!(md, "**{v}%**");
        }
        None => md.push('-'),
    }
    let _ = write!(md, " (活跃{}点", s.active_copy_samples);
    if s.low_ops_filtered_samples > 0 {
        let _ = write!(md, ", 已过滤低速{}点", s.low_ops_filtered_samples);
    }
    md.push_str(") | ");
    match s.min_active_copy_hit_pct {
        Some(m) => {
            let _ = write!(
                md,
                "P10={}% / Min={m}% (<70%共{}次)",
                s.p10_active_copy_hit_pct.unwrap_or(m),
                s.low_copy_hit_count
            );
        }
        None => md.push_str("无活跃CopyRead样本"),
    }
    let _ = writeln!(
        md,
        " | 低命中<70%共 {} 次 | {copy_health} |",
        s.low_copy_hit_count
    );

    md.push_str("| **SoftFault 页软命中** | ");
    match s.latest_boot_soft_hit_pct {
        Some(v) => {
            let _ = write!(md, "开机累计 {v}%");
        }
        None => md.push('-'),
    }
    md.push_str(" | ");
    match s.avg_soft_fault_hit_pct {
        Some(v) => {
            let _ = write!(md, "**{v}%**");
        }
        None => md.push_str("待积累"),
    }
    md.push_str(" | ");
    match s.p10_soft_fault_hit_pct {
        Some(p) => {
            let _ = write!(md, "P10={p}% (样本={})", s.soft_samples);
        }
        None => md.push_str("新增物理页软命中统计"),
    }
    let _ = writeln!(
        md,
        " | 硬缺页峰值 **{}/s** (>5K/s共{}次) | {} |",
        s.max_pages_in_sec,
        s.hard_fault_count,
        if s.recent_2h_cache_miss >= 2 {
            "THRASH_WARN"
        } else {
            "OK"
        }
    );

    let _ = write!(
        md,
        "| **Standby 备用页池** | **{} GB** | {} GB | Min=**{} GB** · FreeZeroMin={}GB | ",
        fmt_opt(s.latest_standby_gb, ""),
        fmt_opt(s.avg_standby_gb, ""),
        fmt_opt(s.min_standby_gb, ""),
        fmt_opt(s.min_free_zero_gb, ""),
    );
    if let Some(h) = sl.hours_to_standby_4gb {
        let _ = write!(md, "预计 **{h}h** 触4GB线");
    } else if let Some(ss) = sl.standby_slope_2h_gb_h {
        let _ = write!(md, "2h斜率 {ss} GB/h");
    } else {
        md.push_str("平稳");
    }
    let _ = writeln!(
        md,
        " | {} |",
        if s.standby_squeeze_count > 0 {
            "SQUEEZE"
        } else {
            "HEALTHY"
        }
    );

    let _ = write!(
        md,
        "| **RAM 已用 / Commit** | **{} GB** ({}%) | {} GB ({}%) | Max=**{} GB** ({}%) · Comp均值={}MB | ",
        fmt_opt(s.latest_used_gb, ""),
        fmt_opt(s.latest_commit_pct, ""),
        fmt_opt(s.avg_used_gb, ""),
        fmt_opt(s.avg_commit_pct, ""),
        fmt_opt(s.max_used_gb, ""),
        fmt_opt(s.max_commit_pct, ""),
        s.avg_comp_mb,
    );
    if let Some(h) = sl.hours_to_commit_80 {
        let _ = write!(md, "预计 **{h}h** 触80%线");
    } else if let Some(us) = sl.used_slope_2h_gb_h {
        let _ = write!(
            md,
            "Used {us}G/h · Com {}%/h",
            sl.commit_slope_2h_pct_h.unwrap_or(0.0)
        );
    } else {
        md.push_str("平稳");
    }
    let _ = writeln!(
        md,
        " | {} |\n",
        if s.max_commit_pct.is_some_and(|c| c >= 80.0) {
            "HIGH_COMMIT"
        } else {
            "OK"
        }
    );

    let hs = &analytics.hourly_series;
    if !hs.is_empty() {
        md.push_str("## 2. 近 24h 缓存命中与内存压力趋势表 (Hourly Cache & Pressure Trend)\n");
        let live_mem = match maint_core::platform_ports()
            .host_telemetry
            .query_os_memory_quick()
        {
            maint_core::PortOutcome::Ok(m) => Some(m),
            _ => None,
        };
        if let Some(m) = live_mem.filter(|m| m.total_gb > 0.0) {
            let _ = writeln!(
                md,
                "| 时段 | CopyHit均值 (预警<70%) | Standby最低 (挤压<4G) | 物理内存峰值 (80%线 {:.1}G) | 硬缺页峰值/s | 主导驱动 |",
                m.total_gb * 0.80
            );
        } else {
            md.push_str("| 时段 | CopyHit均值 (预警<70%) | Standby最低 (挤压<4G) | 物理内存峰值 (80%预警线) | 硬缺页峰值/s | 主导驱动 |\n");
        }
        md.push_str("|---|---:|---:|---:|---:|---|\n");
        for hr in hs {
            let _ = write!(md, "| {} | ", hr.label);
            match hr.avg_copy_hit_pct {
                Some(v) => {
                    let _ = write!(md, "{v:.1}%");
                }
                None => md.push('-'),
            }
            md.push_str(" | ");
            match hr.min_standby_gb {
                Some(v) => {
                    let _ = write!(md, "{v:.2} GB");
                }
                None => md.push('-'),
            }
            let _ = writeln!(
                md,
                " | {:.2} GB | {:.1}/s | {} |",
                hr.max_used_gb, hr.max_pages_in_sec, hr.top_driver
            );
        }
        md.push('\n');
    }

    md.push_str("## 3. 可追溯明细与归因表 (Traceable Attribution Tables)\n");
    if !hs.is_empty() {
        md.push_str("### 3.1 近 24h 分时段缓存命中与压力聚合表\n");
        md.push_str("| UTC 时段 | 样本(活跃) | CopyHit均值 / P10 | SoftHit均值 | PagesIn峰值 | Used均值 / 峰值 | Standby最低 | 突刺 | 主导态 | Head驱动家族 |\n");
        md.push_str("|---|---:|---:|---:|---:|---:|---:|---:|---|---|\n");
        for hr in hs.iter().rev().take(MEMCACHE_DEFAULT_HOURLY_ROWS) {
            let _ = write!(
                md,
                "| {} | {}({}) | ",
                hr.hour, hr.samples, hr.active_copy_cnt
            );
            match hr.avg_copy_hit_pct {
                Some(a) => {
                    let _ = write!(md, "{a}% / {}%", hr.p10_copy_hit_pct.unwrap_or(a));
                }
                None => md.push('-'),
            }
            let _ = writeln!(
                md,
                " | {} | {}/s | {}/{}G | {} | {} | `{}` | {} |",
                fmt_opt(hr.avg_soft_hit_pct, "%"),
                hr.max_pages_in_sec,
                hr.avg_used_gb,
                hr.max_used_gb,
                fmt_opt(hr.min_standby_gb, "G"),
                hr.spike_cnt,
                hr.dominant_regime,
                hr.top_driver
            );
        }
        md.push('\n');
    }
    if !analytics.daily_series.is_empty() {
        md.push_str("### 3.2 按日内存与缓存基线汇总表\n");
        md.push_str("| 日期 (UTC) | 样本(趋势/巡检) | CopyHit均值 | 低命中(<70%) | 硬缺页(>5K/s) | Used均值 / 峰值 | Commit均值 | Standby最低 | 开机CoreBoot |\n");
        md.push_str("|---|---:|---:|---:|---:|---:|---:|---:|---:|\n");
        for dr in analytics.daily_series.iter().rev() {
            let _ = writeln!(
                md,
                "| {} | {}({}/{}) | {} | {} | {} | {} / **{}G** | {}% | {} | {} |",
                dr.day,
                dr.samples,
                dr.trend_samples,
                dr.samples - dr.trend_samples,
                fmt_opt(dr.avg_copy_hit_pct, "%"),
                dr.low_hit_cnt,
                dr.hard_fault_cnt,
                dr.avg_used_gb,
                dr.max_used_gb,
                dr.avg_commit_pct,
                fmt_opt(dr.min_standby_gb, "G"),
                fmt_opt(dr.core_boot_gb, "G")
            );
        }
        md.push('\n');
    }
    if !analytics.top_drivers.is_empty() {
        md.push_str("### 3.3 内存与 Standby 挤压高频驱动家族 Top 10\n");
        md.push_str("| 进程家族 | 趋势出现次数 | 占比 | 突刺次数 | 低命中叠加 | 均值 Private | 峰值 Private |\n");
        md.push_str("|---|---:|---:|---:|---:|---:|---:|\n");
        for td in &analytics.top_drivers {
            let _ = writeln!(
                md,
                "| **{}** | {} | {}% | {} | {} | {} MB | **{} MB** |",
                td.family,
                td.trend_hits,
                td.presence_pct,
                td.spike_hits,
                td.low_hit_hits,
                td.avg_priv_mb,
                td.max_priv_mb
            );
        }
        md.push('\n');
    }
    if !analytics.recent_spikes.is_empty() {
        md.push_str("### 3.4 最近突刺与低命中事件溯源 (Top 12)\n");
        md.push_str("| UTC 时间 | 来源 | 触发 | Used / Commit% | Standby | PagesIn/s | CopyHit / SoftHit | 现场 Top 进程 |\n");
        md.push_str("|---|---|---|---:|---:|---:|---:|---|\n");
        for sp in &analytics.recent_spikes {
            let _ = write!(
                md,
                "| {} | `{}` | `{}` | {}G / {}% | {}G | {} | {} / {} | {}",
                sp.ts,
                sp.source,
                sp.triggers.join(","),
                sp.used_gb,
                sp.commit_pct,
                fmt_opt(sp.standby_gb.get(), ""),
                fmt_opt(sp.pages_in_sec.get(), ""),
                fmt_opt(sp.copy_hit_pct.get(), "%"),
                fmt_opt(sp.soft_hit_pct.get(), "%"),
                sp.top_procs
            );
            if !sp.top_io.is_empty() {
                let _ = write!(md, " [IO:{}]", sp.top_io);
            }
            md.push_str(" |\n");
        }
        md.push('\n');
    }

    md.push_str("## 4. 自动诊断结论与 Agent 机读契约 (Insights & Machine Contract)\n");
    for ins in &analytics.insights {
        let _ = write!(md, "- **[{} | {}]** {}", ins.sev, ins.code, ins.msg);
        if !ins.cmd.is_empty() {
            let _ = write!(md, " ｜ 命令：`{}`", ins.cmd);
        }
        md.push('\n');
    }
    let _ = writeln!(
        md,
        "- **机读契约与产物**：紧凑 CLI 入口 `{} report memcache --agent-summary` ｜ JSON `{}` ｜ 原始流 `{}\\runtime-trend.jsonl`",
        maint_core::discovery::maint_exe_display(),
        json_path.display(),
        rep_dir.display()
    );
    write_atomic_utf8_no_sync(&md_path, &md)?;

    Ok(BuiltMemCacheReport {
        analytics,
        json_path,
        md_path,
    })
}

/// Bounded JSON summary matching `Invoke-MemCacheReport.ps1 -AgentSummary` (<= 3800 chars),
/// serialized directly from borrowed typed views (zero intermediate `serde_json::Value` AST).
#[must_use]
pub fn format_mem_cache_agent_summary(built: &BuiltMemCacheReport, out_dir: &Path) -> String {
    #[derive(Serialize)]
    struct HourlyCompact<'a> {
        hr: &'a str,
        n: usize,
        #[serde(rename = "cHit")]
        c_hit: Option<f64>,
        #[serde(rename = "cP10")]
        c_p10: Option<f64>,
        #[serde(rename = "sHit")]
        s_hit: Option<f64>,
        #[serde(rename = "uMaxG")]
        u_max_g: f64,
        #[serde(rename = "sbMinG")]
        sb_min_g: Option<f64>,
        #[serde(rename = "pinMax")]
        pin_max: f64,
        sp: usize,
        reg: &'a str,
        drv: &'a str,
    }
    #[derive(Serialize)]
    struct DailyCompact<'a> {
        day: &'a str,
        n: usize,
        #[serde(rename = "cHit")]
        c_hit: Option<f64>,
        #[serde(rename = "sHit")]
        s_hit: Option<f64>,
        #[serde(rename = "lowCnt")]
        low_cnt: usize,
        #[serde(rename = "hfCnt")]
        hf_cnt: usize,
        #[serde(rename = "uMaxG")]
        u_max_g: f64,
        #[serde(rename = "sbMinG")]
        sb_min_g: Option<f64>,
        #[serde(rename = "bootG")]
        boot_g: Option<f64>,
    }
    #[derive(Serialize)]
    struct DriverCompact<'a> {
        fam: &'a str,
        hit: usize,
        sp: usize,
        low: usize,
        #[serde(rename = "avgM")]
        avg_m: f64,
        #[serde(rename = "maxM")]
        max_m: f64,
    }
    #[derive(Serialize)]
    struct SpikeCompact<'a> {
        ts: &'a str,
        trig: String,
        #[serde(rename = "uG")]
        u_g: f32,
        #[serde(rename = "comP")]
        com_p: f32,
        #[serde(rename = "sbG")]
        sb_g: maint_core::OptF32,
        pin: maint_core::OptF32,
        #[serde(rename = "cHit")]
        c_hit: maint_core::OptF32,
        #[serde(rename = "sHit")]
        s_hit: maint_core::OptF32,
        top: Cow<'a, str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        io: Option<&'a str>,
    }
    #[derive(Serialize)]
    struct ReportPaths<'a> {
        json: &'a str,
        md: &'a str,
        trend: &'a str,
    }
    #[derive(Serialize)]
    struct AgentSummaryPayload<'a, S: Serialize, SL: Serialize> {
        v: &'a str,
        ts: &'a str,
        contract: &'a str,
        hours: i64,
        verdict: &'a str,
        healthy: bool,
        summary: &'a S,
        slopes: &'a SL,
        hourly: Vec<HourlyCompact<'a>>,
        daily: Vec<DailyCompact<'a>>,
        #[serde(rename = "topDrivers")]
        top_drivers: Vec<DriverCompact<'a>>,
        spikes: Vec<SpikeCompact<'a>>,
        insights: &'a [McInsight],
        reports: ReportPaths<'a>,
    }

    let an = &built.analytics;
    let json_disp = built.json_path.display().to_string();
    let md_disp = built.md_path.display().to_string();
    let trend_disp = maint_core::OutPaths::new(out_dir)
        .runtime_trend()
        .display()
        .to_string();

    let build = |h_n: usize, d_n: usize, drv_n: usize, sp_n: usize, ins_n: usize| -> String {
        let h_skip = an.hourly_series.len().saturating_sub(h_n);
        let hourly = an.hourly_series[h_skip..]
            .iter()
            .map(|h| HourlyCompact {
                hr: &h.label,
                n: h.samples,
                c_hit: h.avg_copy_hit_pct,
                c_p10: h.p10_copy_hit_pct,
                s_hit: h.avg_soft_hit_pct,
                u_max_g: h.max_used_gb,
                sb_min_g: h.min_standby_gb,
                pin_max: h.max_pages_in_sec,
                sp: h.spike_cnt,
                reg: &h.dominant_regime,
                drv: &h.top_driver,
            })
            .collect();
        let d_skip = an.daily_series.len().saturating_sub(d_n);
        let daily = an.daily_series[d_skip..]
            .iter()
            .map(|d| DailyCompact {
                day: &d.day,
                n: d.samples,
                c_hit: d.avg_copy_hit_pct,
                s_hit: d.avg_soft_hit_pct,
                low_cnt: d.low_hit_cnt,
                hf_cnt: d.hard_fault_cnt,
                u_max_g: d.max_used_gb,
                sb_min_g: d.min_standby_gb,
                boot_g: d.core_boot_gb,
            })
            .collect();
        let top_drivers = an
            .top_drivers
            .iter()
            .take(drv_n)
            .map(|d| DriverCompact {
                fam: &d.family,
                hit: d.trend_hits,
                sp: d.spike_hits,
                low: d.low_hit_hits,
                avg_m: d.avg_priv_mb,
                max_m: d.max_priv_mb,
            })
            .collect();
        let spikes = an
            .recent_spikes
            .iter()
            .take(sp_n)
            .map(|sp| {
                let top = if sp.top_procs.chars().count() > 75 {
                    let mut t: String = sp.top_procs.chars().take(72).collect();
                    t.push_str("...");
                    Cow::Owned(t)
                } else {
                    Cow::Borrowed(sp.top_procs.as_ref())
                };
                SpikeCompact {
                    ts: &sp.ts,
                    trig: sp.triggers.join(","),
                    u_g: sp.used_gb,
                    com_p: sp.commit_pct,
                    sb_g: sp.standby_gb,
                    pin: sp.pages_in_sec,
                    c_hit: sp.copy_hit_pct,
                    s_hit: sp.soft_hit_pct,
                    top,
                    io: (!sp.top_io.is_empty()).then_some(sp.top_io.as_ref()),
                }
            })
            .collect();
        let ins_end = ins_n.min(an.insights.len());
        let payload = AgentSummaryPayload {
            v: &an.schema_version,
            ts: &an.generated_at,
            contract: &an.contract,
            hours: an.window_hours,
            verdict: &an.verdict,
            healthy: an.healthy,
            summary: &an.summary,
            slopes: &an.slopes,
            hourly,
            daily,
            top_drivers,
            spikes,
            insights: &an.insights[..ins_end],
            reports: ReportPaths {
                json: &json_disp,
                md: &md_disp,
                trend: &trend_disp,
            },
        };
        serde_json::to_string(&payload).unwrap_or_default()
    };
    let mut s = build(8, 5, 4, 3, 5);
    if s.chars().count() > MEMCACHE_AGENT_SUMMARY_MAX_CHARS {
        s = build(6, 4, 4, 2, 5);
        if s.chars().count() > MEMCACHE_AGENT_SUMMARY_MAX_CHARS {
            s = build(4, 4, 3, 2, 3);
        }
    }
    s
}
