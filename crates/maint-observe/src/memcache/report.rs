use super::analytics::get_maint_mem_cache_analytics;
use super::types::{BuiltMemCacheReport, McInsight};
use maint_core::error::Result;
use maint_core::sync::write_atomic_utf8_no_sync;
use serde_json::{Map, Value, json};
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
    let analytics = get_maint_mem_cache_analytics(out_dir, main_dir, hours, 12, live_sample)?;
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

    let c_boot = s
        .latest_boot_copy_hit_pct
        .map_or_else(|| "-".to_owned(), |v| format!("开机累计 {v}%"));
    let s_boot = s
        .latest_boot_soft_hit_pct
        .map_or_else(|| "-".to_owned(), |v| format!("开机累计 {v}%"));
    let c_avg = s
        .avg_active_copy_hit_pct
        .map_or_else(|| "-".to_owned(), |v| format!("**{v}%**"));
    let c_ext = s.min_active_copy_hit_pct.map_or_else(
        || "无活跃CopyRead样本".to_owned(),
        |m| {
            format!(
                "P10={}% / Min={m}% (<70%共{}次)",
                s.p10_active_copy_hit_pct.unwrap_or(m),
                s.low_copy_hit_count
            )
        },
    );
    let s_avg = s
        .avg_soft_fault_hit_pct
        .map_or_else(|| "待积累".to_owned(), |v| format!("**{v}%**"));
    let s_ext = s.p10_soft_fault_hit_pct.map_or_else(
        || "新增物理页软命中统计".to_owned(),
        |p| format!("P10={p}% (样本={})", s.soft_samples),
    );
    let sb_run = if let Some(h) = sl.hours_to_standby_4gb {
        format!("预计 **{h}h** 触4GB线")
    } else if let Some(ss) = sl.standby_slope_2h_gb_h {
        format!("2h斜率 {ss} GB/h")
    } else {
        "平稳".to_owned()
    };
    let cm_run = if let Some(h) = sl.hours_to_commit_80 {
        format!("预计 **{h}h** 触80%线")
    } else if let Some(us) = sl.used_slope_2h_gb_h {
        format!(
            "Used {us}G/h · Com {}%/h",
            sl.commit_slope_2h_pct_h.unwrap_or(0.0)
        )
    } else {
        "平稳".to_owned()
    };
    let low_ops_note = if s.low_ops_filtered_samples > 0 {
        format!(", 已过滤低速{}点", s.low_ops_filtered_samples)
    } else {
        String::new()
    };
    let copy_health = if s.avg_active_copy_hit_pct.is_none_or(|v| v >= 70.0) {
        "NORMAL"
    } else {
        "LOW_HIT"
    };
    let _ = writeln!(
        md,
        "| **File-Cache CopyRead** | `{}` ({c_boot}) | {c_avg} (活跃{}点{low_ops_note}) | {c_ext} | 低命中<70%共 {} 次 | {copy_health} |",
        s.latest_regime, s.active_copy_samples, s.low_copy_hit_count
    );
    let _ = writeln!(
        md,
        "| **SoftFault 页软命中** | {s_boot} | {s_avg} | {s_ext} | 硬缺页峰值 **{}/s** (>5K/s共{}次) | {} |",
        s.max_pages_in_sec,
        s.hard_fault_count,
        if s.recent_2h_cache_miss >= 2 {
            "THRASH_WARN"
        } else {
            "OK"
        }
    );
    let _ = writeln!(
        md,
        "| **Standby 备用页池** | **{} GB** | {} GB | Min=**{} GB** · FreeZeroMin={}GB | {sb_run} | {} |",
        fmt_opt(s.latest_standby_gb, ""),
        fmt_opt(s.avg_standby_gb, ""),
        fmt_opt(s.min_standby_gb, ""),
        fmt_opt(s.min_free_zero_gb, ""),
        if s.standby_squeeze_count > 0 {
            "SQUEEZE"
        } else {
            "HEALTHY"
        }
    );
    let _ = writeln!(
        md,
        "| **RAM 已用 / Commit** | **{} GB** ({}%) | {} GB ({}%) | Max=**{} GB** ({}%) · Comp均值={}MB | {cm_run} | {} |\n",
        fmt_opt(s.latest_used_gb, ""),
        fmt_opt(s.latest_commit_pct, ""),
        fmt_opt(s.avg_used_gb, ""),
        fmt_opt(s.avg_commit_pct, ""),
        fmt_opt(s.max_used_gb, ""),
        fmt_opt(s.max_commit_pct, ""),
        s.avg_comp_mb,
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
            _ => {
                #[cfg(windows)]
                {
                    maint_win32::memory_pdh::query_os_memory_quick().ok()
                }
                #[cfg(not(windows))]
                {
                    None
                }
            }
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
        for hr in hs.iter().rev().take(16) {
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

/// Bounded JSON summary matching `Invoke-MemCacheReport.ps1 -AgentSummary` (<= 3800 chars).
#[must_use]
pub fn format_mem_cache_agent_summary(built: &BuiltMemCacheReport, out_dir: &Path) -> String {
    let an = &built.analytics;
    let map_h = |take_n: usize| -> Vec<Value> {
        let skip = an.hourly_series.len().saturating_sub(take_n);
        an.hourly_series[skip..]
            .iter()
            .map(|h| {
                json!({
                    "hr": h.label, "n": h.samples, "cHit": h.avg_copy_hit_pct,
                    "cP10": h.p10_copy_hit_pct, "sHit": h.avg_soft_hit_pct,
                    "uMaxG": h.max_used_gb, "sbMinG": h.min_standby_gb,
                    "pinMax": h.max_pages_in_sec, "sp": h.spike_cnt,
                    "reg": h.dominant_regime, "drv": h.top_driver,
                })
            })
            .collect()
    };
    let map_d = |take_n: usize| -> Vec<Value> {
        let skip = an.daily_series.len().saturating_sub(take_n);
        an.daily_series[skip..]
            .iter()
            .map(|d| {
                json!({
                    "day": d.day, "n": d.samples, "cHit": d.avg_copy_hit_pct,
                    "sHit": d.avg_soft_hit_pct, "lowCnt": d.low_hit_cnt,
                    "hfCnt": d.hard_fault_cnt, "uMaxG": d.max_used_gb,
                    "sbMinG": d.min_standby_gb, "bootG": d.core_boot_gb,
                })
            })
            .collect()
    };
    let map_drv = |take_n: usize| -> Vec<Value> {
        an.top_drivers
            .iter()
            .take(take_n)
            .map(|d| {
                json!({
                    "fam": d.family, "hit": d.trend_hits, "sp": d.spike_hits,
                    "low": d.low_hit_hits, "avgM": d.avg_priv_mb, "maxM": d.max_priv_mb,
                })
            })
            .collect()
    };
    let map_sp = |take_n: usize| -> Vec<Value> {
        an.recent_spikes
            .iter()
            .take(take_n)
            .map(|sp| {
                let top_s = if sp.top_procs.chars().count() > 75 {
                    let mut t: String = sp.top_procs.chars().take(72).collect();
                    t.push_str("...");
                    t
                } else {
                    sp.top_procs.to_string()
                };
                let mut m = Map::new();
                m.insert("ts".to_owned(), json!(sp.ts));
                m.insert("trig".to_owned(), json!(sp.triggers.join(",")));
                m.insert("uG".to_owned(), json!(sp.used_gb));
                m.insert("comP".to_owned(), json!(sp.commit_pct));
                m.insert("sbG".to_owned(), json!(sp.standby_gb));
                m.insert("pin".to_owned(), json!(sp.pages_in_sec));
                m.insert("cHit".to_owned(), json!(sp.copy_hit_pct));
                m.insert("sHit".to_owned(), json!(sp.soft_hit_pct));
                m.insert("top".to_owned(), json!(top_s));
                if !sp.top_io.is_empty() {
                    m.insert("io".to_owned(), json!(sp.top_io));
                }
                Value::Object(m)
            })
            .collect()
    };
    let trend_p = maint_core::OutPaths::new(out_dir).runtime_trend();
    let build = |h_n: usize, d_n: usize, drv_n: usize, sp_n: usize, ins_n: usize| -> String {
        let ins_v: Vec<&McInsight> = an.insights.iter().take(ins_n).collect();
        serde_json::to_string(&json!({
            "v": an.schema_version,
            "ts": an.generated_at,
            "contract": an.contract,
            "hours": an.window_hours,
            "verdict": an.verdict,
            "healthy": an.healthy,
            "summary": an.summary,
            "slopes": an.slopes,
            "hourly": map_h(h_n),
            "daily": map_d(d_n),
            "topDrivers": map_drv(drv_n),
            "spikes": map_sp(sp_n),
            "insights": ins_v,
            "reports": {
                "json": built.json_path.display().to_string(),
                "md": built.md_path.display().to_string(),
                "trend": trend_p.display().to_string(),
            }
        }))
        .unwrap_or_default()
    };
    let mut s = build(8, 5, 4, 3, 5);
    if s.chars().count() > 3800 {
        s = build(6, 4, 4, 2, 5);
        if s.chars().count() > 3800 {
            s = build(4, 4, 3, 2, 3);
        }
    }
    s
}
