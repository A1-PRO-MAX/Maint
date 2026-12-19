use super::ReportBuildInput;
use super::bridge::MemoryBridgeSummary;
use maint_core::error::Result;
use maint_core::math::{fmt_commas_u64, fmt_commas_usd, round_n};
use maint_core::sync::write_atomic_utf8;
use maint_sessions::protobuf_sessions::{AgentCandidates, gb_f, mb_f};
use serde_json::Value;

pub(super) struct MarkdownReportData<'a> {
    pub inp: &'a ReportBuildInput<'a>,
    pub gen_at: &'a str,
    pub tot_l: u64,
    pub tot_p: u64,
    pub tot_f: u64,
    pub tot_c: u64,
    pub tot_sess: usize,
    pub tot_dist: usize,
    pub tot_new: usize,
    pub high_sig_total: usize,
    pub tot_gob: usize,
    pub mem_bridge: &'a MemoryBridgeSummary,
    pub mp_mem_total: usize,
    pub mp_mem_project: usize,
    pub mp_mem_global: usize,
    pub primary_cands: &'a AgentCandidates,
    pub primary_safe_bytes: u64,
    pub other_compact_count: usize,
    pub other_compact_mb: f64,
    pub other_est_save: f64,
    pub agent_cache_tot_mb: f64,
    pub top_ws: &'a [Value],
}

pub(super) fn write_sessions_markdown_report(d: &MarkdownReportData<'_>) -> Result<()> {
    let inp = d.inp;
    let primary_safe_mb = round_n(mb_f(d.primary_safe_bytes), 1);
    let ta = &inp.tok_res.report.all_time;
    let t30 = &inp.tok_res.report.last30d;
    let mut md = vec![
        format!("# 全机 AI 编程助手会话治理与工程记忆分析报告 ({})", inp.mode),
        format!("- 生成时间：{}", d.gen_at),
        format!(
            "- 全机总量：**{} GB** 实占 / **{} GB** 逻辑（NTFS 已无损省 **{} GB**，已压文件={}/{})",
            gb_f(d.tot_p),
            gb_f(d.tot_l),
            gb_f(d.tot_l.saturating_sub(d.tot_p)),
            d.tot_c,
            d.tot_f,
        ),
        format!(
            "- 覆盖助手：**{} 类** ｜ 会话总数：**{}** ｜ 已提纯(Dialogue-V3)：**{}**（新增 {}，高信号 Root 工程={}）｜ 网关缓存命中：**{}**",
            inp.agent_stats.len(),
            d.tot_sess,
            d.tot_dist,
            d.tot_new,
            d.high_sig_total,
            d.tot_gob,
        ),
        format!(
            "- Token 与请求台账（含 gateway + log 持久化）：全量 **{}** 次请求 ｜ `In`={} ｜ `Out`={} ｜ `CacheRead`={}（命中 **{}%**）｜ Cost=**\\${}**（近 30d **{}** req / **\\${}**）",
            fmt_commas_u64(ta.requests.max(0) as u64),
            fmt_commas_u64(ta.in_tokens.max(0) as u64),
            fmt_commas_u64(ta.out_tokens.max(0) as u64),
            fmt_commas_u64(ta.cache_read_tokens.max(0) as u64),
            ta.cache_hit_pct,
            fmt_commas_usd(ta.cost_usd),
            fmt_commas_u64(t30.requests.max(0) as u64),
            fmt_commas_usd(t30.cost_usd),
        ),
        format!(
            "- 工程记忆桥状态：现存活跃记忆 **{}** 条（{} 个项目库，向量已索引 {} / 未索引 {}{}）｜ 网关记忆索引：**{}** 条（只读计数：工程={} / 全局={}）",
            d.mem_bridge.active_total,
            d.mem_bridge.dbs.len(),
            d.mem_bridge.vec_total,
            d.mem_bridge.unindexed_total,
            if d.mem_bridge.unindexed_warning { " [WARN:未建向量索引]" } else { "" },
            d.mp_mem_total,
            d.mp_mem_project,
            d.mp_mem_global,
        ),
        String::new(),
        "## 各编程助手明细".to_owned(),
        "| 助手 | 会话 (Root) | 已提纯 | 逻辑 (MB) | 实占 (MB) | 已压省 (MB) | 待LZX冷数据 (MB) | 网关缓存 |".to_owned(),
        "|---|---:|---:|---:|---:|---:|---:|---:|".to_owned(),
    ];
    for s in inp.agent_stats {
        md.push(format!(
            "| `{}` | {} ({}) | {} | {} | {} | {} | {} | {} |",
            s.agent,
            s.sessions,
            s.roots,
            s.distilled,
            mb_f(s.logical_bytes),
            mb_f(s.physical_bytes),
            mb_f(s.logical_bytes.saturating_sub(s.physical_bytes)),
            mb_f(s.candidates.compact_logical),
            s.gateway_cache_matched
        ));
    }
    md.extend([
        String::new(),
        "## 非破坏压缩与可选回收候选".to_owned(),
        format!(
            "- `otherAgentsNtfsCompactGt3d` (其它已配置助手冷库/JSONL)：**{}** 文件 / **{} MB**（LZX 预计无损省 ~{} MB）",
            d.other_compact_count,
            d.other_compact_mb,
            d.other_est_save,
        ),
        format!(
            "- `gatewayRequestArchive` (`request-archive` 总实占 {} MB)：待压缩(3~{}d)=**{}** 文件 ({} MB) ｜ >{}d 可删=**{}** 文件 ({} MB)",
            inp.ra_cands.total_physical_mb,
            inp.ra_prune_days as i64,
            inp.ra_cands.compact_count,
            inp.ra_cands.compact_target_logical_mb,
            inp.ra_prune_days as i64,
            inp.ra_cands.prune_files_count,
            inp.ra_cands.prune_physical_mb
        ),
        format!(
            "- `agentCacheAndRollout` (IDE/Agent 客户端缓存 + >14d 模型日志)：**{} MB**",
            d.agent_cache_tot_mb,
        ),
        format!(
            "- 会话子树安全可删合计：**{primary_safe_mb} MB**（含 logs/chunks {} MB + >=7d 非上传媒体 {} MB + transcript_full {} MB）",
            mb_f(d.primary_cands.logs_chunks_bytes),
            mb_f(d.primary_cands.brain_media_bytes),
            mb_f(d.primary_cands.tf_bytes)
        ),
        String::new(),
        "## Top 12 活跃开发工作区".to_owned(),
        "| 工作区 | 会话 (Root/高信号) | 实占 (MB) | Tokens (In / Out) | 涉及助手 |".to_owned(),
        "|---|---:|---:|---:|---|".to_owned(),
    ]);
    for tw in d.top_ws.iter().take(12) {
        let ws_n = tw.get("workspace").and_then(Value::as_str).unwrap_or("");
        let ss = tw.get("sessions").and_then(Value::as_u64).unwrap_or(0);
        let rt = tw.get("roots").and_then(Value::as_u64).unwrap_or(0);
        let hs = tw
            .get("highSignalRoots")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let pm = tw.get("physicalMb").and_then(Value::as_f64).unwrap_or(0.0);
        let it = tw
            .get("inTokens")
            .and_then(Value::as_i64)
            .unwrap_or(0)
            .max(0) as u64;
        let ot = tw
            .get("outTokens")
            .and_then(Value::as_i64)
            .unwrap_or(0)
            .max(0) as u64;
        let ags = tw
            .get("agents")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .collect::<Vec<_>>()
                    .join(", ")
            })
            .unwrap_or_default();
        md.push(format!(
            "| `{ws_n}` | {ss} ({rt}/{hs}) | {pm} | {} / {} | {ags} |",
            fmt_commas_u64(it),
            fmt_commas_u64(ot)
        ));
    }
    write_atomic_utf8(
        &inp.sess_dir
            .join(maint_core::config::catalog::FILE_SESSIONS_ANALYTICS_LATEST_MD),
        &format!("{}\n", md.join("\n")),
    )
}
