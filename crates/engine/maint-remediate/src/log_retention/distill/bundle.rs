use maint_core::config::LoggingPolicy;
use maint_core::error::Result;
use maint_core::logging::get_line_utc;
use maint_core::net_url::sanitize_path_component;
use maint_core::redaction::redact_text;
use maint_core::sync::write_atomic_utf8;
use maint_core::truncate_chars_ellipsis;
use maint_core::{TimeDelta, UtcTimestamp};
use maint_observe::logs::tail_reader::{
    compile_opt_regex, noise_context_rx, read_first_lines, read_tail_lines,
};
use maint_observe::logs::types::{
    DayOriginGroup, DistillFileCursor, DistillIndex, DistillStatsEntry, IncidentMeta,
    IncidentsIndex, SigAgg, SpikeRow,
};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub(super) struct BundleEmitCtx<'a> {
    pub cfg: &'a LoggingPolicy,
    pub inc_dir: &'a Path,
    pub adj_days: i64,
    pub max_bytes: usize,
    pub spike_rows: &'a [SpikeRow],
    pub win_log_candidates: &'a [(UtcTimestamp, PathBuf)],
    pub win_extra_candidates: &'a [(UtcTimestamp, PathBuf)],
}

pub(super) fn emit_incident_bundles(
    ctx: &BundleEmitCtx<'_>,
    anoms_by_day: &BTreeMap<String, DayOriginGroup>,
    seen_keys: &mut maint_core::FastHashSet<String>,
    seen_stats: &mut maint_core::FastHashMap<String, DistillStatsEntry>,
    inc_meta_map: &mut BTreeMap<String, IncidentMeta>,
) -> Result<(usize, usize)> {
    let mut created = 0usize;
    let mut skipped = 0usize;
    let ext_noise_rx = compile_opt_regex(&ctx.cfg.distill.external_noise_regex);
    let max_files = ctx.cfg.distill.max_context_files.max(1);
    let tail_lines = ctx.cfg.distill.context_tail_lines.max(1);
    let noise_rx = noise_context_rx();

    for (dk, grp) in anoms_by_day {
        let dk_low = dk.to_ascii_lowercase();
        let safe_origin = sanitize_path_component(&grp.origin);
        let bundle_name = format!("incident-{}-{safe_origin}.md", grp.day_str);
        let bundle_path = ctx.inc_dir.join(&bundle_name);

        let mut sorted_sigs: Vec<&SigAgg> = grp.sig_map.values().collect();
        sorted_sigs.sort_by_key(|a| std::cmp::Reverse(a.count));
        let top_sig = sorted_sigs
            .first()
            .map(|s| truncate_chars_ellipsis(&s.signature, 160))
            .unwrap_or_default();
        let dom_list: Vec<String> = grp.domains.iter().cloned().collect();

        let mut needs_refresh = true;
        if seen_keys.contains(&dk_low) && bundle_path.is_file() {
            let head_txt = read_first_lines(&bundle_path, 10);
            let is_v4 = head_txt.contains("领域分类：");
            if let Some(prev_st) = seen_stats.get(&dk_low)
                && is_v4
                && prev_st.hits_raw == grp.raw_hits
                && prev_st.hits_unique == sorted_sigs.len()
            {
                needs_refresh = false;
            }
        }
        if !needs_refresh {
            skipped += 1;
            inc_meta_map.entry(dk_low).or_insert_with(|| {
                let mtime_utc = std::fs::metadata(&bundle_path)
                    .ok()
                    .and_then(|m| m.modified().ok())
                    .map(|t| UtcTimestamp::from(t).to_iso_z())
                    .unwrap_or_default();
                IncidentMeta {
                    id: dk.clone(),
                    day: grp.day_str.clone(),
                    origin: grp.origin.clone(),
                    domains: dom_list,
                    hits_raw: grp.raw_hits,
                    hits_unique: sorted_sigs.len(),
                    top_signature: top_sig,
                    bundle_file: bundle_name,
                    mtime_utc,
                }
            });
            continue;
        }

        let win_start = grp.day_utc - TimeDelta::days(ctx.adj_days);
        let win_end = grp.day_utc + TimeDelta::days(ctx.adj_days + 1);
        let now_utc_str = maint_core::now_iso_utc();

        let mut sb = String::with_capacity(4096);
        sb.push_str(&format!(
            "# 异常日志提纯事故包 ({} · {})\n",
            grp.day_str, grp.origin
        ));
        sb.push_str(&format!(
            "- 提取时间：{now_utc_str} ｜ 相邻窗口：**±{} 天** ｜ 领域分类：**{}** ｜ 原始命中：**{}** → 去重签名：**{}**\n\n",
            ctx.adj_days,
            dom_list.join(","),
            grp.raw_hits,
            sorted_sigs.len()
        ));
        let top_show = sorted_sigs.len().min(25);
        sb.push_str(&format!("## 去重异常签名 Top {top_show}\n```text\n"));
        for sg in sorted_sigs.iter().take(25) {
            let t_range = format!("{}..{}", sg.first_utc.to_hms(), sg.last_utc.to_hms());
            let ops: Vec<&str> = sg.op_ids.iter().take(2).map(String::as_str).collect();
            let op_frag = if ops.is_empty() {
                String::new()
            } else {
                format!(" | op={}", ops.join(","))
            };
            sb.push_str(&format!(
                "[x{} | {} | {t_range}{op_frag}] {}\n",
                sg.count, sg.domain, sg.sample
            ));
        }
        sb.push_str("```\n");

        let mut matched_idx = Vec::new();
        if !ctx.spike_rows.is_empty() {
            let win15 = TimeDelta::minutes(15);
            let mut mark = vec![false; ctx.spike_rows.len()];
            for sg in &sorted_sigs {
                for center in [sg.first_utc, sg.last_utc] {
                    let lo = center - win15;
                    let hi = center + win15;
                    let start = ctx.spike_rows.partition_point(|sp| sp.utc < lo);
                    for (idx, sp) in ctx.spike_rows[start..].iter().enumerate() {
                        if sp.utc > hi {
                            break;
                        }
                        mark[start + idx] = true;
                    }
                }
            }
            for (i, is_hit) in mark.into_iter().enumerate() {
                if is_hit {
                    matched_idx.push(i);
                }
            }
        }
        let corr_spikes: Vec<&SpikeRow> = maint_core::select_top_k_unstable_by(
            matched_idx.into_iter().map(|i| &ctx.spike_rows[i]),
            5,
            |a, b| b.utc.cmp(&a.utc),
        );
        if !corr_spikes.is_empty() {
            sb.push_str("\n## 关联硬件突刺现场 (±15 分钟)\n```text\n");
            for cs in corr_spikes {
                let ts_s = if cs.ts_iso.is_empty() {
                    cs.data.ts.as_str()
                } else {
                    cs.ts_iso.as_str()
                };
                let trig_s = cs.data.triggers.join(",");
                let m_part = cs
                    .data
                    .mem
                    .as_ref()
                    .map(|m| {
                        format!(
                            "MEM={}GB(Commit={}%,Standby={}GB,rtOk={})",
                            m.used_gb,
                            m.commit_pct,
                            m.standby_gb,
                            m.rt_ok.unwrap_or(false)
                        )
                    })
                    .unwrap_or_default();
                let c_part = cs
                    .data
                    .cpu
                    .as_ref()
                    .map(|c| format!("CPU={}% (Q={})", c.load_pct, c.queue))
                    .unwrap_or_default();
                let g_part = cs
                    .data
                    .gpu
                    .as_ref()
                    .map(|g| format!("GPU={}C/{}%", g.temp_c, g.vram_pct))
                    .unwrap_or_default();
                let d_part = cs
                    .data
                    .disk
                    .as_ref()
                    .map(|d| format!("DiskLat={}ms", d.max_lat_ms))
                    .unwrap_or_default();
                sb.push_str(&format!(
                    "[{ts_s} | {trig_s}] {m_part} {c_part} {g_part} {d_part}\n"
                ));
            }
            sb.push_str("```\n");
        }

        sb.push_str(&format!("\n## 降噪上下文切片 (±{} 天)\n", ctx.adj_days));
        let mut win_items: Vec<(UtcTimestamp, PathBuf)> = ctx
            .win_log_candidates
            .iter()
            .filter(|(dt, _)| *dt >= win_start && *dt <= win_end)
            .take(6)
            .cloned()
            .collect();
        for (dt, p) in ctx.win_extra_candidates {
            if *dt >= win_start && *dt <= win_end {
                win_items.push((*dt, p.clone()));
            }
        }
        win_items.sort_unstable_by_key(|a| std::cmp::Reverse(a.0));
        let mut seen_win_paths: maint_core::FastHashSet<String> = Default::default();
        win_items.retain(|(_, p)| seen_win_paths.insert(p.to_string_lossy().to_ascii_lowercase()));

        for (dt, wf) in win_items.into_iter().take(max_files) {
            if sb.len() >= ctx.max_bytes.saturating_sub(2048) {
                break;
            }
            let mut raw_lines: Vec<String> =
                if wf.extension().and_then(|s| s.to_str()) == Some("gz") {
                    let mut ring = std::collections::VecDeque::with_capacity(tail_lines.min(1024));
                    let _ = maint_core::logging::for_each_any_log_line(&wf, |l| {
                        if !l.is_empty()
                            && noise_rx.is_none_or(|rx| !rx.is_match(l.as_bytes()))
                            && ext_noise_rx.as_ref().is_none_or(|rx| !rx.is_match(l))
                        {
                            if tail_lines > 0 && ring.len() >= tail_lines {
                                ring.pop_front();
                            }
                            ring.push_back(l.to_owned());
                        }
                    });
                    ring.into_iter().collect()
                } else {
                    read_tail_lines(&wf, tail_lines)
                        .into_iter()
                        .filter(|l| {
                            !l.is_empty()
                                && noise_rx.is_none_or(|rx| !rx.is_match(l.as_bytes()))
                                && ext_noise_rx.as_ref().is_none_or(|rx| !rx.is_match(l))
                        })
                        .collect()
                };
            if raw_lines.len() > tail_lines {
                raw_lines = raw_lines.split_off(raw_lines.len() - tail_lines);
            }
            if raw_lines.is_empty() {
                continue;
            }
            let wf_name = wf.file_name().and_then(|s| s.to_str()).unwrap_or("file");
            sb.push_str(&format!("### {wf_name} ({})\n```text\n", dt.to_iso_z()));
            for rl in raw_lines {
                let lu = get_line_utc(&rl, dt);
                if lu >= win_start && lu <= win_end {
                    sb.push_str(&redact_text(&rl));
                    sb.push('\n');
                }
                if sb.len() >= ctx.max_bytes.saturating_sub(512) {
                    break;
                }
            }
            sb.push_str("```\n");
        }

        write_atomic_utf8(&bundle_path, &sb)?;
        seen_keys.insert(dk_low.clone());
        seen_stats.insert(
            dk_low.clone(),
            DistillStatsEntry {
                hits_raw: grp.raw_hits,
                hits_unique: sorted_sigs.len(),
                updated_utc: now_utc_str.clone(),
            },
        );
        created += 1;
        inc_meta_map.insert(
            dk_low,
            IncidentMeta {
                id: dk.clone(),
                day: grp.day_str.clone(),
                origin: grp.origin.clone(),
                domains: dom_list,
                hits_raw: grp.raw_hits,
                hits_unique: sorted_sigs.len(),
                top_signature: top_sig,
                bundle_file: bundle_name,
                mtime_utc: now_utc_str,
            },
        );
    }
    Ok((created, skipped))
}

pub(super) struct BundleIndexWriteCtx<'a> {
    pub cfg: &'a LoggingPolicy,
    pub inc_dir: &'a Path,
    pub idx_path: &'a Path,
    pub s_idx_path: &'a Path,
    pub prev_idx: Option<&'a DistillIndex>,
    pub prev_s_idx: Option<&'a IncidentsIndex>,
    pub seen_keys: maint_core::FastHashSet<String>,
    pub seen_stats: maint_core::FastHashMap<String, DistillStatsEntry>,
    pub next_cursors: BTreeMap<String, DistillFileCursor>,
    pub inc_meta_map: BTreeMap<String, IncidentMeta>,
}

pub(super) fn prune_bundles_and_write_indices(ctx: BundleIndexWriteCtx<'_>) -> Result<()> {
    let BundleIndexWriteCtx {
        cfg,
        inc_dir,
        idx_path,
        s_idx_path,
        prev_idx,
        prev_s_idx,
        seen_keys,
        seen_stats,
        next_cursors,
        inc_meta_map,
    } = ctx;
    let mut live_bundle_names: maint_core::FastHashSet<String> = maint_core::FastHashSet::default();
    if let Ok(rd) = std::fs::read_dir(inc_dir) {
        let mut bundles: Vec<(String, std::time::SystemTime, PathBuf, String)> = rd
            .flatten()
            .filter_map(|e| {
                let p = e.path();
                let name = p.file_name()?.to_string_lossy().into_owned();
                if p.is_file() && name.starts_with("incident-") && name.ends_with(".md") {
                    let day_key = name
                        .get(9..19)
                        .filter(|s| s.bytes().filter(|&b| b == b'-').count() == 2)
                        .unwrap_or("0000-00-00")
                        .to_owned();
                    let mt = e
                        .metadata()
                        .ok()
                        .and_then(|m| m.modified().ok())
                        .unwrap_or(std::time::SystemTime::UNIX_EPOCH);
                    Some((day_key, mt, p, name.to_ascii_lowercase()))
                } else {
                    None
                }
            })
            .collect();
        bundles.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
        for (idx, (_, _, p, low_name)) in bundles.into_iter().enumerate() {
            if idx < cfg.distill.max_bundle_count
                || (std::fs::remove_file(&p).is_err() && p.is_file())
            {
                live_bundle_names.insert(low_name);
            }
        }
    }

    let mut live_meta: Vec<IncidentMeta> = inc_meta_map
        .into_values()
        .filter(|im| live_bundle_names.contains(&im.bundle_file.to_ascii_lowercase()))
        .collect();
    live_meta.sort_by(|a, b| b.day.cmp(&a.day));

    let now_iso = maint_core::now_iso_utc();
    let mut extracted_days: Vec<String> = seen_keys.into_iter().collect();
    extracted_days.sort();
    let mut stats_btree = BTreeMap::new();
    for (k, v) in seen_stats {
        stats_btree.insert(k, v);
    }
    let idx_unchanged = idx_path.is_file()
        && prev_idx.is_some_and(|p| {
            p.schema == 2
                && p.extracted_days == extracted_days
                && p.extracted_stats == stats_btree
                && p.file_cursors == next_cursors
        });
    if !idx_unchanged {
        let idx_out = DistillIndex {
            schema: 2,
            updated_utc: now_iso.clone(),
            extracted_days,
            extracted_stats: stats_btree,
            file_cursors: next_cursors,
        };
        let mut idx_json = maint_core::to_pretty_json(&idx_out)?;
        idx_json.push('\n');
        write_atomic_utf8(idx_path, &idx_json)?;
    }

    let s_idx_unchanged = s_idx_path.is_file()
        && prev_s_idx.is_some_and(|p| {
            p.schema == 3 && p.total_bundles == live_meta.len() && p.incidents == live_meta
        });
    if s_idx_unchanged {
        if let Ok(f) = std::fs::File::options().write(true).open(s_idx_path) {
            let _ = f.set_modified(std::time::SystemTime::now());
        }
    } else {
        let s_idx_out = IncidentsIndex {
            schema: 3,
            updated_utc: now_iso,
            total_bundles: live_meta.len(),
            incidents: live_meta,
        };
        let mut s_idx_json = maint_core::to_pretty_json(&s_idx_out)?;
        s_idx_json.push('\n');
        write_atomic_utf8(s_idx_path, &s_idx_json)?;
    }
    Ok(())
}
