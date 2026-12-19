use super::transcript_types::{
    PlannerLine, TRANSCRIPT_CACHE_VER, TranscriptCacheEntry, process_tool_calls_into,
};
use maint_core::config::AgentAdapterSpec;
use maint_core::{FastHashMap, StringInterner};
use maint_sessions::usage_ledger::now_unix_secs;
use std::fs::File;
use std::path::Path;
use std::sync::OnceLock;

fn planner_finder() -> &'static memchr::memmem::Finder<'static> {
    static F: OnceLock<memchr::memmem::Finder<'static>> = OnceLock::new();
    F.get_or_init(|| memchr::memmem::Finder::new(b"\"PLANNER_RESPONSE\""))
}

pub(super) fn parse_one_transcript(
    tpath: &Path,
    size: u64,
    mtime: f64,
    tracked_batch_tools: &[String],
) -> TranscriptCacheEntry {
    let mut rec = TranscriptCacheEntry {
        schema: TRANSCRIPT_CACHE_VER,
        size,
        mtime,
        ..Default::default()
    };
    let finder = planner_finder();
    let Ok(f) = File::open(tpath) else { return rec };
    let _ = maint_core::for_each_line_memchr(f, |_, line_bytes| {
        if finder.find(line_bytes).is_none() {
            return;
        }
        let Ok(pl) = maint_core::from_json_bytes::<PlannerLine<'_>>(line_bytes) else {
            return;
        };
        rec.steps += 1;
        rec.sum_in += pl.input_tokens;
        rec.sum_cache += pl.cache_read_tokens;
        process_tool_calls_into(&pl.tool_calls.0, tracked_batch_tools, &mut rec);
    });
    rec
}

#[derive(Clone, Copy, Default)]
pub(super) struct SkillAggRow {
    pub(super) all: usize,
    pub(super) r30d: usize,
    pub(super) r14d: usize,
    pub(super) sessions: usize,
}

#[derive(Clone, Copy, Default)]
pub(super) struct SubAggRow {
    pub(super) all: usize,
    pub(super) r30d: usize,
    pub(super) sessions: usize,
}

#[derive(Clone, Copy, Default)]
pub(super) struct McpAggRow {
    pub(super) all: usize,
    pub(super) r30d: usize,
}

pub(super) struct TranscriptAgg {
    pub(super) sessions_total: usize,
    pub(super) sessions_30d: usize,
    pub(super) steps_30d: usize,
    pub(super) sum_in_30d: i64,
    pub(super) sum_cache_30d: i64,
    pub(super) batch_tool_calls_30d: usize,
    pub(super) batch_tool_ops_30d: usize,
    pub(super) batch_tool_cli_calls_30d: usize,
    skill_interner: StringInterner,
    skill_rows: Vec<SkillAggRow>,
    sub_interner: StringInterner,
    sub_rows: Vec<SubAggRow>,
    mcp_interner: StringInterner,
    mcp_rows: Vec<McpAggRow>,
}

impl TranscriptAgg {
    fn new() -> Self {
        Self {
            sessions_total: 0,
            sessions_30d: 0,
            steps_30d: 0,
            sum_in_30d: 0,
            sum_cache_30d: 0,
            batch_tool_calls_30d: 0,
            batch_tool_ops_30d: 0,
            batch_tool_cli_calls_30d: 0,
            skill_interner: StringInterner::with_capacity(512, 32),
            skill_rows: Vec::new(),
            sub_interner: StringInterner::with_capacity(256, 16),
            sub_rows: Vec::new(),
            mcp_interner: StringInterner::with_capacity(1024, 64),
            mcp_rows: Vec::new(),
        }
    }

    #[inline]
    pub(super) fn skill_stats(&self, name: &str) -> SkillAggRow {
        self.skill_interner
            .get(name)
            .and_then(|id| self.skill_rows.get(id.0 as usize).copied())
            .unwrap_or_default()
    }

    #[inline]
    pub(super) fn sub_stats(&self, preset: &str) -> SubAggRow {
        self.sub_interner
            .get(preset)
            .and_then(|id| self.sub_rows.get(id.0 as usize).copied())
            .unwrap_or_default()
    }

    pub(super) fn sum_mcp_matching(&self, needle_lower: &str) -> (usize, usize) {
        let mut c30 = 0usize;
        let mut call = 0usize;
        for (id, name_lower) in self.mcp_interner.iter() {
            if name_lower.contains(needle_lower)
                && let Some(row) = self.mcp_rows.get(id.0 as usize)
            {
                c30 += row.r30d;
                call += row.all;
            }
        }
        (c30, call)
    }
}

/// Pure read-only transcript telemetry collector (reads optional transcript cache, zero disk writes).
pub(super) fn collect_transcript_telemetry(
    home: &Path,
    adapters: &[AgentAdapterSpec],
    cache_path: &Path,
    rolling_days: i64,
    recent_days: i64,
    tracked_batch_tools: &[String],
) -> (TranscriptAgg, usize) {
    let roam_app = maint_core::host_user_dirs().config_dir;
    let mut brain_dirs: Vec<std::path::PathBuf> = Vec::new();
    for ad in adapters {
        if !ad.enabled || !ad.kind.eq_ignore_ascii_case("antigravity") {
            continue;
        }
        for raw_sp in &ad.store_paths {
            let b = crate::adapters::expand_adapter_path(raw_sp, home, &roam_app).join("brain");
            if b.is_dir() && !brain_dirs.contains(&b) {
                brain_dirs.push(b);
            }
        }
    }
    let cache: FastHashMap<String, TranscriptCacheEntry> = if brain_dirs.is_empty() {
        FastHashMap::default()
    } else {
        maint_core::sync::read_json_no_bom(cache_path).unwrap_or_default()
    };

    let now = now_unix_secs();
    let mut agg = TranscriptAgg::new();
    if brain_dirs.is_empty() {
        return (agg, 0);
    }
    use rayon::prelude::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    let mut entries: Vec<(String, std::path::PathBuf, u64, f64)> = Vec::new();
    for brain_dir in brain_dirs {
        if let Ok(rd) = std::fs::read_dir(&brain_dir) {
            for ent in rd.flatten() {
                let conv_dir = ent.path();
                let tpath = conv_dir
                    .join(".system_generated")
                    .join("logs")
                    .join("transcript.jsonl");
                let Ok(meta) = std::fs::metadata(&tpath) else {
                    continue;
                };
                if !meta.is_file() {
                    continue;
                }
                let sz = meta.len();
                let mt = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_secs_f64())
                    .unwrap_or(0.0);
                let cid = conv_dir
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("")
                    .to_owned();
                entries.push((cid, tpath, sz, mt));
            }
        }
    }

    let fresh_counter = AtomicUsize::new(0);
    let resolved: Vec<(String, f64, TranscriptCacheEntry)> =
        crate::pool::run_in_default_bounded_pool(|| {
            entries
                .into_par_iter()
                .map(|(cid, tpath, sz, mt)| {
                    let rec = match cache.get(&cid) {
                        Some(c)
                            if c.schema == TRANSCRIPT_CACHE_VER
                                && c.size == sz
                                && (c.mtime - mt).abs() < 0.01 =>
                        {
                            c.clone()
                        }
                        _ => {
                            fresh_counter.fetch_add(1, Ordering::Relaxed);
                            parse_one_transcript(&tpath, sz, mt, tracked_batch_tools)
                        }
                    };
                    (cid, mt, rec)
                })
                .collect()
        });
    let parsed_fresh = fresh_counter.load(Ordering::Relaxed);

    for (_cid, mt, rec) in resolved {
        let age_days = (now - mt) / 86_400.0;
        let in_roll = age_days <= rolling_days as f64;
        let in_recent = age_days <= recent_days as f64;
        agg.sessions_total += 1;
        if in_roll {
            agg.sessions_30d += 1;
            agg.steps_30d += rec.steps;
            agg.sum_in_30d += rec.sum_in;
            agg.sum_cache_30d += rec.sum_cache;
            agg.batch_tool_calls_30d += rec.batch_tool_calls;
            agg.batch_tool_ops_30d += rec.batch_tool_logical_ops;
            agg.batch_tool_cli_calls_30d += rec.batch_tool_cli_calls;
        }
        for (sk, cnt) in &rec.skill_reads {
            let id = agg.skill_interner.intern(sk).0 as usize;
            if id >= agg.skill_rows.len() {
                agg.skill_rows.resize_with(id + 1, SkillAggRow::default);
            }
            let row = &mut agg.skill_rows[id];
            row.all += *cnt;
            row.sessions += 1;
            if in_roll {
                row.r30d += *cnt;
            }
            if in_recent {
                row.r14d += *cnt;
            }
        }
        for (sb, cnt) in &rec.subagent_calls {
            let id = agg.sub_interner.intern(sb).0 as usize;
            if id >= agg.sub_rows.len() {
                agg.sub_rows.resize_with(id + 1, SubAggRow::default);
            }
            let row = &mut agg.sub_rows[id];
            row.all += *cnt;
            row.sessions += 1;
            if in_roll {
                row.r30d += *cnt;
            }
        }
        let mut mcp_lower = String::new();
        for (mc, cnt) in &rec.mcp_calls {
            let key = if mc.bytes().any(|b| b.is_ascii_uppercase()) {
                mcp_lower.clear();
                mcp_lower.push_str(mc);
                mcp_lower.make_ascii_lowercase();
                mcp_lower.as_str()
            } else {
                mc.as_str()
            };
            let id = agg.mcp_interner.intern(key).0 as usize;
            if id >= agg.mcp_rows.len() {
                agg.mcp_rows.resize_with(id + 1, McpAggRow::default);
            }
            let row = &mut agg.mcp_rows[id];
            row.all += *cnt;
            if in_roll {
                row.r30d += *cnt;
            }
        }
    }

    (agg, parsed_fresh)
}
