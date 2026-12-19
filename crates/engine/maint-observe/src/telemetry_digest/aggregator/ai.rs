use super::super::types::{
    CurvePoint, CurveThreshold, DigestAiAgentSlice, DigestAiDomain, QuantitativeCurve,
};
use super::super::window::ComputedWindowBounds;
use super::{short_bucket_label, summarize_series};
use maint_core::OutPaths;
use maint_core::math::round_n;
use serde::Deserialize;
use std::collections::BTreeMap;
use std::path::Path;

struct AiBucketSample {
    cache_hit_ratio: Option<f64>,
    cost_usd: Option<f64>,
    requests: Option<f64>,
}

fn build_ai_curves(
    win: &ComputedWindowBounds,
    buckets: &BTreeMap<String, AiBucketSample>,
    prev_cache_hit_ratio: Option<f64>,
    prev_cost_usd: Option<f64>,
) -> Vec<QuantitativeCurve> {
    let mut hit_pts = Vec::with_capacity(win.resolved.bucket_keys.len());
    let mut cost_pts = Vec::with_capacity(win.resolved.bucket_keys.len());
    for bk in &win.resolved.bucket_keys {
        let lbl = short_bucket_label(bk, &win.bucket_kind);
        let entry = buckets.get(bk);
        hit_pts.push(CurvePoint {
            bucket: bk.clone(),
            label: lbl.clone(),
            value: entry.and_then(|e| e.cache_hit_ratio.map(|v| round_n(v, 4))),
            prev_value: None,
            secondary: entry.and_then(|e| e.requests),
            min: None,
            max: None,
        });
        cost_pts.push(CurvePoint {
            bucket: bk.clone(),
            label: lbl,
            value: entry.and_then(|e| e.cost_usd.map(|v| round_n(v, 4))),
            prev_value: None,
            secondary: entry.and_then(|e| e.requests),
            min: None,
            max: None,
        });
    }
    let hit_stats = summarize_series(&hit_pts, false, None, prev_cache_hit_ratio);
    let cost_stats = summarize_series(&cost_pts, true, prev_cost_usd, None);
    vec![
        QuantitativeCurve {
            id: "ai_cache_hit_ratio".to_owned(),
            title: "AI Prompt Cache Hit Ratio".to_owned(),
            domain: "ai_sessions".to_owned(),
            metric_kind: "ratio".to_owned(),
            aggregation: "mean".to_owned(),
            unit: "ratio".to_owned(),
            secondary_unit: None,
            thresholds: vec![CurveThreshold {
                label: "TARGET_0.85".to_owned(),
                value: 0.85,
                severity: "green".to_owned(),
            }],
            points: hit_pts,
            stats: hit_stats,
        },
        QuantitativeCurve {
            id: "ai_cost_usd".to_owned(),
            title: "AI Token Cost USD".to_owned(),
            domain: "ai_sessions".to_owned(),
            metric_kind: "rate".to_owned(),
            aggregation: "sum".to_owned(),
            unit: "USD".to_owned(),
            secondary_unit: None,
            thresholds: Vec::new(),
            points: cost_pts,
            stats: cost_stats,
        },
    ]
}

pub(super) fn aggregate_ai_domain(
    out_dir: &Path,
    win: &ComputedWindowBounds,
    compare_prev: bool,
) -> (DigestAiDomain, Vec<QuantitativeCurve>) {
    #[derive(Deserialize, Default)]
    #[serde(default, rename_all = "camelCase")]
    struct SessionsTotalsSlim {
        sessions_total: usize,
        distilled_total: usize,
        physical_gb: f64,
    }
    #[derive(Deserialize, Default)]
    #[serde(default)]
    struct SessionsLatestSlim {
        totals: Option<SessionsTotalsSlim>,
    }

    let paths = OutPaths::new(out_dir);
    let mut distilled_sessions = 0usize;
    let mut total_sessions = 0usize;
    let mut sessions_physical_gib = 0.0_f64;
    if let Ok(sess) =
        maint_core::sync::read_json_no_bom::<SessionsLatestSlim>(&paths.sessions_analytics_latest())
        && let Some(t) = sess.totals
    {
        total_sessions = t.sessions_total;
        distilled_sessions = t.distilled_total;
        sessions_physical_gib = t.physical_gb;
    }

    // Explicit source selection with zero implicit dual-source fallback:
    // `sqlite-sessions` reads solely from SQLite ledger; minimal non-SQLite builds read cached JSON.
    #[cfg(feature = "sqlite-sessions")]
    {
        aggregate_ai_from_sqlite(
            out_dir,
            win,
            compare_prev,
            distilled_sessions,
            total_sessions,
            sessions_physical_gib,
        )
        .unwrap_or_else(|| {
            (
                DigestAiDomain {
                    data_source: "sqlite_usage_ledger".to_owned(),
                    distilled_sessions,
                    total_sessions,
                    sessions_physical_gib: round_n(sessions_physical_gib, 2),
                    ..Default::default()
                },
                Vec::new(),
            )
        })
    }
    #[cfg(not(feature = "sqlite-sessions"))]
    {
        let _ = compare_prev;
        aggregate_ai_from_cached_token_analytics(
            &paths.token_analytics_latest(),
            win,
            distilled_sessions,
            total_sessions,
            sessions_physical_gib,
        )
        .unwrap_or_else(|| {
            (
                DigestAiDomain {
                    data_source: "cached_token_analytics".to_owned(),
                    distilled_sessions,
                    total_sessions,
                    sessions_physical_gib: round_n(sessions_physical_gib, 2),
                    ..Default::default()
                },
                Vec::new(),
            )
        })
    }
}

#[cfg(not(feature = "sqlite-sessions"))]
fn aggregate_ai_from_cached_token_analytics(
    token_path: &Path,
    win: &ComputedWindowBounds,
    distilled_sessions: usize,
    total_sessions: usize,
    sessions_physical_gib: f64,
) -> Option<(DigestAiDomain, Vec<QuantitativeCurve>)> {
    #[derive(Deserialize, Default)]
    #[serde(default, rename_all = "camelCase")]
    struct TokenWindowSliceSlim {
        requests: i64,
        error_requests: i64,
        in_tokens: i64,
        out_tokens: i64,
        cache_read_tokens: i64,
        reasoning_tokens: i64,
        cache_hit_pct: f64,
        cost_usd: f64,
    }
    #[derive(Deserialize, Default)]
    #[serde(default, rename_all = "camelCase")]
    struct TokenAgentSliceSlim {
        agent: String,
        requests: i64,
        in_tokens: i64,
        out_tokens: i64,
        cache_read_tokens: i64,
        cache_hit_pct: f64,
        cost_usd: f64,
    }
    #[derive(Deserialize, Default)]
    #[serde(default, rename_all = "camelCase")]
    struct TokenDailySliceSlim {
        day: String,
        cache_hit_pct: f64,
        cost_usd: f64,
        requests: i64,
    }
    #[derive(Deserialize, Default)]
    #[serde(default, rename_all = "camelCase")]
    struct TokenAnalyticsLatestSlim {
        last24h: Option<TokenWindowSliceSlim>,
        last7d: Option<TokenWindowSliceSlim>,
        last30d: Option<TokenWindowSliceSlim>,
        all_time: Option<TokenWindowSliceSlim>,
        by_agent: Vec<TokenAgentSliceSlim>,
        daily14d: Vec<TokenDailySliceSlim>,
    }

    let tok = maint_core::sync::read_json_no_bom::<TokenAnalyticsLatestSlim>(token_path).ok()?;
    let w = if win.resolved.duration_hours <= 24.5 {
        tok.last24h
    } else if win.resolved.duration_hours <= 192.0 {
        tok.last7d
    } else if win.resolved.duration_hours <= 744.0 {
        tok.last30d
    } else {
        tok.all_time
    }?;

    let top_agents: Vec<DigestAiAgentSlice> = tok
        .by_agent
        .into_iter()
        .filter(|a| !a.agent.is_empty())
        .take(6)
        .map(|a| DigestAiAgentSlice {
            agent: a.agent,
            requests: a.requests,
            in_tokens: a.in_tokens,
            out_tokens: a.out_tokens,
            cache_read_tokens: a.cache_read_tokens,
            cache_hit_pct: a.cache_hit_pct,
            cost_usd: round_n(a.cost_usd, 4),
        })
        .collect();

    let curves = if win.bucket_kind == "day" && !tok.daily14d.is_empty() {
        let buckets: BTreeMap<String, AiBucketSample> = tok
            .daily14d
            .into_iter()
            .map(|d| {
                (
                    d.day,
                    AiBucketSample {
                        cache_hit_ratio: Some((d.cache_hit_pct / 100.0).clamp(0.0, 1.0)),
                        cost_usd: Some(d.cost_usd),
                        requests: Some(d.requests as f64),
                    },
                )
            })
            .collect();
        build_ai_curves(win, &buckets, None, None)
    } else {
        Vec::new()
    };

    let domain = DigestAiDomain {
        data_source: "cached_token_analytics".to_owned(),
        requests: w.requests,
        error_requests: w.error_requests,
        in_tokens: w.in_tokens,
        out_tokens: w.out_tokens,
        cache_read_tokens: w.cache_read_tokens,
        reasoning_tokens: w.reasoning_tokens,
        cache_hit_pct: w.cache_hit_pct,
        cost_usd: round_n(w.cost_usd, 4),
        prev_cost_usd: 0.0,
        cost_delta_pct: None,
        distilled_sessions,
        total_sessions,
        sessions_physical_gib: round_n(sessions_physical_gib, 2),
        top_agents,
    };
    Some((domain, curves))
}

#[cfg(feature = "sqlite-sessions")]
fn aggregate_ai_from_sqlite(
    out_dir: &Path,
    win: &ComputedWindowBounds,
    compare_prev: bool,
    distilled_sessions: usize,
    total_sessions: usize,
    sessions_physical_gib: f64,
) -> Option<(DigestAiDomain, Vec<QuantitativeCurve>)> {
    use maint_sessions::usage_ledger::{
        open_ledger_readonly, query_token_buckets_range, query_top_agents_range,
        query_window_stats_range, usage_ledger_db_path,
    };
    let db_p = usage_ledger_db_path(out_dir);
    if !db_p.is_file() {
        return None;
    }
    let con = open_ledger_readonly(&db_p).ok()?;
    let cur_from = win.from_utc.timestamp() as f64;
    let cur_to = win.to_utc.timestamp() as f64;
    let prev_from = win.prev_from_utc.timestamp() as f64;
    let prev_to = win.prev_to_utc.timestamp() as f64;

    let cur_s = query_window_stats_range(&con, cur_from, cur_to).ok()?;
    let prev_s = compare_prev
        .then(|| query_window_stats_range(&con, prev_from, prev_to).ok())
        .flatten();
    let bucket_rows = query_token_buckets_range(
        &con,
        cur_from,
        cur_to,
        win.tz_offset_minutes,
        win.bucket_kind == "hour",
    )
    .unwrap_or_default();
    let top_ag = query_top_agents_range(&con, cur_from, cur_to, 6)
        .unwrap_or_default()
        .into_iter()
        .map(|a| DigestAiAgentSlice {
            agent: a.agent,
            requests: a.requests,
            in_tokens: a.in_tokens,
            out_tokens: a.out_tokens,
            cache_read_tokens: a.cache_read_tokens,
            cache_hit_pct: a.cache_hit_pct,
            cost_usd: a.cost_usd,
        })
        .collect();

    let buckets: BTreeMap<String, AiBucketSample> = bucket_rows
        .into_iter()
        .map(|(k, req, i_t, cr_t, cost)| {
            let denom = i_t + cr_t;
            let hit_ratio = (denom > 0).then(|| (cr_t as f64 / denom as f64).clamp(0.0, 1.0));
            (
                k,
                AiBucketSample {
                    cache_hit_ratio: hit_ratio,
                    cost_usd: Some(cost),
                    requests: Some(req as f64),
                },
            )
        })
        .collect();

    let prev_cost = prev_s.as_ref().map_or(0.0, |p| p.cost_usd);
    let cost_delta = prev_s
        .as_ref()
        .and_then(|p| super::delta_pct(cur_s.cost_usd, p.cost_usd));
    let curves = build_ai_curves(
        win,
        &buckets,
        prev_s
            .as_ref()
            .map(|p| (p.cache_hit_pct / 100.0).clamp(0.0, 1.0)),
        prev_s.as_ref().map(|p| p.cost_usd),
    );

    let domain = DigestAiDomain {
        data_source: "sqlite_usage_ledger".to_owned(),
        requests: cur_s.requests,
        error_requests: cur_s.error_requests,
        in_tokens: cur_s.in_tokens,
        out_tokens: cur_s.out_tokens,
        cache_read_tokens: cur_s.cache_read_tokens,
        reasoning_tokens: cur_s.reasoning_tokens,
        cache_hit_pct: cur_s.cache_hit_pct,
        cost_usd: cur_s.cost_usd,
        prev_cost_usd: round_n(prev_cost, 4),
        cost_delta_pct: cost_delta,
        distilled_sessions,
        total_sessions,
        sessions_physical_gib: round_n(sessions_physical_gib, 2),
        top_agents: top_ag,
    };

    Some((domain, curves))
}
