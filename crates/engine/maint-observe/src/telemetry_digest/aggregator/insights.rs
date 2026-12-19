use super::super::types::{
    DigestAiDomain, DigestAuditDomain, DigestInsightItem, DigestMemoryFileCacheDomain,
    DigestStorageReclaimDomain, QuantitativeCurve,
};
use maint_core::Severity;

pub(super) fn synthesize_insights(
    storage: &DigestStorageReclaimDomain,
    mem: &DigestMemoryFileCacheDomain,
    audit: &DigestAuditDomain,
    ai: &DigestAiDomain,
    curves: &[QuantitativeCurve],
) -> Vec<DigestInsightItem> {
    let mut out = Vec::new();
    if let Some(dev_vol) = storage
        .volume_forecasts
        .iter()
        .find(|v| v.role == "dev_drive")
        && dev_vol.days_to_yellow.is_some_and(|d| d <= 3.0)
    {
        out.push(DigestInsightItem {
            code: "DIGEST-DEVDRIVE-RUNWAY".to_owned(),
            severity: Severity::Medium.as_str().to_owned(),
            message: format!(
                "Workspace volume {} has {:.2} GiB free (burn {} GiB/d, ~{:.1}d to yellow).",
                dev_vol.volume_id,
                dev_vol.free_gib,
                dev_vol
                    .burn_gib_per_day
                    .map_or_else(|| "-".to_owned(), |b| format!("{b:.2}")),
                dev_vol.days_to_yellow.unwrap_or(0.0)
            ),
        });
    }
    if let Some(d) = storage.delta_pct {
        out.push(DigestInsightItem {
            code: "DIGEST-STORAGE-TREND".to_owned(),
            severity: Severity::Info.as_str().to_owned(),
            message: format!(
                "Reclaimed {:.2} GiB across {} runs ({:+.1}% vs previous equivalent window).",
                storage.reclaimed_gib, storage.runs, d
            ),
        });
    }
    if let Some(sb) = mem.min_standby_gib.filter(|&v| v < 4.5) {
        out.push(DigestInsightItem {
            code: "DIGEST-STANDBY-PRESSURE".to_owned(),
            severity: Severity::Medium.as_str().to_owned(),
            message: format!(
                "Standby cache dipped to {:.2} GiB with {} spike events.",
                sb, mem.spike_events
            ),
        });
    }
    if let Some(hr) = audit.healthy_rate_pct.filter(|&v| v < 80.0) {
        out.push(DigestInsightItem {
            code: "DIGEST-AUDIT-ATTENTION".to_owned(),
            severity: Severity::Low.as_str().to_owned(),
            message: format!(
                "Audit HEALTHY pass rate is {:.1}% across {} runs (latest: {}).",
                hr,
                audit.runs,
                audit.latest_verdict.as_deref().unwrap_or("-")
            ),
        });
    }
    if ai.requests > 0 {
        out.push(DigestInsightItem {
            code: "DIGEST-AI-ECONOMICS".to_owned(),
            severity: Severity::Info.as_str().to_owned(),
            message: format!(
                "AI workloads executed {} requests with {:.1}% prompt cache hit and ${:.2} cost.",
                ai.requests, ai.cache_hit_pct, ai.cost_usd
            ),
        });
    }
    let mut drift_emitted = 0usize;
    for curve in curves {
        if drift_emitted >= 2 {
            break;
        }
        let series: Vec<f64> = curve
            .points
            .iter()
            .filter_map(|p| p.value.filter(|v| v.is_finite()))
            .collect();
        if series.len() < 8 {
            continue;
        }
        let warmup = (series.len() / 2).clamp(4, 12);
        let alerts = maint_core::detect_series_change_points(&series, warmup, 0.5, 4.5);
        if let Some(last) = alerts.last() {
            let dir = match last.direction {
                maint_core::ChangePointDirection::Upward => "upward",
                maint_core::ChangePointDirection::Downward => "downward",
            };
            out.push(DigestInsightItem {
                code: "DIGEST-CUSUM-DRIFT".to_owned(),
                severity: Severity::Low.as_str().to_owned(),
                message: format!(
                    "CUSUM detected {} regime shift on '{}' ({:.2} {} vs baseline {:.2} {}, score {:.2}).",
                    dir,
                    curve.title,
                    last.value,
                    curve.unit,
                    last.baseline_mean,
                    curve.unit,
                    last.cusum_score
                ),
            });
            drift_emitted += 1;
        }
    }
    out
}
