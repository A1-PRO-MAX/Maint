use super::super::types::{CurvePoint, CurveThreshold, DigestAuditDomain, QuantitativeCurve};
use super::super::window::ComputedWindowBounds;
use super::{DenseBucketIndex, short_bucket_label, summarize_series};
use maint_core::OutPaths;
use maint_core::config::Policy;
use maint_core::logging::parse_utc_datetime as parse_utc_flex;
use maint_core::math::round_n;
use maint_core::store::RollingStore;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;

#[derive(Default, Clone, Copy)]
struct AuditBucketAcc {
    runs: usize,
    healthy: usize,
    pass_ratio_sum: f64,
    system_free_end: Option<f64>,
    dev_free_end: Option<f64>,
}

pub(super) fn aggregate_audit_history(
    out_dir: &Path,
    policy: &Policy,
    win: &ComputedWindowBounds,
    storage_curves: &mut Vec<QuantitativeCurve>,
) -> (DigestAuditDomain, Vec<QuantitativeCurve>) {
    #[derive(Deserialize, Serialize)]
    #[serde(rename_all = "camelCase")]
    struct AuditHistRow {
        #[serde(default)]
        ts: String,
        #[serde(default)]
        verdict: String,
        #[serde(default)]
        con_pass: Option<f64>,
        #[serde(default)]
        con_tot: Option<f64>,
        #[serde(default)]
        system_free_gb: Option<f64>,
        #[serde(default)]
        dev_free_gb: Option<f64>,
    }
    let hist_p = OutPaths::new(out_dir).history_metrics();
    let bucket_index = DenseBucketIndex::from_window(win);
    let mut cur_buckets = vec![AuditBucketAcc::default(); win.resolved.bucket_keys.len()];
    let mut total_runs = 0usize;
    let mut healthy_runs = 0usize;
    let mut pass_ratio_sum = 0.0_f64;
    let mut verdicts: BTreeMap<String, usize> = BTreeMap::new();
    let mut latest_verdict: Option<String> = None;

    RollingStore::<AuditHistRow>::new(&hist_p, 0).for_each_tail_until(10_000, |r| {
        let Some(dt) = parse_utc_flex(&r.ts) else {
            return false;
        };
        if dt < win.from_utc {
            return true;
        }
        if dt > win.to_utc {
            return false;
        }
        total_runs += 1;
        let v_slice = if r.verdict.is_empty() {
            "UNKNOWN"
        } else {
            r.verdict.as_str()
        };
        if let Some(cnt) = verdicts.get_mut(v_slice) {
            *cnt += 1;
        } else {
            verdicts.insert(v_slice.to_owned(), 1);
        }
        let is_h = v_slice.eq_ignore_ascii_case("HEALTHY");
        if is_h {
            healthy_runs += 1;
        }
        if latest_verdict.is_none() {
            latest_verdict = Some(v_slice.to_owned());
        }

        let pass = r.con_pass.unwrap_or(0.0);
        let tot = r.con_tot.unwrap_or(0.0);
        let ratio = if tot > 0.0 { pass * 100.0 / tot } else { 100.0 };
        pass_ratio_sum += ratio;

        if let Some(bi) = bucket_index.index_of(dt) {
            let acc = &mut cur_buckets[bi];
            acc.runs += 1;
            if is_h {
                acc.healthy += 1;
            }
            acc.pass_ratio_sum += ratio;
            if acc.system_free_end.is_none()
                && let Some(cf) = r.system_free_gb.filter(|&x| x > 0.0)
            {
                acc.system_free_end = Some(cf);
            }
            if acc.dev_free_end.is_none()
                && let Some(rf) = r.dev_free_gb.filter(|&x| x > 0.0)
            {
                acc.dev_free_end = Some(rf);
            }
        }
        false
    });

    let mut pass_pts = Vec::with_capacity(win.resolved.bucket_keys.len());
    let mut sys_free_pts = Vec::with_capacity(win.resolved.bucket_keys.len());
    let mut dev_free_pts = Vec::with_capacity(win.resolved.bucket_keys.len());
    for (i, bk) in win.resolved.bucket_keys.iter().enumerate() {
        let lbl = short_bucket_label(bk, &win.bucket_kind);
        let acc = cur_buckets[i];
        pass_pts.push(CurvePoint {
            bucket: bk.clone(),
            label: lbl.clone(),
            value: (acc.runs > 0).then(|| round_n(acc.pass_ratio_sum / acc.runs as f64, 1)),
            prev_value: None,
            secondary: (acc.runs > 0).then_some(acc.runs as f64),
            min: None,
            max: None,
        });
        sys_free_pts.push(CurvePoint {
            bucket: bk.clone(),
            label: lbl.clone(),
            value: acc.system_free_end.map(|v| round_n(v, 2)),
            prev_value: None,
            secondary: None,
            min: None,
            max: None,
        });
        dev_free_pts.push(CurvePoint {
            bucket: bk.clone(),
            label: lbl,
            value: acc.dev_free_end.map(|v| round_n(v, 2)),
            prev_value: None,
            secondary: None,
            min: None,
            max: None,
        });
    }

    if sys_free_pts.iter().any(|p| p.value.is_some()) {
        let stats = summarize_series(&sys_free_pts, false, None, None);
        let sys_healthy = policy.thresholds.resolved_system_volume_free_healthy_gib();
        storage_curves.push(QuantitativeCurve {
            id: "volume_headroom_system_gib".to_owned(),
            title: "System Volume Free Headroom".to_owned(),
            domain: "storage_reclaim".to_owned(),
            metric_kind: "gauge".to_owned(),
            aggregation: "last".to_owned(),
            unit: "GiB".to_owned(),
            secondary_unit: None,
            thresholds: vec![CurveThreshold {
                label: format!("HEALTHY_{sys_healthy:.0}GiB"),
                value: sys_healthy,
                severity: "green".to_owned(),
            }],
            points: sys_free_pts,
            stats,
        });
    }
    if dev_free_pts.iter().any(|p| p.value.is_some()) {
        let stats = summarize_series(&dev_free_pts, false, None, None);
        let yellow_gib = policy.autogc.resolved_watermark_yellow_gb();
        storage_curves.push(QuantitativeCurve {
            id: "volume_headroom_dev_gib".to_owned(),
            title: "Dev Workspace Volume Free Headroom".to_owned(),
            domain: "storage_reclaim".to_owned(),
            metric_kind: "gauge".to_owned(),
            aggregation: "last".to_owned(),
            unit: "GiB".to_owned(),
            secondary_unit: None,
            thresholds: vec![CurveThreshold {
                label: format!("YELLOW_{yellow_gib:.0}GiB"),
                value: yellow_gib,
                severity: "yellow".to_owned(),
            }],
            points: dev_free_pts,
            stats,
        });
    }

    let pass_stats = summarize_series(&pass_pts, false, None, None);
    let audit_domain = DigestAuditDomain {
        runs: total_runs,
        healthy_runs,
        healthy_rate_pct: (total_runs > 0)
            .then(|| round_n(healthy_runs as f64 * 100.0 / total_runs as f64, 1)),
        avg_pass_ratio_pct: (total_runs > 0)
            .then(|| round_n(pass_ratio_sum / total_runs as f64, 1)),
        latest_verdict,
        verdict_breakdown: verdicts,
    };

    let curves = vec![QuantitativeCurve {
        id: "audit_pass_ratio_pct".to_owned(),
        title: "Governance Constraint Pass Rate%".to_owned(),
        domain: "audit_health".to_owned(),
        metric_kind: "ratio".to_owned(),
        aggregation: "mean".to_owned(),
        unit: "%".to_owned(),
        secondary_unit: Some("Runs".to_owned()),
        thresholds: vec![CurveThreshold {
            label: "TARGET_100%".to_owned(),
            value: 100.0,
            severity: "green".to_owned(),
        }],
        points: pass_pts,
        stats: pass_stats,
    }];

    (audit_domain, curves)
}
