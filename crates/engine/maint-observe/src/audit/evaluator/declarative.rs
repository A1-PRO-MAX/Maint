use super::super::runner::AuditConstraintRow;
use crate::logs::LogAnalyticsReport;
use maint_core::Severity;
use maint_core::config::{
    AccessTier, AuditMetricBag, DeclarativeConstraintRule, evaluate_declarative_rule,
};
use maint_win32::memory_pdh::{MemCacheDelta, OsMemoryQuick};
use std::borrow::Cow;
use std::str::FromStr;

pub(super) struct DeclarativeMetricInput<'a> {
    pub c_free: f64,
    pub os_mem: &'a OsMemoryQuick,
    pub mc_delta: &'a MemCacheDelta,
    pub ghost_count: usize,
    pub handle_leak_count: usize,
    pub mcp_cnt: usize,
    pub llm_cnt: usize,
    pub vmmem_priv_mb: f64,
    pub log_an: &'a LogAnalyticsReport,
}

pub(super) fn evaluate_declarative_constraints(
    rules: &[DeclarativeConstraintRule],
    inp: &DeclarativeMetricInput<'_>,
    constraints: &mut Vec<AuditConstraintRow>,
) {
    if rules.is_empty() {
        return;
    }
    let mut bag = AuditMetricBag::default();
    bag.insert("disk.system_free_gb", inp.c_free);
    bag.insert("mem.commit_pct", inp.os_mem.commit_pct);
    bag.insert("mem.non_paged_gb", inp.os_mem.non_paged_gb);
    bag.insert("mem.used_gb", inp.os_mem.used_gb);
    bag.insert("mem.standby_gb", inp.mc_delta.standby_gb);
    bag.insert("mem.ghost_commit_count", inp.ghost_count as f64);
    bag.insert("mem.handle_leak_count", inp.handle_leak_count as f64);
    bag.insert("agent.mcp_count", inp.mcp_cnt as f64);
    bag.insert("agent.llm_count", inp.llm_cnt as f64);
    bag.insert("wsl.vmmem_priv_mb", inp.vmmem_priv_mb);
    bag.insert("log.warn_error_count", inp.log_an.warn_error_count as f64);
    bag.insert("log.budget_used_pct", inp.log_an.log_health.budget_used_pct);

    for rule in rules {
        if let Some((pass, sev, detail)) = evaluate_declarative_rule(&bag, rule) {
            let tier = AccessTier::from_str(rule.action_tier.trim())
                .unwrap_or(AccessTier::ReadOnly)
                .as_str();
            constraints.push(AuditConstraintRow {
                id: rule.id.clone(),
                pass,
                sev: if pass {
                    Cow::Borrowed(Severity::Info.as_str())
                } else {
                    Cow::Owned(sev.unwrap_or(Severity::Medium.as_str()).to_owned())
                },
                tier: Cow::Borrowed(tier),
                detail,
            });
        }
    }
}
