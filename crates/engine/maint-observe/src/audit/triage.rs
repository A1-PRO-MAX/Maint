use super::runner::AuditConstraintRow;
use maint_core::config::DEFAULT_TRIAGE_CLEANABLE_TRIGGER_MIB;
use maint_core::config::catalog::{
    ACCESS_TIER_ELEVATED_BATCH, ACCESS_TIER_READ_ONLY, ACCESS_TIER_REVERSIBLE_LOCAL,
};
use serde_json::{Value, json};

fn safe_cleanup_categories_csv() -> &'static str {
    static CSV: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    CSV.get_or_init(|| {
        crate::clean_catalog::all_reversible_clean_categories(&maint_core::config::Policy::default())
            .join(",")
    })
    .as_str()
}

fn action_entry(
    id: &str,
    tier: &str,
    reason: String,
    cli_args: &[&str],
    plan_target: Option<&str>,
) -> Value {
    json!({
        "id": id,
        "tier": tier,
        "reason": reason,
        "cliArgs": cli_args,
        "planTarget": plan_target,
    })
}

/// Derive concrete, agent-executable `triage.nextActions` from constraint failures and cleanable storage totals.
#[must_use]
pub fn build_next_actions(
    constraints: &[AuditConstraintRow],
    totals: &Value,
    sys_drv: &str,
) -> Vec<Value> {
    build_next_actions_with_threshold(
        constraints,
        totals,
        sys_drv,
        DEFAULT_TRIAGE_CLEANABLE_TRIGGER_MIB,
    )
}

/// Derive concrete `triage.nextActions` using policy-configured `cleanable_trigger_mib`.
#[must_use]
pub fn build_next_actions_with_threshold(
    constraints: &[AuditConstraintRow],
    totals: &Value,
    sys_drv: &str,
    cleanable_trigger_mb: u64,
) -> Vec<Value> {
    let mut actions: Vec<Value> = Vec::new();
    let mut seen_ids = maint_core::FastHashSet::default();
    let mut push_unique = |act: Value| {
        let key = act
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        if !key.is_empty() && seen_ids.insert(key) {
            actions.push(act);
        }
    };

    let trig_mb = cleanable_trigger_mb.max(1);
    let cleanable_bytes = totals
        .get("cleanableBytes")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    if cleanable_bytes > trig_mb * 1_048_576 {
        let mib = (cleanable_bytes as f64 / 1_048_576.0).round() as u64;
        push_unique(action_entry(
            "clean.plan_safe",
            ACCESS_TIER_REVERSIBLE_LOCAL,
            format!("{sys_drv} cleanable cache reached {mib} MiB (>{trig_mb} MiB)"),
            &["clean", "--categories", safe_cleanup_categories_csv()],
            Some("clean"),
        ));
    }

    for row in constraints.iter().filter(|c| !c.pass) {
        match row.id.as_str() {
            "storage.system_volume_free" | "storage.wsl_footprint" => {
                push_unique(action_entry(
                    "storage_reclaim.dry_run",
                    ACCESS_TIER_REVERSIBLE_LOCAL,
                    format!("{}: {}", row.id, row.detail),
                    &["autogc", "--dry-run"],
                    Some("autogc"),
                ));
            }
            "agents.storage_bounded" => {
                push_unique(action_entry(
                    "distill.clean",
                    ACCESS_TIER_REVERSIBLE_LOCAL,
                    format!("{}: {}", row.id, row.detail),
                    &["distill", "--mode", "clean"],
                    Some("autogc"),
                ));
            }
            "network.proxy_supervision" => {
                let hygiene_dirty = row.detail.contains("proxyHygiene=[")
                    && !row.detail.contains("proxyHygiene=OK");
                if hygiene_dirty {
                    push_unique(action_entry(
                        "doh.restore_full",
                        ACCESS_TIER_ELEVATED_BATCH,
                        format!("{}: {}", row.id, row.detail),
                        &["doh", "restore", "--full"],
                        None,
                    ));
                } else {
                    push_unique(action_entry(
                        "net.verify",
                        ACCESS_TIER_READ_ONLY,
                        format!("{}: {}", row.id, row.detail),
                        &["net-verify"],
                        None,
                    ));
                }
            }
            "network.port_bands_disjoint"
            | "network.port_exclusions_clear"
            | "network.loopback_binding" => {
                push_unique(action_entry(
                    "net.verify",
                    ACCESS_TIER_READ_ONLY,
                    format!("{}: {}", row.id, row.detail),
                    &["net-verify"],
                    None,
                ));
            }
            "elevation.tasks_registered"
            | "storage.physical_disk_health"
            | "memory.pool_and_commit" => {
                push_unique(action_entry(
                    "elevated.inspect_uac",
                    row.tier.as_ref(),
                    format!("{}: {}", row.id, row.detail),
                    &["audit", "--scope", "Security"],
                    None,
                ));
            }
            "memory.process_anomalies" => {
                push_unique(action_entry(
                    "inspect.memory.process_anomalies",
                    row.tier.as_ref(),
                    format!("{}: {}", row.id, row.detail),
                    &[
                        "report",
                        "memory-file-cache",
                        "--hours",
                        "6",
                        "--include-live",
                    ],
                    None,
                ));
            }
            "logging.retention_and_compression" => {
                push_unique(action_entry(
                    "logs.distill",
                    ACCESS_TIER_REVERSIBLE_LOCAL,
                    format!("{}: {}", row.id, row.detail),
                    &["report", "logs", "--hours", "24"],
                    None,
                ));
            }
            "inference.runtime_idle_clean" | "wsl.idle_shutdown_active" => {
                push_unique(action_entry(
                    "governor.once",
                    ACCESS_TIER_REVERSIBLE_LOCAL,
                    format!("{}: {}", row.id, row.detail),
                    &["governor", "--once", "--dry-run"],
                    None,
                ));
            }
            _ => {
                push_unique(action_entry(
                    &format!("inspect.{}", row.id.to_ascii_lowercase()),
                    row.tier.as_ref(),
                    format!("{}: {}", row.id, row.detail),
                    &["audit", "--scope", "Quick"],
                    None,
                ));
            }
        }
    }

    actions
}
