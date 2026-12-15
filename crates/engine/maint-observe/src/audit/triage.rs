use super::runner::AuditConstraintRow;
use maint_core::config::DEFAULT_TRIAGE_CLEANABLE_TRIGGER_MB;
use serde_json::{Value, json};

fn safe_cleanup_categories_csv() -> &'static str {
    static CSV: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    CSV.get_or_init(|| {
        crate::clean_catalog::all_t1_safe_clean_categories(&maint_core::config::Policy::default())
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

/// Derive concrete, agent-executable `triage.nextActions` from constraint failures and cleanable disk totals.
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
        DEFAULT_TRIAGE_CLEANABLE_TRIGGER_MB,
    )
}

/// Derive concrete `triage.nextActions` using policy-configured `cleanable_trigger_mb`.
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
        let mb = (cleanable_bytes as f64 / 1_048_576.0).round() as u64;
        push_unique(action_entry(
            "clean.plan_safe",
            "T1_USER_AUTO_SAFE",
            format!("{sys_drv} cleanable cache reached {mb}MB (>{trig_mb}MB)"),
            &["clean", "--categories", safe_cleanup_categories_csv()],
            Some("clean"),
        ));
    }

    for row in constraints.iter().filter(|c| !c.pass) {
        match row.id.as_str() {
            "CON-DISK-01" | "CON-DISK-02" => {
                push_unique(action_entry(
                    "autogc.dry_run",
                    "T1_USER_AUTO_SAFE",
                    format!("{}: {}", row.id, row.detail),
                    &["autogc", "--dry-run"],
                    Some("autogc"),
                ));
            }
            "CON-AGENT-01" => {
                push_unique(action_entry(
                    "distill.clean",
                    "T1_USER_AUTO_SAFE",
                    format!("{}: {}", row.id, row.detail),
                    &["distill", "--mode", "clean"],
                    Some("autogc"),
                ));
            }
            "CON-PORT-04" => {
                let hygiene_dirty = row.detail.contains("proxyHygiene=[")
                    && !row.detail.contains("proxyHygiene=OK");
                if hygiene_dirty {
                    push_unique(action_entry(
                        "doh.restore_full",
                        "T3_ELEVATED_BATCH",
                        format!("{}: {}", row.id, row.detail),
                        &["doh", "restore", "--full"],
                        None,
                    ));
                } else {
                    push_unique(action_entry(
                        "net.verify",
                        "T0_READONLY",
                        format!("{}: {}", row.id, row.detail),
                        &["net-verify"],
                        None,
                    ));
                }
            }
            "CON-PORT-01" | "CON-PORT-02" | "CON-PORT-03" => {
                push_unique(action_entry(
                    "net.verify",
                    "T0_READONLY",
                    format!("{}: {}", row.id, row.detail),
                    &["net-verify"],
                    None,
                ));
            }
            "CON-ELEV-01" | "CON-DISK-03" | "CON-MEM-01" => {
                push_unique(action_entry(
                    "elevated.inspect_uac",
                    row.tier.as_ref(),
                    format!("{}: {}", row.id, row.detail),
                    &["audit", "--scope", "Security"],
                    None,
                ));
            }
            "CON-MEM-03" => {
                push_unique(action_entry(
                    "inspect.con-mem-03",
                    row.tier.as_ref(),
                    format!("{}: {}", row.id, row.detail),
                    &["report", "memcache", "--hours", "6", "--include-live"],
                    None,
                ));
            }
            "CON-LOG-01" => {
                push_unique(action_entry(
                    "logs.distill",
                    "T1_USER_AUTO_SAFE",
                    format!("{}: {}", row.id, row.detail),
                    &["report", "logs", "--hours", "24"],
                    None,
                ));
            }
            "CON-INF-01" | "CON-WSL-01" => {
                push_unique(action_entry(
                    "governor.once",
                    "T1_USER_AUTO_SAFE",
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
