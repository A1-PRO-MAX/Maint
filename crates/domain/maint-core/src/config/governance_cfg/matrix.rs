use maint_primitives::Severity;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct ElevationTaskEntry {
    pub order: Option<u32>,
    #[serde(rename = "taskName")]
    pub task_name: String,
    pub trigger: String,
    pub binary: String,
    pub script: String,
    pub purpose: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct ElevationTiers {
    pub tier0_user: Vec<ElevationTaskEntry>,
    pub tier1_scheduled_limited: Vec<ElevationTaskEntry>,
    pub tier1_scheduled_highest: Vec<ElevationTaskEntry>,
    pub tier2_batch_order: Vec<serde_json::Value>,
    pub tier3_standalone_human_gate: Vec<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct ElevationRegistry {
    pub schema: u32,
    pub updated: String,
    pub tiers: ElevationTiers,
    #[serde(rename = "adminScripts")]
    pub admin_scripts: Vec<String>,
}

impl ElevationRegistry {
    /// Generate a machine-agnostic v5 `elevation-registry.json` aligned with native Rust tasks.
    #[must_use]
    pub fn default_for_capabilities(proxy_configured: bool, main_dir: &Path) -> Self {
        use crate::config::catalog;
        let exe_disp = main_dir
            .join(catalog::DIR_BIN)
            .join(catalog::BIN_MAINT_EXE)
            .display()
            .to_string();
        let user_daemon = main_dir
            .join(catalog::DIR_BIN)
            .join(catalog::BIN_MAINTD_USER_EXE)
            .display()
            .to_string();
        let sys_daemon = main_dir
            .join(catalog::DIR_BIN)
            .join(catalog::BIN_MAINTD_SYS_EXE)
            .display()
            .to_string();

        let tier0_user = [
            (
                "maint audit",
                "Host telemetry audit and constraint evaluation",
            ),
            (
                "maint autogc",
                "Zoned interleaved storage reclaim & cold compression",
            ),
            ("maint context", "Multi-agent context & MCP footprint audit"),
            (
                "maint report memory-file-cache",
                "Memory/cache trend OLS analytics",
            ),
            (
                "maint report storage-reclaim",
                "Storage & memory reclaim ledger summary",
            ),
            (
                "maint report logs",
                "Structured log clustering & opId trace",
            ),
            ("maint distill", "Multi-agent lossless session distillation"),
            ("maint clean", "Non-elevated reversible user cache clean"),
        ]
        .into_iter()
        .map(|(name, purpose)| ElevationTaskEntry {
            order: None,
            task_name: name.to_owned(),
            trigger: "CLI / MCP".to_owned(),
            binary: exe_disp.clone(),
            script: String::new(),
            purpose: purpose.to_owned(),
        })
        .collect();

        let tier1_scheduled_limited = vec![
            ElevationTaskEntry {
                order: Some(10),
                task_name: catalog::TASK_RUNTIME_GOVERNOR.to_owned(),
                trigger: "Logon (windowless resident daemon)".to_owned(),
                binary: user_daemon.clone(),
                script: String::new(),
                purpose: "Standard-privilege adaptive governor & proxy/timezone cascade".to_owned(),
            },
            ElevationTaskEntry {
                order: Some(20),
                task_name: catalog::TASK_BOOT_MEM_PROBE.to_owned(),
                trigger: "Logon+PT3M".to_owned(),
                binary: format!("{user_daemon} --bg-exec audit --scope Quick --no-wsl --quiet"),
                script: String::new(),
                purpose: "Windowless cold-boot memory & startup spike baseline probe".to_owned(),
            },
            ElevationTaskEntry {
                order: Some(30),
                task_name: catalog::TASK_RUST_WORKER_GC.to_owned(),
                trigger: "Daily 04:00".to_owned(),
                binary: format!(
                    "{user_daemon} --bg-exec autogc --auto-compact-cold --skip-context-audit"
                ),
                script: String::new(),
                purpose: "Windowless daily low-risk compression & orphan reclaim".to_owned(),
            },
            ElevationTaskEntry {
                order: Some(40),
                task_name: catalog::TASK_JUNK_SCAN.to_owned(),
                trigger: "Weekly Sun 06:00".to_owned(),
                binary: format!("{user_daemon} --bg-exec audit --scope Full --quiet"),
                script: String::new(),
                purpose: "Windowless weekly full read-only health audit".to_owned(),
            },
        ];

        let tier1_scheduled_highest = if proxy_configured {
            vec![
                ElevationTaskEntry {
                    order: Some(10),
                    task_name: catalog::TASK_DOH_GUARD.to_owned(),
                    trigger: "Logon + NetworkProfile Event(10000/10001)+PT8S".to_owned(),
                    binary: format!("{sys_daemon} {}", catalog::TASK_ARG_DOH_GUARD),
                    script: String::new(),
                    purpose: "Windowless elevated DoH wakeup on network change".to_owned(),
                },
                ElevationTaskEntry {
                    order: Some(30),
                    task_name: catalog::TASK_PROXY_SUPERVISOR.to_owned(),
                    trigger: "Logon+PT20S (windowless resident daemon)".to_owned(),
                    binary: sys_daemon,
                    script: String::new(),
                    purpose: "Elevated windowless network supervision + DoH Guard daemon"
                        .to_owned(),
                },
            ]
        } else {
            Vec::new()
        };

        Self {
            schema: 2,
            updated: crate::now_iso_utc()
                .get(..10)
                .unwrap_or("1970-01-01")
                .to_owned(),
            tiers: ElevationTiers {
                tier0_user,
                tier1_scheduled_limited,
                tier1_scheduled_highest,
                ..Default::default()
            },
            admin_scripts: Vec::new(),
        }
    }

    #[must_use]
    pub fn registered_task_names_lower(&self) -> HashSet<String> {
        let mut out = HashSet::new();
        for item in self
            .tiers
            .tier1_scheduled_highest
            .iter()
            .chain(self.tiers.tier1_scheduled_limited.iter())
        {
            let trimmed = item
                .task_name
                .trim()
                .trim_start_matches('\\')
                .to_ascii_lowercase();
            if !trimmed.is_empty() {
                out.insert(trimmed);
            }
        }
        out
    }

    #[must_use]
    pub fn registered_highest_names_lower(&self) -> HashSet<String> {
        let mut out = HashSet::new();
        for item in &self.tiers.tier1_scheduled_highest {
            let trimmed = item
                .task_name
                .trim()
                .trim_start_matches('\\')
                .to_ascii_lowercase();
            if !trimmed.is_empty() {
                out.insert(trimmed);
            }
        }
        out
    }
}

/// Declarative comparison operator for [`DeclarativeConstraintRule`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum CompareOp {
    Lt,
    #[default]
    Lte,
    Gt,
    Gte,
    Eq,
    Ne,
}

impl CompareOp {
    #[must_use]
    pub fn eval(self, actual: f64, threshold: f64) -> bool {
        match self {
            Self::Lt => actual < threshold,
            Self::Lte => actual <= threshold,
            Self::Gt => actual > threshold,
            Self::Gte => actual >= threshold,
            Self::Eq => (actual - threshold).abs() <= f64::EPSILON,
            Self::Ne => (actual - threshold).abs() > f64::EPSILON,
        }
    }

    #[must_use]
    pub const fn symbol(self) -> &'static str {
        match self {
            Self::Lt => "<",
            Self::Lte => "<=",
            Self::Gt => ">",
            Self::Gte => ">=",
            Self::Eq => "==",
            Self::Ne => "!=",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(default, rename_all = "camelCase")]
pub struct DeclarativeConstraintRule {
    pub id: String,
    pub metric_key: String,
    pub op: CompareOp,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub warn_threshold: Option<f64>,
    pub fail_threshold: f64,
    pub severity: String,
    pub action_tier: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remediation_op_id: Option<String>,
    pub description: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AuditMetricBag {
    pub metrics: BTreeMap<String, f64>,
}

impl AuditMetricBag {
    pub fn insert(&mut self, key: impl Into<String>, val: f64) {
        if val.is_finite() {
            self.metrics.insert(key.into(), val);
        }
    }

    #[must_use]
    pub fn get(&self, key: &str) -> Option<f64> {
        self.metrics.get(key).copied()
    }
}

#[must_use]
pub fn evaluate_declarative_rule<'a>(
    bag: &AuditMetricBag,
    rule: &'a DeclarativeConstraintRule,
) -> Option<(bool, Option<&'a str>, String)> {
    let actual = bag.get(rule.metric_key.trim())?;
    let pass_fail = rule.op.eval(actual, rule.fail_threshold);
    let pass_warn = rule.warn_threshold.is_none_or(|w| rule.op.eval(actual, w));
    let pass = pass_fail && pass_warn;
    let sev = if !pass_fail {
        Some(if rule.severity.trim().is_empty() {
            Severity::Medium.as_str()
        } else {
            rule.severity.trim()
        })
    } else if !pass_warn {
        Some(Severity::Low.as_str())
    } else {
        None
    };
    let rem_tag = rule
        .remediation_op_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|op| format!(" remediation={op}"))
        .unwrap_or_default();
    let detail = format!(
        "{}={actual:.2} (expected {} {:.2}){rem_tag}",
        rule.metric_key,
        rule.op.symbol(),
        rule.fail_threshold
    );
    Some((pass, sev, detail))
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct GovernanceConstraintSpec {
    pub id: String,
    pub tier: String,
    pub rule: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct GovernanceMatrix {
    pub schema: u32,
    pub updated: String,
    #[serde(rename = "actionTiers")]
    pub action_tiers: Vec<serde_json::Value>,
    #[serde(rename = "severityLevels")]
    pub severity_levels: Vec<serde_json::Value>,
    pub constraints: Vec<GovernanceConstraintSpec>,
    #[serde(
        rename = "declarativeRules",
        default,
        skip_serializing_if = "Vec::is_empty"
    )]
    pub declarative_rules: Vec<DeclarativeConstraintRule>,
}

impl GovernanceMatrix {
    #[must_use]
    pub fn default_baseline() -> Self {
        static BASELINE: std::sync::OnceLock<GovernanceMatrix> = std::sync::OnceLock::new();
        BASELINE
            .get_or_init(|| Self::default_baseline_for_policy(&crate::config::Policy::default()))
            .clone()
    }

    #[must_use]
    pub fn default_baseline_for_policy(policy: &crate::config::Policy) -> Self {
        let t = &policy.thresholds;
        let q_mult = t.resolved_cpu_queue_per_core_warn();
        let dpc_pct = t.resolved_dpc_warn_percent();
        let boot_gb = t.resolved_boot_core_priv_healthy_gib();
        let cpu_rule = format!(
            "CPU queue < {q_mult:.1}x logical cores, DPC+interrupt < {dpc_pct:.0}%, no thermal throttle"
        );
        let mem2_rule = format!(
            "Boot core baseline <= {boot_gb:.1} GiB with cold-boot attribution snapshot persisted"
        );
        let med = Severity::Medium.as_str();
        let high = Severity::High.as_str();
        let crit = Severity::Critical.as_str();
        let low = Severity::Low.as_str();
        let rows: [(&str, &str, &str); 22] = [
            (
                "storage.system_volume_free",
                med,
                "system_drive free space >= system_volume_free_healthy_gib (high below system_volume_free_critical_gib)",
            ),
            (
                "storage.wsl_footprint",
                med,
                "WSL guest usage & vhdx footprint within thresholds",
            ),
            (
                "storage.physical_disk_health",
                med,
                "Physical disk health=Healthy, fixed volume headroom, queue & latency healthy",
            ),
            ("compute.cpu_pressure", med, &cpu_rule),
            (
                "compute.gpu_health",
                med,
                "GPU adapter OK, temperature & dedicated VRAM within thresholds",
            ),
            (
                "memory.pool_and_commit",
                med,
                "NonPagedPool, commit % and Fast Startup (HiberbootEnabled=0) within limits",
            ),
            ("memory.boot_baseline", med, &mem2_rule),
            (
                "memory.process_anomalies",
                med,
                "No ghost private commits, handle leaks, or runaway duplicate workers",
            ),
            (
                "memory.file_cache_efficiency",
                med,
                "Standby cache & CopyRead/SoftFault hit ratios healthy",
            ),
            (
                "network.port_bands_disjoint",
                high,
                "ports bandPlan disjoint with zero duplicate static ports",
            ),
            (
                "network.port_exclusions_clear",
                high,
                "Configurable port bands clear of OS excluded port ranges",
            ),
            (
                "network.loopback_binding",
                high,
                "LoopbackOnly ports bound strictly to loopback",
            ),
            (
                "network.proxy_supervision",
                crit,
                "Proxy supervision live when active & loopback proxyHygiene clean",
            ),
            (
                "elevation.tasks_registered",
                high,
                "All non-OS scheduled elevated tasks registered in elevation-registry",
            ),
            (
                "elevation.scripts_guarded",
                med,
                "Registered elevation scripts guarded & TEMP free of stale UAC plan artifacts",
            ),
            (
                "logging.retention_and_compression",
                med,
                "Incident bundles isolated & aged uncompressed logs pruned",
            ),
            (
                "agents.storage_bounded",
                med,
                "AI coding agent stores bounded & cold sessions compressed",
            ),
            (
                "agents.distillation_ready",
                med,
                "Session distillation index & optional memory sync ready",
            ),
            (
                "inference.runtime_idle_clean",
                med,
                "Local inference runtime free of zombie PIDs or stalled VRAM models",
            ),
            (
                "wsl.idle_shutdown_active",
                med,
                "Idle WSL runtime auto-shutdown governor active",
            ),
            (
                "context.rules_bounded",
                med,
                "Global resident context rules/skills bounded without drift",
            ),
            (
                "context.cache_hit_trend",
                low,
                "Context cache hit trend & cold component telemetry tracked",
            ),
        ];
        let constraints = rows
            .into_iter()
            .map(|(id, tier, rule)| GovernanceConstraintSpec {
                id: id.to_owned(),
                tier: tier.to_owned(),
                rule: rule.to_owned(),
            })
            .collect();
        Self {
            schema: 2,
            updated: crate::now_iso_utc()
                .get(..10)
                .unwrap_or("1970-01-01")
                .to_owned(),
            constraints,
            ..Default::default()
        }
    }
}
