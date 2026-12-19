use maint_core::config::ScheduledTaskTemplateSpec;
use maint_win32::tasks::{ScheduledTaskInfo, TaskRunState};
use serde::Serialize;

/// Extract normalized non-Microsoft scheduled task URIs configured with `<RunLevel>HighestAvailable</RunLevel>`.
#[must_use]
pub fn parse_schtasks_xml_highest(xml: &str) -> Vec<String> {
    let mut highest = Vec::new();
    for block in xml.split("</Task>") {
        let trimmed = block.trim();
        if !trimmed.contains("<Task") {
            continue;
        }
        let is_highest = trimmed.contains("<RunLevel>HighestAvailable</RunLevel>");
        if !is_highest {
            continue;
        }
        if let Some(start) = trimmed.find("<URI>") {
            let rest = &trimmed[start + 5..];
            if let Some(end) = rest.find("</URI>") {
                let uri = rest[..end].trim();
                let uri_lower = uri.to_ascii_lowercase();
                if uri.is_empty() || uri_lower.starts_with(r"\microsoft\") {
                    continue;
                }
                highest.push(uri.trim_start_matches('\\').to_owned());
            }
        }
    }
    highest
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ManagedTaskHealthItem {
    pub id: String,
    pub task_path: String,
    pub registered: bool,
    pub enabled: Option<bool>,
    pub state: Option<TaskRunState>,
    pub last_run_time: Option<String>,
    pub next_run_time: Option<String>,
    pub last_task_result: Option<i32>,
    pub missed_runs: Option<u32>,
    pub health_monitored: bool,
    pub healthy: bool,
    pub optional: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub owner: String,
    pub issue: Option<String>,
}

#[derive(Debug, Clone, Serialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct TaskCatalogHealthSummary {
    pub total_enabled_templates: usize,
    pub registered_count: usize,
    pub monitored_count: usize,
    pub unhealthy_count: usize,
    pub optional_unregistered_count: usize,
    pub optional_disabled_count: usize,
    pub failed_tasks: Vec<String>,
    pub stuck_tasks: Vec<String>,
    pub overdue_tasks: Vec<String>,
    pub items: Vec<ManagedTaskHealthItem>,
}

/// Evaluate configured scheduled tasks against live COM task info without OS side effects.
#[must_use]
pub fn evaluate_catalog_tasks_health(
    templates: &[ScheduledTaskTemplateSpec],
    live_tasks: &[ScheduledTaskInfo],
    now: maint_core::UtcTimestamp,
) -> TaskCatalogHealthSummary {
    use std::collections::HashMap;

    let by_uri: HashMap<String, &ScheduledTaskInfo> = live_tasks
        .iter()
        .map(|t| (t.uri.to_ascii_lowercase(), t))
        .collect();
    let mut sum = TaskCatalogHealthSummary::default();

    for tpl in templates {
        if !tpl.enabled {
            continue;
        }
        sum.total_enabled_templates += 1;
        let hit = by_uri
            .get(&tpl.task_path.trim().to_ascii_lowercase())
            .copied();
        if hit.is_some() {
            sum.registered_count += 1;
        }
        let monitored = tpl.health_check.enabled;
        if monitored {
            sum.monitored_count += 1;
        }

        let mut issue: Option<String> = None;
        if monitored {
            match hit {
                None => {
                    if tpl.optional {
                        sum.optional_unregistered_count += 1;
                    } else {
                        issue = Some("not_registered".to_owned());
                    }
                }
                Some(live) => {
                    if !live.enabled || live.state == TaskRunState::Disabled {
                        if tpl.optional {
                            sum.optional_disabled_count += 1;
                        } else {
                            issue = Some("disabled".to_owned());
                        }
                    } else if live.state == TaskRunState::Running
                        && tpl.health_check.max_running_sec > 0
                    {
                        if let Some(ref lr) = live.last_run_time
                            && let Some(dt) = maint_core::parse_rfc3339(lr)
                        {
                            let elapsed = now.signed_duration_since(dt).num_seconds();
                            if elapsed
                                > i64::try_from(tpl.health_check.max_running_sec)
                                    .unwrap_or(i64::MAX)
                            {
                                issue = Some(format!("stuck_running_{elapsed}s"));
                                sum.stuck_tasks.push(tpl.task_path.clone());
                            }
                        }
                    } else if let Some(rc) = live.last_task_result {
                        let allowed = tpl.health_check.is_exit_code_allowed(rc)
                            || maint_core::SCHED_NON_FAILURE_CODES.contains(&rc);
                        if !allowed {
                            issue = Some(format!("last_task_result={rc} (0x{:08X})", rc as u32));
                            sum.failed_tasks.push(tpl.task_path.clone());
                        }
                    }

                    if issue.is_none()
                        && tpl.health_check.expected_max_interval_sec > 0
                        && let Some(ref lr) = live.last_run_time
                        && let Some(dt) = maint_core::parse_rfc3339(lr)
                    {
                        let age = now.signed_duration_since(dt).num_seconds();
                        if age
                            > i64::try_from(tpl.health_check.expected_max_interval_sec)
                                .unwrap_or(i64::MAX)
                        {
                            issue = Some(format!("overdue_{age}s"));
                            sum.overdue_tasks.push(tpl.task_path.clone());
                        }
                    }
                    if issue.is_none() && live.missed_runs.unwrap_or(0) > 0 {
                        let mr = live.missed_runs.unwrap_or(0);
                        issue = Some(format!("missed_runs={mr}"));
                        sum.overdue_tasks.push(tpl.task_path.clone());
                    }
                }
            }
        }
        let healthy = issue.is_none();
        if monitored && !healthy {
            sum.unhealthy_count += 1;
        }
        sum.items.push(ManagedTaskHealthItem {
            id: tpl.id.clone(),
            task_path: tpl.task_path.clone(),
            registered: hit.is_some(),
            enabled: hit.map(|h| h.enabled),
            state: hit.map(|h| h.state),
            last_run_time: hit.and_then(|h| h.last_run_time.clone()),
            next_run_time: hit.and_then(|h| h.next_run_time.clone()),
            last_task_result: hit.and_then(|h| h.last_task_result),
            missed_runs: hit.and_then(|h| h.missed_runs),
            health_monitored: monitored,
            healthy,
            optional: tpl.optional,
            owner: tpl.owner.trim().to_owned(),
            issue,
        });
    }
    sum
}
