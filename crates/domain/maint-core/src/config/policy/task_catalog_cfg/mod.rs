mod spec;

pub use spec::{
    ScheduledTaskTemplateSpec, TaskEventTriggerSpec, TaskHealthPolicyCfg, TaskPathBinding,
    is_valid_iso8601_duration,
};

use super::*;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct TasksCatalogCfg {
    pub specs: Vec<ScheduledTaskTemplateSpec>,
    /// Site-local task additions/overrides merged on top of built-in `specs` by `task_path`.
    pub custom_specs: Vec<ScheduledTaskTemplateSpec>,
}

impl TasksCatalogCfg {
    /// Validate built-in `specs` and site-local `custom_specs` (unique `id` and `task_path` in `custom_specs`).
    pub fn validate(&self) -> Result<()> {
        for spec in &self.specs {
            spec.validate(false)?;
        }
        let mut seen_custom_ids = std::collections::BTreeSet::new();
        let mut seen_custom_paths = std::collections::BTreeSet::new();
        for spec in &self.custom_specs {
            spec.validate(false)?;
            if !seen_custom_ids.insert(spec.id.trim().to_ascii_lowercase()) {
                return Err(MaintError::InvalidConfig(format!(
                    "duplicate tasks_catalog.custom_specs[].id `{}`",
                    spec.id
                )));
            }
            if !seen_custom_paths.insert(spec.task_path.trim().to_ascii_lowercase()) {
                return Err(MaintError::InvalidConfig(format!(
                    "duplicate tasks_catalog.custom_specs[].task_path `{}`",
                    spec.task_path
                )));
            }
        }
        Ok(())
    }
}

impl Default for TasksCatalogCfg {
    fn default() -> Self {
        use crate::config::catalog::*;
        Self {
            specs: vec![
                ScheduledTaskTemplateSpec {
                    id: TASK_ID_RUNTIME_GOVERNOR.to_owned(),
                    task_path: TASK_PATH_RUNTIME_GOVERNOR.to_owned(),
                    path_binding: Some(TaskPathBinding::UserDaemon),
                    description: "Windowless Medium-IL RuntimeGovernor & TZ/Proxy Cascade daemon"
                        .to_owned(),
                    target_binary: BIN_MAINTD_USER_EXE.to_owned(),
                    arguments: String::new(),
                    highest_run_level: false,
                    trigger_kind: TASK_TRIGGER_LOGON.to_owned(),
                    ..Default::default()
                },
                ScheduledTaskTemplateSpec {
                    id: TASK_ID_BOOT_MEM_PROBE.to_owned(),
                    task_path: TASK_PATH_BOOT_MEM_PROBE.to_owned(),
                    description: "Windowless cold-boot memory & startup spike probe (Logon+3m)"
                        .to_owned(),
                    target_binary: BIN_MAINTD_USER_EXE.to_owned(),
                    arguments: TASK_ARG_BOOT_MEM_PROBE.to_owned(),
                    highest_run_level: false,
                    trigger_kind: TASK_TRIGGER_LOGON.to_owned(),
                    delay_iso: Some(TASK_DELAY_PT3M.to_owned()),
                    ..Default::default()
                },
                ScheduledTaskTemplateSpec {
                    id: TASK_ID_RUST_WORKER_GC.to_owned(),
                    task_path: TASK_PATH_RUST_WORKER_GC.to_owned(),
                    description: "Windowless daily low-risk LZX/orphan storage reclaim worker"
                        .to_owned(),
                    target_binary: BIN_MAINTD_USER_EXE.to_owned(),
                    arguments: TASK_ARG_RUST_WORKER_GC.to_owned(),
                    highest_run_level: false,
                    trigger_kind: TASK_TRIGGER_DAILY.to_owned(),
                    time_hms: TASK_TIME_0400.to_owned(),
                    ..Default::default()
                },
                ScheduledTaskTemplateSpec {
                    id: TASK_ID_JUNK_SCAN.to_owned(),
                    task_path: TASK_PATH_JUNK_SCAN.to_owned(),
                    description: "Windowless weekly full host health audit".to_owned(),
                    target_binary: BIN_MAINTD_USER_EXE.to_owned(),
                    arguments: TASK_ARG_JUNK_SCAN.to_owned(),
                    highest_run_level: false,
                    trigger_kind: TASK_TRIGGER_WEEKLY.to_owned(),
                    time_hms: TASK_TIME_0600.to_owned(),
                    day_of_week: TASK_DAY_SUNDAY.to_owned(),
                    ..Default::default()
                },
                ScheduledTaskTemplateSpec {
                    id: TASK_ID_DNS_DOH_GUARD.to_owned(),
                    task_path: TASK_PATH_DOH_GUARD.to_owned(),
                    description: "Windowless High-IL DoH wakeup on logon and network change"
                        .to_owned(),
                    target_binary: BIN_MAINTD_SYS_EXE.to_owned(),
                    arguments: TASK_ARG_DOH_GUARD.to_owned(),
                    highest_run_level: true,
                    trigger_kind: TASK_TRIGGER_LOGON.to_owned(),
                    include_network_profile_event: true,
                    ..Default::default()
                },
                ScheduledTaskTemplateSpec {
                    id: TASK_ID_PROXY_SUPERVISOR.to_owned(),
                    task_path: TASK_PATH_PROXY_SUPERVISOR.to_owned(),
                    path_binding: Some(TaskPathBinding::ProxySupervisor),
                    description: "Windowless High-IL network supervisor & DoH daemon".to_owned(),
                    target_binary: BIN_MAINTD_SYS_EXE.to_owned(),
                    arguments: String::new(),
                    highest_run_level: true,
                    trigger_kind: TASK_TRIGGER_LOGON.to_owned(),
                    delay_iso: Some(TASK_DELAY_PT20S.to_owned()),
                    ..Default::default()
                },
            ],
            custom_specs: Vec::new(),
        }
    }
}
