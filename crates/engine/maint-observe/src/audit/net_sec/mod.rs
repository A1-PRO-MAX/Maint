mod network;
mod security;
mod tasks;
mod wsl;

pub use crate::json_extract::discover_host_vhdx_and_largest_wsl;
pub use maint_core::SCHED_NON_FAILURE_CODES;
pub(super) use network::{build_network_section, build_quick_network_section};
pub(super) use security::build_security_section;
pub use tasks::{
    ManagedTaskHealthItem, TaskCatalogHealthSummary, evaluate_catalog_tasks_health,
    parse_schtasks_xml_highest,
};
pub(super) use wsl::run_wsl_audit_script;
pub use wsl::{WslAuditSnapshot, WslWorktreeEntry, parse_wsl_audit_output};

#[doc(hidden)]
#[must_use]
pub fn discover_host_vhdx_footprints(localapp: &str) -> Vec<serde_json::Value> {
    discover_host_vhdx_and_largest_wsl(localapp).0
}
