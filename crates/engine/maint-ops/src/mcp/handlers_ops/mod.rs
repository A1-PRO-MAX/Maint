mod distill;
mod remediate;
mod sessions_provider;
mod telemetry;

pub(in crate::mcp) use remediate::handle_remediate_action;
pub(in crate::mcp) use telemetry::handle_maint_reports;
