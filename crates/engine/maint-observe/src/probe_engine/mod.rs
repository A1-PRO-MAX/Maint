//! Host probe engine implementing `RuleEvaluatorPort`, generic projections, and storage-reclaim path candidate discovery.

mod evaluator;
mod evaluator_kernel;
mod projections;
mod suggest;

pub use evaluator::HostRuleEvaluator;
pub use projections::{AuditFindingProjCtx, AutoGcCandProjCtx};
pub use suggest::{
    DiscoveredAutoGcSuggestion, McpProbePreview, discover_autogc_candidate_paths,
    evaluate_registered_rule_host, find_safe_program_cache_subdir, preview_mcp_probe,
};
