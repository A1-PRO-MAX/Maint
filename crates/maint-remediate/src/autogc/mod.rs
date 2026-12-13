pub mod cargo_buckets;
pub mod cargo_pruner;
pub mod executors;
pub mod runner;

pub use maint_observe::autogc_scan::{
    AUTOGC_RULES, AutoGcCandidate, AutoGcRuleSpec, DeadToolchainBuildHit, EnrichedDormantArtifact,
    GcRootsIndex, collect_redundant_incremental_sessions, discover_cargo_registry_src_roots,
    ecosystem, evaluate_dev_watermark, evaluate_ecosystem_artifacts, evaluate_watched_data_drives,
    git_probe, rules, scanners,
};

pub use runner::{
    AutoGcExecutedEntry, AutoGcOpts, AutoGcReport, run_auto_gc, run_auto_gc_with_sink,
};

#[cfg(test)]
mod tests;
