//! Mutating host remediation executors, reversible quarantine plan engine, AutoGC,
//! BLAKE3/ReFS dedup, runtime memory/WSL governor, and AI session distillation pipelines (`maint-remediate`).

#![forbid(unsafe_code)]

#[cfg(all(windows, feature = "full-scanners"))]
pub mod autogc;
#[cfg(all(windows, feature = "full-scanners"))]
pub mod clean;
#[cfg(feature = "dedup")]
pub mod dedup;
#[cfg(windows)]
pub mod governor;
pub mod log_retention;
#[cfg(all(
    windows,
    feature = "sqlite-sessions",
    feature = "dedup",
    feature = "full-scanners"
))]
pub mod plan_engine;
#[cfg(all(windows, feature = "sqlite-sessions", feature = "full-scanners"))]
pub mod sessions_pipeline;
#[cfg(all(windows, feature = "full-scanners"))]
pub mod wsl_clean;

/// Register remediation catalog counts and `AuditScope::Full` session refresh hook into `maint-observe` (idempotent).
pub fn init_remediate_hooks() {
    #[cfg(all(windows, feature = "full-scanners"))]
    {
        maint_observe::facade::register_remediation_rule_counts(
            autogc::AUTOGC_RULES.len(),
            clean::CLEANUP_RULES.len(),
        );
    }
    #[cfg(all(windows, feature = "sqlite-sessions", feature = "full-scanners"))]
    {
        maint_observe::audit::register_session_audit_refresher(
            |policy, main_dir, home, out_dir| {
                let _ = sessions_pipeline::run_unified_pipeline(
                    &sessions_pipeline::UnifiedPipelineOpts {
                        mode: "audit",
                        home,
                        out_dir,
                        policy_cfg: &policy.agent_storage_governance,
                        main_dir: Some(main_dir),
                        policy: Some(policy),
                        skip_gateway: false,
                        usage_csv_file: None,
                        full_ledger_sync: false,
                    },
                );
            },
        );
    }
}
