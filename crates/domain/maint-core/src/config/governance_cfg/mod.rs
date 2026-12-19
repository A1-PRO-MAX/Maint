mod matrix;
mod runtime;

pub use maint_primitives::AccessTier;
pub use matrix::{
    AuditMetricBag, CompareOp, DeclarativeConstraintRule, ElevationRegistry, ElevationTaskEntry,
    ElevationTiers, GovernanceConstraintSpec, GovernanceMatrix, evaluate_declarative_rule,
};
pub use runtime::{DocsContractCfg, GovernanceLedgerFlushMode, GovernanceRuntimeCfg};
