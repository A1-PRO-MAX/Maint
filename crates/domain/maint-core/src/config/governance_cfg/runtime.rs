use crate::error::{MaintError, Result};
use maint_primitives::strings::{
    PRESET_ID_AGENT_SANDBOX, PRESET_ID_HEADLESS_SERVER, PRESET_ID_MICROKERNEL_MINIMAL,
    PRESET_ID_STRICT_NONINTERACTIVE,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct DocsContractCfg {
    pub schema: u32,
    #[serde(rename = "lineBudgets")]
    pub line_budgets: BTreeMap<String, usize>,
    #[serde(rename = "requiredDocs")]
    pub required_docs: Vec<String>,
    #[serde(rename = "checkRetiredPorts")]
    pub check_retired_ports: bool,
    #[serde(rename = "requireVerificationDates")]
    pub require_verification_dates: bool,
    #[serde(rename = "historyFile")]
    pub history_file: String,
}

impl DocsContractCfg {
    pub fn load(path: &Path) -> Result<Self> {
        crate::sync::read_json_no_bom(path)
    }

    /// Load the single canonical `<main_dir>/config/docs-contract.json` if present.
    #[must_use]
    pub fn load_optional(main_dir: &Path) -> Option<Self> {
        let cand = super::super::HomePaths::new(main_dir)
            .config_dir()
            .join(super::super::catalog::FILE_DOCS_CONTRACT_JSON);
        if cand.is_file() {
            Self::load(&cand).ok()
        } else {
            None
        }
    }
}

/// Hybrid durability vs latency-spike control mode for `governance-decisions.jsonl`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum GovernanceLedgerFlushMode {
    /// Flush synchronously on every individual decision receipt using cached single-write appends.
    #[default]
    SyncStrict,
    /// Synchronous for elevated/denials/gov-control; bounded coalesced batch flush for reversible bursts.
    HybridTiered,
}

/// Configurable Host Governance Kernel runtime quotas, LKG history depth, and permit TTLs.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct GovernanceRuntimeCfg {
    pub default_preset: String,
    pub permit_ttl_sec: i64,
    pub ledger_max_rows: usize,
    pub ledger_lock_timeout_ms: u32,
    pub profile_lkg_generations: usize,
    pub idempotency_max_entries: usize,
    pub idempotency_max_per_session: usize,
    pub ledger_flush_mode: GovernanceLedgerFlushMode,
    pub ledger_max_buffered_receipts: usize,
    pub ledger_flush_interval_ms: u64,
}

impl Default for GovernanceRuntimeCfg {
    fn default() -> Self {
        use super::super::catalog;
        Self {
            default_preset: catalog::DEFAULT_GOV_PRESET_ID.to_owned(),
            permit_ttl_sec: catalog::RANGE_GOV_PERMIT_TTL_SEC.default,
            ledger_max_rows: catalog::RANGE_GOV_LEDGER_MAX_ROWS.default,
            ledger_lock_timeout_ms: catalog::RANGE_GOV_LEDGER_LOCK_TIMEOUT_MS.default,
            profile_lkg_generations: catalog::RANGE_GOV_PROFILE_LKG_GENS.default,
            idempotency_max_entries: catalog::RANGE_GOV_IDEMPOTENCY_CAP.default,
            idempotency_max_per_session: catalog::RANGE_GOV_IDEMPOTENCY_PER_SESSION.default,
            ledger_flush_mode: GovernanceLedgerFlushMode::SyncStrict,
            ledger_max_buffered_receipts: catalog::RANGE_GOV_LEDGER_MAX_BUFFERED.default,
            ledger_flush_interval_ms: catalog::RANGE_GOV_LEDGER_FLUSH_INTERVAL_MS.default,
        }
    }
}

impl GovernanceRuntimeCfg {
    #[must_use]
    pub fn resolved_default_preset(&self) -> &str {
        let trimmed_preset = self.default_preset.trim();
        if trimmed_preset.is_empty() {
            super::super::catalog::DEFAULT_GOV_PRESET_ID
        } else {
            trimmed_preset
        }
    }

    #[must_use]
    pub fn resolved_permit_ttl_sec(&self) -> i64 {
        super::super::catalog::RANGE_GOV_PERMIT_TTL_SEC.resolve_pos(self.permit_ttl_sec)
    }

    #[must_use]
    pub fn resolved_ledger_max_rows(&self) -> usize {
        super::super::catalog::RANGE_GOV_LEDGER_MAX_ROWS.resolve(self.ledger_max_rows)
    }

    #[must_use]
    pub fn resolved_ledger_lock_timeout_ms(&self) -> u32 {
        super::super::catalog::RANGE_GOV_LEDGER_LOCK_TIMEOUT_MS.resolve(self.ledger_lock_timeout_ms)
    }

    #[must_use]
    pub fn resolved_profile_lkg_generations(&self) -> usize {
        super::super::catalog::RANGE_GOV_PROFILE_LKG_GENS.resolve(self.profile_lkg_generations)
    }

    #[must_use]
    pub fn resolved_idempotency_max_entries(&self) -> usize {
        super::super::catalog::RANGE_GOV_IDEMPOTENCY_CAP.resolve(self.idempotency_max_entries)
    }

    #[must_use]
    pub fn resolved_idempotency_max_per_session(&self) -> usize {
        let cap = self.resolved_idempotency_max_entries();
        super::super::catalog::RANGE_GOV_IDEMPOTENCY_PER_SESSION
            .resolve(self.idempotency_max_per_session)
            .min(cap)
    }

    #[must_use]
    pub const fn resolved_ledger_flush_mode(&self) -> GovernanceLedgerFlushMode {
        self.ledger_flush_mode
    }

    #[must_use]
    pub fn resolved_ledger_max_buffered_receipts(&self) -> usize {
        super::super::catalog::RANGE_GOV_LEDGER_MAX_BUFFERED
            .resolve(self.ledger_max_buffered_receipts)
    }

    #[must_use]
    pub fn resolved_ledger_flush_interval_ms(&self) -> u64 {
        super::super::catalog::RANGE_GOV_LEDGER_FLUSH_INTERVAL_MS
            .resolve(self.ledger_flush_interval_ms)
    }

    pub fn validate(&self) -> Result<()> {
        use super::super::catalog;
        let preset = self.default_preset.trim();
        if !preset.is_empty()
            && !matches!(
                preset,
                PRESET_ID_STRICT_NONINTERACTIVE
                    | PRESET_ID_AGENT_SANDBOX
                    | PRESET_ID_HEADLESS_SERVER
                    | PRESET_ID_MICROKERNEL_MINIMAL
            )
        {
            return Err(MaintError::InvalidConfig(format!(
                "governance_runtime.default_preset `{}` must be one of {PRESET_ID_STRICT_NONINTERACTIVE}, {PRESET_ID_AGENT_SANDBOX}, {PRESET_ID_HEADLESS_SERVER}, {PRESET_ID_MICROKERNEL_MINIMAL}",
                self.default_preset
            )));
        }
        if self.permit_ttl_sec < 0
            || (self.permit_ttl_sec > 0
                && !catalog::RANGE_GOV_PERMIT_TTL_SEC.contains(self.permit_ttl_sec))
        {
            return Err(MaintError::InvalidConfig(format!(
                "governance_runtime.permit_ttl_sec must be within {}..={} (got {})",
                catalog::RANGE_GOV_PERMIT_TTL_SEC.min,
                catalog::RANGE_GOV_PERMIT_TTL_SEC.max,
                self.permit_ttl_sec
            )));
        }
        if self.ledger_max_rows > 0
            && !catalog::RANGE_GOV_LEDGER_MAX_ROWS.contains(self.ledger_max_rows)
        {
            return Err(MaintError::InvalidConfig(format!(
                "governance_runtime.ledger_max_rows must be within {}..={} (got {})",
                catalog::RANGE_GOV_LEDGER_MAX_ROWS.min,
                catalog::RANGE_GOV_LEDGER_MAX_ROWS.max,
                self.ledger_max_rows
            )));
        }
        if self.ledger_lock_timeout_ms > 0
            && !catalog::RANGE_GOV_LEDGER_LOCK_TIMEOUT_MS.contains(self.ledger_lock_timeout_ms)
        {
            return Err(MaintError::InvalidConfig(format!(
                "governance_runtime.ledger_lock_timeout_ms must be within {}..={} (got {})",
                catalog::RANGE_GOV_LEDGER_LOCK_TIMEOUT_MS.min,
                catalog::RANGE_GOV_LEDGER_LOCK_TIMEOUT_MS.max,
                self.ledger_lock_timeout_ms
            )));
        }
        if self.profile_lkg_generations > 0
            && !catalog::RANGE_GOV_PROFILE_LKG_GENS.contains(self.profile_lkg_generations)
        {
            return Err(MaintError::InvalidConfig(format!(
                "governance_runtime.profile_lkg_generations must be within {}..={} (got {})",
                catalog::RANGE_GOV_PROFILE_LKG_GENS.min,
                catalog::RANGE_GOV_PROFILE_LKG_GENS.max,
                self.profile_lkg_generations
            )));
        }
        if self.idempotency_max_entries > 0
            && !catalog::RANGE_GOV_IDEMPOTENCY_CAP.contains(self.idempotency_max_entries)
        {
            return Err(MaintError::InvalidConfig(format!(
                "governance_runtime.idempotency_max_entries must be within {}..={} (got {})",
                catalog::RANGE_GOV_IDEMPOTENCY_CAP.min,
                catalog::RANGE_GOV_IDEMPOTENCY_CAP.max,
                self.idempotency_max_entries
            )));
        }
        if self.idempotency_max_per_session > 0 {
            let max_entries = self.resolved_idempotency_max_entries();
            if !catalog::RANGE_GOV_IDEMPOTENCY_PER_SESSION
                .contains(self.idempotency_max_per_session)
                || self.idempotency_max_per_session > max_entries
            {
                return Err(MaintError::InvalidConfig(format!(
                    "governance_runtime.idempotency_max_per_session must be within {}..={} and <= idempotency_max_entries ({max_entries}, got {})",
                    catalog::RANGE_GOV_IDEMPOTENCY_PER_SESSION.min,
                    catalog::RANGE_GOV_IDEMPOTENCY_PER_SESSION.max,
                    self.idempotency_max_per_session
                )));
            }
        }
        if self.ledger_max_buffered_receipts > 0
            && !catalog::RANGE_GOV_LEDGER_MAX_BUFFERED.contains(self.ledger_max_buffered_receipts)
        {
            return Err(MaintError::InvalidConfig(format!(
                "governance_runtime.ledger_max_buffered_receipts must be within {}..={} (got {})",
                catalog::RANGE_GOV_LEDGER_MAX_BUFFERED.min,
                catalog::RANGE_GOV_LEDGER_MAX_BUFFERED.max,
                self.ledger_max_buffered_receipts
            )));
        }
        if self.ledger_flush_interval_ms > 0
            && !catalog::RANGE_GOV_LEDGER_FLUSH_INTERVAL_MS.contains(self.ledger_flush_interval_ms)
        {
            return Err(MaintError::InvalidConfig(format!(
                "governance_runtime.ledger_flush_interval_ms must be within {}..={} (got {})",
                catalog::RANGE_GOV_LEDGER_FLUSH_INTERVAL_MS.min,
                catalog::RANGE_GOV_LEDGER_FLUSH_INTERVAL_MS.max,
                self.ledger_flush_interval_ms
            )));
        }
        Ok(())
    }
}
