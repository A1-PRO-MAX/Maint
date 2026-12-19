use super::cli_filter_audit::CliFilterAudit;
use super::probes::{DupPluginEntry, GatewayMcpAudit, GlobalContextAudit, SystemSyncAudit};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct SkillUsageRow {
    pub name: String,
    #[serde(rename = "mdBytes")]
    pub md_bytes: u64,
    #[serde(rename = "descChars")]
    pub desc_chars: usize,
    pub reads30d: usize,
    pub reads14d: usize,
    #[serde(rename = "readsAll")]
    pub reads_all: usize,
    pub sessions: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct SubagentUsageRow {
    pub preset: String,
    pub calls30d: usize,
    #[serde(rename = "callsAll")]
    pub calls_all: usize,
    pub sessions: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct ColdMcpRow {
    pub server: String,
    pub calls30d: usize,
    #[serde(rename = "callsAll")]
    pub calls_all: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContextConstraint {
    pub id: String,
    pub pass: bool,
    pub severity: String,
    pub tier: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct WorkspaceSummary {
    pub exists: bool,
    pub path: String,
    #[serde(rename = "agentsMdBytes")]
    pub agents_md_bytes: u64,
    #[serde(rename = "agentsMdKb")]
    pub agents_md_kb: f64,
    #[serde(rename = "skillsCount")]
    pub skills_count: usize,
    #[serde(rename = "skillsMdBytes")]
    pub skills_md_bytes: u64,
    #[serde(rename = "skillsFrontmatterChars")]
    pub skills_frontmatter_chars: usize,
    #[serde(rename = "subagentPresetsCount")]
    pub subagent_presets_count: usize,
    #[serde(rename = "subagentPresets")]
    pub subagent_presets: Vec<String>,
    #[serde(rename = "subagentMdBytes")]
    pub subagent_md_bytes: u64,
    #[serde(rename = "duplicateRuntimePlugins")]
    pub duplicate_runtime_plugins: Vec<DupPluginEntry>,
    #[serde(rename = "mcpServers")]
    pub mcp_servers: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct ContextTotals {
    #[serde(rename = "alwaysOnRulesBytes")]
    pub always_on_rules_bytes: u64,
    #[serde(rename = "alwaysOnRulesKb")]
    pub always_on_rules_kb: f64,
    #[serde(rename = "duplicateRuntimePluginsCount")]
    pub duplicate_runtime_plugins_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct TelemetryMetrics {
    #[serde(rename = "sessionsTotal")]
    pub sessions_total: usize,
    #[serde(rename = "sessions30d")]
    pub sessions_30d: usize,
    #[serde(rename = "steps30d")]
    pub steps_30d: usize,
    #[serde(rename = "avgInputTokens30d")]
    pub avg_input_tokens_30d: i64,
    #[serde(rename = "avgCacheReadTokens30d")]
    pub avg_cache_read_tokens_30d: i64,
    #[serde(rename = "cacheHitRatioPct30d")]
    pub cache_hit_ratio_pct_30d: f64,
    #[serde(rename = "batchToolCalls30d")]
    pub batch_tool_calls_30d: usize,
    #[serde(rename = "batchToolLogicalOps30d")]
    pub batch_tool_logical_ops_30d: usize,
    #[serde(rename = "batchToolCliCalls30d")]
    pub batch_tool_cli_calls_30d: usize,
    #[serde(rename = "batchToolAvgPack30d")]
    pub batch_tool_avg_pack_30d: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct ContextCandidates {
    #[serde(rename = "coldSkills")]
    pub cold_skills: Vec<SkillUsageRow>,
    #[serde(rename = "coldSubagents")]
    pub cold_subagents: Vec<SubagentUsageRow>,
    #[serde(rename = "coldMcpServers")]
    pub cold_mcp_servers: Vec<ColdMcpRow>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct ContextTelemetryReport {
    #[serde(rename = "schemaVersion")]
    pub schema_version: u32,
    #[serde(rename = "generatedAt")]
    pub generated_at: String,
    #[serde(rename = "rollingDays")]
    pub rolling_days: i64,
    #[serde(rename = "recentDays")]
    pub recent_days: i64,
    #[serde(rename = "parsedFreshTranscripts")]
    pub parsed_fresh_transcripts: usize,
    pub global: GlobalContextAudit,
    #[serde(rename = "cliFilter")]
    pub cli_filter: CliFilterAudit,
    pub gateway: GatewayMcpAudit,
    #[serde(rename = "systemSync")]
    pub system_sync: SystemSyncAudit,
    pub workspace: WorkspaceSummary,
    pub totals: ContextTotals,
    pub telemetry: TelemetryMetrics,
    #[serde(rename = "skillUsage")]
    pub skill_usage: Vec<SkillUsageRow>,
    #[serde(rename = "subagentUsage")]
    pub subagent_usage: Vec<SubagentUsageRow>,
    pub candidates: ContextCandidates,
    #[serde(rename = "rulesHealthy")]
    pub rules_healthy: bool,
    pub recommendations: Vec<String>,
}
