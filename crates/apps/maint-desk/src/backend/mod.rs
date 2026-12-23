//! Backend integration with the resident Maint stdio MCP worker.

pub mod cli;
pub mod compatibility;
pub mod contract_diff;
pub mod engine_actor;
pub mod engine_client;
pub mod hardware;
pub mod last_operation;
pub mod logging;
pub mod mcp_worker;
pub mod metrics;
pub mod notifications;
pub mod read_only;
pub mod settings;
pub mod single_instance;
pub mod types;

pub use cli::{CliCheck, CliContext, CliOutput, DebugCommand, OnboardingProbe};
pub use compatibility::{
    CompatibilityIssue, CompatibilityReport, client_protocol_versions,
    report_for_discovery_rpc_error, report_for_discovery_rpc_error_with_versions,
    select_protocol_version, select_protocol_version_from,
};
pub use contract_diff::{
    CatalogDiff, DiscoveryDiff, ToolChange, VersionChange, contract_fingerprint,
};
pub use engine_actor::{
    CHECK_INTERVAL_ENV, DEFAULT_CHECK_INTERVAL, EngineEvent, EngineHandle, check_interval_from_env,
};
pub use engine_client::{
    DiscoveryAssessment, EngineClient, EngineError, EngineSession, EngineSnapshot,
    NotificationHandler, RequestCompletion, RequestWakeHandler, RpcError, WorkerExitHandler,
};
pub use hardware::{HardwareMetric, HardwareSampler, HardwareSnapshot};
pub use last_operation::{
    LAST_OPERATION_FILE_NAME, LAST_OPERATION_SCHEMA_VERSION, LastOperationCache,
    MAX_LAST_OPERATION_BYTES, OPERATION_DISCOVERY, default_last_operation_path,
    load_last_operation, save_last_operation, save_last_operation_if_changed,
};
pub use logging::{DeskLogger, LOG_FILE_NAME, default_log_path};
pub use mcp_worker::{
    McpWorker, WorkerConfig, WorkerError, locate_maint_exe, locate_maint_exe_in_dir,
    locate_maint_exe_with_engine_path,
};
pub use metrics::{EngineMetrics, EngineMetricsSnapshot};
pub use notifications::EngineNotification;
pub use read_only::{
    AuditSummary, ReadCompletion, ReadOperation, TelemetryKind, decode_tool_result,
};
pub use settings::{
    DeskSettings, SETTINGS_FILE_NAME, SETTINGS_SCHEMA_VERSION, default_settings_path,
    desk_data_dir, ensure_default_settings_file,
};
pub use single_instance::{
    SINGLE_INSTANCE_LOCK_FILE, SingleInstanceError, SingleInstanceGuard,
    default_single_instance_lock_path,
};
pub use types::{
    Discovery, DiscoveryCacheHints, MCP_CLIENT_NAME, MCP_PROTOCOL_VERSION, REQUIRED_MAINT_MAJOR,
    ServerInfo, ServerRuntimeMeta, ToolContract, ToolSummary, parse_tool_contract_page,
    parse_tool_list_page, request_frame, request_frame_with_version, request_meta,
    request_meta_with_version,
};
