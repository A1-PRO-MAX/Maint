mod event_log;
mod lifecycle_pump;
mod os_telemetry;
mod path_wsl;
mod process_res;

pub use event_log::{
    EventChannelQuerySpec, EventLogSample, ReliabilityEventSummary, query_recent_system_events,
    query_system_events_with,
};
pub use lifecycle_pump::{
    PowerTransitionMeta, enable_ctrl_c_handler, install_lifecycle_message_pump,
    install_shutdown_event, mark_shutdown_flushed, query_power_transition, record_power_wake_now,
    request_stop, stop_requested, take_wake_requested,
};
pub use os_telemetry::{
    DefenderTelemetry, OsReadinessTelemetry, canonical_power_scheme_label,
    is_pending_file_rename_nonempty, query_active_power_scheme_name, query_defender_telemetry,
    query_hiberboot_enabled, query_os_boot_and_uptime, query_os_readiness_telemetry,
    query_pagefile_usage, query_sysmain_state,
};
pub use path_wsl::{
    PathCollisionGroup, PathShadowAudit, discover_wsl_distros, find_path_executables,
    list_wsl_distro_vhdx_paths, parse_wsl_distro_list, resolve_wsl_distro,
    scan_path_executable_collisions, scan_path_executable_collisions_with,
};
pub use process_res::{
    query_process_resources_by_pid, query_self_process_resources, shell_execute_elevated,
    trim_current_process_idle_memory,
};
