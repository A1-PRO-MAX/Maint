use super::{
    CleanRuleApproval, DEFAULT_STATIC_RULE, StaticCleanRule, StaticPathOrigin, StaticRuleMatcher,
};
use maint_core::config::catalog::{
    ACCESS_TIER_ELEVATED_SYSTEM, ACCESS_TIER_READ_ONLY, ACCESS_TIER_REVERSIBLE_LOCAL,
};
use maint_core::rules::{ZONE_CACHES_BLINDSPOT, ZONE_OS_TEMP};

const DEFAULT_CORE_OS_RULE: StaticCleanRule = StaticCleanRule {
    zone_id: ZONE_OS_TEMP,
    pack: "core_os",
    is_core_os: true,
    ..DEFAULT_STATIC_RULE
};

/// Core OS cleanup rules (`CORE_OS_RULES`): neutral baseline rules always active regardless of optional third-party packs.
pub const CORE_OS_RULES: &[StaticCleanRule] = &[
    StaticCleanRule {
        id: "os.system_temp",
        name: "System Temp Directory (Windows/Temp)",
        origin: Some(StaticPathOrigin::SystemRoot("Temp")),
        approval: CleanRuleApproval::ExplicitApprove.as_str(),
        action_tier: ACCESS_TIER_ELEVATED_SYSTEM,
        elevate: true,
        ..DEFAULT_CORE_OS_RULE
    },
    StaticCleanRule {
        id: "os.recycle_bin",
        name: "System Recycle Bin ($Recycle.Bin)",
        matcher: StaticRuleMatcher::RecycleBinQuery,
        approval: CleanRuleApproval::ExplicitApprove.as_str(),
        action_tier: ACCESS_TIER_REVERSIBLE_LOCAL,
        trigger_gib: Some(1.0),
        note: "Read-only recycle bin query; queues approval above 1 GiB",
        ..DEFAULT_CORE_OS_RULE
    },
    StaticCleanRule {
        id: "os.shader_cache",
        zone_id: ZONE_CACHES_BLINDSPOT,
        name: "DirectX Shader Cache (D3DSCache)",
        origin: Some(StaticPathOrigin::UserData("D3DSCache")),
        matcher: StaticRuleMatcher::AgedEntries {
            min_age_days: 14,
            exclude_regex: "",
            stale_swap_vhdx_hours: None,
        },
        approval: CleanRuleApproval::ExplicitApprove.as_str(),
        action_tier: ACCESS_TIER_REVERSIBLE_LOCAL,
        cleanable: true,
        min_report_bytes: 64 * 1024 * 1024,
        note: "DirectX shader cache older than 14 days (regenerable)",
        ..DEFAULT_CORE_OS_RULE
    },
    StaticCleanRule {
        id: "os.user_crash_dumps",
        name: "User Crash Dumps (LocalAppData/CrashDumps)",
        origin: Some(StaticPathOrigin::UserData("CrashDumps")),
        matcher: StaticRuleMatcher::AgedEntries {
            min_age_days: 7,
            exclude_regex: "",
            stale_swap_vhdx_hours: None,
        },
        approval: CleanRuleApproval::PolicyRule.as_str(),
        action_tier: ACCESS_TIER_REVERSIBLE_LOCAL,
        cleanable: true,
        min_report_bytes: 16 * 1024 * 1024,
        note: "User-mode crash dumps older than 7 days",
        ..DEFAULT_CORE_OS_RULE
    },
    StaticCleanRule {
        id: "os.kernel_minidump",
        name: "Kernel Minidump (Windows/Minidump)",
        origin: Some(StaticPathOrigin::SystemRoot("Minidump")),
        matcher: StaticRuleMatcher::AgedEntries {
            min_age_days: 14,
            exclude_regex: "",
            stale_swap_vhdx_hours: None,
        },
        approval: CleanRuleApproval::ExplicitApprove.as_str(),
        action_tier: ACCESS_TIER_ELEVATED_SYSTEM,
        elevate: true,
        cleanable: true,
        min_report_bytes: 16 * 1024 * 1024,
        note: "Kernel minidumps older than 14 days; elevated execution required",
        ..DEFAULT_CORE_OS_RULE
    },
    StaticCleanRule {
        id: "os.live_kernel_reports",
        name: "Live Kernel Reports (Windows/LiveKernelReports)",
        origin: Some(StaticPathOrigin::SystemRoot("LiveKernelReports")),
        matcher: StaticRuleMatcher::AgedEntries {
            min_age_days: 14,
            exclude_regex: "",
            stale_swap_vhdx_hours: None,
        },
        approval: CleanRuleApproval::ExplicitApprove.as_str(),
        action_tier: ACCESS_TIER_ELEVATED_SYSTEM,
        elevate: true,
        cleanable: true,
        min_report_bytes: 32 * 1024 * 1024,
        note: "Live kernel reports older than 14 days; elevated execution required",
        ..DEFAULT_CORE_OS_RULE
    },
    StaticCleanRule {
        id: "os.wer_system_archive",
        name: "System Error Reporting Archive (WER/ReportArchive)",
        origin: Some(StaticPathOrigin::SystemData(
            r"Microsoft\Windows\WER\ReportArchive",
        )),
        matcher: StaticRuleMatcher::AgedEntries {
            min_age_days: 14,
            exclude_regex: "",
            stale_swap_vhdx_hours: None,
        },
        approval: CleanRuleApproval::ExplicitApprove.as_str(),
        action_tier: ACCESS_TIER_ELEVATED_SYSTEM,
        elevate: true,
        cleanable: true,
        min_report_bytes: 32 * 1024 * 1024,
        note: "System WER archives older than 14 days; elevated execution required",
        ..DEFAULT_CORE_OS_RULE
    },
    StaticCleanRule {
        id: "os.wer_user_archive",
        name: "User Error Reporting Archive (LocalAppData/WER/ReportArchive)",
        origin: Some(StaticPathOrigin::UserData(
            r"Microsoft\Windows\WER\ReportArchive",
        )),
        matcher: StaticRuleMatcher::AgedEntries {
            min_age_days: 14,
            exclude_regex: "",
            stale_swap_vhdx_hours: None,
        },
        approval: CleanRuleApproval::PolicyRule.as_str(),
        action_tier: ACCESS_TIER_REVERSIBLE_LOCAL,
        cleanable: true,
        min_report_bytes: 16 * 1024 * 1024,
        note: "User-mode WER report archive older than 14 days",
        ..DEFAULT_CORE_OS_RULE
    },
    StaticCleanRule {
        id: "os.wer_user_queue",
        name: "User Error Reporting Queue (LocalAppData/WER/ReportQueue)",
        origin: Some(StaticPathOrigin::UserData(
            r"Microsoft\Windows\WER\ReportQueue",
        )),
        matcher: StaticRuleMatcher::AgedEntries {
            min_age_days: 7,
            exclude_regex: "",
            stale_swap_vhdx_hours: None,
        },
        approval: CleanRuleApproval::PolicyRule.as_str(),
        action_tier: ACCESS_TIER_REVERSIBLE_LOCAL,
        cleanable: true,
        min_report_bytes: 16 * 1024 * 1024,
        note: "User-mode WER pending queue older than 7 days",
        ..DEFAULT_CORE_OS_RULE
    },
    StaticCleanRule {
        id: "os.wer_system_queue",
        name: "System Error Reporting Queue (ProgramData/WER/ReportQueue)",
        origin: Some(StaticPathOrigin::SystemData(
            r"Microsoft\Windows\WER\ReportQueue",
        )),
        matcher: StaticRuleMatcher::AgedEntries {
            min_age_days: 14,
            exclude_regex: "",
            stale_swap_vhdx_hours: None,
        },
        approval: CleanRuleApproval::ExplicitApprove.as_str(),
        action_tier: ACCESS_TIER_ELEVATED_SYSTEM,
        elevate: true,
        cleanable: true,
        min_report_bytes: 32 * 1024 * 1024,
        note: "System WER pending queue older than 14 days; elevated execution required",
        ..DEFAULT_CORE_OS_RULE
    },
    StaticCleanRule {
        id: "os.cbs_logs",
        name: "Component-Based Servicing Logs (Windows/Logs/CBS)",
        origin: Some(StaticPathOrigin::SystemRoot(r"Logs\CBS")),
        matcher: StaticRuleMatcher::AgedLogsAndBackups {
            extensions: &["log", "cab"],
            min_size_bytes: 1_048_576,
            min_age_days: 7,
            exclude_path_regex: "",
        },
        approval: CleanRuleApproval::ExplicitApprove.as_str(),
        action_tier: ACCESS_TIER_ELEVATED_SYSTEM,
        elevate: true,
        cleanable: true,
        min_report_bytes: 64 * 1024 * 1024,
        note: "Aged CBS installer logs and archives older than 7 days",
        ..DEFAULT_CORE_OS_RULE
    },
    StaticCleanRule {
        id: "os.update_download_cache",
        name: "Windows Update Download Cache",
        origin: Some(StaticPathOrigin::SystemRoot(
            r"SoftwareDistribution\Download",
        )),
        approval: CleanRuleApproval::PolicyRule.as_str(),
        action_tier: ACCESS_TIER_ELEVATED_SYSTEM,
        elevate: true,
        note: "OS update download staging cache; policy-governed elevated cleanup",
        ..DEFAULT_CORE_OS_RULE
    },
    StaticCleanRule {
        id: "os.delivery_optimization_cache",
        name: "Delivery Optimization Cache",
        origin: Some(StaticPathOrigin::SystemRoot(
            r"SoftwareDistribution\DeliveryOptimization\Cache",
        )),
        matcher: StaticRuleMatcher::AgedEntries {
            min_age_days: 7,
            exclude_regex: "",
            stale_swap_vhdx_hours: None,
        },
        approval: CleanRuleApproval::ExplicitApprove.as_str(),
        action_tier: ACCESS_TIER_ELEVATED_SYSTEM,
        elevate: true,
        cleanable: true,
        min_report_bytes: 64 * 1024 * 1024,
        note: "Aged peer update delivery cache older than 7 days",
        ..DEFAULT_CORE_OS_RULE
    },
    StaticCleanRule {
        id: "os.network_service_do_cache",
        name: "NetworkService Delivery Optimization Cache",
        origin: Some(StaticPathOrigin::SystemRoot(
            r"ServiceProfiles\NetworkService\AppData\Local\Microsoft\Windows\DeliveryOptimization\Cache",
        )),
        matcher: StaticRuleMatcher::AgedEntries {
            min_age_days: 7,
            exclude_regex: "",
            stale_swap_vhdx_hours: None,
        },
        approval: CleanRuleApproval::ExplicitApprove.as_str(),
        action_tier: ACCESS_TIER_ELEVATED_SYSTEM,
        elevate: true,
        cleanable: true,
        min_report_bytes: 64 * 1024 * 1024,
        note: "Aged service-profile delivery optimization cache older than 7 days",
        ..DEFAULT_CORE_OS_RULE
    },
    StaticCleanRule {
        id: "os.package_manager_store",
        zone_id: ZONE_CACHES_BLINDSPOT,
        name: "WinGet Installed Packages Store (Read-Only)",
        origin: Some(StaticPathOrigin::UserData(r"Microsoft\WinGet\Packages")),
        approval: CleanRuleApproval::ReportOnly.as_str(),
        action_tier: ACCESS_TIER_READ_ONLY,
        min_report_bytes: 1_048_576,
        note: "Portable application payload store; report-only without wildcard deletion",
        ..DEFAULT_CORE_OS_RULE
    },
    StaticCleanRule {
        id: "os.package_manager_temp",
        name: "WinGet Installer Staging Cache (Temp/WinGet)",
        origin: Some(StaticPathOrigin::UserData(r"Temp\WinGet")),
        matcher: StaticRuleMatcher::AgedEntries {
            min_age_days: 7,
            exclude_regex: "",
            stale_swap_vhdx_hours: None,
        },
        approval: CleanRuleApproval::PolicyRule.as_str(),
        action_tier: ACCESS_TIER_REVERSIBLE_LOCAL,
        cleanable: true,
        min_report_bytes: 32 * 1024 * 1024,
        lock_procs: &["winget.exe"],
        note: "Aged package manager installer staging cache older than 7 days",
        ..DEFAULT_CORE_OS_RULE
    },
    StaticCleanRule {
        id: "os.shell_thumbnail_cache",
        zone_id: ZONE_CACHES_BLINDSPOT,
        name: "Shell Thumbnail and Icon Cache",
        origin: Some(StaticPathOrigin::UserData(r"Microsoft\Windows\Explorer")),
        approval: CleanRuleApproval::PolicyRule.as_str(),
        action_tier: ACCESS_TIER_REVERSIBLE_LOCAL,
        min_report_bytes: 1_048_576,
        note: "Shell thumbnail and icon cache; rebuilt on demand",
        ..DEFAULT_CORE_OS_RULE
    },
];
