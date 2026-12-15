use super::{
    CleanRuleApproval, DEFAULT_STATIC_RULE, StaticCleanRule, StaticPathOrigin, StaticRuleMatcher,
};
use maint_core::config::catalog::{
    RULE_TIER_T0_REPORT, RULE_TIER_T2_CONFIRM, RULE_TIER_T3_ELEVATED,
};
use maint_core::rules::{ZONE_CACHES_BLINDSPOT, ZONE_OS_TEMP};

const DEFAULT_CORE_OS_RULE: StaticCleanRule = StaticCleanRule {
    zone_id: ZONE_OS_TEMP,
    pack: "core_os",
    is_core_os: true,
    ..DEFAULT_STATIC_RULE
};

/// Core Windows OS cleanup rules (`CORE_OS_RULES`): always active regardless of optional third-party pack switches.
pub const CORE_OS_RULES: &[StaticCleanRule] = &[
    StaticCleanRule {
        id: "A1",
        name: r"系统 Windows\Temp",
        origin: Some(StaticPathOrigin::WindowsDir("Temp")),
        approval: CleanRuleApproval::No.as_str(),
        action_tier: RULE_TIER_T3_ELEVATED,
        elevate: true,
        ..DEFAULT_CORE_OS_RULE
    },
    StaticCleanRule {
        id: "A7",
        name: "系统回收站 ($Recycle.Bin)",
        matcher: StaticRuleMatcher::RecycleBinQuery,
        approval: CleanRuleApproval::Yes.as_str(),
        action_tier: RULE_TIER_T2_CONFIRM,
        trigger_gb: Some(1.0),
        note: "SHQueryRecycleBinW 只读统计，>1GB 列入待批",
        ..DEFAULT_CORE_OS_RULE
    },
    StaticCleanRule {
        id: "A2",
        zone_id: ZONE_CACHES_BLINDSPOT,
        name: "DirectX 着色器缓存 (D3DSCache)",
        origin: Some(StaticPathOrigin::LocalAppData("D3DSCache")),
        matcher: StaticRuleMatcher::AgedEntries {
            min_age_days: 14,
            exclude_regex: "",
            stale_swap_vhdx_hours: None,
        },
        approval: CleanRuleApproval::Yes.as_str(),
        action_tier: RULE_TIER_T2_CONFIRM,
        cleanable: true,
        min_report_bytes: 64 * 1024 * 1024,
        note: ">14 天 DirectX 着色器缓存，可自动重编",
        ..DEFAULT_CORE_OS_RULE
    },
    StaticCleanRule {
        id: "A1",
        name: r"应用崩溃转储 (LocalAppData\CrashDumps)",
        origin: Some(StaticPathOrigin::LocalAppData("CrashDumps")),
        matcher: StaticRuleMatcher::AgedEntries {
            min_age_days: 7,
            exclude_regex: "",
            stale_swap_vhdx_hours: None,
        },
        cleanable: true,
        min_report_bytes: 16 * 1024 * 1024,
        note: ">7 天用户态程序崩溃 dump",
        ..DEFAULT_CORE_OS_RULE
    },
    StaticCleanRule {
        id: "A1",
        name: r"内核小转储 (Windows\Minidump)",
        origin: Some(StaticPathOrigin::WindowsDir("Minidump")),
        matcher: StaticRuleMatcher::AgedEntries {
            min_age_days: 14,
            exclude_regex: "",
            stale_swap_vhdx_hours: None,
        },
        approval: CleanRuleApproval::Yes.as_str(),
        action_tier: RULE_TIER_T3_ELEVATED,
        elevate: true,
        cleanable: true,
        min_report_bytes: 16 * 1024 * 1024,
        note: ">14 天蓝屏内核 Minidump，需提权清理",
        ..DEFAULT_CORE_OS_RULE
    },
    StaticCleanRule {
        id: "A1",
        name: r"实时内核转储 (Windows\LiveKernelReports)",
        origin: Some(StaticPathOrigin::WindowsDir("LiveKernelReports")),
        matcher: StaticRuleMatcher::AgedEntries {
            min_age_days: 14,
            exclude_regex: "",
            stale_swap_vhdx_hours: None,
        },
        approval: CleanRuleApproval::Yes.as_str(),
        action_tier: RULE_TIER_T3_ELEVATED,
        elevate: true,
        cleanable: true,
        min_report_bytes: 32 * 1024 * 1024,
        note: ">14 天 LiveKernelReports 内核转储，需提权清理",
        ..DEFAULT_CORE_OS_RULE
    },
    StaticCleanRule {
        id: "A1",
        name: r"Windows 错误报告归档 (WER\ReportArchive)",
        origin: Some(StaticPathOrigin::ProgramData(
            r"Microsoft\Windows\WER\ReportArchive",
        )),
        matcher: StaticRuleMatcher::AgedEntries {
            min_age_days: 14,
            exclude_regex: "",
            stale_swap_vhdx_hours: None,
        },
        approval: CleanRuleApproval::Yes.as_str(),
        action_tier: RULE_TIER_T3_ELEVATED,
        elevate: true,
        cleanable: true,
        min_report_bytes: 32 * 1024 * 1024,
        note: ">14 天 Windows 错误报告历史归档，需提权清理",
        ..DEFAULT_CORE_OS_RULE
    },
    StaticCleanRule {
        id: "A1",
        name: r"用户错误报告归档 (LocalAppData\WER\ReportArchive)",
        origin: Some(StaticPathOrigin::LocalAppData(
            r"Microsoft\Windows\WER\ReportArchive",
        )),
        matcher: StaticRuleMatcher::AgedEntries {
            min_age_days: 14,
            exclude_regex: "",
            stale_swap_vhdx_hours: None,
        },
        cleanable: true,
        min_report_bytes: 16 * 1024 * 1024,
        note: ">14 天用户态 WER 报告归档",
        ..DEFAULT_CORE_OS_RULE
    },
    StaticCleanRule {
        id: "A1",
        name: r"用户错误报告队列 (LocalAppData\WER\ReportQueue)",
        origin: Some(StaticPathOrigin::LocalAppData(
            r"Microsoft\Windows\WER\ReportQueue",
        )),
        matcher: StaticRuleMatcher::AgedEntries {
            min_age_days: 7,
            exclude_regex: "",
            stale_swap_vhdx_hours: None,
        },
        cleanable: true,
        min_report_bytes: 16 * 1024 * 1024,
        note: ">7 天用户态 WER 待传队列",
        ..DEFAULT_CORE_OS_RULE
    },
    StaticCleanRule {
        id: "A1",
        name: r"系统错误报告队列 (ProgramData\WER\ReportQueue)",
        origin: Some(StaticPathOrigin::ProgramData(
            r"Microsoft\Windows\WER\ReportQueue",
        )),
        matcher: StaticRuleMatcher::AgedEntries {
            min_age_days: 14,
            exclude_regex: "",
            stale_swap_vhdx_hours: None,
        },
        approval: CleanRuleApproval::Yes.as_str(),
        action_tier: RULE_TIER_T3_ELEVATED,
        elevate: true,
        cleanable: true,
        min_report_bytes: 32 * 1024 * 1024,
        note: ">14 天系统级 WER 待传队列，需提权清理",
        ..DEFAULT_CORE_OS_RULE
    },
    StaticCleanRule {
        id: "A1",
        name: r"Windows 更新 CBS 日志 (Windows\Logs\CBS)",
        origin: Some(StaticPathOrigin::WindowsDir(r"Logs\CBS")),
        matcher: StaticRuleMatcher::AgedLogsAndBackups {
            extensions: &["log", "cab"],
            min_size_bytes: 1_048_576,
            min_age_days: 7,
            exclude_path_regex: "",
        },
        approval: CleanRuleApproval::Yes.as_str(),
        action_tier: RULE_TIER_T3_ELEVATED,
        elevate: true,
        cleanable: true,
        min_report_bytes: 64 * 1024 * 1024,
        note: ">7 天 CBS 安装日志/归档，需提权清理",
        ..DEFAULT_CORE_OS_RULE
    },
    StaticCleanRule {
        id: "A8",
        name: "Windows Update 缓存",
        origin: Some(StaticPathOrigin::WindowsDir(
            r"SoftwareDistribution\Download",
        )),
        approval: CleanRuleApproval::ByR1.as_str(),
        action_tier: RULE_TIER_T3_ELEVATED,
        elevate: true,
        ..DEFAULT_CORE_OS_RULE
    },
    StaticCleanRule {
        id: "A1",
        name: r"Windows 传递优化缓存 (DeliveryOptimization\Cache)",
        origin: Some(StaticPathOrigin::WindowsDir(
            r"SoftwareDistribution\DeliveryOptimization\Cache",
        )),
        matcher: StaticRuleMatcher::AgedEntries {
            min_age_days: 7,
            exclude_regex: "",
            stale_swap_vhdx_hours: None,
        },
        approval: CleanRuleApproval::Yes.as_str(),
        action_tier: RULE_TIER_T3_ELEVATED,
        elevate: true,
        cleanable: true,
        min_report_bytes: 64 * 1024 * 1024,
        note: ">7 天更新 P2P 缓存，需提权清理",
        ..DEFAULT_CORE_OS_RULE
    },
    StaticCleanRule {
        id: "A1",
        name: r"Win11 传递优化缓存 (NetworkService\DeliveryOptimization\Cache)",
        origin: Some(StaticPathOrigin::WindowsDir(
            r"ServiceProfiles\NetworkService\AppData\Local\Microsoft\Windows\DeliveryOptimization\Cache",
        )),
        matcher: StaticRuleMatcher::AgedEntries {
            min_age_days: 7,
            exclude_regex: "",
            stale_swap_vhdx_hours: None,
        },
        approval: CleanRuleApproval::Yes.as_str(),
        action_tier: RULE_TIER_T3_ELEVATED,
        elevate: true,
        cleanable: true,
        min_report_bytes: 64 * 1024 * 1024,
        note: ">7 天 Win11 实际传递优化 P2P 缓存，需提权清理",
        ..DEFAULT_CORE_OS_RULE
    },
    StaticCleanRule {
        id: "A8",
        zone_id: ZONE_CACHES_BLINDSPOT,
        name: "WinGet Packages(受控只报)",
        origin: Some(StaticPathOrigin::LocalAppData(r"Microsoft\WinGet\Packages")),
        approval: CleanRuleApproval::ReportOnly.as_str(),
        action_tier: RULE_TIER_T0_REPORT,
        min_report_bytes: 1_048_576,
        note: "便携软件本体，严禁通配删除",
        ..DEFAULT_CORE_OS_RULE
    },
    StaticCleanRule {
        id: "A1",
        name: r"WinGet 安装包临时缓存 (Temp\WinGet)",
        origin: Some(StaticPathOrigin::LocalAppData(r"Temp\WinGet")),
        matcher: StaticRuleMatcher::AgedEntries {
            min_age_days: 7,
            exclude_regex: "",
            stale_swap_vhdx_hours: None,
        },
        cleanable: true,
        min_report_bytes: 32 * 1024 * 1024,
        lock_procs: &["winget.exe"],
        note: "Winapp2 规则: >7 天 WinGet 遗留安装包暂存目录",
        ..DEFAULT_CORE_OS_RULE
    },
    StaticCleanRule {
        id: "A12",
        zone_id: ZONE_CACHES_BLINDSPOT,
        name: "Explorer 缩略图/图标缓存",
        origin: Some(StaticPathOrigin::LocalAppData(
            r"Microsoft\Windows\Explorer",
        )),
        approval: CleanRuleApproval::ByR1.as_str(),
        action_tier: RULE_TIER_T2_CONFIRM,
        min_report_bytes: 1_048_576,
        note: "Explorer 占用，可按需重建",
        ..DEFAULT_CORE_OS_RULE
    },
];
