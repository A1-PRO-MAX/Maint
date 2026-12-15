use super::{
    CleanRuleApproval, DEFAULT_STATIC_RULE, StaticCleanRule, StaticPathOrigin, StaticRuleMatcher,
};
use maint_core::config::catalog::{
    RULE_TIER_T0_REPORT, RULE_TIER_T1_USER_AUTO_SAFE, RULE_TIER_T2_CONFIRM, RULE_TIER_T3_ELEVATED,
};
use maint_core::rules::{ZONE_AI_AGENTS, ZONE_DEV_DRIVE};

const PLAYWRIGHT_FB: StaticPathOrigin = StaticPathOrigin::LocalAppData("ms-playwright");
const NUGET_FB: StaticPathOrigin = StaticPathOrigin::UserHome(r".nuget\packages");
const BUN_FB: StaticPathOrigin = StaticPathOrigin::UserHome(r".bun\install\cache");
const NUGET_V3_FB: StaticPathOrigin = StaticPathOrigin::LocalAppData(r"NuGet\v3-cache");

/// Optional application, IDE, GPU, browser, and DevDrive cache rules (part 1: 30 rules).
pub const OPTIONAL_APP_RULES: &[StaticCleanRule] = &[
    StaticCleanRule {
        id: "A2",
        name: "NVIDIA DXCache",
        pack: "gpu_nvidia",
        origin: Some(StaticPathOrigin::LocalAppData(r"NVIDIA\DXCache")),
        approval: CleanRuleApproval::ByR1.as_str(),
        action_tier: RULE_TIER_T2_CONFIRM,
        min_report_bytes: 1_048_576,
        requires_capabilities: &["nvidia"],
        note: "<5GB 按需可再生清理",
        ..DEFAULT_STATIC_RULE
    },
    StaticCleanRule {
        id: "A2",
        name: "NVIDIA ComputeCache",
        pack: "gpu_nvidia",
        origin: Some(StaticPathOrigin::AppData(r"NVIDIA\ComputeCache")),
        approval: CleanRuleApproval::ByR1.as_str(),
        action_tier: RULE_TIER_T2_CONFIRM,
        min_report_bytes: 1_048_576,
        requires_capabilities: &["nvidia"],
        note: "<5GB 按需可再生清理",
        ..DEFAULT_STATIC_RULE
    },
    StaticCleanRule {
        id: "A2",
        name: "NVIDIA GLCache",
        pack: "gpu_nvidia",
        origin: Some(StaticPathOrigin::LocalAppData(r"NVIDIA\GLCache")),
        approval: CleanRuleApproval::ByR1.as_str(),
        action_tier: RULE_TIER_T2_CONFIRM,
        trigger_gb: Some(5.0),
        requires_capabilities: &["nvidia"],
        note: ">5GB 可清理，<5GB 按需可再生清理",
        ..DEFAULT_STATIC_RULE
    },
    StaticCleanRule {
        id: "A9",
        name: "NVIDIA app UpdateFramework",
        pack: "gpu_nvidia",
        origin: Some(StaticPathOrigin::ProgramData(
            r"NVIDIA Corporation\NVIDIA app\UpdateFramework",
        )),
        approval: CleanRuleApproval::ByR1.as_str(),
        action_tier: RULE_TIER_T3_ELEVATED,
        elevate: true,
        trigger_gb: Some(2.0),
        requires_capabilities: &["nvidia"],
        note: ">2GB 可通过 uac-batch 提权清理（严禁碰 NGX）",
        ..DEFAULT_STATIC_RULE
    },
    StaticCleanRule {
        id: "A2",
        name: "AMD DxCache 着色器缓存",
        pack: "gpu_amd_intel",
        origin: Some(StaticPathOrigin::LocalAppData(r"AMD\DxCache")),
        matcher: StaticRuleMatcher::AgedEntries {
            min_age_days: 14,
            exclude_regex: "",
            stale_swap_vhdx_hours: None,
        },
        approval: CleanRuleApproval::Yes.as_str(),
        action_tier: RULE_TIER_T2_CONFIRM,
        cleanable: true,
        min_report_bytes: 64 * 1024 * 1024,
        note: ">14 天 AMD 着色器缓存",
        ..DEFAULT_STATIC_RULE
    },
    StaticCleanRule {
        id: "A2",
        name: "Intel ShaderCache 着色器缓存",
        pack: "gpu_amd_intel",
        origin: Some(StaticPathOrigin::LocalAppData(r"Intel\ShaderCache")),
        matcher: StaticRuleMatcher::AgedEntries {
            min_age_days: 14,
            exclude_regex: "",
            stale_swap_vhdx_hours: None,
        },
        approval: CleanRuleApproval::Yes.as_str(),
        action_tier: RULE_TIER_T2_CONFIRM,
        cleanable: true,
        min_report_bytes: 64 * 1024 * 1024,
        note: ">14 天 Intel 着色器缓存",
        ..DEFAULT_STATIC_RULE
    },
    StaticCleanRule {
        id: "A3",
        name: "VS Code workspaceStorage 全量",
        pack: "ide_vscode",
        origin: Some(StaticPathOrigin::AppData(r"Code\User\workspaceStorage")),
        approval: CleanRuleApproval::ByR1.as_str(),
        action_tier: RULE_TIER_T1_USER_AUTO_SAFE,
        min_report_bytes: 1_048_576,
        note: "只报告活跃数据",
        ..DEFAULT_STATIC_RULE
    },
    StaticCleanRule {
        id: "A3",
        name: r"VS Code User\History (本地编辑历史)",
        pack: "ide_vscode",
        origin: Some(StaticPathOrigin::AppData(r"Code\User\History")),
        approval: CleanRuleApproval::ByR1.as_str(),
        action_tier: RULE_TIER_T0_REPORT,
        min_report_bytes: 1_048_576,
        note: "只报不默认删",
        ..DEFAULT_STATIC_RULE
    },
    StaticCleanRule {
        id: "A3",
        name: "VS Code CachedExtensionVSIXs",
        pack: "ide_vscode",
        origin: Some(StaticPathOrigin::AppData(r"Code\CachedExtensionVSIXs")),
        cleanable: true,
        min_report_bytes: 1_048_576,
        ..DEFAULT_STATIC_RULE
    },
    StaticCleanRule {
        id: "A3",
        name: r"VS Code 旧版/废弃扩展 (.vscode\extensions)",
        pack: "ide_vscode",
        origin: Some(StaticPathOrigin::UserHome(r".vscode\extensions")),
        matcher: StaticRuleMatcher::VersionedSubdirs {
            regex: r"^(.*)-(\d+(?:\.\d+)+)(?:-(?:win32|linux|darwin|alpine)-[a-z0-9]+)?$",
            min_count: 2,
            clean_obsolete: true,
            numeric_tail: false,
        },
        cleanable: true,
        lock_procs: &["code", "code.exe", "rust-analyzer"],
        note: "仅清 .obsolete 与同扩展旧版本；被 IDE 占用跳过",
        ..DEFAULT_STATIC_RULE
    },
    StaticCleanRule {
        id: "A10",
        name: r"VS Code Remote Server 历史版本 (~\\.vscode-server)",
        pack: "ide_vscode",
        origin: Some(StaticPathOrigin::UserHome(r".vscode-server\bin")),
        matcher: StaticRuleMatcher::KeepNewestSubdirs { keep: 1 },
        cleanable: true,
        note: "仅保留最新 1 个 remote server 版本目录",
        ..DEFAULT_STATIC_RULE
    },
    StaticCleanRule {
        id: "A13",
        name: "Electron缓存: Code",
        pack: "ide_vscode",
        origin: Some(StaticPathOrigin::AppData("Code")),
        approval: CleanRuleApproval::ReportOnly.as_str(),
        action_tier: RULE_TIER_T0_REPORT,
        min_report_bytes: 1_048_576,
        lock_procs: &["code", "code.exe"],
        note: "应用运行中，跳过（根配置目录仅观察，见精细子缓存规则）",
        ..DEFAULT_STATIC_RULE
    },
    StaticCleanRule {
        id: "A13",
        name: "VS Code CachedData 字节码缓存",
        pack: "ide_vscode",
        origin: Some(StaticPathOrigin::AppData(r"Code\CachedData")),
        matcher: StaticRuleMatcher::AgedEntries {
            min_age_days: 7,
            exclude_regex: "",
            stale_swap_vhdx_hours: None,
        },
        cleanable: true,
        min_report_bytes: 32 * 1024 * 1024,
        lock_procs: &["code", "code.exe"],
        note: "仅按年龄清理 >7 天 V8/扩展字节码缓存",
        ..DEFAULT_STATIC_RULE
    },
    StaticCleanRule {
        id: "A13",
        name: "VS Code Crashpad 崩溃转储",
        pack: "ide_vscode",
        origin: Some(StaticPathOrigin::AppData(r"Code\Crashpad\reports")),
        matcher: StaticRuleMatcher::AgedEntries {
            min_age_days: 7,
            exclude_regex: "",
            stale_swap_vhdx_hours: None,
        },
        cleanable: true,
        min_report_bytes: 4 * 1024 * 1024,
        lock_procs: &["code", "code.exe"],
        note: "仅清理 >7 天历史崩溃 minidump",
        ..DEFAULT_STATIC_RULE
    },
    StaticCleanRule {
        id: "A10",
        name: r"VS Code C++ IntelliSense PCH (vscode-cpptools\ipch)",
        pack: "ide_vscode",
        origin: Some(StaticPathOrigin::LocalAppData(
            r"Microsoft\vscode-cpptools\ipch",
        )),
        cleanable: true,
        lock_procs: &["cpptools.exe", "cpptools-srv.exe"],
        note: "VS Code C/C++ IntelliSense 预编译头缓存目录",
        ..DEFAULT_STATIC_RULE
    },
    StaticCleanRule {
        id: "A13",
        zone_id: ZONE_AI_AGENTS,
        name: "Electron缓存: Cursor",
        pack: "ide_cursor",
        origin: Some(StaticPathOrigin::AppData("Cursor")),
        approval: CleanRuleApproval::ReportOnly.as_str(),
        action_tier: RULE_TIER_T0_REPORT,
        min_report_bytes: 1_048_576,
        lock_procs: &["cursor", "cursor.exe"],
        note: "应用运行中，跳过（根配置目录仅观察，见精细子缓存规则）",
        ..DEFAULT_STATIC_RULE
    },
    StaticCleanRule {
        id: "A13",
        name: "浏览器/CEF缓存: Edge",
        pack: "browser_edge",
        origin: Some(StaticPathOrigin::LocalAppData(r"Microsoft\Edge\User Data")),
        approval: CleanRuleApproval::ReportOnly.as_str(),
        action_tier: RULE_TIER_T0_REPORT,
        min_report_bytes: 1_048_576,
        lock_procs: &["msedge", "msedge.exe"],
        note: "进程运行中，跳过（根配置目录仅观察，见精细子缓存规则）",
        ..DEFAULT_STATIC_RULE
    },
    StaticCleanRule {
        id: "A13",
        name: "Edge 磁盘缓存 (Cache_Data)",
        pack: "browser_edge",
        origin: Some(StaticPathOrigin::LocalAppData(
            r"Microsoft\Edge\User Data\Default\Cache\Cache_Data",
        )),
        approval: CleanRuleApproval::Yes.as_str(),
        action_tier: RULE_TIER_T2_CONFIRM,
        cleanable: true,
        min_report_bytes: 32 * 1024 * 1024,
        lock_procs: &["msedge", "msedge.exe"],
        note: "BleachBit 精细规则: 仅 HTTP 磁盘缓存，保留 Cookie/书签/扩展",
        ..DEFAULT_STATIC_RULE
    },
    StaticCleanRule {
        id: "A13",
        name: "Edge Code Cache 编译缓存",
        pack: "browser_edge",
        origin: Some(StaticPathOrigin::LocalAppData(
            r"Microsoft\Edge\User Data\Default\Code Cache",
        )),
        approval: CleanRuleApproval::Yes.as_str(),
        action_tier: RULE_TIER_T2_CONFIRM,
        cleanable: true,
        min_report_bytes: 32 * 1024 * 1024,
        lock_procs: &["msedge", "msedge.exe"],
        note: "BleachBit 精细规则: 仅 JS/WASM 字节码缓存",
        ..DEFAULT_STATIC_RULE
    },
    StaticCleanRule {
        id: "A13",
        name: "Chrome 磁盘缓存 (Cache_Data)",
        pack: "browser_chrome",
        origin: Some(StaticPathOrigin::LocalAppData(
            r"Google\Chrome\User Data\Default\Cache\Cache_Data",
        )),
        approval: CleanRuleApproval::Yes.as_str(),
        action_tier: RULE_TIER_T2_CONFIRM,
        cleanable: true,
        min_report_bytes: 32 * 1024 * 1024,
        lock_procs: &["chrome", "chrome.exe"],
        note: "BleachBit 精细规则: 仅 Chrome 磁盘缓存，保留配置文件",
        ..DEFAULT_STATIC_RULE
    },
    StaticCleanRule {
        id: "A13",
        name: "Chrome Code Cache 编译缓存",
        pack: "browser_chrome",
        origin: Some(StaticPathOrigin::LocalAppData(
            r"Google\Chrome\User Data\Default\Code Cache",
        )),
        approval: CleanRuleApproval::Yes.as_str(),
        action_tier: RULE_TIER_T2_CONFIRM,
        cleanable: true,
        min_report_bytes: 32 * 1024 * 1024,
        lock_procs: &["chrome", "chrome.exe"],
        note: "BleachBit 精细规则: 仅 Chrome JS/WASM 字节码缓存",
        ..DEFAULT_STATIC_RULE
    },
    StaticCleanRule {
        id: "A13",
        name: "Discord 磁盘与媒体缓存",
        pack: "desktop_apps",
        origin: Some(StaticPathOrigin::AppData(r"Discord\Cache\Cache_Data")),
        approval: CleanRuleApproval::Yes.as_str(),
        action_tier: RULE_TIER_T2_CONFIRM,
        cleanable: true,
        min_report_bytes: 32 * 1024 * 1024,
        lock_procs: &["discord", "discord.exe"],
        note: "BleachBit 精细规则: 仅 Discord Cache_Data",
        ..DEFAULT_STATIC_RULE
    },
    StaticCleanRule {
        id: "A11",
        name: "Unity 包与 UPM 缓存 (npm)",
        pack: "game_engine",
        origin: Some(StaticPathOrigin::LocalAppData(r"Unity\cache\npm")),
        cleanable: true,
        trigger_gb: Some(2.0),
        lock_procs: &["unity", "unity.exe"],
        note: ">2GB 仅清 Unity\\cache\\npm，严禁碰 Editor/licenses",
        ..DEFAULT_STATIC_RULE
    },
    StaticCleanRule {
        id: "A11",
        name: "Unity 包与 UPM 缓存 (packages)",
        pack: "game_engine",
        origin: Some(StaticPathOrigin::LocalAppData(r"Unity\cache\packages")),
        cleanable: true,
        trigger_gb: Some(2.0),
        lock_procs: &["unity", "unity.exe"],
        note: ">2GB 仅清 Unity\\cache\\packages，严禁碰 Editor/licenses",
        ..DEFAULT_STATIC_RULE
    },
    StaticCleanRule {
        id: "A11",
        name: "Unity 包与 UPM 缓存 (upm)",
        pack: "game_engine",
        origin: Some(StaticPathOrigin::LocalAppData(r"Unity\cache\upm")),
        cleanable: true,
        trigger_gb: Some(2.0),
        lock_procs: &["unity", "unity.exe"],
        note: ">2GB 仅清 Unity\\cache\\upm，严禁碰 Editor/licenses",
        ..DEFAULT_STATIC_RULE
    },
    StaticCleanRule {
        id: "A13",
        name: "Playwright 浏览器旧版本内核",
        pack: "toolchain_js_py",
        origin: Some(StaticPathOrigin::ToolCache {
            key: "playwright_browsers",
            fallback: Some(&PLAYWRIGHT_FB),
            sub: "",
        }),
        matcher: StaticRuleMatcher::VersionedSubdirs {
            regex: r"^(.*)-(\d+)$",
            min_count: 2,
            clean_obsolete: false,
            numeric_tail: true,
        },
        cleanable: true,
        lock_procs: &["chrome", "chromium"],
        note: "按浏览器前缀仅保留最高编号版本",
        ..DEFAULT_STATIC_RULE
    },
    StaticCleanRule {
        id: "A4",
        name: "cargo registry bin",
        pack: "toolchain_rust",
        origin: Some(StaticPathOrigin::UserHome(r".cargo\registry\cache")),
        approval: CleanRuleApproval::ByR1.as_str(),
        action_tier: RULE_TIER_T2_CONFIRM,
        min_report_bytes: 1_048_576,
        ..DEFAULT_STATIC_RULE
    },
    StaticCleanRule {
        id: "A4",
        zone_id: ZONE_DEV_DRIVE,
        name: "DevDrive cargo registry",
        pack: "toolchain_rust",
        origin: Some(StaticPathOrigin::DevRoot(r"cargo\registry")),
        approval: CleanRuleApproval::ByR1.as_str(),
        action_tier: RULE_TIER_T2_CONFIRM,
        use_phys: true,
        min_report_bytes: 1_048_576,
        note: "[DevDrive]",
        ..DEFAULT_STATIC_RULE
    },
    StaticCleanRule {
        id: "B2",
        zone_id: ZONE_DEV_DRIVE,
        name: "sccache 编译缓存",
        pack: "toolchain_rust",
        origin: Some(StaticPathOrigin::DevRoot("sccache")),
        approval: CleanRuleApproval::ReportOnly.as_str(),
        action_tier: RULE_TIER_T0_REPORT,
        use_phys: true,
        min_report_bytes: 1_048_576,
        note: "[DevDrive] 跨工作区共享缓存",
        ..DEFAULT_STATIC_RULE
    },
    StaticCleanRule {
        id: "A4",
        zone_id: ZONE_DEV_DRIVE,
        name: "npm-cache",
        pack: "toolchain_js_py",
        origin: Some(StaticPathOrigin::DevRoot("npm-cache")),
        approval: CleanRuleApproval::ByR1.as_str(),
        use_phys: true,
        min_report_bytes: 1_048_576,
        note: "[DevDrive]",
        ..DEFAULT_STATIC_RULE
    },
    StaticCleanRule {
        id: "A4",
        zone_id: ZONE_DEV_DRIVE,
        name: "uv cache",
        pack: "toolchain_js_py",
        origin: Some(StaticPathOrigin::DevRoot("uv-cache")),
        approval: CleanRuleApproval::ByR1.as_str(),
        use_phys: true,
        min_report_bytes: 1_048_576,
        note: "[DevDrive] <2GB 暂缓，>2GB 可 prune",
        ..DEFAULT_STATIC_RULE
    },
    StaticCleanRule {
        id: "A13",
        zone_id: ZONE_DEV_DRIVE,
        name: "pnpm store",
        pack: "toolchain_js_py",
        origin: Some(StaticPathOrigin::DevRoot("pnpm-store")),
        approval: CleanRuleApproval::ByR1.as_str(),
        use_phys: true,
        min_report_bytes: 1_048_576,
        note: "[DevDrive] pnpm store prune 仅删未引用包",
        ..DEFAULT_STATIC_RULE
    },
    StaticCleanRule {
        id: "A4",
        name: "Python pip 缓存",
        pack: "toolchain_js_py",
        origin: Some(StaticPathOrigin::LocalAppData(r"pip\Cache")),
        approval: CleanRuleApproval::ByR1.as_str(),
        min_report_bytes: 1_048_576,
        note: "pip 缓存，可按需安全重建",
        ..DEFAULT_STATIC_RULE
    },
    StaticCleanRule {
        id: "A4",
        name: "Go build 编译缓存",
        pack: "toolchain_jvm_cpp",
        origin: Some(StaticPathOrigin::LocalAppData("go-build")),
        approval: CleanRuleApproval::ByR1.as_str(),
        min_report_bytes: 1_048_576,
        note: "Go 编译缓存，可安全重建",
        ..DEFAULT_STATIC_RULE
    },
    StaticCleanRule {
        id: "B1",
        name: "NuGet 包缓存",
        pack: "toolchain_jvm_cpp",
        origin: Some(StaticPathOrigin::ToolCache {
            key: "nuget_packages",
            fallback: Some(&NUGET_FB),
            sub: "",
        }),
        approval: CleanRuleApproval::ByR1.as_str(),
        action_tier: RULE_TIER_T2_CONFIRM,
        min_report_bytes: 1_048_576,
        note: ".NET NuGet 离线包缓存",
        ..DEFAULT_STATIC_RULE
    },
    StaticCleanRule {
        id: "A4",
        zone_id: ZONE_DEV_DRIVE,
        name: r"NuGet HTTP/v3 缓存 (NuGet\v3-cache)",
        pack: "toolchain_jvm_cpp",
        origin: Some(StaticPathOrigin::ToolCache {
            key: "nuget_http_cache",
            fallback: Some(&NUGET_V3_FB),
            sub: "",
        }),
        matcher: StaticRuleMatcher::AgedEntries {
            min_age_days: 30,
            exclude_regex: "",
            stale_swap_vhdx_hours: None,
        },
        approval: CleanRuleApproval::Yes.as_str(),
        action_tier: RULE_TIER_T2_CONFIRM,
        cleanable: true,
        min_report_bytes: 64 * 1024 * 1024,
        lock_procs: &["dotnet.exe", "msbuild.exe"],
        note: "Winapp2 规则: >30 天 NuGet v3 HTTP 下载缓存",
        ..DEFAULT_STATIC_RULE
    },
    StaticCleanRule {
        id: "A4",
        zone_id: ZONE_DEV_DRIVE,
        name: r"Bun 离线包缓存 (.bun\install\cache)",
        pack: "toolchain_js_py",
        origin: Some(StaticPathOrigin::ToolCache {
            key: "bun_install_cache",
            fallback: Some(&BUN_FB),
            sub: "",
        }),
        matcher: StaticRuleMatcher::AgedEntries {
            min_age_days: 30,
            exclude_regex: "",
            stale_swap_vhdx_hours: None,
        },
        cleanable: true,
        min_report_bytes: 32 * 1024 * 1024,
        lock_procs: &["bun.exe"],
        note: "Winapp2 规则: >30 天 Bun 全局包安装缓存",
        ..DEFAULT_STATIC_RULE
    },
    StaticCleanRule {
        id: "B4",
        zone_id: ZONE_AI_AGENTS,
        name: r"Codex 临时工作区 (~\\.codex\.tmp)",
        pack: "ai_agents",
        origin: Some(StaticPathOrigin::UserHome(r".codex\.tmp")),
        cleanable: true,
        note: "Codex CLI 临时暂存目录（保留会话与配置）",
        ..DEFAULT_STATIC_RULE
    },
    StaticCleanRule {
        id: "B4",
        zone_id: ZONE_AI_AGENTS,
        name: r"Codex 可清理缓存 (~\\.codex\cache)",
        pack: "ai_agents",
        origin: Some(StaticPathOrigin::UserHome(r".codex\cache")),
        cleanable: true,
        note: "Codex CLI 本地可重建缓存",
        ..DEFAULT_STATIC_RULE
    },
];
