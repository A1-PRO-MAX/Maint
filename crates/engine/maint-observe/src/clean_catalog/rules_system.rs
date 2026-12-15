use super::{
    CleanRuleApproval, DEFAULT_STATIC_RULE, StaticCleanRule, StaticPathOrigin, StaticRuleMatcher,
};
use maint_core::config::catalog::{RULE_TIER_T0_REPORT, RULE_TIER_T2_CONFIRM};
use maint_core::rules::{ZONE_AI_AGENTS, ZONE_DEV_DRIVE};

const HF_FB: StaticPathOrigin = StaticPathOrigin::UserHome(r".cache\huggingface\hub");
const OLLAMA_FB: StaticPathOrigin = StaticPathOrigin::UserHome(r".ollama\models\blobs");
const YARN_FB: StaticPathOrigin = StaticPathOrigin::LocalAppData(r"Yarn\Cache");
const CONDA_FB: StaticPathOrigin = StaticPathOrigin::UserHome(r".conda\pkgs");
const VCPKG_FB: StaticPathOrigin = StaticPathOrigin::LocalAppData(r"vcpkg\archives");
const GRADLE_FB: StaticPathOrigin = StaticPathOrigin::UserHome(r".gradle\caches");
const GOMOD_FB: StaticPathOrigin = StaticPathOrigin::UserHome(r"go\pkg\mod");

/// Optional application, IDE, GPU, toolchain, and container rules (part 2: 21 extended ecosystem rules).
pub const OPTIONAL_EXT_RULES: &[StaticCleanRule] = &[
    StaticCleanRule {
        id: "A10",
        name: r"JetBrains IDE 缓存与日志 (LocalAppData\JetBrains)",
        pack: "ide_jetbrains",
        origin: Some(StaticPathOrigin::LocalAppData("JetBrains")),
        matcher: StaticRuleMatcher::AgedEntries {
            min_age_days: 30,
            exclude_regex: "",
            stale_swap_vhdx_hours: None,
        },
        approval: CleanRuleApproval::Yes.as_str(),
        action_tier: RULE_TIER_T2_CONFIRM,
        cleanable: true,
        min_report_bytes: 128 * 1024 * 1024,
        lock_procs: &[
            "idea64.exe",
            "clion64.exe",
            "rustrover64.exe",
            "pycharm64.exe",
            "webstorm64.exe",
        ],
        note: "Winapp2 规则: >30 天 JetBrains 系列 IDE 索引与日志缓存",
        ..DEFAULT_STATIC_RULE
    },
    StaticCleanRule {
        id: "A10",
        name: "Unreal Engine DerivedDataCache",
        pack: "game_engine",
        origin: Some(StaticPathOrigin::LocalAppData(
            r"UnrealEngine\Common\DerivedDataCache",
        )),
        matcher: StaticRuleMatcher::AgedEntries {
            min_age_days: 30,
            exclude_regex: "",
            stale_swap_vhdx_hours: None,
        },
        approval: CleanRuleApproval::Yes.as_str(),
        action_tier: RULE_TIER_T2_CONFIRM,
        cleanable: true,
        min_report_bytes: 256 * 1024 * 1024,
        lock_procs: &["unrealeditor.exe", "unrealbuildtool.exe"],
        note: "Winapp2 规则: >30 天 Unreal Engine 着色器/DDC 派生缓存",
        ..DEFAULT_STATIC_RULE
    },
    StaticCleanRule {
        id: "A2",
        name: "NVIDIA LocalLow DXCache 着色器缓存",
        pack: "gpu_nvidia",
        origin: Some(StaticPathOrigin::LocalAppDataLow(
            r"NVIDIA\PerDriverVersion\DXCache",
        )),
        matcher: StaticRuleMatcher::AgedEntries {
            min_age_days: 14,
            exclude_regex: "",
            stale_swap_vhdx_hours: None,
        },
        approval: CleanRuleApproval::Yes.as_str(),
        action_tier: RULE_TIER_T2_CONFIRM,
        cleanable: true,
        min_report_bytes: 64 * 1024 * 1024,
        requires_capabilities: &["nvidia"],
        note: "现代驱动位于 AppData\\LocalLow 的 NVIDIA DXCache 着色器缓存",
        ..DEFAULT_STATIC_RULE
    },
    StaticCleanRule {
        id: "A2",
        name: "NVIDIA LocalLow GLCache 着色器缓存",
        pack: "gpu_nvidia",
        origin: Some(StaticPathOrigin::LocalAppDataLow(
            r"NVIDIA\PerDriverVersion\GLCache",
        )),
        matcher: StaticRuleMatcher::AgedEntries {
            min_age_days: 14,
            exclude_regex: "",
            stale_swap_vhdx_hours: None,
        },
        approval: CleanRuleApproval::Yes.as_str(),
        action_tier: RULE_TIER_T2_CONFIRM,
        cleanable: true,
        min_report_bytes: 64 * 1024 * 1024,
        requires_capabilities: &["nvidia"],
        note: "现代驱动位于 AppData\\LocalLow 的 NVIDIA OpenGL/Vulkan 着色器缓存",
        ..DEFAULT_STATIC_RULE
    },
    StaticCleanRule {
        id: "A2",
        name: "NVIDIA Corporation NV_Cache 着色器缓存",
        pack: "gpu_nvidia",
        origin: Some(StaticPathOrigin::LocalAppData(
            r"NVIDIA Corporation\NV_Cache",
        )),
        matcher: StaticRuleMatcher::AgedEntries {
            min_age_days: 14,
            exclude_regex: "",
            stale_swap_vhdx_hours: None,
        },
        approval: CleanRuleApproval::Yes.as_str(),
        action_tier: RULE_TIER_T2_CONFIRM,
        cleanable: true,
        min_report_bytes: 32 * 1024 * 1024,
        requires_capabilities: &["nvidia"],
        note: ">14 天 NVIDIA NV_Cache 着色器缓存",
        ..DEFAULT_STATIC_RULE
    },
    StaticCleanRule {
        id: "A2",
        name: "Intel LocalLow ShaderCache / DXCache",
        pack: "gpu_amd_intel",
        origin: Some(StaticPathOrigin::LocalAppDataLow(r"Intel\ShaderCache")),
        matcher: StaticRuleMatcher::AgedEntries {
            min_age_days: 14,
            exclude_regex: "",
            stale_swap_vhdx_hours: None,
        },
        approval: CleanRuleApproval::Yes.as_str(),
        action_tier: RULE_TIER_T2_CONFIRM,
        cleanable: true,
        min_report_bytes: 32 * 1024 * 1024,
        note: ">14 天 Intel 核显/锐炫 LocalLow 着色器缓存",
        ..DEFAULT_STATIC_RULE
    },
    StaticCleanRule {
        id: "A2",
        name: "AMD LocalLow DxCache / GLCache",
        pack: "gpu_amd_intel",
        origin: Some(StaticPathOrigin::LocalAppDataLow(r"AMD\DxCache")),
        matcher: StaticRuleMatcher::AgedEntries {
            min_age_days: 14,
            exclude_regex: "",
            stale_swap_vhdx_hours: None,
        },
        approval: CleanRuleApproval::Yes.as_str(),
        action_tier: RULE_TIER_T2_CONFIRM,
        cleanable: true,
        min_report_bytes: 32 * 1024 * 1024,
        note: ">14 天 AMD 显卡 LocalLow DxCache 着色器缓存",
        ..DEFAULT_STATIC_RULE
    },
    StaticCleanRule {
        id: "B4",
        zone_id: ZONE_AI_AGENTS,
        name: "HuggingFace 模型缓存 (HF_HOME)",
        pack: "ai_local_models",
        origin: Some(StaticPathOrigin::ToolCache {
            key: "hf_home",
            fallback: Some(&HF_FB),
            sub: "hub",
        }),
        approval: CleanRuleApproval::ReportOnly.as_str(),
        action_tier: RULE_TIER_T0_REPORT,
        min_report_bytes: 128 * 1024 * 1024,
        note: "本地大模型权重缓存观测，不自动删除",
        ..DEFAULT_STATIC_RULE
    },
    StaticCleanRule {
        id: "B4",
        zone_id: ZONE_AI_AGENTS,
        name: "Ollama 模型 blobs (OLLAMA_MODELS)",
        pack: "ai_local_models",
        origin: Some(StaticPathOrigin::ToolCache {
            key: "ollama_models",
            fallback: Some(&OLLAMA_FB),
            sub: "blobs",
        }),
        approval: CleanRuleApproval::ReportOnly.as_str(),
        action_tier: RULE_TIER_T0_REPORT,
        min_report_bytes: 128 * 1024 * 1024,
        note: "Ollama 本地模型层权重体积观测，不自动删除",
        ..DEFAULT_STATIC_RULE
    },
    StaticCleanRule {
        id: "A4",
        zone_id: ZONE_DEV_DRIVE,
        name: "Yarn 包缓存 (YARN_CACHE_FOLDER)",
        pack: "toolchain_js_py",
        origin: Some(StaticPathOrigin::ToolCache {
            key: "yarn_cache_folder",
            fallback: Some(&YARN_FB),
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
        lock_procs: &["node.exe", "yarn.exe"],
        note: ">30 天 Yarn 离线缓存，可重新下载",
        ..DEFAULT_STATIC_RULE
    },
    StaticCleanRule {
        id: "A4",
        zone_id: ZONE_DEV_DRIVE,
        name: "Conda pkgs 缓存 (CONDA_PKGS_DIRS)",
        pack: "toolchain_js_py",
        origin: Some(StaticPathOrigin::ToolCache {
            key: "conda_pkgs_dirs",
            fallback: Some(&CONDA_FB),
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
        lock_procs: &["conda.exe", "python.exe"],
        note: ">30 天 Conda/Mamba 归档缓存",
        ..DEFAULT_STATIC_RULE
    },
    StaticCleanRule {
        id: "A4",
        zone_id: ZONE_DEV_DRIVE,
        name: "vcpkg 二进制缓存 (VCPKG_DEFAULT_BINARY_CACHE)",
        pack: "toolchain_jvm_cpp",
        origin: Some(StaticPathOrigin::ToolCache {
            key: "vcpkg_default_binary_cache",
            fallback: Some(&VCPKG_FB),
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
        lock_procs: &["vcpkg.exe"],
        note: ">30 天 vcpkg C/C++ 二进制构建缓存",
        ..DEFAULT_STATIC_RULE
    },
    StaticCleanRule {
        id: "A4",
        name: r"Gradle 构建缓存 (GRADLE_USER_HOME\caches)",
        pack: "toolchain_jvm_cpp",
        origin: Some(StaticPathOrigin::ToolCache {
            key: "gradle_user_home",
            fallback: Some(&GRADLE_FB),
            sub: "caches",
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
        lock_procs: &["java.exe", "gradle.exe"],
        note: ">30 天 Gradle 依赖与编译缓存",
        ..DEFAULT_STATIC_RULE
    },
    StaticCleanRule {
        id: "A4",
        name: r"Maven 本地仓库 (~\\.m2\repository)",
        pack: "toolchain_jvm_cpp",
        origin: Some(StaticPathOrigin::UserHome(r".m2\repository")),
        approval: CleanRuleApproval::ReportOnly.as_str(),
        action_tier: RULE_TIER_T0_REPORT,
        min_report_bytes: 64 * 1024 * 1024,
        note: "Maven 本地构件仓库只读体积观测",
        ..DEFAULT_STATIC_RULE
    },
    StaticCleanRule {
        id: "A4",
        zone_id: ZONE_DEV_DRIVE,
        name: "Go 模块缓存 (GOMODCACHE)",
        pack: "toolchain_jvm_cpp",
        origin: Some(StaticPathOrigin::ToolCache {
            key: "go_mod_cache",
            fallback: Some(&GOMOD_FB),
            sub: "",
        }),
        approval: CleanRuleApproval::ReportOnly.as_str(),
        action_tier: RULE_TIER_T0_REPORT,
        min_report_bytes: 64 * 1024 * 1024,
        note: "Go 模块下载缓存只读体积观测",
        ..DEFAULT_STATIC_RULE
    },
    StaticCleanRule {
        id: "A13",
        name: r"WebView2 全局缓存 (Microsoft\EdgeWebView)",
        pack: "desktop_apps",
        origin: Some(StaticPathOrigin::LocalAppData(r"Microsoft\EdgeWebView")),
        approval: CleanRuleApproval::ReportOnly.as_str(),
        action_tier: RULE_TIER_T0_REPORT,
        min_report_bytes: 64 * 1024 * 1024,
        note: "桌面应用共享 WebView2 EBWebView 缓存体积观测",
        ..DEFAULT_STATIC_RULE
    },
    StaticCleanRule {
        id: "A4",
        name: "Visual Studio ComponentModelCache",
        pack: "ide_vs",
        origin: Some(StaticPathOrigin::LocalAppData(r"Microsoft\VisualStudio")),
        matcher: StaticRuleMatcher::AgedEntries {
            min_age_days: 14,
            exclude_regex: r"(?i)^(packages|backup|settings)$",
            stale_swap_vhdx_hours: None,
        },
        approval: CleanRuleApproval::ReportOnly.as_str(),
        action_tier: RULE_TIER_T0_REPORT,
        min_report_bytes: 64 * 1024 * 1024,
        note: "Visual Studio 本地 MEF/组件缓存观测",
        ..DEFAULT_STATIC_RULE
    },
    StaticCleanRule {
        id: "A4",
        name: "clangd / LLVM 索引缓存",
        pack: "toolchain_jvm_cpp",
        origin: Some(StaticPathOrigin::LocalAppData(r"clangd\index")),
        matcher: StaticRuleMatcher::AgedEntries {
            min_age_days: 14,
            exclude_regex: "",
            stale_swap_vhdx_hours: None,
        },
        cleanable: true,
        min_report_bytes: 32 * 1024 * 1024,
        lock_procs: &["clangd.exe"],
        note: ">14 天 clangd 编译索引碎片，可在下次打开自动重建",
        ..DEFAULT_STATIC_RULE
    },
    StaticCleanRule {
        id: "A4",
        zone_id: ZONE_DEV_DRIVE,
        name: r"Zig 全局编译缓存 (LocalAppData\zig)",
        pack: "toolchain_jvm_cpp",
        origin: Some(StaticPathOrigin::LocalAppData("zig")),
        matcher: StaticRuleMatcher::AgedEntries {
            min_age_days: 30,
            exclude_regex: "",
            stale_swap_vhdx_hours: None,
        },
        approval: CleanRuleApproval::Yes.as_str(),
        action_tier: RULE_TIER_T2_CONFIRM,
        cleanable: true,
        min_report_bytes: 64 * 1024 * 1024,
        lock_procs: &["zig.exe"],
        note: ">30 天 Zig 全局编译缓存",
        ..DEFAULT_STATIC_RULE
    },
    StaticCleanRule {
        id: "A4",
        name: "Cypress 二进制缓存",
        pack: "toolchain_js_py",
        origin: Some(StaticPathOrigin::LocalAppData(r"Cypress\Cache")),
        matcher: StaticRuleMatcher::KeepNewestSubdirs { keep: 1 },
        approval: CleanRuleApproval::Yes.as_str(),
        action_tier: RULE_TIER_T2_CONFIRM,
        cleanable: true,
        min_report_bytes: 64 * 1024 * 1024,
        note: "保留最新 1 版 Cypress 运行时，清理历史旧版",
        ..DEFAULT_STATIC_RULE
    },
    StaticCleanRule {
        id: "A4",
        name: "Docker Desktop WSL 磁盘镜像 (docker_data.vhdx)",
        pack: "containers_wsl",
        origin: Some(StaticPathOrigin::LocalAppData(r"Docker\wsl\disk")),
        approval: CleanRuleApproval::ReportOnly.as_str(),
        action_tier: RULE_TIER_T0_REPORT,
        min_report_bytes: 256 * 1024 * 1024,
        note: "Docker Desktop WSL 虚拟磁盘体积观测（支持关闭 Docker 后提权压缩）",
        ..DEFAULT_STATIC_RULE
    },
];
