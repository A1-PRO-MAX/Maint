# AI Coding Agent 仓库导读手册

> [English](agent-guide.md) · [简体中文](agent-guide.zh-CN.md) · [文档中心](README.zh-CN.md) · [根目录 `AGENTS.md`](../AGENTS.md) · [遥测与 MCP 契约](agent-telemetry-contract.zh-CN.md)
>
> 最后验证：2026-12-18（`v4.0.0`）
>
> 帮助首次接入 **`Maint`** 的 AI Coding Agent 与 MCP 客户端快速摸清：**产品定位、二进制与 Crate 边界、安全只读探测路径，以及必须遵循的工程红线**。

---

## 1. Maint 为 Agent 解决了什么？

- **低开销确定性宿主观测**：用纯 Rust Win32/NT 探测替代冷启动缓慢的 PowerShell/WMI 脚本，亚秒级掌握内存池、GPU 显存、Dev Drive、4-Zone 磁盘水位、孤立驱动/MSI、伴生服务与网络栈状态。
- **OCap 持证与可回滚自动化边界**：全线 CLI 与 MCP（`2026-07-28`）接口输出标准 JSON/JSONL 与语义退出码（`0|1|10|20|30|130`），默认干跑，任何写入都必须显式 `--approve`、消耗线性 `GovernancePermit`（`consume_once`）、通过 3 值 Kleene 策略校验，支持通过 `maint gov <presets|inspect|plan-apply|apply|rollback>` 切换声明式治理预设，并受 30 分钟回滚保护隔离箱与 23 项 `DATASET_CATALOG` 预算约束。

---

## 2. 快速看清代码地图

### 四个二进制职责

| 二进制产物 | 适用场景 | 核心命令与边界 |
| :--- | :--- | :--- |
| **`maint.exe`** | 生产主 CLI、配置与治理预设、可逆清理、伴生服务、网络栈与 MCP | `init`、`capabilities`、`schema`、`audit`、`config`、`gov`、`digest`、`plan`、`apply`、`rollback`、`autogc`、`clean`、`dedup`、`distill`、`zones`、`daemon`、`tasks`、`companion`、`net-stacks`、`tz-probe`、`report`、`mcp-serve`、`deploy`、`verify-prod`、`docs-verify`、`releases` |
| **`maint-dev.exe`** | 独立非生产开发工具与验证 Crate（`maint-dev`、`maint-testkit`、`maint-prof`、`maint-formal-proofs`） | `compat`、`bench`、`review`、`stats`、`hotspot`、`docs-verify`、`release [--reuse-prebuilt-bins]`、`changelog`、`git`、DST 仿真与 61 项有界 Kani 证明（5 个 CI 分片） |
| **`maintd-user.exe`** | 无窗口 Medium-IL 守护进程（`default-features = false`，不含 `md-reports`） | 常驻巡检、`RuntimeGovernor`（`EcoQoS`、原生 LFH 内存调优）、ReFS `RefsDirWatcher`、`companion_loop`、`EXT` 日志、开放遥测总线（`maint-bus`）、`--bg-exec` |
| **`maintd-sys.exe`** | 无窗口 High-IL 守护进程（拆分自 `cli`/`state`/`rescue`/`main`） | 可选代理/DoH 守卫、已验证 `.pbprofile` SHA-256 热感知、低优 Standby 救援、`--bg-doh-nudge` |

### Crate 依赖拓扑

```text
maint-primitives <── maint-core <──┬── maint-protocol
                                   ├── maint-data（23 项数据集 SSOT）
                                   ├── maint-governance（OCap PDP + Merkle）
                                   ├── maint-win32 <── maint-sessions（唯一 rusqlite）
                                   │        ▲                 ▲
                                   │        └── maint-observe（纯只读）──> maint-bus（HTTP/SSE）
                                   │                 ▲                        ▲
                                   │                 └── maint-remediate（持证变更）
                                   │                          ▲
                                   └── maintd-sys             └── maint-ops <── maint-cli (maint.exe)
```

- **改有界池、流式统计（`DdSketch`/`CUSUM`）、`PathPrefixTrie`、策略覆盖层、PAL**：看 `crates/core/maint-primitives/src/`、`crates/domain/maint-core/src/`。
- **改 23 项受管数据集（`DATASET_CATALOG`）、`AtomicJsonStore`、`LkgRingStore`、CRC32C 帧**：看 `crates/domain/maint-data/src/`。
- **改线性 `GovernancePermit`、Kleene PDP、CAS/预算/幂等账本与 SHA-256 哈希链 `governance-decisions.jsonl`**：看 `crates/domain/maint-governance/src/`。
- **改跨协议契约（`mcp_contract`、`open_bus_contract`、`operation_ir`、`ServiceEnvelope`、`LimitedStringWriter`）**：看 `crates/domain/maint-protocol/src/`。
- **改 Win32/NT FFI、MFT/USN、WOF、VHDX、Restart Manager、PDH、DXGI、`companion`、`daemon_rt`**：看 `crates/platform/maint-win32/src/`。
- **改 AI 会话脱敏/蒸馏、`usage-ledger` SQLite FTS5、适配器或 `.maintpack` 金库**：看 `crates/domain/maint-sessions/src/`。
- **改纯只读审计（`22` 条 `CON-*`）、`[ScanZone; 4]`、`TrendPt <= 144 B`、能力探测**：看 `crates/engine/maint-observe/src/`。
- **改解耦开放总线回环 HTTP/1.1、WHATWG SSE、命名管道与 Streamable `/mcp`**：看 `crates/engine/maint-bus/src/`。
- **改持证可逆变更执行器（`autogc`、`clean`、`dedup`、`governor`、`plan_engine`、`wsl_clean`）**：看 `crates/engine/maint-remediate/src/`。
- **改强类型服务门面（`services/`）、`net_stacks`、`uac_worker`、`deploy`/`verify-prod` 或 `mcp/` 引擎**：看 `crates/engine/maint-ops/src/`。
- **改瘦 CLI 前端（`maint.exe`，仅依赖 `maint-core`/`maint-protocol`/`maint-ops`）**：看 `crates/apps/maint-cli/src/`。
- **改非生产验证与开发工具**：看 `crates/dev/{maint-dev,maint-testkit,maint-prof,maint-formal-proofs}/`。

---

## 3. Agent 推荐操作流

### Step A — 首轮永远先走只读探测（`T0`）

1. 先调 `maint --home <MAINT_HOME> capabilities --format json`（或读 MCP `maint://config/capabilities`）摸清磁盘、Dev Drive、GPU、当前网络预设与 AI 存储。
2. 跑一次轻量体检：`maint --home <MAINT_HOME> audit --scope Quick --no-wsl --agent-summary`（或按需查 `Network` / `Security` / `Context`）。
3. 查历史趋势与日志用 `maint report <memcache|gc|logs [--scope core|third_party]>`、`maint digest` 或 MCP `maint_telemetry`，避免无谓重扫硬盘。
4. 查改全部 `4+1` 物理配置目标（`policy`、`network`、`logging_policy`、`catalog_overrides` 及用户态 `third_party_extensions`，映射 8 个逻辑配置域）走 `maint config <domains|inventory|get|schema|doctor|patch|reset-overlay|split-local>` 或 MCP `maint_control_plane`（受保护前缀与安全下限始终锁定，配置备份统一落入 `<out_dir>\backups\config`）。

### Step B — 严守网络中立与 Dual-IL 权限墙

- 新主目录默认在 `config\network(.local).json` 保持 `network.profile.enabled = false`（`neutral`），并通过 `capabilities.networkDisclosure` 公示现有监听端口。未经用户明确确认不要强开预设，配置切换走 `init --network-mode`、`maint_control_plane(action='net.*')`、`maint net-stacks` 或 `maint tz-probe [--deep]`。
- 写入 `<out_dir>\config\third-party-extensions.json` 的用户态伴生服务和网络栈仅在 Medium IL 下生效，且拦截 Shell 跳板与核心 `\Maint-*` 覆盖；High-IL `maintd-sys.exe` **绝不读取用户可写文件**，只消费管理员授权编译的 `.pbprofile`。

### Step C — 变更一律走可逆计划流（`T1 -> T3`）

1. **生成计划（`T0`）**：`maint --home <MAINT_HOME> plan --target clean|autogc|dedup --out <plan.json>`。
2. **确认后执行（`T1/T2`）**：加 `--approve` 执行（`maint apply --plan <plan.json> --approve`），目标迁入 `<out_dir>\quarantine\<planId>\` 并留存 `rollback.json`。
3. **随时回滚**：`maint --home <MAINT_HOME> rollback --plan <plan.json>`。
4. **管理员动作（`T3`）**：严格经由白名单化的 `maint uac-batch` / `UacPlan`，严禁临时拼接提权 PowerShell。

---

## 4. 修改源码常见踩坑

- **把开发/测试代码写进生产 `src/` 或在 `maint.exe` 找开发命令**：开发工具独占于 `maint-dev.exe`，测试替身/DST/剖析与 61 项有界 Kani 证明严格隔离于 `crates/*/*/tests/`、`maint-testkit`、`maint-prof` 与 `maint-formal-proofs`（生产 `src/` 零 `#[cfg(test)]`/`#[cfg(kani)]`；新增 `#[kani::proof]` 须配显式 `#[kani::unwind(...)]` 并登记至 CI 分片）。
- **突破 `ModuleSizeGate` 或无理由抑制 Lint**：受管模块化目录严守单文件 `<= 450` 行与零无条件 `#[allow(dead_code)]`，所有受控抑制必须紧邻 `// ALLOW_REASON:` 注释。
- **拉起脚本解释器跳板或绕过 `GovernancePermit`**：`DISALLOWED_SHELL_EXECUTABLES` 静态拦截脚本解释器（`cmd`/`powershell`/`pwsh`/`python*`/`node*` 等），全部写路径须经线性 `GovernancePermit` 验权并落盘 `governance-decisions.jsonl`。
- **新增兼容别名、双读回退或遗留品牌/代理词**：`v1.2.0-strict-governance` 已把 `max_serde_aliases`、`max_cli_aliases` 与 `max_dual_read_fallbacks` 全锁为 `0`，请跑 `maint-dev compat gate` 核验。
- **使用 `.unwrap()` / `.expect()` / `panic!()`**：全工作区编译红线直接 `deny`，且非 FFI Crate 强制启用 `#![forbid(unsafe_code)]`。
- **硬编码个人路径或放宽基线 SLA**：本机特定配置写进 `*.local.json`；遇到慢路径必须优化代码而不是调大 `benches/baseline.json` 阈值；修改 `CON-*` 规则时务必同步内建 `GovernanceMatrix::default_baseline()`（由 `ssot_drift` 把关）。

---

## 5. 专题技术文档导航

| 想了解的问题 | 推荐阅读 |
| :--- | :--- |
| 中立默认、`*.local.json`、网络栈与泛型内核池如何工作？ | [`config-driven-architecture.zh-CN.md`](config-driven-architecture.zh-CN.md) |
| Dual-IL 守护、MFT FRN、USN、WOF、VHDX 与 SIMD 实现细节？ | [`win32-kernel-internals.zh-CN.md`](win32-kernel-internals.zh-CN.md) |
| CLI 全参数、退出码、开放总线、MCP 2.0 与 `22` 条 `CON-*` 清单？ | [`agent-telemetry-contract.zh-CN.md`](agent-telemetry-contract.zh-CN.md) |
| `v1.2.0-strict-governance` 兼容与隔离门禁规则？ | [`compat-policy.zh-CN.md`](compat-policy.zh-CN.md) |
| 112 项六维 Schema v3 基准门禁与 `v0.1.0 -> v4.0.0` 架构演进历程？ | [`benchmarking.zh-CN.md`](benchmarking.zh-CN.md) · [`evolution-and-architecture.zh-CN.md`](evolution-and-architecture.zh-CN.md) |
