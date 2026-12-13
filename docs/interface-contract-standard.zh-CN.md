# Maint 标准化接口与组件边界契约规范

> [English](interface-contract-standard.md) · [简体中文](interface-contract-standard.zh-CN.md) · [文档中心](README.zh-CN.md) · [遥测与 MCP 契约](agent-telemetry-contract.zh-CN.md)
>
> 最后验证：2026-12-13（`v2.11.0` / Rust Edition 2024）

本规范定义 `Maint` 11-Crate 工作区的严格分层依赖 DAG、原生 PAL 启动契约、强类型服务门面、`Operation IR` 单一事实源与跨协议错误信封标准。

---

## 1. 严格 11-Crate 分层 DAG 与隔离矩阵

| 层级 | Crate 集合 | 核心职责 | 禁止依赖红线 |
| :--- | :--- | :--- | :--- |
| **L0 · 核心与协议层** | `maint-core`、`maint-protocol` | 平台无关配置/SSOT、PAL Trait、`MaintError`、`ExecutionContext`；协议契约（`mcp_contract`、`open_bus_contract`、`operation_ir`） | 禁止 Win32/FFI Crate（`windows`、`windows-sys`、`winreg`）、`rusqlite`、`maint-dev` |
| **L1 · 平台与存储层** | `maint-win32`、`maint-sessions` | 原生 Win32/NT/MFT/USN/PDH/WOF/VHDX/NVML/ICU/SOCKS5 适配；全仓唯一 SQLite（`rusqlite`）与会话仓库持有者 | 禁止反向依赖 `maint-observe`、`maint-remediate`、`maint-ops`、`maint-cli` |
| **L2 · 读写分离引擎层** | `maint-observe`（纯只读）、`maint-remediate`（变更） | 纯只读审计（`22` 条 `CON-*`）、能力探测、开放遥测总线；可逆处置（`clean`、`autogc`、`dedup`、`governor`、`plan_engine`） | 禁止直接引入 `rusqlite`（经由 `maint-sessions`）；`maint-observe` 严禁依赖 `maint-remediate` |
| **L3 · 服务与控制面层** | `maint-ops` | 强类型 `services::{ObserveService, RemediateService, ControlPlaneService}`、`HostOpsRuntime`、MCP 后端、`uac_worker`、`deploy`、`verify-prod` | 禁止反向依赖 `maint-cli`、`maint-dev` |
| **L4 · 瘦前端与守护层** | `maint-cli`、`maintd-user`、`maintd-sys` | 瘦 CLI + stdio MCP 2.0（`maint.exe`）、Medium-IL / High-IL 双权限守护进程 | `maint-cli` 仅依赖 `maint-core` + `maint-protocol` + `maint-ops`；`maintd-sys` 排除 `maint-protocol`、`maint-observe`、`maint-remediate`、`maint-sessions`、`rayon` |
| **Dev 隔离工具域** | `maint-dev` | `maint-dev.exe`：`compat`、`bench`、`review`、`stats`、`changelog`（`changelog_core`）、`docs-verify`（行话扫描）、`git`、`release` | 严禁链接进入任何生产二进制（`maint`、`maintd-user`、`maintd-sys`） |

```text
maint-core ──▶ maint-protocol
    │               │
    ├──▶ maint-win32 ──▶ maint-sessions（唯一 rusqlite 持有者）
    │         │               │
    │         ▼               ▼
    │    maint-observe（纯只读）──▶ maint-remediate（变更执行器）
    │         │                             │
    └─────────┴──────────────┬──────────────┘
                             ▼
                         maint-ops（服务门面 + MCP 引擎 + UAC）
                             │
                             ▼
                     maint-cli（瘦前端）
```

---

## 2. 原生 PAL 启动初始化契约

- 所有 Windows 二进制入口（`maint.exe`、`maintd-user.exe`、`maintd-sys.exe`、`maint-dev.exe`）在执行探测、互斥锁或文件系统遍历前，必须完成原生 Win32 PAL 注册。
- `maint-cli` 在启动阶段统一调用 `maint_ops::services::init_host_runtime()`，一次性注册 `maint_win32::init_win32_pal_ports()` 与 `maint_remediate::init_remediate_hooks()`。
- 验证不变量：在 Windows 生产运行态中，`maint_core::is_native_pal_initialized()` 必须返回 `true`，且 `maint_core::platform_ports().backend == PalBackendKind::Win32Native`（`StdFallback` 仅允许用于平台无关单元测试或非 Windows 构建）。

| PAL Trait（`maint-core::pal`） | 原生实现（`maint-win32`） | 典型消费方 |
| :--- | :--- | :--- |
| `FileSystemPort` | `Win32KernelFsPort` | `maint-remediate::clean`、目录与物理体积遍历 |
| `LockPort` | `Win32LockPort` | 跨进程命名互斥锁守卫 |
| `KernelPathProbePort` | `Win32KernelProbePort` | 文件占用检测、物理大小 stat、受限命令采集 |
| `ClockPort` | `SystemClockPort` | 单调时钟与 UTC 时间戳 |

---

## 3. 强类型服务门面与 `ServiceEnvelope<T>`

`maint-ops::services` 在 `crates/maint-ops/src/services/mod.rs` 定义三类域服务 Trait，并由 `HostOpsRuntime` 统一承载，确保 `maint-cli` 永不绕过业务边界直连底层 Crate：

| 服务 Trait | 权限边界 | 代表接口 |
| :--- | :--- | :--- |
| `ObserveService` | 纯 T0 只读 | `audit`、`capabilities`、`context`、`report_memcache`、`report_gc_trend`、`report_audit_history`、`report_logs`、`digest`、`docs_verify`、`net_verify`、`tz_probe` |
| `RemediateService` | T0 规划 / T1 可逆变更 | `plan`、`apply_plan`、`rollback_plan`、`clean`、`autogc`、`governor`、`dedup`、`distill` |
| `ControlPlaneService` | 守护 / 配置 / 提权管理 | `daemon_status`、`daemon_reload`、`config_domains`、`config_get`、`config_patch`、`verify_prod`、`deploy`、`uac_batch` |

所有结构化服务响应统一遵循 `maint_protocol::ServiceEnvelope<T>`：

```json
{
  "schema": "maint.observe.audit.v1",
  "ok": true,
  "opId": "op-...",
  "traceId": "tr-...",
  "generatedAtUtc": "2026-12-13T00:00:00Z",
  "data": {}
}
```

---

## 4. 统一 Operation IR 与跨协议错误对齐

- **Operation IR 单一事实源**：`maint_protocol::operation_ir::OPERATION_REGISTRY` 将逻辑操作 `id` 绑定到 CLI 命令/子命令、MCP 工具/动作、开放总线 HTTP 路由（强制校验与 `OPEN_BUS_ROUTES` 对齐）、`ExposureTier`、审批标记、流式能力与 Schema 标识。
- **因果链路透传**：每次 CLI、MCP 与 Open Bus 请求均绑定 `ExecutionContext` / `TraceContext`（`trace_id`、`parent_op_id`），并将 `traceId` 与 `opId` 自动透传至 `MaintErrorEnvelope` 与结构化日志。
- **标准错误分类矩阵**：`MaintError`（`maint-core::error`）确定性映射至退出码、错误码与 MCP JSON-RPC 错误：

| `MaintError` 变体 | 退出码 | `errorCode` | 可重试 | 触发条件 |
| :--- | :--- | :--- | :--- | :--- |
| `AccessDenied` / `PrivilegeRequired` | `20` | `E_ACCESS_DENIED` / `E_PRIVILEGE_REQUIRED` | 否 | 缺少提权或命中受保护路径前缀 |
| `InvalidConfig` / `ParseError` | `30` | `E_INVALID_CONFIG` / `E_INVALID_ARGS` | 否 | 配置、JSON 或 CLI 参数非法 |
| `MethodNotExposed` | `32` | `E_METHOD_NOT_EXPOSED` | 否 | 工具、聚类或暴露档位未启用 |
| `ApprovalRequired` | `33` | `E_APPROVAL_REQUIRED` | 否 | 变更操作未携带 `--approve` |
| `LockTimeout` | `40` | `E_LOCK_TIMEOUT` | 是 | 跨进程命名互斥锁竞争超时 |
| `Cancelled` | `50` | `E_CANCELLED` | 是 | 协同取消令牌已触发 |
| `VerdictFailed` | `60` | `E_VERDICT_FAILED` | 否 | 硬治理约束（`CON-*`）未通过 |

---

## 5. 自动化架构与发布门禁

| 门禁项 | 执行命令 | 强制守护的不变量 |
| :--- | :--- | :--- |
| **AST 边界扫描** | `ast-grep scan --error` | 禁止 `maint-cli` 跨层导入、禁止 `maint-sessions` 外直用 `rusqlite`、禁止 `maint-core` 混入 Win32 FFI 或壳进程调用 |
| **兼容与隔离门禁** | `just isolation-audit` | 全仓 Crate 依赖树隔离、`cargo machete`、零未登记别名、`maint-cli` 零残留 `maint_dev` 目标 |
| **跨协议对齐测试** | `cargo test -p maint-ops --test protocol_interop_e2e` | `OPERATION_REGISTRY` 路由/工具对齐与 `MaintErrorEnvelope` 一致性 |
| **SSOT 治理防漂移** | `just contracts` | `22` 条 `CON-*` 双向一致（`ssot_drift`、`ssot_remediate_drift`）、Dev 侧 `docs-verify` 与 `changelog lint` |
| **体积与性能 SLA 门禁** | `just size-gate` | 分包隔离构建（`maint`、`maintd-user`、`maintd-sys`）、PE32+ 校验与 `benches/baseline.json` 体积红线 |
