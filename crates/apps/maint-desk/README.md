# maint-desk（M0 + M1 只读 MVP）

Maint Desk 的最小 M0 骨架：Iced 空壳窗口 + 常驻 stdio MCP worker + `EngineClient`，
并带有协议兼容性检查与上次工具契约差异标注。

## 本轮范围

- Iced `0.14.0`（tiny-skia 软件渲染）空壳窗口，启动后在后台线程连接引擎。
- `EngineClient` 以单调递增的 JSON-RPC id 关联请求，默认读超时 10 秒；持有常驻的
  `maint ... mcp-serve --profile full --transport stdio` 子进程，退出时关闭 stdin 并等待其结束。
- 只发送严格无状态的 MCP `2026-07-28` 请求：`server/discover` 与 `tools/list`。每个请求都在
  `params._meta` 中携带 `protocolVersion`、`clientInfo`、`capabilities`、`extensions`、`logLevel`；
  不使用 `initialize`，不发送 `notifications/initialized`，没有会话 ID，也不使用 HTTP Open Bus。
- `server/discover` 通过客户端协议集合（取自 `maint-protocol` 的 `SUPPORTED_MCP_VERSIONS`）与
  服务端 `protocolVersions` 的交集选择协议版本；同时检查 `serverInfo.version` 属于 `5.x`、
  `stateless = true` 与 v5 discovery 形状。窗口显示 Maint 名称、版本、兼容性状态和工具列表。
- 默认客户端版本来自 `maint-protocol`；测试和未来协议配置可通过
  `EngineClient::set_supported_protocol_versions` 注入版本列表，`-32022` 交集切换已有
  多版本 mock 往返回归测试。
- M0 不调用任何 `tools/call`；M1 只读 MVP 仅通过白名单 `ReadOperation` 调用
  `maint_observe(action='audit', scope='Quick')` 与 `maint_telemetry(...)`，仍不调用
  `maint_remediate` 等变更工具，也不自动填写 `approve`。
- UI 按页面拆分为 `pages/m0/state.rs` 与 `pages/m0/view.rs`：M0 页面状态、契约变化摘要和
  可复用的 `PageCursor` 在 state 模块；工具列表每页显示 4 项并提供 Previous/Next 分页，
  为后续报告列表和更多页面提供有界渲染模式。

## M1 只读 MVP

- 应用壳顶部提供 `Dashboard`（表盘）、`Reports / Logs`（报告/日志）、`Settings`（设置）、
  `Debug`（调试）、`Setup`（首次向导）、`Engine / Tools`（原 M0 引擎/工具页）导航；
  `lastPage` 支持这些页面并回退表盘。
- **首次向导**：复用现有 `maint.exe` CLI，调用 `capabilities`（只读），再对已初始化配置执行
  `config validate` / `config doctor`；未初始化时显式点击后才运行 `init --discover`；界面提供
  home/outDir 输入并写入 `settings.json`，发现 v4 `policy.json` 时提示手动预览迁移。
- **表盘/性能监控**：采用任务管理器性能页结构，初始窗口 `1180×760`：
  - 左侧 `CPU`、`GPU`、`内存`、`磁盘` 四个按钮区块，只显示当前值；CPU/GPU/内存右侧绘制一张
    Canvas 动态曲线，磁盘区块右侧并排显示 **读取速度 / 写入速度** 两张 Canvas 动态曲线
    （MiB/s，60 秒窗口，最多 60 个点）；
  - CPU 利用率来自现有安全平台封装 `maint-win32::query_cpu_perf_nt`，内存来自
    `query_os_memory_quick`，磁盘容量来自 `query_fixed_volumes`，磁盘读写速度来自
    `maint_win32::PdhSampler` 的磁盘累计读写字节增量（按秒换算 MiB/s），GPU 利用率/温度/显存/功耗
    来自 `query_nvidia_nvml`（无 NVML 时由 Quick audit 的 `gpuTempCelsius` 补齐温度文本）；
  - 各硬件区块和详情显示型号名：CPU 来自处理器注册表信息，GPU 来自 NVML，内存模块来自
    `Win32_PhysicalMemory` 的厂商/料号，磁盘来自 `query_physical_disks_health` 的物理盘名称；
  - 本地硬件采样固定 **1 秒**一次；只要 Maint Desk 已打开且窗口未最小化就运行，切换页面或
    窗口失焦仍继续；最小化或关闭界面后停止并清空历史，不启动后台服务；
  - Quick audit 仍通过既有常驻 stdio worker 只读调用，用于 verdict、约束、审计时间与 GPU
    温度兜底；GPU 可用时同时作为约 5 秒的审计刷新。
- **报告/日志**：报告页可切换 `digest`、`logs`、`storage_reclaim`、`memory_file_cache`、
  `sessions` 五类 `maint_telemetry` 只读报告，显示关键字段与格式化结构化内容。
- **刷新策略**：Maint Desk 未最小化时 1 秒本地采样、约 5 秒 Quick audit；报告数据仍只在当前
  可见且过期（60 秒）时自动请求；同一数据的请求至少间隔 5 秒并抑制并发重复请求；提供手动
  刷新；隐藏页面不轮询、不启动定时器。最小化时硬件采样停止。
- **中文字体**：内嵌 Noto Sans SC Regular 的 UI 子集（ASCII + 当前全部非 ASCII 文案字符，
  SIL OFL 1.1），由 Iced 应用级默认字体加载；无需系统字体或运行时下载。来源、
  覆盖范围和再生成说明见 `assets/fonts/README.md`。
- **设置页**：顶部 `Settings` 入口提供浅/深主题、English/简体中文即时切换、`enginePath` /
  `home` / `outDir` 可编辑输入框（保存后重载 worker），以及手动 `Reload worker` 和跳转到
  首次向导检查的按钮；修改立即写入 `settings.json`。
- **CLI 调试页**：顶部 `Debug` 入口提供 5 个固定只读 `maint.exe` 子命令：
  `capabilities`、`schema`、`audit --scope Quick`、`config validate`、`config doctor`；
  接受单个命令在后台线程运行并以格式化 JSON 显示结果。仅使用固定参数表，不接受任意命令或
  额外参数，不包含 apply/clean/harden/deploy 或 `--approve` 等修改类入口。
- **按钮样式**：所有页面按钮统一通过共享 `widgets::rounded_button` 包装，沿用 Iced 主按钮
  配色/悬停/禁用状态，仅将所有圆角从默认 2 px 调整为 10 px。
- **窗口外观**：取消系统标题栏，改为与页面共用同一背景的 Iced 自绘标题栏，提供拖动区域、
  最小化、最大化/还原和关闭按钮；三个窗口按钮默认透明，悬停/按下时关闭按钮变红、其余变灰。
  Windows 窗口模式下使用 **直径 40 px**（半径 20 px 逻辑像素）的圆形窗口区域
  （`SetWindowRgn` + `CreateRoundRectRgn`，按当前 DPI 换算物理像素）：关闭按钮为 10 px
  圆角、上/右外边距各 10 px，因此窗口外弧与关闭按钮内弧同心对齐；最大化时清除区域并以直角
  铺满工作区，恢复窗口后重新应用圆角。
- M1 通知/工具调用继续复用现有 `EngineClient` + actor 的 id 路由/超时机制：只读调用单通道
  串行排队，worker 重连时会重排未完成的读请求；所有只读参数由类型化构造，不接受 UI 任意
  tool 名/参数。

## 上次操作缓存

- 使用独立缓存文件 `last-operation.json`（位于 MaintDesk 用户数据目录），只记录最近一次成功的
  只读发现操作：`server/discover` + `tools/list`。
- 当前 `schemaVersion = 2`；内容为 `operation`、`recordedAtUnixSecs`、`discovery`（Maint
  名称/版本、协议版本、能力、扩展、缓存提示与运行元数据）、完整 `tools` 定义（`inputSchema` /
  `outputSchema` / `annotations` / `_meta` / `execution` 等）和 `contractFingerprint`。
  不保存会话内容、日志或凭据，也不承担 `settings.json` 的偏好设置职责。
- 启动时先读取缓存展示上次的 Maint 版本与工具列表，同时后台刷新；刷新成功后覆盖缓存并显示
  实时结果。连接失败时显示错误，并附带标记为非实时的上次缓存结果。
- 缓存采用同目录临时文件加原子重命名写入；缺失、损坏、过大、旧版 schema（v1 摘要缓存）、
  版本/协议不兼容或契约指纹不一致的文件按缓存未命中忽略；缓存读写失败不影响实时连接结果。
- actor 记住最近成功写入的发现与完整工具契约；discovery、工具定义和指纹都未变化且缓存文件
  仍存在时跳过完整 v2 重写，避免无意义的写入放大。

## 兼容性与契约变更

- `compatibility.rs` 负责：协议版本交集（支持多协议并存时选交集内最高版本）、Maint 主版本
  变化、`stateless` 声明、`defaultProtocolVersion`/`protocolVersions` 一致性、`cacheScope`
  位置与取值、`tools` 能力对象等 discovery 契约漂移检查。
- `contract_diff.rs` 负责：完整工具定义的新增/移除/描述变更/schema 变更分类，discovery 的
  版本、能力与扩展变化，以及排除易变运行字段后的 SHA-256 契约指纹。
- 窗口顶部有 `Compatibility & contract changes` 区块：兼容时显示所选协议版本；不兼容时列出
  明确原因并将缓存工具标为非实时；与上次成功快照相比时列出新增/移除/变更的工具和 discovery
  变化；`serverInfo._meta.binaryStale` 为真时提示 worker 将自动重载。
- `-32022`、`-32601` 和其他 discovery RPC 拒绝，以及 discovery 字段结构错误，都会转换成结构化
  `CompatibilityReport`（`ProtocolUnsupported` / `DiscoveryUnavailable` / `ProtocolRejected` /
  `ContractDrift`）并进入同一兼容性区块；只有传输故障才落入通用 `Failed` 状态。

## 自动重载 worker

- `engine_actor.rs` 用独立线程持有 `EngineSession` 和常驻 worker；UI 只保存 `EngineSnapshot`
  并通过 channel 事件更新，不再直接持有同步 `EngineClient`。退出时发送 `Shutdown` 并回收线程。
- Actor 空闲时按低频间隔超时检查（默认 30 秒），执行 `server/discover`；发现
  `serverInfo._meta.binary_stale == true` 时：发出 `Reloading` → 正常关闭旧 worker →
  重新 `WorkerConfig::discover()` → 连接新 worker → 写入 v2 缓存 → 发出新 `Snapshot`。
  UI 自动按上次快照与新快照重新计算兼容性/工具差异。
- reader 线程在 stdout EOF 或读取错误时通过带 generation 的 `WorkerClosed` 输入立即唤醒
  actor；当前会话会发出 `Failed` 并立即重连，不必等待 30 秒周期检查。旧 generation 的
  worker 退出信号会被忽略，避免重载后的旧 worker 误触发再次重连。
- 重载后的新引擎若不兼容或启动失败，保留上次成功快照为非实时回退，不覆盖缓存；之后按检查
  间隔继续尝试恢复。`EngineHandle::reload()` 也可立即请求重载。
- 可用 `MAINT_DESK_CHECK_INTERVAL_MS` 覆盖检查间隔（最小 50 ms，主要用于测试）；其余时间
  不做连续轮询动画，不使用 tokio。
- 启动/重载连接失败时自动重试 2 次（500 ms、1000 ms），仍失败才发出 `Failed`；之后按检查
  间隔继续尝试恢复。

## 请求调度

- 初始连接仍使用同步的 connect/discover/list 流程；进入运行态后，周期 discovery 与
  `tools/list` 刷新都通过 `EngineClient::start_request` 入队，不阻塞 actor 线程。
- pending map 按 JSON-RPC id 记录 method、开始时间和独立 deadline；reader 线程的
  `ResponseReady` 只负责唤醒 actor，由 `poll_completions` 完成响应路由、超时和 worker 关闭
  的 completion 生成。
- `cancel_request` 可在本地取消 pending；迟到响应会被忽略；重载、worker 退出和失败重连会
  取消当前请求。

## 通知与工具目录刷新

- reader 线程把带 `id` 的响应交给请求通道，把 `notifications/tools/list_changed` 等无 `id`
  通知通过 actor 的统一输入通道唤醒 actor，空闲时不会丢失。
- 收到 `notifications/tools/list_changed` 后设置 250 ms 防抖；到期后重新执行 discovery 与
  `tools/list`，确认兼容后更新快照、差异与 v2 缓存，再发出 `Snapshot` 事件。连续通知会合并，
  刷新期间的再次通知会在本轮结束后补一次；旧 generation 的通知会被丢弃。
- 未知通知只记录摘要，不改变当前目录；刷新失败/不兼容不会覆盖缓存。

## 设置存储

- `settings.json` 位于 MaintDesk 用户数据目录，保存 UI 侧偏好：`enginePath`、`home`、`outDir`、
  `theme`、`language`、`lastPage`（以及 `schemaVersion`）。首次启动若文件不存在会写入默认值；
  文件缺失、损坏或 schema 不兼容时使用默认值。写入采用原子重命名。
- `home` / `outDir` 会作为 worker 的 `--home` / `--out-dir` 参数；`enginePath` 是引擎查找顺序
  中的用户设置候选。业务配置仍只通过 Maint 自己的配置接口管理，`settings.json` 不写 Maint
  的 `policy.json` 等文件。
- Maint 热更新不需要改 `settings.json`：worker 路径每次连接都重新解析。
- M0 会实际消费 `theme`（`light`/`dark`）、`language`（`en`/`zh-CN`）和 `lastPage`（`m0`）：
  主题作用于 Iced 应用，语言切换 M0 页面文案，`lastPage` 经支持页面校验后路由；未知值分别
  回退到 light、English、M0。

## 日志

- MaintDesk 自己的日志位于 MaintDesk 用户数据目录的 `logs/maint-desk.log`（JSON Lines），超过
  2 MiB 轮转为 `maint-desk.log.1`，不写入 Maint 的日志目录。
- 记录应用/actor 生命周期、连接与重载事件、缓存写入失败以及 JSON-RPC 摘要（method、结果、
  耗时、错误类别/错误码）；**不记录请求参数、工具结果或会话原文**。
- 轻量内部指标记录启动到首个快照耗时、刷新次数/最近与平均耗时、重连次数；actor 退出时以
  `metrics` 事件写入摘要，`EngineHandle::metrics()` 可读取同一份快照用于诊断。

## 单实例

- 启动时对 MaintDesk 数据目录下的 `maint-desk.lock` 获取标准库文件锁；已有实例运行时第二个
  进程只写一条日志后直接退出，不再创建窗口或 worker。进程退出或崩溃后 OS 自动释放锁。

## 定位 worker

worker 路径按以下顺序解析：环境变量 `MAINT_EXE`；应用可执行文件同目录下的 `bin/maint.exe`；
`settings.json` 的 `enginePath`；应用可执行文件同目录的 `maint.exe`（覆盖开发构建两个二进制
位于同一目录的情况）。找不到时窗口显示明确错误。

`settings.json` 的 `home` / `outDir` 显式存在时传给 worker；否则由 Maint 自身解析默认值。

## 构建与运行

```text
cargo build -p maint-cli --bin maint
cargo run -p maint-desk
```

## 测试

```text
cargo test -p maint-desk
```

测试覆盖请求帧、`params._meta`、`server/discover` / `tools/list` 解析、协议交集/主版本/
discovery 契约漂移分类、RPC 拒绝分类、通知解析、完整工具契约差异与指纹、缓存 v2 的往返/
覆盖/临时文件清理/旧版与损坏缓存忽略、设置读写/默认回退、日志 JSON 行、单实例锁、引擎路径
优先级，以及 engine actor 在缺失 worker 时的失败事件与关闭流程。真实 worker 契约测试需要
已构建的 `maint.exe`（先运行
`cargo build -p maint-cli --bin maint`，或设置 `MAINT_EXE`）；找不到引擎二进制时该测试会打印
`SKIP` 原因并跳过。

`tests/fault_injection_tests.rs` 使用 `tests/support/mock_worker.rs` 按需编译的轻量
mock worker，永久覆盖 discovery 超时、非法 JSON、错误响应 id、启动/空闲崩溃恢复、
worker stdin EOF 强制回收、通知风暴合并、刷新中通知补刷以及旧 generation 隔离。

## 契约快照再生成

golden 快照可通过真实 worker 显式重新采集：

```text
cargo run -p maint-desk --example capture_golden -- --engine target\debug\maint.exe --out contracts\mcp\v5.0
```

工具使用隔离的临时 home/out-dir，校验 discovery 兼容性，拒绝静默截断多页工具列表，并重新
计算工具名和指纹；详细说明见 `contracts/mcp/v5.0/README.md`。

## 性能基线

release 版的冷启动、首次连接、空闲 CPU/内存、通知刷新、退出与强制回收基线及
测量脚本见 [PERFORMANCE.md](PERFORMANCE.md)。

## 依赖治理

Iced 固定版本、启用的 feature、当前 advisory/license/重复版本例外及升级检查清单见
[DEPENDENCY_GOVERNANCE.md](DEPENDENCY_GOVERNANCE.md)。
