# 三层基准测试与五级梯度防退化门禁指南

> [English](benchmarking.md) · [简体中文](benchmarking.zh-CN.md) · [文档中心](README.zh-CN.md) · [README](../README.zh-CN.md) · [遥测与 MCP 契约](agent-telemetry-contract.zh-CN.md)
>
> 最后验证：2026-12-15（`v3.20.0`）
>
> **`Maint`** 通过锚定于 [`benches/baseline.json`](../benches/baseline.json) 的 **81 项指标三层五级梯度基准体系**守护性能与体积不退化。全部基准校验由独立开发端 **`maint-dev.exe`**（`crates/dev/maint-dev`）驱动，直接检验剥离态生产 `maint.exe`。

---

## 1. 三层基准防御与五级梯度模型

| 层级 | 执行命令 | 核验内容 |
| :--- | :--- | :--- |
| **Layer 1 · 微基准热路径（57 项）** | `cargo bench --workspace` | 覆盖 `maint-core`、`maint-data`、`maint-governance`、`maint-protocol`、`maint-win32`、`maint-sessions`、`maint-observe`、`maint-remediate` 与 `maint-ops` 零框架 `harness = false` 套件：脱敏正则、前缀树与 Aho-Corasick 掩码、`RollingStore<T>`、RFC 6962 `MerkleLog`、`MDED06` 边缘合并、`log_analytics`/`gc_analytics`、MCP 有界序列化、`ConfigPlanePool`、SIMD UTF-16、NTFS 遍历与硬链去重、NT 进程 SoA、PDH、`memcache` 及 SQLite WAL/FTS5。 |
| **Layer 2 · 剥离 PE 与沙箱 CLI（17 项）** | `maint-dev.exe bench --sandbox-only` | 原生检查 PE32+ 头（`DebugDirectory == 0`、无 DWARF/RSDS）、三件套产物体积梯度（3 项）、协议冷启动（`--help`、`capabilities`、`schema audit`、`mcp-serve`）以及纯隔离临时沙箱 CLI/NDJSON 流式耗时（14 项）。 |
| **Layer 3 · 梯度 SLA 与 LiveHost（7 项）** | `maint-dev.exe bench --include-live-host-readonly` | 基于缩放噪声地板强制执行五级梯度状态机（`OPTIMIZED` / `NOMINAL` / `DRIFT` / `WARN` / `FAIL`）与 `p95` 尾部毛刺检测（`microDriftPct = 20% / microRegressionPct = 35%`、`cliDriftPct = 18% / cliRegressionPct = 30%`、`binaryDriftPct = 8% / binaryRegressionPct = 12%`）。 |

### 五级梯度语义与门禁行为

| 梯度等级 | 触发条件 | 门禁判定 |
| :--- | :--- | :--- |
| **`OPTIMIZED`** | 低于基线 `>= 15%` 且超过有效噪声地板 | `PASS`，同时写入 `ratchetCandidates` 供 `--ratchet` 自动收紧 |
| **`NOMINAL`** | 处于 `baseline .. driftCeiling` 稳态区 | `PASS` |
| **`DRIFT`** | 处于 `driftCeiling .. warnCeiling` 慢漂移预警区 | 默认 `PASS`（开启 `--strict-drift` 时升级为 `FAIL`） |
| **`WARN`** | 处于 `warnCeiling .. maxSla` 退化警戒区 | 默认 `WARN`（开启 `--strict-baseline` 时升级为 `FAIL`） |
| **`FAIL`** | 突破 `maxSla`（`maxBytes` / `maxUs` / `maxMs`）硬红线 | `FAIL`（阻断 CI 与发版） |

---

## 2. 当前 `v3.20.0` 梯度基线总览（`benches/baseline.json`）

记录于 `2026-12-13T07:55:00Z`（剥离态 PE32+、`LTO = fat`、`opt-level = "z"`，schema `2`，全量 `81` 项）：

| 类别 | 代表指标名称 | 基线中位数 | 梯度 `WarnSLA` | 硬性 `MaxSLA` |
| :--- | :--- | ---: | ---: | ---: |
| **产物体积** | `maint.exe` / `maintd-user.exe` / `maintd-sys.exe` | `9.22` / `4.14` / `2.29` MB | `9.75` / `4.55` / `2.57` MB | `10.30` / `5.20` / `3.48` MB |
| **Layer 1** | `query_power_and_idle_status` / `scan_zone_select_interleaved` | `0.62` / `2.10` us | `3.0` / `4.5` us | `25` / `15` us |
| **Layer 1** | `sessions_strip_media_fast_vs_bloat` / `sessions_infer_ws_text_slices` | `0.35` / `4.94` us | `4.0` / `16.0` us | `25` / `65` us |
| **Layer 1** | `redact_text_mixed_4_lines` / `usn_dirty_zone_mask_ac_100` | `2.32` / `10.04` us | `3.13` / `16.0` us | `30` / `60` us |
| **Layer 1** | `prefix_trie_1k_probes` / `mded05_edge_cache_lookup` | `204.45` / `10.00` us | `300.0` / `30.0` us | `1,000` / `150` us |
| **Layer 1** | `ndjson_stream_sink_256_frames` / `open_bus_discovery_and_mcp_ro` | `250.0` / `480.0` us | `450.0` / `750.0` us | `1,500` / `2,500` us |
| **Layer 1** | `snapshot_processes_soa` / `memcache_3072_report_build` | `1.29` / `2.85` ms | `2.00` / `4.40` ms | `18` / `15` ms |
| **Layer 1** | `log_analytics_1k_lines` / `mcp_bound_and_format_128kb` | `235.0` / `1,370.0` us | `450.0` / `2,400.0` us | `2,000` / `8,000` us |
| **Layer 1** | `gc_analytics_512_events` / `merkle_log_1024_append_and_proof` | `2,210.0` / `2,470.0` us | `3,600.0` / `4,200.0` us | `12,000` / `12,000` us |
| **Layer 1** | `mded06_merge_50k_records` / `sessions_parse_cache_5k_load` | `1,400.0` / `5,520.0` us | `2,400.0` / `9,000.0` us | `8,000` / `28,000` us |
| **Layer 1** | `rolling_store_3072_append_capped` / `dedup_120_files_blake3` | `6.81` / `6.95` ms | `9.19` / `9.40` ms | `25` / `36` ms |
| **CLI / MCP** | `cli_help` / `cli_schema_audit` / `mcp_serve_init_list` | `23.0` / `22.0` / `28.67` ms | `45.0` / `45.0` / `50.0` ms | `150` / `150` / `200` ms |
| **沙箱 CLI** | `sandbox_memcache_3072_report` / `sandbox_plan_clean` / `sandbox_audit_quick` | `26.0` / `270.94` / `855.31` ms | `50.0` / `420.0` / `1,200` ms | `250` / `1,200` / `2,000` ms |
| **LiveHost** | `live_audit_context` / `security` / `governor_dry` | `65.53` / `194.56` / `801.96` ms | `120.0` / `320.0` / `1,200` ms | `400` / `800` / `2,200` ms |

---

## 3. 本地校验、自动棘轮收紧与防放宽门禁

```powershell
# 1. 校验 baseline.json 梯度单调性并阻断相对 origin/main 的任何 SLA 放宽
.\target\release-dev\maint-dev.exe bench --check-baseline --base origin/main

# 2. CI / 无守护环境通用 3 层梯度门禁（微基准 + 体积 + 沙箱 CLI）
.\target\release-dev\maint-dev.exe bench --sandbox-only --exe-path .\target\release\maint.exe

# 3. 本机全量校验（含只读 LiveHost 实测）
.\target\release-dev\maint-dev.exe --home <MAINT_HOME> bench --include-live-host-readonly --exe-path .\target\release\maint.exe

# 4. 自动棘轮收紧（当性能提升 >=10% 时自动下调基线与预警线，永不放宽硬性天花板）
.\target\release-dev\maint-dev.exe --home <MAINT_HOME> bench --ratchet --include-live-host-readonly --exe-path .\target\release\maint.exe --iterations 5

# 5. 查询跨版本累计量化台账、棘轮收紧候选与 sccache 缓存趋势
.\target\release-dev\maint-dev.exe stats --format md
```

> [!NOTE]
> `maint-dev bench --check-baseline --base origin/main` 已接入 `ci.yml`、`bench.yml`、`release.yml`、`maint-dev review` 与 `maint-dev git preflight`，任何删除指标或调高硬性 SLA 上限的改动都会被门禁直接阻断。

---

## 4. Agent 原生体积与性能热点分析（`maint-dev hotspot`）

当需要深入排查体积膨胀、堆分配、CPU 耗时与编译慢点时，可通过纯 CLI / 结构化 JSON 输出的 `maint-dev hotspot` 套件、独立剖析包 **`crates/dev/maint-prof`** 与专用 `[profile.size-audit]` 协同定位（绝不污染生产二进制）：

| 分析维度 | 命令 | 职责与产出 |
| :--- | :--- | :--- |
| **体积与单态化热点** | `maint-dev hotspot size --full --format json` | 聚合 `llvm-size -A` 节区字节、不剥离符号的 `[profile.size-audit]` GNU LLD `-Map` Crate/符号排名、`--print-icf-sections`、`cargo llvm-lines` 泛型 IR 行数及 `cargo bloat --message-format json`。 |
| **依赖与特性冗余** | `maint-dev hotspot deps --format json` | 聚合 `cargo tree -d`、`cargo shear --format json` 与 `cargo metadata` `default-features` 审计清单。 |
| **堆分配热点** | `maint-dev hotspot alloc --format json --run-cli audit --scope Quick` | 通过独立非生产 `maint-prof` 启用的 DHAT 插桩生成 `dhat-heap.json`，排序输出 Top-K 分配调用栈及 `allocsPerIter`/`allocBytesPerIter`。 |
| **CPU 耗时热点** | `maint-dev hotspot cpu --trace <trace.json> --format json` | 统一解析免提权 `maint-prof` Chrome trace JSON、提权 `wperf --json` 或 `samply` `.json.gz`，输出 Top-K 函数/Span 汇总。 |
| **编译时间瓶颈** | `maint-dev hotspot timings --run-check --format json` | 解析 `cargo --timings=json` 编译单元耗时，定位最长编译链与并行度空窗。 |

- 生产 Crate `src/` 严禁包含 `alloc-prof`、`dhat-heap` 与 `trace-chrome` 特性门控（由 `ProdSourcePurity` 与 `maint-win32::pe_audit` 静态双查阻断），且 `maint-dev git preflight --full`（`.githooks/pre-push`）会在每次推送时自动执行 `[profile.size-audit]` 链接分析检查。
