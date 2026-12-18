# Config-Driven Architecture & Machine-Agnostic Generalization

> [English](config-driven-architecture.md) · [简体中文](config-driven-architecture.zh-CN.md) · [Docs Hub](README.md) · [README](../README.md) · [Telemetry & MCP Contract](agent-telemetry-contract.md)
>
> Last Verified: 2026-12-18 (`v4.0.0`)
>
> `Maint` runs identically across laptops, CI runners, single-drive VMs, and ReFS Dev Drive workstations without recompiling. This guide covers overlays, neutral defaults, declarative network stacks, the 23-dataset data domain, and reusable kernel primitives.

---

## 1. Layered SSOT Configuration & Overlay Model

Every `<MAINT_HOME>\config\` directory consolidates settings into **4 core files** plus **1 Medium-IL extension file**, cleanly separating **portable baseline defaults** from **host-local overlays**:

| File | Scope | Ownership | Loaded Via |
| :--- | :--- | :--- | :--- |
| `policy.json` + `policy.local.json` | Thresholds, schedules, AutoGC, `daemon_runtime`, `sessions_memory`, `memory_bridge` | Portable SSOT baseline + **host-local** overlay | `global_config_plane_pool().snapshot_for(home).policy` |
| `network.json` + `network.local.json` | Unified `NetworkConfig`: `profile` (`enabled`, `preset`, `https_probe`), `ports`, `doh`, admin `stacks` | Neutral default + **host-local** overlay | `global_config_plane_pool().snapshot_for(home).network` |
| `logging-policy.json` + `logging-policy.local.json` | Unified `LoggingPolicy` (`ObservabilityConfig`): log rotation, `thirdParty` EXT routing, redaction, `telemetryDigest`, daemon log retention, trend limits | Portable + **host-local** overlay | `global_config_plane_pool().snapshot_for(home).observability` |
| `catalog-overrides.local.json` | Unified sparse `CatalogOverridesDoc`: overrides over compiled `agentCatalog`, `governanceMatrix`, `elevationRegistry`, `cleanCatalog` (optional pack/rule gating preserving `CORE_OS_RULES`), and `servicePauseAllowlist` | **Host-local sparse overlay** (compiled SSOT baselines live in binary) | `load_agent_catalog_doc` / `ConfigPlanePool` |
| `<out_dir>\config\third-party-extensions.json` | User-scope Medium-IL tasks, companions & user network stack entries | **User-writable** (`maintd-sys` **never** loads it) | `load_third_party_extensions` |

### 8-Domain Logical Config Plane (`ConfigDomainId`)

Subsystems resolve slices from `ConfigPlanePool` (`DomainGenerationSet`); CLI, MCP, and Open Bus address each domain directly:

| Domain (`ConfigDomainId`) | Physical Backing | Primary Consumers |
| :--- | :--- | :--- |
| `core_host` | `policy(.local).json` (`paths`, `thresholds`, `host`, `mcp`, `security`) | Audit rules, path guards, MCP server |
| `storage_gc` | `policy(.local).json` (`autogc`, `storage`, `dedup`, `wsl_governor`) | AutoGC, ReFS dedup, WSL clean |
| `network` | `network(.local).json` (`NetworkConfig`: `profile`, `ports`, `doh`, `stacks`) | Dual-IL proxy/TZ sync, DoH guard, `.pbprofile` compiler |
| `observability_logs` | `logging-policy(.local).json` (`LoggingPolicy` / `ObservabilityConfig`) | Rotating logger, log audit, telemetry digest, Open Bus |
| `daemon_runtime` | `policy(.local).json` (`runtime`, `companion_supervisors`, `tasks_catalog`) | `maintd-user`, `maintd-sys`, Task Scheduler |
| `sessions_memory` | `policy(.local).json` (`session_governance`, `context_governance`, `memory_bridge`, `agent_adapters`) | Session distill/seal, FTS5 catalog, usage ledger |
| `governance_ssot` | Compiled baselines + `catalog-overrides.local.json` (`CatalogOverridesDoc`) | Multi-agent parsers, `CON-*` matrix, elevation registry |
| `user_extensions` | `<out_dir>\config\third-party-extensions.json` | Medium-IL user tasks, companions & user stacks only |

### Key Generalization Rules

- **Machine-agnostic core (`Policy::default()` & `NetworkConfig::default()`)**: Ships with empty host-specific paths (`dev_drive_root: ""`, `manual_path: ""`) and `network.profile.enabled = false`.
- **4+1 Config Consolidation (`config\*.local.json`)**: All host overrides live cleanly inside the 4 admin config files (`policy(.local).json`, `network(.local).json`, `logging-policy(.local).json`, `catalog-overrides.local.json`) plus Medium-IL `third-party-extensions.json`, with legacy migration shims retired (`CURRENT_COMPAT_BUDGET = 0`).
- **Upgrades preserve user state**: `maint deploy` never overwrites existing `policy.json`, `policy.local.json`, `network.local.json`, `logging-policy.local.json`, or `catalog-overrides.local.json`, and retains 30-minute rollback-protected quarantine manifests (`QUARANTINE_ROLLBACK_PROTECT_SECS = 1800`) alongside `config_plane::contract` pre-activation validation and LKG snapshots.
- **23-Dataset SSOT & Fail-Closed Path Guard (`DATASET_CATALOG` + `PathPrefixTrie`)**: `maint-data` governs 23 persisted datasets (`*.sqlite*` WAL/SHM accounting, rolling logs, caches, `plans/`, `backups/`, `.deploy-backup/`, and `.maintpack` vaults) with CRC32C `MFR1` framing, `AtomicJsonStore`, and FIFO eviction targeting `<= 80%` of `quarantine_max_total_mb`. Every mutation requires non-empty `protected_prefixes`, passes $O(\text{depth})$ matching in `PathPrefixTrie`, and consumes a linear `GovernancePermit`.
- **Unified expansion & clean contracts**: Paths resolve through `expand_home_and_env`, `PathOriginSpec::Anchor` (`SemanticAnchor` + `HostAnchorTable` + `AnchorGroupedWalkPlanner`), and `TOOLCHAIN_PROBES`, with zero serde/CLI fallback aliases enforced by `maint-dev compat gate`.

---

## 2. Neutral Networking, Disclosure & Declarative Network Stacks

`Maint` leaves host networking neutral by default (`network.profile.enabled = false` in `config\network(.local).json`); opt-in via `init`, `maint_control_plane(action='net.*')`, or `maint net-stacks`:

```mermaid
flowchart LR
    Init["maint init --discover"] --> Probe["Probe Listening Ports (iphlpapi)<br/>+ Hardware & Toolchains"]
    Probe --> Disclose["Emit NetworkManagementDisclosure<br/>(active listeners + neutral default)"]
    Disclose -->|"Default / --network-mode ask\|skip"| Neutral["neutral preset<br/>network.profile.enabled = false"]
    Disclose -->|"--network-mode managed / local_ports"| LocalPorts["local_ports preset<br/>Generic loopbacks + DoH policy"]
    Disclose -->|"--network-preset auto_proxy"| AutoProxy["auto_proxy preset<br/>Vendor-agnostic proxy/TUN + ICU TZ"]
    Disclose -->|"--network-preset relay_doh"| RelayDoh["relay_doh preset<br/>Relay + Upstream + WinDivert + DoH"]
    Neutral -.->|"Runtime Stacks & Aliases"| NetStacks["maint net-stacks / maint_control_plane<br/>Compiles .pbprofile + CompanionSpawnEnv"]
```

- **First-install port disclosure & `auto_proxy`**: `init --discover` maps listening TCP sockets into a `65,536`-slot O(1) `NormalizedPortMap`. Opting into `auto_proxy` enables dynamic HTTP, SOCKS5 (RFC 1928), Mixed, WinINET/PAC, and TUN detection paired with Windows `icu.dll` timezone cascade (`TzSwitchStabilizer`) and lossless `state\env-tz-baseline.json` exit restoration.
- **Declarative `network_stacks` & process aliases (`crates/domain/maint-core/src/network_stacks/`)**:
  - `NetworkStackSpec` lets hosts declare per-tool `NetworkRouteMode` (`DirectFirst`, `ProxyFirst`, `DirectOnly`, `Custom`), `NetworkNoProxyMode` (`Auto`, `Preserve`, `Wildcard`, `List`), `NetworkEnvCaseMode` (`DualCase`, `UppercaseOnly`, `Preserve`), `NetworkRuleSpec`, `NetworkProcessAliasSpec` (`source_exe`, `alias_exe`), and `NetworkEnvPolicySpec` (`unset_vars`, `set_vars`).
  - `maint net-stacks sync --approve` compiles rules via CIDR/domain/port shadow analysis (`CidrRadixSet`, `DomainSuffixTrie`, `PortRangeSet`), records bounded `LkgCompileRing` snapshots (`state\network-lkg-ring\`) alongside `.base`/`.lkg` backups, supports `maint net-stacks diff` / `rollback --gen <N>`, and syncs SHA-256-verified executable aliases via NTFS hardlinks (`ensure_process_aliases`).
  - **Strict IL trust wall**: High-IL `maintd-sys.exe` **never reads** user-writable `third-party-extensions.json`; it only reloads validated admin-approved `.pbprofile` artifacts when their SHA-256 changes.

### Optional HTTPS Connectivity Probe

`network.profile.https_probe` is off by default; when enabled in `config\network.local.json`, it runs read-only HTTPS checks via loopback CONNECT (`CON-PORT-03`).

| Field | Default & Validation |
| :--- | :--- |
| `enabled` | `false` |
| `proxy` | Empty; required loopback `host:port` when enabled |
| `targets` | Empty; `1..=4` items with unique `id` (`[A-Za-z0-9_-]{1,64}`) and HTTPS FQDN `url` (no IP literals, loopback URLs, credentials, query strings, or fragments) |
| `interval_secs` | `60` (allowed range `30..=600`) |
| `failure_threshold` / `recovery_threshold` | `3` failed / `2` reachable samples (must be positive) |
| `slow_threshold_ms` | Optional positive integer threshold |

---

## 3. Generic Core & Data/Governance Primitives (`maint-primitives` / `maint-core` / `maint-data` / `maint-governance`)

Pure-Rust core modules keep invariants decoupled from Win32 FFI (`maint-win32`), enabling offline DST tests (`maint-testkit`) and 61 bounded Kani formal proofs across 5 CI shards (`maint-formal-proofs`):

| Primitive | Crate / Module | What It Guarantees |
| :--- | :--- | :--- |
| **`ConfigPlanePool` & `ConfigSnapshotCache<T>`** | `maint-core` (`config_plane/`, `pool.rs`) | Unified per-home `ConfigPlaneSnapshot` (`policy`, `network`, `observability`, `catalog_overrides`) verified by `mtime`/size/content, LKG contract validation, RFC 6902 `config.diff`, and `DomainGenerationSet` invalidation. |
| **`SpscRingCursor`, `BinaryFuse8`, `EytzingerIndex` & `GermanString16`** | `maint-primitives` | Underflow-safe SPSC ring cursor with Rigtorp shadow head/tail caching & batch commits, zero-alloc `BinaryFuse8` filters, branchless `EytzingerIndex` search, 16B `GermanString16`, `BitSet64`, `CachePadded`, and `CompactUriRadixTrie`. |
| **`AlignedU64Pool` & `U16ScratchPool`** | `maint-core` | 8-byte aligned `Vec<u64>` slabs and UTF-16 `\\?\` path scratch buffers (`with_wide_nul`). |
| **`RollingStore<T>`, `AtomicJsonStore`, `MAINT_COL1` & `LkgRingStore`** | `maint-core`, `maint-data-core`, `maint-data` | Zero-copy `compact_tail_slice` + vectored `write_atomic_slices`, `f.sync_data()` durability, CRC32C `MFR1` framing (with SSE4.2 HW backend hook), `MAINT_COL1` columnar telemetry (`0.79 B/rec`), and `UpcasterChain` schema migration. |
| **`BoundedRing` / `DdSketch` / `EwmaTracker` / `CusumDetector`** | `maint-primitives`, `maint-core` | Constant-memory PID rings, deterministic IEEE-754 `DdSketch` quantile estimation, change-point drift detection (`CUSUM`), and streaming OLS stats. |
| **`GovernanceKernel`, `KernelPermit`, `authorize_numeric` & `FlatMerkleTree`** | `maint-governance-core`, `maint-governance` | Sealed linear `#[must_use]` permits (`attenuate`, `consume_for_execution_checked` + drop leak counter), zero-alloc numeric PDP, static `check_anti_downgrade`, `policy_fingerprint_cow`, `GovernanceRuntimeCfg` (`SyncStrict` / `HybridTiered` ledger flushing, permit TTL, LKG generations), single-pass `audit_governance_ledger_and_merkle`, 3-valued Kleene policy algebra, `BlastRadiusBudget`, `IdempotencyLedger`, CAS `precondition_etag`, and SHA-256 `governance-decisions.jsonl` + RFC 6962 `MerkleLog` / `FlatMerkleTree` |
| **`ProbeIR` & `ProbeProjection<Ctx>`** | `maint-core` (`probe_ir.rs`) | Pure filesystem matcher IR (`DirSize`, `AgedEntries`, `KeepNewestSubdirs`, `GlobFiles`, `SqliteTablePrune`, `SqliteHealth`) verified offline against `maint-testkit` (`FaultInjectFs`). |

---

## 4. Runtime Extensibility Without Recompiling

Hosts and coding agents extend Maint cleanly via overlays—no Rust rebuild required:

- **Dynamic zones, rules & measures (`maint zones`, `maint_storage_policy`, `maint_extensions`)**: Register custom `RecognitionZoneSpec`, `AutoGcPathRuleSpec`, `agent_adapters`, and read-only `custom_measures` into `policy.local.json`. Shell trampolines (`cmd`, `powershell`, `pwsh`) and mutating SQL are rejected statically.
- **`4+1`-target / 8-domain Config Plane (`maint config` / `maint gov` / `maint_control_plane`)**: RFC 6901 JSON Pointer reads/patches (`domains`, `inventory`, `get`, `schema`, `doctor`, `set`, `patch`, `reset_overlay`, `split-local`) targeting either physical targets or logical `--domain` IDs (`core_host`..`user_extensions`), plus declarative `governance_runtime` quotas (`default_preset`, `permit_ttl_sec`, `ledger_max_rows`, `ledger_lock_timeout_ms`, `profile_lkg_generations`, `idempotency_max_entries`, `idempotency_max_per_session`, `ledger_flush_mode: sync_strict | hybrid_tiered`, `ledger_max_buffered_receipts`, `ledger_flush_interval_ms`) and `maint gov <presets|inspect|plan-apply|apply|rollback>` profile lifecycle with isolated `<out_dir>\backups\config` backups and `signal_daemons_reload`.
- **Opt-in Git, deep probes & WSL reclamation overlays**: `autogc.git_gc.enabled` (`false` by default) runs non-blocking `NtQueryDirectoryFileEx` `.git` hygiene (never running `--prune=now` or touching LFS objects), while configurable depth bounds (`autogc.project_discovery_max_depth`, `autogc.git_gc.max_discovery_depth`, `autogc.git_gc.scan_nested_repos`, `autogc.cold_asset_max_depth`, `autogc.hotspot_drilldown_depth`) govern deep recursive project/Git/cold-asset/blindspot drill-down alongside kernel-accelerated `HostRuleEvaluator` matching (`AgedLogsAndBackups`, `GlobFiles`). `wsl_governor` / `runtime_monitoring` flags stay neutral unless opted in.
- **Scheduled task & companion supervision (`lifecycle` + Win32 Job runtime)**: `ManagedResourceSpec` unifies `ScheduledTaskTemplateSpec` (`logon|daily|weekly|interval|boot|idle`, protecting `\Microsoft\*`) and `CompanionSupervisorSpec` (`depends_on` DAG checked via `maint companion topology`, `startup_probe`/`readiness_probes`/`liveness_checks`, unified `CircuitBreaker` + `maint companion circuit-reset`, event-driven `NativeDirWatcher`, TTL `pause_flags`, `ProcessIsolationCfg` Win32 Job Object execution timeout without killing decoupled companions (e.g. `agent-companion-stack`) across `maint deploy`, `network_stack_id` `CompanionSpawnEnv` cache, and `EXT` companion logs).
- **4-tier AI session vault & headless Open Bus**: `agent_catalog.default.json` governs L1 WAL-safe WOF, L2 `QuarantineClean`, L3 `sessions-catalog.sqlite*` FTS5 + `sessions-ir.jsonl` + `STRICT, WITHOUT ROWID` `ledger_daily_strict_rollups`, and L4 FastCDC + `flate2`/`zlib-rs` `.maintpack` cold archives (`ruzstd` read-compatible with v1 Zstd packs); `telemetry_digest` (`md-reports` stripped in `maintd-user.exe`) and `LoggingPolicy` v4 power strictly headless CloudEvents, OpenMetrics, OTLP, SSE, and Named Pipe streams via `maint-bus`.
