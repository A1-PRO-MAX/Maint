# AI Coding Agent Guide

> [English](agent-guide.md) · [简体中文](agent-guide.zh-CN.md) · [Docs Hub](README.md) · [Root `AGENTS.md`](../AGENTS.md) · [Telemetry & MCP Contract](agent-telemetry-contract.md)
>
> Last Verified: 2026-12-18 (`v4.0.0`)
>
> Practical playbook for coding agents and MCP clients working inside **`Maint`**: binary boundaries, crate DAG, safe read-only discovery, and OCap-guarded remediation.

---

## 1. What Maint Gives an Agent

- **Deterministic host telemetry**: Replaces slow PowerShell/WMI loops with sub-second Rust Win32/NT probes across memory pools, GPU VRAM, Dev Drives, zoned disk pressure, orphaned drivers/MSIs, companions, and network stacks.
- **OCap-governed, reversible execution**: Every CLI and MCP (`2026-07-28`) command outputs typed JSON/JSONL, semantic exit codes (`0|1|10|20|30|130`), defaults to dry-run, requires `--approve` + linear `GovernancePermit` (`consume_once`) + 3-valued Kleene policy check, supports declarative profile switching via `maint gov <presets|inspect|plan-apply|apply|rollback>`, and enforces 30-minute rollback-protected quarantine manifests (`DATASET_CATALOG` 23 governed datasets).

---

## 2. Orient Yourself Fast

### Binary Matrix

| Binary | When You Use It | Core Scope |
| :--- | :--- | :--- |
| **`maint.exe`** | Daily inspection, overlays, governance profiles, quarantine cleanup, tasks, companions, network stacks, MCP | `init`, `capabilities`, `schema`, `audit`, `config`, `gov`, `digest`, `plan`, `apply`, `rollback`, `autogc`, `clean`, `dedup`, `distill`, `zones`, `daemon`, `tasks`, `companion`, `net-stacks`, `tz-probe`, `report`, `mcp-serve`, `deploy`, `verify-prod`, `docs-verify`, `releases` |
| **`maint-dev.exe`** | Standalone non-prod dev tooling & verification crates (`maint-dev`, `maint-testkit`, `maint-prof`, `maint-formal-proofs`) | `compat`, `bench`, `review`, `stats`, `hotspot`, `docs-verify`, `release [--reuse-prebuilt-bins]`, `changelog`, `git`, DST harnesses & 61 bounded Kani proofs (5 CI shards) |
| **`maintd-user.exe`** | Windowless Medium-IL daemon (`windows` subsystem, `default-features = false`, no `md-reports`) | Guardian loop, `RuntimeGovernor` (`EcoQoS`, native LFH tuning), ReFS `RefsDirWatcher`, `companion_loop`, isolated `EXT` logs, Open Telemetry Bus (`maint-bus`), `--bg-exec` |
| **`maintd-sys.exe`** | Windowless High-IL supervisor (`cli`/`state`/`rescue`/`main`) | Opt-in network/DoH guard, validated `.pbprofile` SHA-256 reload, Low-Prio Standby rescue, `--bg-doh-nudge` |

### Crate Dependency DAG

```text
maint-primitives <── maint-core <──┬── maint-protocol
                                   ├── maint-data (23 datasets)
                                   ├── maint-governance (OCap PDP + Merkle)
                                   ├── maint-win32 <── maint-sessions (sole rusqlite)
                                   │        ▲                 ▲
                                   │        └── maint-observe (R/O) ──> maint-bus (HTTP/SSE)
                                   │                 ▲                        ▲
                                   │                 └── maint-remediate (permit-gated R/W)
                                   │                          ▲
                                   └── maintd-sys             └── maint-ops <── maint-cli (maint.exe)
```

- **Bounded pools, stats (`DdSketch`/`CUSUM`), `PathPrefixTrie`, overlays, PAL**: `crates/core/maint-primitives/src/`, `crates/domain/maint-core/src/`.
- **Governed datasets (`DATASET_CATALOG`), `AtomicJsonStore`, `LkgRingStore`, CRC32C framing**: `crates/domain/maint-data/src/`.
- **Linear `GovernancePermit`, Kleene PDP, CAS/budget/idempotency & SHA-256 `governance-decisions.jsonl`**: `crates/domain/maint-governance/src/`.
- **Wire contracts (`mcp_contract`, `open_bus_contract`, `operation_ir`, `ServiceEnvelope`, `LimitedStringWriter`)**: `crates/domain/maint-protocol/src/`.
- **Win32/NT APIs, MFT/USN, WOF, VHDX, Restart Manager, PDH, DXGI, `companion`, `daemon_rt`**: `crates/platform/maint-win32/src/`.
- **AI session redaction/distillation, `usage-ledger` SQLite FTS5, adapters, `.maintpack` vault**: `crates/domain/maint-sessions/src/`.
- **Pure read-only audits (`22` `CON-*`), `[ScanZone; 4]`, `TrendPt <= 144 B`, capabilities**: `crates/engine/maint-observe/src/`.
- **Decoupled loopback Open Bus HTTP/1.1, WHATWG SSE, Named Pipe & Streamable `/mcp`**: `crates/engine/maint-bus/src/`.
- **Permit-gated reversible remediation (`autogc`, `clean`, `dedup`, `governor`, `plan_engine`, `wsl_clean`)**: `crates/engine/maint-remediate/src/`.
- **Typed service facade (`services/`), `net_stacks`, `uac_worker`, `deploy`, `verify-prod`, `mcp/` engine**: `crates/engine/maint-ops/src/`.
- **Thin CLI frontend (`maint.exe`, `parser`, depends only on `maint-core`/`maint-protocol`/`maint-ops`)**: `crates/apps/maint-cli/src/`.
- **Non-prod verification & dev tooling**: `crates/dev/{maint-dev,maint-testkit,maint-prof,maint-formal-proofs}/`.

---

## 3. Recommended Agent Playbook

### Step A — Always Start Read-Only (`T0`)

1. Inspect capabilities first: `maint --home <MAINT_HOME> capabilities --format json` (or read MCP `maint://config/capabilities`).
2. Run a sub-second quick audit: `maint --home <MAINT_HOME> audit --scope Quick --no-wsl --agent-summary` (or focused `Network` / `Security` / `Context`).
3. Query `memcache`, `gc`, `logs` (`--scope core|third_party`), or telemetry digests via `maint report <kind>`, `maint digest`, or MCP `maint_telemetry` without re-walking disks.
4. Read or patch any of the `4+1` consolidated config targets (`policy`, `network`, `logging_policy`, `catalog_overrides`, plus Medium-IL `third_party_extensions`) across 8 logical domains via `maint config <domains|inventory|get|schema|doctor|patch|reset-overlay|split-local>` or MCP `maint_control_plane` (protected prefixes and safety ceilings stay locked; `.bak` snapshots stay isolated in `<out_dir>\backups\config`).

### Step B — Respect Network Neutrality & Dual-IL Boundaries

- Fresh setups keep `network.profile.enabled = false` (`neutral`) in `config\network(.local).json` and emit `networkDisclosure` listing detected sockets. Never force-enable presets without user consent; configure via `init --network-mode`, `maint_control_plane(action='net.*')`, `maint net-stacks`, or `maint tz-probe [--deep]`.
- User-scope companions and network stack overrides in `<out_dir>\config\third-party-extensions.json` run strictly at Medium IL without shell wrappers or core `\Maint-*` target overrides; `maintd-sys.exe` **never reads user-writable files** and only consumes admin-compiled `.pbprofile` artifacts.

### Step C — Remediate Through Guarded Plans (`T1 -> T3`)

1. **Plan (`T0`)**: `maint --home <MAINT_HOME> plan --target clean|autogc|dedup --out <plan.json>`.
2. **Approve & apply (`T1/T2`)**: Execute with `--approve` (`maint apply --plan <plan.json> --approve`); deleted targets move to `<out_dir>\quarantine\<planId>\` with a `rollback.json` receipt.
3. **Undo if needed**: `maint --home <MAINT_HOME> rollback --plan <plan.json>`.
4. **System changes (`T3`)**: Route elevated steps strictly through allowlisted `maint uac-batch` / `UacPlan`—never assemble ad-hoc admin PowerShell commands.

---

## 4. Common Pitfalls When Editing Code

- **Running `maint.exe bench|release|changelog|compat|review|stats` or adding tests/Kani proofs in prod `src/`**: Dev tools live in `maint-dev.exe`, while mocks/DST harnesses, profiling, and 61 bounded Kani proofs belong strictly in `crates/*/*/tests/`, `maint-testkit`, `maint-prof`, and `maint-formal-proofs` (0 `#[cfg(test)]`/`#[cfg(kani)]` in prod `src/`; every `#[kani::proof]` requires `#[kani::unwind(...)]` and CI shard registration).
- **Exceeding `ModuleSizeGate` or suppressing lints without rationale**: Governed modular trees enforce `<= 450` lines/file and zero unconditional `#[allow(dead_code)]`; any allowed suppression requires `// ALLOW_REASON:`.
- **Spawning shell interpreters or bypassing `GovernancePermit`**: `DISALLOWED_SHELL_EXECUTABLES` blocks shells/scripting trampolines (`cmd`, `powershell`, `pwsh`, `python*`, `node*`, etc.) and every mutating path consumes a linear `GovernancePermit` logged to `governance-decisions.jsonl`.
- **Adding aliases, fallback reads, or legacy names**: `v1.2.0-strict-governance` sets `max_serde_aliases = 0`, `max_cli_aliases = 0`, and `max_dual_read_fallbacks = 0`. Run `maint-dev compat gate` to verify.
- **Using `.unwrap()`, `.expect()`, or `panic!()`**: Denied workspace-wide by Clippy/Rust lints; non-FFI crates also enforce `#![forbid(unsafe_code)]`.
- **Hardcoding personal paths or weakening SLAs**: Put host specifics in `*.local.json`; optimize hot paths rather than raising `benches/baseline.json` limits; keep `CONSTRAINT_SPECS` 1:1 with `GovernanceMatrix::default_baseline()` (`ssot_drift`).

---

## 5. Deep-Dive Reference Map

| Question | Read Next |
| :--- | :--- |
| How are neutral defaults, `*.local.json`, `network_stacks`, and pools structured? | [`config-driven-architecture.md`](config-driven-architecture.md) |
| How do Dual-IL daemons, MFT FRN, USN, WOF, VHDX, and SIMD work? | [`win32-kernel-internals.md`](win32-kernel-internals.md) |
| What are exact CLI flags, exit codes, MCP schemas, and `CON-*` constraints? | [`agent-telemetry-contract.md`](agent-telemetry-contract.md) |
| What does `v1.2.0-strict-governance` enforce in `CompatGate`? | [`compat-policy.md`](compat-policy.md) |
| How are 112-metric 6D Schema v3 benchmarks and `v0.1.0 -> v4.0.0` milestones verified? | [`benchmarking.md`](benchmarking.md) · [`evolution-and-architecture.md`](evolution-and-architecture.md) |
