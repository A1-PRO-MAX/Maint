# Maint Interface & Boundary Contract Standard

> [English](interface-contract-standard.md) · [简体中文](interface-contract-standard.zh-CN.md) · [Docs Hub](README.md) · [Telemetry & MCP Contract](agent-telemetry-contract.md)
>
> Last Verified: 2026-12-16 (`v3.20.0` / Rust Edition 2024)

This specification defines the canonical architectural layers, service trait boundaries, protocol IR, PAL initialization contract, and error envelope parity rules enforced across the `Maint` workspace.

---

## 1. Strict Layered Crate DAG & Isolation Matrix

| Layer | Crate(s) | Responsibility | Forbidden Dependencies |
| :--- | :--- | :--- | :--- |
| **L0 · Bare-Metal Core & Portable Domain** | `maint-primitives`, `maint-data-core`, `maint-governance-core`, `maint-core`, `maint-data`, `maint-governance`, `maint-protocol` | Bare-metal `#![no_std]` primitives (`SpscRingCursor`, `BinaryFuse8`, `EytzingerIndex`, `GermanString16`, `DdSketch`), `MFR1`/CRC32C/`MAINT_COL1` & `KernelGovernancePdp`/`authorize_numeric`/`FlatMerkleTree`; SSOT overlays & PAL traits; 23-dataset `DATASET_CATALOG`; wire contracts (`mcp_contract`, `open_bus_contract`, `operation_ir`, `LimitedStringWriter`) | Any Win32/FFI crate (`windows`, `windows-sys`, `winreg`), `rusqlite`, `maint-dev`, `maint-testkit` |
| **L1 · Platform & Storage** | `maint-win32`, `maint-posix`, `maint-sessions` | Native Win32/NT/MFT/USN/PDH/WOF/VHDX/NVML/ICU/SOCKS5/SSE4.2 adapters; `#![forbid(unsafe_code)]` POSIX reference PAL; exclusive SQLite (`rusqlite`) + `.maintpack` vault owner | `maint-observe`, `maint-remediate`, `maint-ops`, `maint-cli` |
| **L2 · Read / Write Engines & Bus** | `maint-observe` (R/O), `maint-bus` (IPC/HTTP), `maint-remediate` (R/W) | Pure read-only audits (`22` `CON-*`), capabilities, streaming analytics (`TrendPt <= 144 B`); decoupled loopback HTTP/1.1 + SSE + Streamable `/mcp` + Named Pipe; permit-gated reversible remediation (`clean`, `autogc`, `dedup`, `governor`, `plan_engine`) | Direct `rusqlite` (must route via `maint-sessions`); `maint-observe` and `maint-bus` never depend on `maint-remediate` |
| **L3 · Service & Control Plane** | `maint-ops` | Typed `services::{ObserveService, RemediateService, ControlPlaneService}`, `HostOpsRuntime`, MCP backend, `uac_worker`, `deploy`, `verify-prod` | `maint-cli`, `maint-dev` |
| **L4 · Thin Frontends & Daemons** | `maint-cli`, `maintd-user`, `maintd-sys` | Thin CLI + concurrent stdio MCP (`maint.exe`), Medium-IL & High-IL daemons | `maint-cli` depends ONLY on `maint-core` + `maint-protocol` + `maint-ops`; `maintd-user` excludes `maint-sessions`/`rusqlite`/`dedup`/`md-reports`; `maintd-sys` excludes `maint-protocol`, `maint-observe`, `maint-remediate`, `maint-sessions`, `rayon` |
| **Dev & Verification Crates (Non-Prod)** | `maint-dev`, `maint-testkit`, `maint-prof`, `maint-formal-proofs` | `maint-dev.exe` (`compat`, `bench`, `review`, `stats`, `hotspot`, `changelog`, `docs-verify`, `git`, `release`), DST mocks (`FaultInjectFs`/`VirtualClock`), DHAT/Chrome profiling & 61 bounded Kani proofs (5 CI shards) | Zero links into production `src/` or deployed binaries (`ProdSourcePurity`: 0 `#[cfg(test)]`/`#[cfg(kani)]` in prod `src/`) |

```text
maint-primitives ──▶ maint-core ──┬──▶ maint-protocol
                                  ├──▶ maint-data & maint-governance
                                  └──▶ maint-win32 ──▶ maint-sessions (sole rusqlite owner)
                                            │                 │
                                            ▼                 ▼
                                       maint-observe (pure R/O) ──▶ maint-bus (HTTP/SSE/Pipe)
                                            │                           │
                                            └──▶ maint-remediate (R/W) ─┘
                                                       │
                                                       ▼
                                                   maint-ops (services + MCP engine + UAC)
                                                       │
                                                       ▼
                                               maint-cli (thin frontend)
```

---

## 2. Mandatory Native PAL Bootstrap Contract

- All Windows binaries (`maint.exe`, `maintd-user.exe`, `maintd-sys.exe`, `maint-dev.exe`) MUST register native Win32 platform ports during startup before running probes, locks, or filesystem scans.
- `maint-cli` initializes the host runtime once via `maint_ops::services::init_host_runtime()`, which wires `maint_win32::init_win32_pal_ports()` and registers remediation hooks (`maint_remediate::init_remediate_hooks()`).
- Verification invariant: `maint_core::is_native_pal_initialized()` returns `true` and `maint_core::platform_ports().backend` equals `PalBackendKind::Win32Native` in live Windows runtimes (deterministic `maint-testkit` doubles run inside external `crates/*/*/tests/`).

| Port Trait (`maint-core::pal`) | Native Implementation (`maint-win32`) | Consumer Usage |
| :--- | :--- | :--- |
| `FileSystemPort` | `Win32KernelFsPort` | `maint-remediate::clean`, directory & physical-size traversal |
| `LockPort` | `Win32LockPort` | Named cross-process mutex guards |
| `KernelPathProbePort` | `Win32KernelProbePort` | Lock checks, physical stat, bounded command capture |
| `ClockPort` | `SystemClockPort` | Monotonic & UTC timestamps |

---

## 3. Typed Service Facade & `ServiceEnvelope<T>`

`maint-ops::services` defines three domain service traits implemented by `HostOpsRuntime` (`crates/engine/maint-ops/src/services/mod.rs`) so `maint-cli` never invokes lower-layer crates directly:

| Service Trait | Scope | Representative Methods |
| :--- | :--- | :--- |
| `ObserveService` | Pure T0 Read-Only | `audit`, `capabilities`, `context`, `report_memcache`, `report_gc_trend`, `report_audit_history`, `report_logs`, `digest`, `docs_verify`, `net_verify`, `tz_probe` |
| `RemediateService` | T0 Plan / T1 Reversible | `plan`, `apply_plan`, `rollback_plan`, `clean`, `autogc`, `governor`, `dedup`, `distill` |
| `ControlPlaneService` | Daemon / Config / Admin | `daemon_status`, `daemon_reload`, `config_domains`, `config_get`, `config_patch`, `verify_prod`, `deploy`, `uac_batch` |

All structured service envelopes conform to `maint_protocol::ServiceEnvelope<T>`:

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

## 4. Unified Operation IR & Cross-Protocol Error Parity

- **Operation IR SSOT**: `maint_protocol::operation_ir::OPERATION_REGISTRY` binds every logical operation (`id`) to its CLI command/subcommand, MCP (`2026-07-28` / `2025-11-25`) tool/action, live Open Bus HTTP route (verified against `OPEN_BUS_ROUTES`), `ExposureTier`, approval requirement, streaming support, and schema ID.
- **OCap Authorization & Hash-Chained Ledger**: Every mutating execution routes through `GovernanceKernel::authorize_ocap_port` (`maint-governance`), enforcing `PrincipalContext`, `BlastRadiusBudget`, Kleene 3-valued `PolicyEffect::combine_forbid_overrides`, CAS precondition checks, `IdempotencyLedger`, linear single-use `GovernancePermit::consume_once`, and fail-closed SHA-256 `governance-decisions.jsonl` persistence backed by RFC 6962 `MerkleLog`.
- **Causal Propagation**: Every CLI, MCP, and Open Bus request binds `ExecutionContext` / `TraceContext` (`trace_id`, `parent_op_id`), propagating `traceId` and `opId` into every `MaintErrorEnvelope` and structured log record.
- **Canonical Error Taxonomy**: `MaintError` (`maint-core::error`) maps deterministically to exit codes, error codes, and MCP JSON-RPC codes:

| `MaintError` Variant | Exit Code | `errorCode` | Retryable | Trigger Condition |
| :--- | :--- | :--- | :--- | :--- |
| `AccessDenied` / `PrivilegeRequired` | `20` | `E_ACCESS_DENIED` / `E_PRIVILEGE_REQUIRED` | No | Missing elevation or protected prefix denial |
| `InvalidConfig` / `ParseError` | `30` | `E_INVALID_CONFIG` / `E_INVALID_ARGS` | No | Malformed JSON, config, or CLI arguments |
| `MethodNotExposed` | `32` | `E_METHOD_NOT_EXPOSED` | No | Disabled tool, cluster, or exposure profile |
| `ApprovalRequired` | `33` | `E_APPROVAL_REQUIRED` | No | Mutating operation invoked without `--approve` |
| `LockTimeout` | `40` | `E_LOCK_TIMEOUT` | Yes | Contended cross-process named mutex |
| `Cancelled` | `50` | `E_CANCELLED` | Yes | Cooperative cancellation token triggered |
| `VerdictFailed` | `60` | `E_VERDICT_FAILED` | No | Hard governance constraint (`CON-*`) failure |

---

## 5. Automated Architecture & Release Gates

| Gate | Command | Enforced Invariant |
| :--- | :--- | :--- |
| **AST Boundary Scan** | `ast-grep scan --error` | Blocks `maint-cli` bypass imports, raw `rusqlite` outside `maint-sessions`, Win32 FFI in `maint-core`, shell-outs |
| **Compat, ModuleSize & Isolation Gate** | `just isolation-audit` | Crate tree isolation across `655+` files, `ModuleSizeGate` (`<= 450` lines/file, zero unconditional `#[allow(dead_code)]`), `cargo machete`, zero unregistered aliases, zero `#[cfg(test)]`/`#[cfg(kani)]` in prod `src/`, zero `maint_dev` binary in `maint-cli` |
| **Cross-Protocol Parity & Formal Proofs** | `just contracts` · `just kani-check` | `OPERATION_REGISTRY` routes/tools parity, `22` `CON-*` parity (`ssot_drift`), `docs-verify`, `changelog lint`, Miri Tree Borrows & 61 bounded Kani proofs (5 shards, 100% explicit `#[kani::unwind]`) |
| **Release Size & 6D SLA Gate** | `just size-gate` | Per-package release builds (`maint`, `maintd-user`, `maintd-sys`), PE32+ check, 112-metric Schema v3 `benches/baseline.json` SLA |
