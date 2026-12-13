# Maint Interface & Boundary Contract Standard

> [English](interface-contract-standard.md) · [简体中文](interface-contract-standard.zh-CN.md) · [Docs Hub](README.md) · [Telemetry & MCP Contract](agent-telemetry-contract.md)
>
> Last Verified: 2026-12-13 (`v2.13.0` / Rust Edition 2024)

This specification defines the canonical architectural layers, service trait boundaries, protocol IR, PAL initialization contract, and error envelope parity rules enforced across the 11-crate `Maint` workspace.

---

## 1. Strict 11-Crate Layer DAG & Isolation Matrix

| Layer | Crate(s) | Responsibility | Forbidden Dependencies |
| :--- | :--- | :--- | :--- |
| **L0 · Core & Protocol** | `maint-core`, `maint-protocol` | OS-agnostic config/SSOT, PAL traits, `MaintError`, `ExecutionContext`; wire contracts (`mcp_contract`, `open_bus_contract`, `operation_ir`) | Any Win32/FFI crate (`windows`, `windows-sys`, `winreg`), `rusqlite`, `maint-dev` |
| **L1 · Platform & Storage** | `maint-win32`, `maint-sessions` | Native Win32/NT/MFT/USN/PDH/WOF/VHDX/NVML/ICU/SOCKS5 adapters; exclusive SQLite (`rusqlite`) + session vault owner | `maint-observe`, `maint-remediate`, `maint-ops`, `maint-cli` |
| **L2 · Read / Write Engines** | `maint-observe` (R/O), `maint-remediate` (R/W) | Pure read-only audits (`22` `CON-*`), capabilities, Open Bus telemetry; reversible remediation (`clean`, `autogc`, `dedup`, `governor`, `plan_engine`) | Direct `rusqlite` (must route via `maint-sessions`); `maint-observe` never depends on `maint-remediate` |
| **L3 · Service & Control Plane** | `maint-ops` | Typed `services::{ObserveService, RemediateService, ControlPlaneService}`, `HostOpsRuntime`, MCP backend, `uac_worker`, `deploy`, `verify-prod` | `maint-cli`, `maint-dev` |
| **L4 · Thin Frontends & Daemons** | `maint-cli`, `maintd-user`, `maintd-sys` | Thin CLI + stdio MCP 2.0 (`maint.exe`), Medium-IL & High-IL daemons | `maint-cli` depends ONLY on `maint-core` + `maint-protocol` + `maint-ops`; `maintd-sys` excludes `maint-protocol`, `maint-observe`, `maint-remediate`, `maint-sessions`, `rayon` |
| **Dev-Only Tooling** | `maint-dev` | `maint-dev.exe`: `compat`, `bench`, `review`, `stats`, `changelog` (`changelog_core`), `docs-verify` (jargon), `git`, `release` | Never linked into production binaries (`maint`, `maintd-user`, `maintd-sys`) |

```text
maint-core ──▶ maint-protocol
    │               │
    ├──▶ maint-win32 ──▶ maint-sessions (sole rusqlite owner)
    │         │               │
    │         ▼               ▼
    │    maint-observe (pure R/O) ──▶ maint-remediate (mutating)
    │         │                             │
    └─────────┴──────────────┬──────────────┘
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
- Verification invariant: `maint_core::is_native_pal_initialized()` returns `true` and `maint_core::platform_ports().backend` equals `PalBackendKind::Win32Native` in live Windows runtimes (`StdFallback` is permitted only in OS-agnostic unit tests or non-Windows builds).

| Port Trait (`maint-core::pal`) | Native Implementation (`maint-win32`) | Consumer Usage |
| :--- | :--- | :--- |
| `FileSystemPort` | `Win32KernelFsPort` | `maint-remediate::clean`, directory & physical-size traversal |
| `LockPort` | `Win32LockPort` | Named cross-process mutex guards |
| `KernelPathProbePort` | `Win32KernelProbePort` | Lock checks, physical stat, bounded command capture |
| `ClockPort` | `SystemClockPort` | Monotonic & UTC timestamps |

---

## 3. Typed Service Facade & `ServiceEnvelope<T>`

`maint-ops::services` defines three domain service traits implemented by `HostOpsRuntime` (`crates/maint-ops/src/services/mod.rs`) so `maint-cli` never invokes lower-layer crates directly:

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

- **Operation IR SSOT**: `maint_protocol::operation_ir::OPERATION_REGISTRY` binds every logical operation (`id`) to its CLI command/subcommand, MCP tool/action, live Open Bus HTTP route (verified against `OPEN_BUS_ROUTES`), `ExposureTier`, approval requirement, streaming support, and schema ID.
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
| **Compat & Isolation Gate** | `just isolation-audit` | Crate tree isolation, `cargo machete`, zero unregistered aliases, zero `maint_dev` binary in `maint-cli` |
| **Cross-Protocol Parity** | `cargo test -p maint-ops --test protocol_interop_e2e` | `OPERATION_REGISTRY` routes/tools parity & `MaintErrorEnvelope` parity |
| **SSOT Governance Drift** | `just contracts` | `22` `CON-*` parity (`ssot_drift`, `ssot_remediate_drift`), dev-only `docs-verify` & `changelog lint` |
| **Release Size & SLA Gate** | `just size-gate` | Per-package release builds (`maint`, `maintd-user`, `maintd-sys`), PE32+ check, `benches/baseline.json` SLA |
