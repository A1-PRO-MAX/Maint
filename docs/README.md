# Maint Documentation Hub

> [English](README.md) · [简体中文](README.zh-CN.md) · [Project Root](../README.md) · [Changelog](../CHANGELOG.md)
>
> Last Verified: 2026-12-18 (`v4.0.0`)
>
> Unified map for **Maint**: a Pure-Rust Windows 10/11 x64 workstation governance kernel, declarative profile control (`maint gov` + `SecurityGovernanceProfileV4` + `GovernanceRuntimeCfg`), OCap-verified remediation & data engine, silent Dual-IL daemon suite, hosted companion & network stack orchestrator, and AI-native MCP (`2026-07-28`) control plane.

---

## 1. What `Maint` Means

| Layer | Meaning | Repo Mapping |
| :--- | :--- | :--- |
| **Engineering Shorthand** | POSIX-style shorthand for **Maintenance** | `maint.exe` CLI · `guilingzhouyi-creator/Maint` |
| **Architectural Acronym** | **M**odular, **A**I-native **I**nfrastructure & **N**etwork **T**elemetry | `maint-primitives` · `maint-core` · `maint-data` · `maint-governance` · `maint-protocol` · `maint-win32` · `maint-sessions` · `maint-observe` · `maint-bus` · `maint-remediate` · `maint-ops` · `maint-cli` · `maint-dev` |
| **Runtime & QA Family** | Core CLI + background daemons (`d`) + isolated verification/dev tooling | `maint.exe`, `maintd-user.exe` (Medium IL), `maintd-sys.exe` (High IL), `maint-dev.exe` (`maint-testkit` / `maint-prof` / `maint-formal-proofs`) |

---

## 2. Where to Start

| Audience | Start Here | Go Deeper |
| :--- | :--- | :--- |
| **Workstation Users & Admins** | [`../README.md`](../README.md) | [`../CHANGELOG.md`](../CHANGELOG.md) · [`../SUPPORT.md`](../SUPPORT.md) · [`../SECURITY.md`](../SECURITY.md) |
| **AI Coding Agents & MCP Clients** | [`../AGENTS.md`](../AGENTS.md) · [`agent-guide.md`](agent-guide.md) | [`interface-contract-standard.md`](interface-contract-standard.md) · [`agent-telemetry-contract.md`](agent-telemetry-contract.md) |
| **Systems & Win32 Contributors** | [`config-driven-architecture.md`](config-driven-architecture.md) | [`win32-kernel-internals.md`](win32-kernel-internals.md) · [`../CONTRIBUTING.md`](../CONTRIBUTING.md) |
| **Release, Compat & Perf Maintainers** | [`benchmarking.md`](benchmarking.md) · [`compat-policy.md`](compat-policy.md) | [`evolution-and-architecture.md`](evolution-and-architecture.md) · [`releases/v4.x/v4.0.0.md`](releases/v4.x/v4.0.0.md) |

---

## 3. Complete Documentation Layout

```text
Maint/
├── README.{md,zh-CN.md}                     # Product overview, quick start, comparison & v4.0.0 benchmarks
├── AGENTS.md                                # Root agent guide, crate split & non-negotiable invariants
├── CHANGELOG.{md,zh-CN.md}                  # Bilingual release notes (v0.1.0 .. v4.0.0)
├── CONTRIBUTING.{md,zh-CN.md}               # Zero-panic, Rustdoc, isolation & SemVer workflows
├── justfile · clippy.toml · rustfmt.toml    # Unified task runner & strict toolchain gates
├── deny.toml · cliff.toml · .editorconfig   # Supply-chain confidence, changelog & LF hygiene
├── SECURITY.{md,zh-CN.md}                   # Dual-IL trust wall, OCap Governance & vulnerability policy
├── SUPPORT.{md,zh-CN.md}                    # Issue routing & read-only self-diagnosis commands
├── CODE_OF_CONDUCT.{md,zh-CN.md}            # Contributor Covenant v2.1 standards
└── docs/
    ├── README.{md,zh-CN.md}                 # This bilingual documentation index
    ├── agent-guide.{md,zh-CN.md}            # Agent playbook (T0 read-only -> OCap reversible T1/T3 flow)
    ├── interface-contract-standard.{md,zh-CN.md} # Layered DAG, PAL bootstrap, ServiceEnvelope & Operation IR
    ├── agent-telemetry-contract.{md,zh-CN.md} # Exit codes, CLI / MCP (2026-07-28) contract & 22 CON-* rules
    ├── config-driven-architecture.{md,zh-CN.md} # Neutral defaults, 4+1 overlays, 23 datasets & pools
    ├── evolution-and-architecture.{md,zh-CN.md} # Architecture chronicle (v0.1.0 -> v4.0.0)
    ├── win32-kernel-internals.{md,zh-CN.md} # Dual-IL, NT/MFT/USN, WOF, VHDX, icu.dll & SIMD internals
    ├── compat-policy.{md,zh-CN.md}          # v4.0.0-strict-governance Compat, ModuleSize & Isolation Gate
    ├── benchmarking.{md,zh-CN.md}           # 112-metric 6D Schema v3 reference baseline & regression SLA suite
    └── releases/                            # Immutable SemVer release manifests & dossiers (v0.x .. v4.x)
```
