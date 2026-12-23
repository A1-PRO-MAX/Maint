# M0 performance baseline

This is a local reproducibility baseline for the M0 desktop shell. It is a
regression reference on comparable Windows hardware, not a portable latency
guarantee. Re-run the measurement before changing engine scheduling, caching,
rendering, or startup work.

## How to reproduce

Build the release desktop binary and the release Maint worker, then run the
PowerShell script from the repository root:

```text
cargo build --release --locked -p maint-cli --bin maint
cargo build --release --locked -p maint-desk --bin maint-desk
pwsh crates/apps/maint-desk/scripts/perf-baseline.ps1 -Iterations 3 -OutputPath perf.json
```

The script uses isolated temporary `LOCALAPPDATA` roots, a real release
`maint.exe` for cold-start/idle/exit measurements, and a small mock worker for
the notification-refresh and forced-reclaim measurements. It leaves no child
processes behind. The release `maint.exe` build needs the Windows resource
compiler (`rc.exe` from the Windows SDK) on `PATH`; the desktop binary itself
built without it in the measured environment.

## Environment

- Windows 11 x64 (`Microsoft Windows NT 10.0.26200.0`)
- 24 logical processors, 31.72 GiB RAM
- Rust release profile: `opt-level = "z"`, fat LTO, codegen-units 1, symbols stripped
- `maint-desk.exe`: 2,417,664 bytes; `maint.exe`: 9,927,168 bytes
- Measurement date: 2026-12-22 (UTC), measurement script in `scripts/perf-baseline.ps1`

## Measured baseline

Three fresh application runs; values are milliseconds unless noted. Ranges are
min–max of those runs.

| Metric | Median | Range | Proposed budget |
|---|---:|---:|---:|
| Process start → window handle visible | 257 ms | 245–281 ms | ≤ 1,000 ms |
| Process start → first snapshot/cache ready | 299 ms | 289–340 ms | ≤ 2,500 ms |
| Idle CPU over an 8 s window (one-logical-core %) | 0.0% | 0.0–0.195% | ≤ 0.5% |
| Idle total working set (desktop + worker) | 34.1 MiB | 34.0–34.6 MiB | ≤ 64 MiB |
| Idle total private bytes (desktop + worker) | 12.74 MiB | 12.68–12.95 MiB | ≤ 32 MiB |
| Notification sent → refreshed snapshot visible | 262 ms | 252–267 ms | ≤ 500 ms |
| Graceful window close → process exit | 26 ms | 26–27 ms | ≤ 250 ms |
| Forced reclaim after worker ignores EOF | 2,054 ms | single run | ≤ 3,000 ms |

Measurement notes:

- Timings are wall-clock `Stopwatch` measurements with 2–5 ms polling where
  needed; sub-millisecond resolution is not claimed.
- Idle CPU is `TotalProcessorTime` delta over 8 s summed across `maint-desk` and
  its worker, expressed as a percentage of one logical core. With 24 logical
  processors, 0.195% of one core is about 0.008% of total machine CPU.
- Memory is `WorkingSet64` / `PrivateMemorySize64` summed across the desktop and
  worker after startup has settled.
- An earlier fresh run on the same machine observed a first-iteration cold disk
  outlier of 846 ms to window and 1,856 ms to first snapshot; the budget retains
  headroom for that first-run behavior.
- The notification-refresh timing includes the intentional 250 ms debounce plus
  the mock worker round trip. The forced-reclaim timing includes the intentional
  2 s stdin-close grace period before the worker is killed.

## Out of scope for this baseline

- large tool catalogs or many `tools/list` pages
- long-running soak, sleep/resume, or high system load
- multiple Maint Desk windows or concurrent workers
- installer size, code-signing/AV startup impact, or reduced-core machines

When a budget is exceeded on comparable hardware, treat it as a regression to
investigate before changing the budget. Add new measurements here when M1 adds
pages, background work, or larger catalogs.
