# Maint Desk dependency and Iced upgrade checklist

This crate pins `iced = "=0.14.0"` deliberately so renderer and window behavior
are reproducible. Any Iced upgrade is a reviewed dependency change, not a
background auto-update.

## Current feature surface

`iced` uses `default-features = false` and only these features:

| Feature | Reason |
|---|---|
| `tiny-skia` | CPU renderer for the Windows desktop shell |
| `thread-pool` | Native Iced.futures executor used by the event-listener `Task::perform` |
| `canvas` | Task-Manager-style hardware line chart; rendered through the existing tiny-skia backend |

`crisp` was removed from the M0 surface as optional text rendering polish.
Other Iced features (`wgpu`, `webgl`, `svg`, `image`, `markdown`,
`qr_code`, `highlighter`, `lazy`, `debug`, `linux-theme-detection`, `x11`,
`wayland`, `web-colors`) are not enabled. Re-check this list with:

```text
cargo tree -p maint-desk -e features -i iced
cargo tree -p maint-desk -e features --depth 1
```

The Windows target also directly depends on the in-repository `maint-win32`
crate (default features disabled, `win32-admin-com` enabled for read-only WMI
model names and DWM/GDI/DPI window-chrome attributes) for the safe
CPU/memory/disk/NVML/volume and window-chrome APIs used by the desktop host.
No new external sampler runtime or service is introduced.

## Known dependency exceptions

These exceptions are intentional and must stay aligned when the dependency
graph changes:

### Unmaintained advisory

- `RUSTSEC-2026-0192`: `ttf-parser 0.25.1` is unmaintained. It is a transitive
  dependency of Iced 0.14's `cosmic-text` / `fontdb` stack.
- No fixed upgrade is available in the selected Iced release.
- The exception is recorded with a reason in `deny.toml`, `.cargo/audit.toml`,
  and `osv-scanner.toml`; the three files must carry the same ignored ID.
- Remove the exception as soon as the Iced/font stack no longer pulls
  `ttf-parser 0.25.1` or a fixed release is available.

### License allowance

- `BSL-1.0` (Boost Software License) is allowed in `deny.toml` for
  `clipboard-win 5.5.0` and `error-code 3.4.0`, pulled by Iced's
  `iced_winit` → `window_clipboard` path.
- If the window/clipboard dependency path changes, re-check whether this
  allowance is still needed.

### Parallel dependency versions

The host's existing policy allows one `syn` exception for `windows-core` 0.62.
Iced 0.14 also adds parallel font/windowing versions. The current justified
skip list is in `deny.toml` (`[bans].skip`):

- `font-types`, `read-fonts`, `skrifa` — Iced font stack
- `libloading`, `linux-raw-sys`, `rustix`, `rustc-hash` — Iced window/font stack
- `thiserror`, `thiserror-impl` — Iced stack alongside the host
- `windows-link`, `windows-sys` — Iced window stack alongside the host

The same allowlist is mirrored in the duplicate checks in
`.github/workflows/ci.yml` and `crates/dev/maint-dev/src/git.rs`. Update all
three places together; do not broaden the list without a dependency-tree reason.

## Upgrade checklist

1. Change the pinned `iced` version in `crates/apps/maint-desk/Cargo.toml` and
   update `Cargo.lock` through Cargo (not by hand).
2. Inspect the feature tree and confirm only the two required features remain
   enabled; remove any default feature that returns with a new release.
3. Run `cargo tree -d --locked --edges normal --depth 0 --prefix none --format "{p}"`
   and compare duplicate crates with `deny.toml`, `ci.yml`, and `git.rs`.
4. Follow `ttf-parser`, `clipboard-win`, and `error-code` in `cargo tree -i`
   and decide whether each advisory/license exception is still needed. Update
   `deny.toml`, `.cargo/audit.toml`, and `osv-scanner.toml` together.
5. Run `cargo deny check --all-features`, `cargo audit --deny warnings`,
   `cargo test --locked -p maint-desk`, `cargo clippy --locked -p maint-desk --all-targets -- -D warnings`,
   and `cargo fmt --all -- --check`.
6. Run the release baseline in `PERFORMANCE.md` and review memory/startup
   deltas before accepting the upgrade.
7. Update this file and `CHANGELOG.md` / `CHANGELOG.zh-CN.md` if the dependency
   surface, exceptions, or user-visible behavior changes.
