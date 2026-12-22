# MCP v5.0 golden snapshots

These fixtures are the v5.0.0 baseline contract for Maint Desk:

- `server_discover.json`: `result` of stateless `server/discover` for MCP `2026-07-28`
- `tools_list.json`: `result` of `tools/list` for the full profile
- `manifest.json`: pinned version, tool names, and SHA-256 contract fingerprint

Source: Maint v5.0.0 (commit `af0b98fb`), captured from a real
`maint.exe --home <tmp> --out-dir <tmp> mcp-serve --profile full --transport stdio`
worker. The platform capability summary is public protocol metadata; host names,
user names, tokens, and local paths are not included.

`tests/golden_contract_tests.rs` parses these files with the same v5 descriptors
used at runtime and asserts the pinned fingerprint. When the upstream baseline
changes, capture new snapshots from a real worker instead of editing them by
hand:

```text
cargo run -p maint-desk --example capture_golden -- \
  --engine target\debug\maint.exe \
  --out contracts\mcp\v5.0 \
  --source-commit <short-sha>
```

The tool uses an isolated temporary home/out-dir, verifies that the discovery is
compatible, prevents multi-page tool lists from being silently truncated,
recomputes tool names and the fingerprint, and writes `server_discover.json`,
`tools_list.json`, and `manifest.json` as pretty JSON. Review the diff and
update the manifest commit in the same change.
