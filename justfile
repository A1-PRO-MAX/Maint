# Maint (`pc-maintenance-rs`) unified task & quality gate runner
set windows-shell := ["pwsh.exe", "-NoLogo", "-NoProfile", "-Command"]

default:
    @just --list

# Check Rust formatting across workspace
fmt:
    cargo fmt --all -- --check

# Run full multi-profile zero-panic & documented-unsafe Clippy gate
clippy:
    cargo clippy --workspace --all-targets -- -D warnings
    cargo clippy -p maint-core --no-default-features --all-targets -- -D warnings
    cargo clippy -p maint-core --features testing --all-targets -- -D warnings
    cargo clippy -p maint-core --features alloc-prof,trace-chrome --all-targets -- -D warnings
    cargo clippy -p maint-win32 --no-default-features --all-targets -- -D warnings
    cargo clippy -p maint-sessions --no-default-features --all-targets -- -D warnings
    cargo clippy -p maint-sessions --no-default-features --features sqlite-sessions --all-targets -- -D warnings
    cargo clippy -p maint-sessions --no-default-features --features legacy-v1-zstd --all-targets -- -D warnings
    cargo clippy -p maint-observe --no-default-features --features telemetry-digest --all-targets -- -D warnings
    cargo clippy -p maint-bus --no-default-features --all-targets -- -D warnings
    cargo clippy -p maint-remediate --no-default-features --features telemetry-digest --all-targets -- -D warnings
    cargo clippy -p maint-cli --features mimalloc-alloc --all-targets -- -D warnings
    cargo clippy -p maint-cli --features dhat-heap,trace-chrome --all-targets -- -D warnings
    cargo clippy -p maint-dev --features mimalloc-alloc --all-targets -- -D warnings
    cargo clippy -p maintd-user --features mimalloc-alloc --all-targets -- -D warnings
    cargo clippy -p maintd-sys --features mimalloc-alloc --all-targets -- -D warnings

# Enforce strict intra-doc link cleanliness across all crates
doc:
    $env:RUSTDOCFLAGS = '-D warnings'; cargo doc --workspace --no-deps --quiet

# Run full workspace + isolated feature tests (auto-prefers cargo-nextest when installed)
test:
    if (Get-Command cargo-nextest -ErrorAction SilentlyContinue) { cargo nextest run --workspace --features maint-core/testing,maint-cli/testing --no-fail-fast && cargo test --doc --workspace && cargo nextest run -p maint-observe --no-default-features --lib && cargo nextest run -p maint-remediate --no-default-features --lib && cargo nextest run -p maint-sessions --features sqlite-sessions && cargo nextest run -p maintd-user --features testing && cargo nextest run -p maintd-sys --features testing } else { cargo test --workspace --features maint-core/testing,maint-cli/testing --no-fail-fast && cargo test --doc --workspace && cargo test -p maint-observe --no-default-features --lib && cargo test -p maint-remediate --no-default-features --lib && cargo test -p maint-sessions --features sqlite-sessions --quiet && cargo test -p maintd-user --features testing --quiet && cargo test -p maintd-sys --features testing --quiet }

# Run fast workspace unit/integration loop via cargo-nextest
test-fast:
    if (Get-Command cargo-nextest -ErrorAction SilentlyContinue) { cargo nextest run --workspace --features maint-core/testing,maint-cli/testing } else { cargo test --workspace --features maint-core/testing,maint-cli/testing }

# Enforce compatibility sunset gate, changelog, baseline-lock, SSOT drift, and docs contracts
contracts:
    cargo run -p maint-dev --bin maint-dev -- compat gate --format json
    cargo run -p maint-dev --bin maint-dev -- changelog lint --strict-version --format json
    cargo run -p maint-dev --bin maint-dev -- bench --check-baseline --format json
    cargo run -p maint-dev --bin maint-dev -- docs-verify --setup-dir . --format json
    cargo test -p maint-core --lib config_plane:: --quiet
    cargo test -p maint-observe --test ssot_drift --quiet
    cargo test -p maint-remediate --test ssot_remediate_drift --quiet
    cargo test -p maint-ops --lib config::tests --quiet

# Validate benchmark gradient invariants and guard against SLA relaxation
bench-check base="origin/main":
    cargo run -p maint-dev --bin maint-dev -- bench --check-baseline --base {{base}} --format json

# Run typos & supply-chain checks when host tools are installed
hygiene:
    if (Get-Command typos -ErrorAction SilentlyContinue) { typos --config typos.toml }
    if (Get-Command cargo-deny -ErrorAction SilentlyContinue) { cargo deny check }

# Compare compatibility layer governance against git base ref
compat-diff base="origin/main":
    cargo run -p maint-dev --bin maint-dev -- compat diff --base {{base}} --format md

# Verify Cargo.toml / workspace dependency isolation, duplicate versions, and unused deps
isolation-audit:
    cargo metadata --format-version 1 --locked --no-deps | Out-Null
    cargo test -p maint-dev compat --quiet
    cargo tree --locked -p maint-primitives --all-features --edges normal --prefix none --format "{p}" | Select-String -Pattern '^(windows|windows-sys|winreg|maint-core|maint-protocol|maint-data|maint-governance|maint-bus|maint-win32|rusqlite|rayon|regex|flate2|parking_lot|tempfile|chrono) ' | ForEach-Object { throw "maint-primitives leaked dep: $_" }
    cargo tree --locked -p maint-core --all-features --edges normal --prefix none --format "{p}" | Select-String -Pattern '^(windows|windows-sys|winreg|maint-protocol|maint-data|maint-governance|maint-bus|parking_lot|tempfile|chrono) ' | ForEach-Object { throw "maint-core leaked OS/protocol dep: $_" }
    cargo tree --locked -p maint-data --all-features --edges normal --prefix none --format "{p}" | Select-String -Pattern '^(windows|windows-sys|winreg|maint-win32|maint-observe|maint-bus|maint-remediate|maint-ops|rusqlite|rayon|parking_lot|tempfile|chrono) ' | ForEach-Object { throw "maint-data leaked dep: $_" }
    cargo tree --locked -p maint-governance --all-features --edges normal --prefix none --format "{p}" | Select-String -Pattern '^(windows|windows-sys|winreg|maint-win32|maint-observe|maint-bus|maint-remediate|maint-ops|rusqlite|rayon|parking_lot|tempfile|chrono) ' | ForEach-Object { throw "maint-governance leaked dep: $_" }
    cargo tree --locked -p maint-protocol --all-features --edges normal --prefix none --format "{p}" | Select-String -Pattern '^(windows|windows-sys|winreg|maint-win32|maint-sessions|maint-observe|maint-bus|maint-remediate|maint-ops|rusqlite|rayon|parking_lot|tempfile|chrono) ' | ForEach-Object { throw "maint-protocol leaked dep: $_" }
    cargo tree --locked -p maint-sessions --all-features --edges normal --prefix none --format "{p}" | Select-String -Pattern '^(windows|windows-sys|winreg|maint-win32|maint-observe|maint-bus|maint-remediate|maint-ops|parking_lot|tempfile|chrono) ' | ForEach-Object { throw "maint-sessions leaked OS/upward dep: $_" }
    cargo tree --locked -p maint-posix --all-features --edges normal --prefix none --format "{p}" | Select-String -Pattern '^(windows|windows-sys|winreg|maint-win32|maint-observe|maint-bus|maint-remediate|maint-ops|rusqlite|rayon|parking_lot|tempfile|chrono) ' | ForEach-Object { throw "maint-posix leaked dep: $_" }
    cargo tree --locked -p maint-observe --no-default-features --edges normal --prefix none --format "{p}" | Select-String -Pattern '^(maint-bus|maint-remediate|maint-sessions|rusqlite|libsqlite3-sys|zstd|ruzstd|blake3|fastcdc|rayon|flate2|zlib-rs|windows|parking_lot|regex|tempfile|chrono) ' | ForEach-Object { throw "maint-observe(minimal) leaked dep: $_" }
    cargo tree --locked -p maint-bus --no-default-features --edges normal --prefix none --format "{p}" | Select-String -Pattern '^(maint-remediate|maint-ops|maint-sessions|rusqlite|libsqlite3-sys|zstd|ruzstd|blake3|fastcdc|rayon|flate2|zlib-rs|windows|parking_lot|regex|tempfile|chrono) ' | ForEach-Object { throw "maint-bus(minimal) leaked dep: $_" }
    cargo tree --locked -p maint-remediate --no-default-features --edges normal --prefix none --format "{p}" | Select-String -Pattern '^(maint-sessions|rusqlite|libsqlite3-sys|zstd|ruzstd|blake3|fastcdc|rayon|flate2|zlib-rs|windows|parking_lot|regex|tempfile|chrono) ' | ForEach-Object { throw "maint-remediate(minimal) leaked dep: $_" }
    cargo tree --locked -p maintd-user --no-default-features --edges normal --prefix none --format "{p}" | Select-String -Pattern '^(maint-sessions|rusqlite|libsqlite3-sys|zstd|ruzstd|blake3|fastcdc|rayon|flate2|zlib-rs|windows|parking_lot|regex|tempfile|chrono) ' | ForEach-Object { throw "maintd-user(minimal) leaked dep: $_" }
    cargo tree --locked -p maintd-user --features mimalloc-alloc --edges normal --prefix none --format "{p}" | Select-String -Pattern '^(maint-sessions|rusqlite|libsqlite3-sys|zstd|ruzstd|blake3|fastcdc|rayon|flate2|zlib-rs|windows|parking_lot|regex|tempfile|chrono) ' | ForEach-Object { throw "maintd-user leaked dep: $_" }
    cargo tree --locked -p maintd-sys --all-features --edges normal --prefix none --format "{p}" | Select-String -Pattern '^(maint-protocol|maint-observe|maint-remediate|maint-sessions|rusqlite|rayon|zstd|ruzstd|blake3|flate2|zlib-rs|parking_lot|tempfile|chrono) ' | ForEach-Object { throw "maintd-sys leaked dep: $_" }
    cargo tree --locked -p maintd-sys --features mimalloc-alloc --edges normal --prefix none --format "{p}" | Select-String -Pattern '^(maint-protocol|maint-observe|maint-remediate|maint-sessions|rusqlite|rayon|zstd|ruzstd|blake3|regex|flate2|zlib-rs|parking_lot|tempfile|chrono) ' | ForEach-Object { throw "maintd-sys(prod) leaked dep: $_" }
    cargo tree --locked -p maint-ops --edges normal --prefix none --format "{p}" | Select-String -Pattern '^(maint-cli|maint-dev|parking_lot|ruzstd|tempfile|chrono) ' | ForEach-Object { throw "maint-ops leaked dep: $_" }
    cargo tree --locked -p maint-cli --features mimalloc-alloc --edges normal --prefix none --format "{p}" | Select-String -Pattern '^(maint-dev|parking_lot|ruzstd|tempfile|chrono) ' | ForEach-Object { throw "maint-cli leaked dep: $_" }
    if (Get-Command cargo-machete -ErrorAction SilentlyContinue) { cargo machete --skip-target-dir }
    if ((Test-Path sgconfig.yml) -and (Get-Command ast-grep -ErrorAction SilentlyContinue)) { ast-grep scan --error }

# Prebuild maint-dev (release-dev) for instant pre-commit/pre-push hook execution
build-dev:
    cargo build --profile release-dev --locked -p maint-dev --bin maint-dev --features mimalloc-alloc

# Run full preflight gate via maint-dev
preflight:
    cargo run -p maint-dev --bin maint-dev -- git preflight --full --format json

# Build production Release binaries per-package (CLI uses mimalloc; 24/7 daemons use Windows native LFH for minimal RSS/commit)
build-prod:
    cargo build --release --locked -p maint-cli --bin maint --features mimalloc-alloc
    cargo build --release --locked -p maintd-user --bin maintd-user
    cargo build --release --locked -p maintd-sys --bin maintd-sys

# Build production Release binaries and enforce PE32+ + benches/baseline.json size SLAs
size-gate: build-prod
    $tdir = if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { 'target' }; cargo run -p maint-dev --bin maint-dev -- bench --binaries-only --exe-path (Join-Path $tdir 'release\maint.exe')

# Inspect duplicate crate versions in Cargo.lock (root duplicate crates only)
dup-deps:
    cargo tree -d --locked --edges normal --depth 0 --prefix none --format "{p}"

# Inspect .text binary bloat breakdown across all 3 release binaries (via unstripped size-audit profile)
bloat-audit:
    if (Get-Command cargo-bloat -ErrorAction SilentlyContinue) { cargo bloat --profile size-audit --locked -p maint-cli --bin maint --features mimalloc-alloc --crates -n 20 --message-format json; cargo bloat --profile size-audit --locked -p maintd-user --bin maintd-user --crates -n 15 --message-format json; cargo bloat --profile size-audit --locked -p maintd-sys --bin maintd-sys --crates -n 15 --message-format json } else { Write-Error "cargo-bloat not installed" }

# Run Agent-native normalized JSON hotspot analyzers via maint-dev
hotspot-size:
    cargo run -p maint-dev --bin maint-dev -- hotspot size --full --format json

hotspot-deps:
    cargo run -p maint-dev --bin maint-dev -- hotspot deps --format json

hotspot-alloc args="audit --scope Quick --format json":
    cargo run -p maint-dev --bin maint-dev -- hotspot alloc --format json --run-cli {{args}}

hotspot-cpu trace="trace-chrome.json":
    cargo run -p maint-dev --bin maint-dev -- hotspot cpu --trace {{trace}} --format json

hotspot-timings:
    cargo run -p maint-dev --bin maint-dev -- hotspot timings --run-check --format json

# Run ast-grep structural Rust architecture rules
ast-audit:
    ast-grep scan --error

# Validate GitHub Actions workflows locally (syntax + security + pwsh AST)
workflow-audit:
    actionlint
    zizmor --no-progress .github/workflows/
    $gha = [regex]'(?s)\$\x7b\x7b.*?\x7d\x7d'; $bad = @(); foreach ($wf in Get-ChildItem '.github/workflows/*.yml') { $ls = Get-Content -LiteralPath $wf.FullName; $si = -1; $pw = $false; for ($i = 0; $i -lt $ls.Count; $i++) { $ln = $ls[$i]; $s = $ln.TrimStart(); $ind = $ln.Length - $s.Length; if ($s.StartsWith('- ')) { $si = $ind; $pw = $false } elseif ($si -ge 0 -and $s -ne '' -and $ind -le $si) { $pw = $false }; if ($s -match '^shell:\s*pwsh\b') { $pw = $true } elseif ($pw -and $s -match '^run:\s*[|>]-?\s*$') { $ri = $ind; $blk = New-Object System.Collections.Generic.List[string]; $i++; while ($i -lt $ls.Count -and ($ls[$i].Trim() -eq '' -or ($ls[$i].Length - $ls[$i].TrimStart().Length) -gt $ri)) { $blk.Add($ls[$i]); $i++ }; $min = ($blk | Where-Object { $_.Trim() -ne '' } | ForEach-Object { $_.Length - $_.TrimStart().Length } | Measure-Object -Minimum).Minimum; $code = ($blk | ForEach-Object { if ($_.Length -ge $min) { $_.Substring($min) } else { '' } }) -join "`n"; $e = $null; $t = $null; [void][System.Management.Automation.Language.Parser]::ParseInput($gha.Replace($code, '__GHA__'), [ref]$t, [ref]$e); if ($e) { $bad += "$($wf.Name):$i $($e[0].Message)" }; $i-- } } }; if ($bad.Count -gt 0) { throw ($bad -join "`n") }; Write-Output 'pwsh AST check passed across all workflows'

# Run targeted mutation tests on security/compat core (git diff vs origin/main or full scoped config)
mutants-check base="origin/main":
    cargo mutants --config .config/mutants.toml --in-diff (git diff {{base}} -- . ':!*.md') --baseline skip

# Run Miri UB verification on OS-agnostic pure-Rust property suites (requires nightly + miri)
miri-check:
    cargo +nightly miri test -p maint-primitives --lib stats:: -- --nocapture
    cargo +nightly miri test -p maint-primitives --lib bounds:: -- --nocapture
    cargo +nightly miri test -p maint-core --lib formal_proofs::property_tests::prop_utc_time_civil_calendar_bijection -- --nocapture
    cargo +nightly miri test -p maint-core --lib formal_proofs::property_tests::prop_prefix_trie_monotonic_and_zero_bypass -- --nocapture
    cargo +nightly miri test -p maint-data --lib framing:: -- --nocapture
    cargo +nightly miri test -p maint-data --lib upcast:: -- --nocapture
    cargo +nightly miri test -p maint-data --lib dst:: -- --nocapture
    cargo +nightly miri test -p maint-governance --lib formal_proofs::tests::prop_governance_never_mints_permit_when_dry_run_or_unapproved -- --nocapture

# Run Kani bounded model checking formal proofs on OS-agnostic kernels (requires kani-verifier on Linux/WSL)
kani-check:
    cargo kani -p maint-core --all-features
    cargo kani -p maint-governance --all-features

# Generate workspace library LLVM source coverage summary
cov-gate:
    cargo llvm-cov --workspace --lib --summary-only

# Run automated diff code review (AST, compat diff, baseline check, optional mutants/coverage)
review base="origin/main":
    cargo run -p maint-dev --bin maint-dev -- review --base {{base}} --format md

# Generate cumulative release & local gate quantitative audit report
stats:
    cargo run -p maint-dev --bin maint-dev -- stats --format md

# Capture Cargo compile timing waterfall report (HTML)
timings:
    cargo check --workspace --locked --timings

# Install repo-local .githooks into core.hooksPath
install-hooks:
    git config --local core.hooksPath .githooks
