param(
    [ValidateRange(1, 10)]
    [int]$Iterations = 3,
    [string]$OutputPath = (Join-Path $env:TEMP 'maint-desk-perf.json')
)

$ErrorActionPreference = 'Stop'

$repo = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..\..\..\..')).Path
$targetRoot = if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { Join-Path $repo 'target' }
$deskExe = Join-Path $targetRoot 'release\maint-desk.exe'
$maintExe = Join-Path $targetRoot 'release\maint.exe'
if (-not (Test-Path -LiteralPath $deskExe) -or -not (Test-Path -LiteralPath $maintExe)) {
    throw 'Release binaries missing; run cargo build --release --locked -p maint-cli --bin maint and -p maint-desk --bin maint-desk first.'
}
$work = Join-Path $env:TEMP ('maint-desk-perf-' + [guid]::NewGuid().ToString('N'))
$mockSrc = Join-Path $work 'perf_mock.rs'
$mockExe = Join-Path $work 'maint-perf-mock.exe'
New-Item -ItemType Directory -Path $work -Force | Out-Null
$script:trackedIds = [System.Collections.Generic.HashSet[int]]::new()

$mockSource = @'
use std::io::{self, BufRead, Write};
use std::thread;
use std::time::Duration;

fn id_from(line: &str) -> Option<&str> {
    let marker = "\"id\":";
    let start = line.find(marker)? + marker.len();
    let rest = line[start..].trim_start();
    let end = rest.find(|c: char| !c.is_ascii_digit()).unwrap_or(rest.len());
    if end == 0 { None } else { Some(&rest[..end]) }
}

fn method_from(line: &str) -> Option<&str> {
    let marker = "\"method\":\"";
    let start = line.find(marker)? + marker.len();
    let rest = &line[start..];
    let end = rest.find('"')?;
    Some(&rest[..end])
}

fn discover_result() -> &'static str {
    "{\"protocolVersions\":[\"2026-07-28\"],\"defaultProtocolVersion\":\"2026-07-28\",\"serverInfo\":{\"name\":\"Maint\",\"version\":\"5.1.0\",\"_meta\":{\"binaryStale\":false,\"runningVersion\":\"5.1.0\"}},\"capabilities\":{\"tools\":{\"listChanged\":true}},\"extensions\":[\"io.modelcontextprotocol/tasks\"],\"stateless\":true,\"_meta\":{\"ttlMs\":60000,\"cacheScope\":\"public\"}}"
}

fn tools_result(count: usize) -> String {
    let tools = if count >= 2 {
        r#"[{"name":"alpha","description":"first mock tool","inputSchema":{"type":"object"}},{"name":"beta","description":"second mock tool","inputSchema":{"type":"object"}}]"#
    } else {
        r#"[{"name":"alpha","description":"first mock tool","inputSchema":{"type":"object"}}]"#
    };
    format!("{{\"tools\":{tools},\"_meta\":{{\"ttlMs\":60000,\"cacheScope\":\"private\"}}}}")
}

fn main() {
    let mode = std::env::var("MOCK_MODE").unwrap_or_else(|_| "notify".to_owned());
    let marker = std::env::var("MOCK_NOTIFY_MARKER").ok();
    let stdin = io::stdin();
    let mut out = io::stdout();
    let mut list_calls = 0usize;
    for line in stdin.lock().lines() {
        let Ok(line) = line else { break; };
        if line.trim().is_empty() { continue; }
        let Some(id) = id_from(&line) else { continue; };
        match method_from(&line).unwrap_or("") {
            "server/discover" => {
                let _ = writeln!(out, "{{\"jsonrpc\":\"2.0\",\"id\":{id},\"result\":{}}}", discover_result());
                let _ = out.flush();
            }
            "tools/list" => {
                list_calls += 1;
                let _ = writeln!(out, "{{\"jsonrpc\":\"2.0\",\"id\":{id},\"result\":{}}}", tools_result(list_calls));
                let _ = out.flush();
                if mode == "notify" && list_calls == 1 {
                    thread::sleep(Duration::from_millis(1200));
                    if let Some(path) = &marker {
                        let _ = std::fs::write(path, "1");
                    }
                    let _ = writeln!(out, "{{\"jsonrpc\":\"2.0\",\"method\":\"notifications/tools/list_changed\"}}");
                    let _ = out.flush();
                }
            }
            _ => {}
        }
    }
    if mode == "stubborn" {
        thread::sleep(Duration::from_secs(60));
    }
}
'@

[System.IO.File]::WriteAllText($mockSrc, $mockSource, [System.Text.UTF8Encoding]::new($false))
& rustc --edition=2021 -O -o $mockExe $mockSrc
if ($LASTEXITCODE -ne 0) { throw 'mock compile failed' }

function Wait-Until([scriptblock]$Condition, [int]$TimeoutMs, [int]$IntervalMs = 5) {
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    while ($sw.ElapsedMilliseconds -lt $TimeoutMs) {
        if (& $Condition) { return $true }
        Start-Sleep -Milliseconds $IntervalMs
    }
    return $false
}

function Add-TrackedProcess([System.Diagnostics.Process]$Process) {
    if ($null -ne $Process) {
        [void]$script:trackedIds.Add($Process.Id)
    }
}

function Stop-TestProcess([System.Diagnostics.Process]$Process) {
    if ($null -eq $Process) { return }
    try { $Process.Refresh() } catch { }
    if (-not $Process.HasExited) {
        try {
            if ($Process.CloseMainWindow()) {
                if (-not $Process.WaitForExit(5000)) {
                    $Process.Kill($true)
                    [void]$Process.WaitForExit(3000)
                }
            } else {
                $Process.Kill($true)
            }
        } catch {
            try { Stop-Process -Id $Process.Id -Force -ErrorAction SilentlyContinue } catch { }
        }
    }
}

function Start-Desk([string]$Root, [string]$WorkerExe, [string]$Mode, [string]$CheckMs) {
    $env:LOCALAPPDATA = $Root
    $env:MAINT_EXE = $WorkerExe
    $env:MAINT_DESK_CHECK_INTERVAL_MS = $CheckMs
    if ($Mode) { $env:MOCK_MODE = $Mode } else { Remove-Item Env:MOCK_MODE -ErrorAction SilentlyContinue }
    $env:MOCK_NOTIFY_MARKER = Join-Path $Root 'notify.marker'
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $p = Start-Process -FilePath $deskExe -WorkingDirectory $repo -PassThru
    Add-TrackedProcess $p
    return @{ Process = $p; Start = $sw }
}

function Get-Worker([System.Diagnostics.Process]$Desk, [string]$WorkerExe) {
    $worker = Get-Process -Name 'maint' -ErrorAction SilentlyContinue |
        Where-Object { $_.Path -ieq $WorkerExe -and $_.StartTime -ge $Desk.StartTime.AddSeconds(-1) } |
        Sort-Object StartTime -Descending | Select-Object -First 1
    Add-TrackedProcess $worker
    return $worker
}

function Measure-Normal {
    param([int]$Iterations = 3)
    $rows = @()
    for ($i = 0; $i -lt $Iterations; $i++) {
        $root = Join-Path $work ("normal-" + $i)
        New-Item -ItemType Directory -Path $root -Force | Out-Null
        $env:MOCK_MODE = ''
        $env:MOCK_NOTIFY_MARKER = ''
        Remove-Item Env:MOCK_MODE -ErrorAction SilentlyContinue
        $started = Start-Desk -Root $root -WorkerExe $maintExe -Mode $null -CheckMs '30000'
        $p = $started.Process
        $windowOk = Wait-Until { try { $p.Refresh(); return (-not $p.HasExited -and $p.MainWindowHandle -ne 0) } catch { return $false } } 5000 5
        $windowMs = $started.Start.ElapsedMilliseconds
        $cache = Join-Path $root 'MaintDesk\last-operation.json'
        $cacheOk = Wait-Until { if (Test-Path -LiteralPath $cache) { try { $j = Get-Content -LiteralPath $cache -Raw | ConvertFrom-Json; return $j.tools.Count -ge 1 } catch { return $false } } else { return $false } } 8000 5
        $snapshotMs = $started.Start.ElapsedMilliseconds
        if (-not ($windowOk -and $cacheOk)) { Stop-TestProcess $p; throw "normal iteration $i failed window=$windowOk cache=$cacheOk" }
        $worker = Get-Worker -Desk $p -WorkerExe $maintExe
        if (-not $worker) { Stop-TestProcess $p; throw "worker not found for normal iteration $i" }
        Start-Sleep -Milliseconds 800
        $p.Refresh(); $worker.Refresh()
        $cpu0 = $p.TotalProcessorTime.TotalSeconds + $worker.TotalProcessorTime.TotalSeconds
        $cpuSw = [System.Diagnostics.Stopwatch]::StartNew()
        Start-Sleep -Milliseconds 8000
        $p.Refresh(); $worker.Refresh()
        $cpu1 = $p.TotalProcessorTime.TotalSeconds + $worker.TotalProcessorTime.TotalSeconds
        $cpuSw.Stop()
        $idleCpuPct = (($cpu1 - $cpu0) / $cpuSw.Elapsed.TotalSeconds) * 100.0
        $mem = @{
            deskWorkingMB = [math]::Round($p.WorkingSet64 / 1MB, 2)
            workerWorkingMB = [math]::Round($worker.WorkingSet64 / 1MB, 2)
            deskPrivateMB = [math]::Round($p.PrivateMemorySize64 / 1MB, 2)
            workerPrivateMB = [math]::Round($worker.PrivateMemorySize64 / 1MB, 2)
            totalWorkingMB = [math]::Round(($p.WorkingSet64 + $worker.WorkingSet64) / 1MB, 2)
            totalPrivateMB = [math]::Round(($p.PrivateMemorySize64 + $worker.PrivateMemorySize64) / 1MB, 2)
        }
        $closeSw = [System.Diagnostics.Stopwatch]::StartNew()
        $sent = $p.CloseMainWindow()
        $exited = $p.WaitForExit(8000)
        $closeSw.Stop()
        if (-not $exited) { Stop-TestProcess $p; throw "normal iteration $i did not exit gracefully" }
        $rows += [pscustomobject]@{ windowMs = $windowMs; firstSnapshotMs = $snapshotMs; idleCpuPct = [math]::Round($idleCpuPct, 3); mem = $mem; exitMs = $closeSw.ElapsedMilliseconds }
        Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue
    }
    return $rows
}

function Measure-Notify {
    param([int]$Iterations = 3)
    $rows = @()
    for ($i = 0; $i -lt $Iterations; $i++) {
        $root = Join-Path $work ("notify-" + $i)
        New-Item -ItemType Directory -Path $root -Force | Out-Null
        $started = Start-Desk -Root $root -WorkerExe $mockExe -Mode 'notify' -CheckMs '60000'
        $p = $started.Process
        $cache = Join-Path $root 'MaintDesk\last-operation.json'
        $marker = Join-Path $root 'notify.marker'
        $initialOk = Wait-Until { if (Test-Path -LiteralPath $cache) { try { $j = Get-Content -LiteralPath $cache -Raw | ConvertFrom-Json; return $j.tools.Count -eq 1 } catch { return $false } } else { return $false } } 8000 5
        if (-not $initialOk) { Stop-TestProcess $p; throw 'notify initial snapshot not observed' }
        $markerOk = Wait-Until { return (Test-Path -LiteralPath $marker) } 5000 2
        if (-not $markerOk) { Stop-TestProcess $p; throw 'notify marker not observed' }
        $refreshSw = [System.Diagnostics.Stopwatch]::StartNew()
        $refreshOk = Wait-Until { if (Test-Path -LiteralPath $cache) { try { $j = Get-Content -LiteralPath $cache -Raw | ConvertFrom-Json; return $j.tools.Count -eq 2 } catch { return $false } } else { return $false } } 3000 2
        $refreshSw.Stop()
        if (-not $refreshOk) { Stop-TestProcess $p; throw 'notify refresh not observed' }
        $rows += [pscustomobject]@{ refreshMs = $refreshSw.ElapsedMilliseconds }
        $closeSw = [System.Diagnostics.Stopwatch]::StartNew()
        [void]$p.CloseMainWindow()
        if (-not $p.WaitForExit(5000)) { Stop-TestProcess $p }
        $closeSw.Stop()
        Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue
    }
    return $rows
}

function Measure-Stubborn {
    $root = Join-Path $work 'stubborn'
    New-Item -ItemType Directory -Path $root -Force | Out-Null
    $started = Start-Desk -Root $root -WorkerExe $mockExe -Mode 'stubborn' -CheckMs '60000'
    $p = $started.Process
    $cache = Join-Path $root 'MaintDesk\last-operation.json'
    $ok = Wait-Until { if (Test-Path -LiteralPath $cache) { try { $j = Get-Content -LiteralPath $cache -Raw | ConvertFrom-Json; return $j.tools.Count -ge 1 } catch { return $false } } else { return $false } } 8000 5
    if (-not $ok) { Stop-TestProcess $p; throw 'stubborn worker did not reach ready' }
    $windowOk = Wait-Until { try { $p.Refresh(); return (-not $p.HasExited -and $p.MainWindowHandle -ne 0) } catch { return $false } } 5000 5
    if (-not $windowOk) { Stop-TestProcess $p; throw 'stubborn worker window was not ready' }
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    [void]$p.CloseMainWindow()
    $exited = $p.WaitForExit(8000)
    $sw.Stop()
    if (-not $exited) { Stop-TestProcess $p; throw 'stubborn process did not exit' }
    Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue
    return [pscustomobject]@{ forcedReclaimMs = $sw.ElapsedMilliseconds }
}

try {
    $normal = @(Measure-Normal -Iterations $Iterations)
    $notify = @(Measure-Notify -Iterations $Iterations)
    $stubborn = Measure-Stubborn
    $result = [pscustomobject]@{
        measuredAtUtc = [DateTime]::UtcNow.ToString('o')
        iterations = $Iterations
        environment = [pscustomobject]@{
            os = [System.Environment]::OSVersion.VersionString
            logicalProcessors = [System.Environment]::ProcessorCount
            totalMemoryGB = [math]::Round((Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory / 1GB, 2)
            deskExeBytes = (Get-Item $deskExe).Length
            maintExeBytes = (Get-Item $maintExe).Length
        }
        normal = $normal
        notify = $notify
        stubborn = $stubborn
    }
    $fullOutput = [System.IO.Path]::GetFullPath($OutputPath)
    $outputDir = Split-Path -Parent $fullOutput
    if ($outputDir -and -not (Test-Path -LiteralPath $outputDir)) {
        New-Item -ItemType Directory -Path $outputDir -Force | Out-Null
    }
    $json = ($result | ConvertTo-Json -Depth 10) + "`n"
    [System.IO.File]::WriteAllText($fullOutput, $json, [System.Text.UTF8Encoding]::new($false))
    Write-Output $json
}
finally {
    foreach ($id in @($script:trackedIds)) {
        Stop-Process -Id $id -Force -ErrorAction SilentlyContinue
    }
    Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
}
