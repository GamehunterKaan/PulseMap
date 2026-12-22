# The gate: CI runs it on every push that changes more than docs, and nobody needs to run it before
# one (CLAUDE.md, D251).
# Usage: pwsh scripts/gate.ps1 [-Scope all|engine] [-Part all|main|ui-race] [-FuzzTime 5s] [-NoFuzz]
#   all    : everything (Windows)
#   engine : engine, detection and generator only (Linux CI; the UI needs cgo there, D5)
# CI splits the Windows x64 gate in two jobs that run at once (D242): -Part main is everything but
# internal/ui under -race (internal/ui runs without it, comparing pictures); -Part ui-race is only
# internal/ui under -race, without the picture tests. -Part all (the default) is both. -NoFuzz
# leaves the fuzz smoke to another job.
param(
    [ValidateSet('all', 'engine')][string]$Scope = 'all',
    [ValidateSet('all', 'main', 'ui-race')][string]$Part = 'all',
    [string]$FuzzTime = '5s',
    [switch]$NoFuzz
)
$ErrorActionPreference = 'Stop'
Set-Location (Split-Path -Parent $PSScriptRoot)
# D168: the app ships without Gio's OpenGL fallback, so every check here builds and tests it so.
$env:GOFLAGS = '-tags=noopengl'

function Invoke-Step([string]$Name, [scriptblock]$Body) {
    Write-Host "== $Name" -ForegroundColor Cyan
    $global:LASTEXITCODE = 0
    & $Body
    if ($LASTEXITCODE) { throw "gate: $Name failed" }
}

$pkgs = @(if ($Scope -eq 'engine') { './internal/engine/...', './internal/detect/...', './cmd/pmgen/...' } else { './...' })
$dirs = @(go list -f '{{.Dir}}' @pkgs)
if ($LASTEXITCODE) { throw 'gate: go list failed' } # or gofmt would check nothing

# -race needs cgo and a C compiler (lessons: "Go tooling"); CI runners have one, this machine may not.
# Go has no race detector on windows/arm64: that runner tests without it, the x64 one with it.
$race = (Get-Command gcc -ErrorAction SilentlyContinue) -and -not ($IsWindows -and (go env GOARCH) -eq 'arm64')
$ui = 'github.com/GamehunterKaan/PulseMap/internal/ui'
# Under -race internal/ui skips the tests that draw pictures or sweep sizes (D242): they take most of
# its race time and their pixels don't change with it. The tests of real concurrency (indexing,
# the layout worker, export) stay.
$pictureTests = '^TestRender|^TestVisualPass$|SmallSizes$|^TestGraph(LabelsAvoidRings|SelectedKeepsLabel|StillFrameSame|EdgePiecesLookSame|LegendCoversNothing)$|^TestFlowsNoCellsWithoutHeader$'
function Invoke-UIRace {
    Invoke-Step 'go test -race internal/ui (no pictures)' { $env:CGO_ENABLED = '1'; go test -race -count=1 -skip $pictureTests $ui; $env:CGO_ENABLED = '0' }
}
if ($Part -eq 'ui-race') {
    if (-not $race) { throw 'gate: -Part ui-race needs -race (gcc, and not windows/arm64)' }
    Invoke-UIRace
    Write-Host 'gate: pass' -ForegroundColor Green
    exit 0
}

Invoke-Step 'gofmt' {
    $bad = gofmt -l @dirs
    if ($bad) { $bad | Write-Host; throw 'gate: files need gofmt' }
}

Invoke-Step 'go vet' { go vet @pkgs }
if ($Scope -eq 'all') { Invoke-Step 'go vet with crashtest' { go vet -tags noopengl,crashtest ./cmd/pulsemap } }

if ($race) {
    $others = @(go list @pkgs | Where-Object { $_ -ne $ui })
    Invoke-Step 'go test -race (all but internal/ui)' { $env:CGO_ENABLED = '1'; go test -race -count=1 @others; $env:CGO_ENABLED = '0' }
    if ($Scope -eq 'all') {
        Invoke-Step 'go test internal/ui (pictures compared, D231)' { $env:CGO_ENABLED = '0'; go test -count=1 $ui }
        if ($Part -eq 'all') { Invoke-UIRace }
    }
} else {
    Write-Host '   (no gcc, or windows/arm64: running tests without -race; CI on x64 runs them with -race)' -ForegroundColor Yellow
    Invoke-Step 'go test' { go test -count=1 @pkgs }
}
$env:CGO_ENABLED = '0'

# Every target at once (D242): each fuzzes for $FuzzTime of wall time, so the smoke takes about one
# target's time rather than their sum.
if (-not $NoFuzz) {
    Invoke-Step "fuzz smoke ($FuzzTime per target, at once)" {
        $targets = foreach ($p in @(go list @pkgs)) {
            foreach ($f in @(go test -list '^Fuzz' $p | Where-Object { $_ -like 'Fuzz*' })) { [pscustomobject]@{ Pkg = $p; Fn = $f } }
        }
        $fuzzTime = $FuzzTime
        $runs = $targets | ForEach-Object -ThrottleLimit 16 -Parallel {
            $out = go test -run '^$' -fuzz "^$($_.Fn)`$" -fuzztime $using:fuzzTime $_.Pkg 2>&1
            [pscustomobject]@{ Name = "$($_.Fn) in $($_.Pkg)"; Code = $LASTEXITCODE; Out = ($out -join "`n") }
        }
        foreach ($r in $runs) { Write-Host "   $($r.Name): $(if ($r.Code) { 'FAIL' } else { 'ok' })" }
        $bad = @($runs | Where-Object Code)
        if ($bad) { $bad | ForEach-Object { Write-Host $_.Out }; throw "gate: fuzz failed: $($bad.Name -join ', ')" }
        if (-not $runs) { throw 'gate: no fuzz targets found' }
    }
}

if ($Scope -eq 'all' -and (Test-Path cmd/pulsemap)) {
    Invoke-Step 'no gopacket/pcap in the app (D22)' {
        $deps = go list -deps ./cmd/pulsemap
        if ($deps -match 'gopacket/pcap$') { throw 'gate: cmd/pulsemap depends on gopacket/pcap' }
    }
    # D168: Gio's OpenGL fallback loads ANGLE's DLLs from the exe's folder; noopengl leaves it out.
    Invoke-Step 'no Gio OpenGL in the app (D168)' {
        $deps = go list -tags noopengl -deps ./cmd/pulsemap
        if ($deps -match '^gioui\.org/internal/egl$') { throw 'gate: cmd/pulsemap built with noopengl still has gioui.org/internal/egl' }
    }
}

# D19, D199: the update check is the only network call, so internal/update is the only package,
# ours or a dependency's, that may import net/http.
Invoke-Step 'net/http only in internal/update (D199)' {
    $bad = go list -deps -f '{{if not .Standard}}{{.ImportPath}}: {{join .Imports " "}}{{end}}' @pkgs |
        Where-Object { $_ -match '(^| )net/http( |$)' -and $_ -notlike 'github.com/GamehunterKaan/PulseMap/internal/update:*' }
    if ($bad) { $bad | Write-Host; throw 'gate: a package other than internal/update imports net/http' }
}
# The engine's table caps are lowered, and its indexing held (#31), only by tests.
Invoke-Step 'SetTableCapsForTest, HoldIndexingForTest and StallIndexingForTest only in tests' {
    $bad = @(git ls-files '*.go' | Where-Object { $_ -notlike '*_test.go' -and $_ -ne 'internal/engine/testhook.go' -and (Select-String -Path $_ -Pattern 'SetTableCapsForTest', 'HoldIndexingForTest', 'StallIndexingForTest' -SimpleMatch -Quiet) })
    if ($bad) { $bad | Write-Host; throw 'gate: SetTableCapsForTest, HoldIndexingForTest or StallIndexingForTest called outside a test' }
}
# DLLs loaded by name come from System32 only (#35, D230). The one exception is internal/update's
# winhttp load: LoadLibraryExW with LOAD_LIBRARY_SEARCH_SYSTEM32.
Invoke-Step 'DLLs from System32 only (#35, D230)' {
    $bad = @(git ls-files '*.go' | Where-Object { $_ -notlike '*_test.go' -and (Select-String -Path $_ -Pattern '(NewLazyDLL|LoadDLL)\(' -Quiet) })
    $bad += @(git ls-files '*.go' | Where-Object { $_ -notlike '*_test.go' -and $_ -ne 'internal/update/proxy_windows.go' -and (Select-String -Path $_ -Pattern 'LoadLibrary' -SimpleMatch -Quiet) })
    if ($bad) { $bad | Write-Host; throw 'gate: a DLL loaded by name outside System32 (use windows.NewLazySystemDLL)' }
}
# D165: and only it talks to WinHTTP, the proxy lookup's unsafe code.
Invoke-Step 'winhttp only in internal/update (D165)' {
    $bad = @(git ls-files '*.go' | Where-Object { $_ -notlike 'internal/update/*' -and (Select-String -Path $_ -Pattern 'winhttp' -SimpleMatch -Quiet) })
    if ($bad) { $bad | Write-Host; throw 'gate: winhttp named outside internal/update' }
}

if ($Scope -eq 'all') {
    foreach ($arch in 'amd64', 'arm64') {
        Invoke-Step "build windows/$arch" { $env:GOOS = 'windows'; $env:GOARCH = $arch; go build ./... }
    }
    # D5: the engine stays portable. Its Linux tests run in CI; this catches a Windows-only import.
    # internal/update's files for other systems are compiled nowhere else.
    Invoke-Step 'build linux/amd64 (engine, internal/update)' { $env:GOOS = 'linux'; $env:GOARCH = 'amd64'; go build ./internal/engine/... ./internal/detect/... ./internal/update ./cmd/pmgen/... }
    Remove-Item Env:GOOS, Env:GOARCH
} else {
    Invoke-Step 'build engine' { go build @pkgs }
}

Write-Host 'gate: pass' -ForegroundColor Green
