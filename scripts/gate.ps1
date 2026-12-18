# The gate: must pass before any push that changes more than docs (CLAUDE.md, D26).
# Usage: pwsh scripts/gate.ps1 [-Scope all|engine] [-FuzzTime 5s] [-NoUiTests]
#   all    : everything (Windows)
#   engine : engine, detection and generator only (Linux CI; the UI needs cgo there, D5)
#   -NoUiTests : skip internal/ui's tests, whose pixel references are x64's (the arm64 runner, D161)
param(
    [ValidateSet('all', 'engine')][string]$Scope = 'all',
    [string]$FuzzTime = '5s',
    [switch]$NoUiTests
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
$dirs = @(go list -f '{{.Dir}}' @pkgs 2>$null)
$testPkgs = @(if ($NoUiTests) { go list @pkgs | Where-Object { $_ -notmatch '/internal/ui(/|$)' } } else { $pkgs })

Invoke-Step 'gofmt' {
    $bad = if ($dirs) { gofmt -l @dirs } else { @() }
    if ($bad) { $bad | Write-Host; throw 'gate: files need gofmt' }
}

Invoke-Step 'go vet' { go vet @pkgs }

# -race needs cgo and a C compiler (lessons: "Go tooling"); CI runners have one, this machine may not.
# Go has no race detector on windows/arm64: that runner tests without it, the x64 one with it.
if ((Get-Command gcc -ErrorAction SilentlyContinue) -and -not ($IsWindows -and (go env GOARCH) -eq 'arm64')) {
    Invoke-Step 'go test -race' { $env:CGO_ENABLED = '1'; go test -race -count=1 @testPkgs; $env:CGO_ENABLED = '0' }
} else {
    Write-Host '   (no gcc, or windows/arm64: running tests without -race; CI on x64 runs them with -race)' -ForegroundColor Yellow
    Invoke-Step 'go test' { go test -count=1 @testPkgs }
}
$env:CGO_ENABLED = '0'

Invoke-Step "fuzz smoke ($FuzzTime per target)" {
    foreach ($p in @(go list @pkgs)) {
        foreach ($f in @(go test -list '^Fuzz' $p | Where-Object { $_ -like 'Fuzz*' })) {
            go test -run '^$' -fuzz "^$f`$" -fuzztime $FuzzTime $p
            if ($LASTEXITCODE) { throw "gate: fuzz $f in $p failed" }
        }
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
Invoke-Step 'SetTableCapsForTest and HoldIndexingForTest only in tests' {
    $bad = @(git ls-files '*.go' | Where-Object { $_ -notlike '*_test.go' -and $_ -ne 'internal/engine/testhook.go' -and (Select-String -Path $_ -Pattern 'SetTableCapsForTest', 'HoldIndexingForTest' -SimpleMatch -Quiet) })
    if ($bad) { $bad | Write-Host; throw 'gate: SetTableCapsForTest or HoldIndexingForTest called outside a test' }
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
    Invoke-Step 'build linux/amd64 (engine)' { $env:GOOS = 'linux'; $env:GOARCH = 'amd64'; go build ./internal/engine/... ./internal/detect/... ./cmd/pmgen/... }
    Remove-Item Env:GOOS, Env:GOARCH
} else {
    Invoke-Step 'build engine' { go build @pkgs }
}

Write-Host 'gate: pass' -ForegroundColor Green
