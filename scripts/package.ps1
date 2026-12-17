# Builds the release's zipped exes, windowed (D197(3)), and their checksums (SPEC §11, D10, D161).
# Usage: pwsh scripts/package.ps1 -Version 1.0.0 [-Out dist]
# Writes <Out>/PulseMap-<Version>-windows-<arch>.zip (pulsemap.exe, LICENSE, README.md) for amd64
# and arm64, and <Out>/SHA256SUMS.txt.
param(
    [Parameter(Mandatory)][string]$Version,
    [string]$Out = 'dist'
)
$ErrorActionPreference = 'Stop'
Set-Location (Split-Path -Parent $PSScriptRoot)

if ($Version -notmatch '^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$') { throw "package: '$Version' isn't a version like 1.0.0 or 1.0.0-rc.1" }
Remove-Item -Recurse -Force $Out -ErrorAction SilentlyContinue
New-Item -ItemType Directory $Out | Out-Null
$env:CGO_ENABLED = '0'
$env:GOOS = 'windows'
try {
    foreach ($arch in 'amd64', 'arm64') {
        $name = "PulseMap-$Version-windows-$arch"
        $dir = Join-Path $Out $name
        New-Item -ItemType Directory $dir | Out-Null
        $env:GOARCH = $arch
        go build -trimpath -ldflags "-s -w -H=windowsgui -X main.version=$Version" -o (Join-Path $dir 'pulsemap.exe') ./cmd/pulsemap
        if ($LASTEXITCODE) { throw "package: build windows/$arch failed" }
        Copy-Item LICENSE, README.md $dir
        Compress-Archive -Path "$dir/*" -DestinationPath (Join-Path $Out "$name.zip")
        Remove-Item -Recurse -Force $dir
    }
} finally {
    Remove-Item Env:GOOS, Env:GOARCH
}
Get-ChildItem $Out -Filter *.zip | Sort-Object Name | ForEach-Object {
    "$((Get-FileHash $_.FullName -Algorithm SHA256).Hash.ToLower())  $($_.Name)"
} | Set-Content -Encoding utf8NoBOM (Join-Path $Out 'SHA256SUMS.txt')
Get-ChildItem $Out | ForEach-Object { Write-Host "package: $($_.Name) ($([math]::Round($_.Length / 1MB, 1)) MB)" }
