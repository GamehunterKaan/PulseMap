# Builds the release's zipped exes, windowed (D197(3)), and their checksums (SPEC §11, D10, D161).
# Usage: pwsh scripts/package.ps1 -Version 1.0.0 [-Out dist] [-MsiVersion 1.0.0 [-TestOut test]]
# Writes <Out>/PulseMap-<Version>-windows-<arch>.zip (pulsemap.exe, LICENSE, README.md) for amd64
# and arm64; with -MsiVersion also <Out>/PulseMap-<Version>-windows-<arch>.msi of that MSI version
# (needs WiX 5.0.2, D200: dotnet tool install --global wix --version 5.0.2), and with -TestOut
# <TestOut>/<arch>-next.msi one patch newer, for test-msi.ps1's upgrade check (D163); and
# <Out>/SHA256SUMS.txt over the zips and MSIs.
param(
    [Parameter(Mandatory)][string]$Version,
    [string]$Out = 'dist',
    [string]$MsiVersion,
    [string]$TestOut
)
$ErrorActionPreference = 'Stop'
Set-Location (Split-Path -Parent $PSScriptRoot)

if ($Version -notmatch '^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$') { throw "package: '$Version' isn't a version like 1.0.0 or 1.0.0-rc.1" }
if ($MsiVersion) {
    # Three numbers, the build one at most 65535; the release workflow passes the release's, or
    # 0.0.<run> for a build it doesn't publish (D163).
    if ($MsiVersion -notmatch '^(\d{1,3})\.(\d{1,3})\.(\d{1,5})$' -or [int]$Matches[3] -ge 65535) { throw "package: MSI version '$MsiVersion' isn't three numbers" }
    $nextVersion = "$($Matches[1]).$($Matches[2]).$([int]$Matches[3] + 1)"
    if ((wix --version) -notmatch '^5\.0\.2\b') { throw 'package: the MSI needs WiX 5.0.2 (D200)' }
    if ($TestOut) { New-Item -ItemType Directory -Force $TestOut | Out-Null }
}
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
        go build -trimpath -tags noopengl -ldflags "-s -w -H=windowsgui -X main.version=$Version" -o (Join-Path $dir 'pulsemap.exe') ./cmd/pulsemap
        if ($LASTEXITCODE) { throw "package: build windows/$arch failed" }
        Copy-Item LICENSE, README.md $dir
        Compress-Archive -Path "$dir/*" -DestinationPath (Join-Path $Out "$name.zip")
        if ($MsiVersion) {
            $msiArch = @{ amd64 = 'x64'; arm64 = 'arm64' }[$arch]
            $builds = @(, @($MsiVersion, (Join-Path $Out "$name.msi")))
            if ($TestOut) { $builds += , @($nextVersion, (Join-Path $TestOut "$arch-next.msi")) }
            foreach ($b in $builds) {
                wix build -arch $msiArch -d "Version=$($b[0])" -d "ExeDir=$dir" -d "Root=$PWD" -o $b[1] scripts/pulsemap.wxs
                if ($LASTEXITCODE) { throw "package: MSI windows/$arch $($b[0]) failed" }
                Remove-Item ([IO.Path]::ChangeExtension($b[1], '.wixpdb')) -ErrorAction SilentlyContinue
            }
        }
        Remove-Item -Recurse -Force $dir
    }
} finally {
    Remove-Item Env:GOOS, Env:GOARCH
}
Get-ChildItem $Out -Include *.zip, *.msi -File -Recurse | Sort-Object Name | ForEach-Object {
    "$((Get-FileHash $_.FullName -Algorithm SHA256).Hash.ToLower())  $($_.Name)"
} | Set-Content -Encoding utf8NoBOM (Join-Path $Out 'SHA256SUMS.txt')
Get-ChildItem $Out | ForEach-Object { Write-Host "package: $($_.Name) ($([math]::Round($_.Length / 1MB, 1)) MB)" }
