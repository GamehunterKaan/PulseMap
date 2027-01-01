# Writes the winget manifest for a release (SPEC §11, D10, D164) from the MSIs' checksums.
# Usage: pwsh scripts/winget.ps1 -Version 1.0.0 [-Dist dist] [-Out winget]
# Writes <Out>/manifests/g/GamehunterKaan/PulseMap/<Version>/ (version, locale and installer
# files), pointing at the release's MSIs on GitHub. It submits nothing: a pull request to
# microsoft/winget-pkgs is the product owner's separate yes, with these files' text.
param(
    [Parameter(Mandatory)][string]$Version,
    [string]$Dist = 'dist',
    [string]$Out = 'winget'
)
$ErrorActionPreference = 'Stop'
Set-Location (Split-Path -Parent $PSScriptRoot)

if ($Version -notmatch '^\d+\.\d+\.\d+$') { throw "winget: '$Version' isn't a release version: prereleases publish no MSI (D163)" }
$id = 'GamehunterKaan.PulseMap'   # the publisher, D202
$repo = 'https://github.com/GamehunterKaan/PulseMap'
$schema = '1.28.0'   # winget-pkgs refuses old ones: below 1.12 on 2027-01-01 (D342)
$sums = @{}
foreach ($line in Get-Content (Join-Path $Dist 'SHA256SUMS.txt')) {
    $hash, $name = $line -split '\s+', 2
    $sums[$name] = $hash.ToUpper()
}
$dir = Join-Path $Out "manifests/g/GamehunterKaan/PulseMap/$Version"
Remove-Item -Recurse -Force $dir -ErrorAction SilentlyContinue
New-Item -ItemType Directory $dir | Out-Null

function Write-Manifest([string]$Kind, [string]$Body) {
    $type = @{ version = 'version'; locale = 'defaultLocale'; installer = 'installer' }[$Kind]
    $file = if ($Kind -eq 'version') { "$id.yaml" } elseif ($Kind -eq 'locale') { "$id.locale.en-US.yaml" } else { "$id.installer.yaml" }
    "# yaml-language-server: `$schema=https://aka.ms/winget-manifest.$type.$schema.schema.json`n`n$Body`nManifestType: $type`nManifestVersion: $schema" |
        Set-Content -Encoding utf8NoBOM (Join-Path $dir $file)
}

Write-Manifest version @"
PackageIdentifier: $id
PackageVersion: $Version
DefaultLocale: en-US
"@

Write-Manifest locale @"
PackageIdentifier: $id
PackageVersion: $Version
PackageLocale: en-US
Publisher: GamehunterKaan
PublisherUrl: https://github.com/GamehunterKaan
PublisherSupportUrl: $repo/issues
PackageName: PulseMap
PackageUrl: $repo
License: MIT
LicenseUrl: $repo/blob/master/LICENSE
ShortDescription: See how traffic moves in a packet capture.
Description: PulseMap shows how traffic moves in a pcap or pcapng capture - who talks to whom, when, how much, and what stands out - in docked panes on one timeline. It works offline and has no network listener.
Tags:
- pcap
- pcapng
- network
- packet-capture
- traffic
- visualization
ReleaseNotesUrl: $repo/releases/tag/v$Version
"@

$installers = foreach ($arch in @(@('x64', 'amd64'), @('arm64', 'arm64'))) {
    $name = "PulseMap-$Version-windows-$($arch[1]).msi"
    if (-not $sums[$name]) { throw "winget: $name isn't in SHA256SUMS.txt" }
    @"
- Architecture: $($arch[0])
  InstallerUrl: $repo/releases/download/v$Version/$name
  InstallerSha256: $($sums[$name])
"@
}
Write-Manifest installer @"
PackageIdentifier: $id
PackageVersion: $Version
InstallerType: msi
Scope: machine
UpgradeBehavior: install
Commands:
- pulsemap
Installers:
$($installers -join "`n")
"@
Write-Host "winget: wrote $dir"
