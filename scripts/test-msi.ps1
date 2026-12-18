# Installs a PulseMap MSI, checks it, upgrades it, refuses the downgrade and uninstalls (D163).
# Needs an elevated shell: CI's runners are. Never run it where a PulseMap install matters.
# Usage: pwsh scripts/test-msi.ps1 -Msi <x.msi> -Next <one patch newer.msi> [-Logs msi-logs]
param(
    [Parameter(Mandatory)][string]$Msi,
    [Parameter(Mandatory)][string]$Next,
    [string]$Logs = 'msi-logs'
)
$ErrorActionPreference = 'Stop'
$Msi, $Next = (Resolve-Path $Msi).Path, (Resolve-Path $Next).Path
New-Item -ItemType Directory -Force $Logs | Out-Null
$dir = Join-Path $env:ProgramFiles 'PulseMap'
$exe = Join-Path $dir 'pulsemap.exe'
$step = 0

function Invoke-Msiexec([string]$Action, [string]$Package, [switch]$MustFail) {
    $script:step++
    $log = Join-Path $Logs "$step-$Action-$(Split-Path -Leaf $Package).log"
    $p = Start-Process msiexec.exe -ArgumentList "/$Action", "`"$Package`"", '/qn', '/norestart', '/l*v', "`"$log`"" -Wait -PassThru
    $ok = $p.ExitCode -in 0, 3010
    if ($ok -eq [bool]$MustFail) { throw "test-msi: msiexec /$Action $(Split-Path -Leaf $Package) exited $($p.ExitCode) (log: $log)" }
}

function Get-Entries {
    @(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue |
        Where-Object DisplayName -eq 'PulseMap')
}

function Get-MsiVersion([string]$Package) {
    $i = New-Object -ComObject WindowsInstaller.Installer
    $db = $i.GetType().InvokeMember('OpenDatabase', 'InvokeMethod', $null, $i, @($Package, 0))
    $view = $db.GetType().InvokeMember('OpenView', 'InvokeMethod', $null, $db, @("SELECT Value FROM Property WHERE Property='ProductVersion'"))
    $view.GetType().InvokeMember('Execute', 'InvokeMethod', $null, $view, $null) | Out-Null
    $rec = $view.GetType().InvokeMember('Fetch', 'InvokeMethod', $null, $view, $null)
    $rec.GetType().InvokeMember('StringData', 'GetProperty', $null, $rec, 1)
}

function Test-Installed([string]$Version) {
    foreach ($f in $exe, (Join-Path $dir 'LICENSE.txt'), (Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\PulseMap.lnk')) {
        if (-not (Test-Path $f)) { throw "test-msi: $f isn't installed" }
    }
    $path = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment').Path -split ';'
    if ($path -notcontains $dir -and $path -notcontains "$dir\") { throw "test-msi: $dir isn't on the system PATH" }
    $e = Get-Entries
    if ($e.Count -ne 1 -or $e[0].DisplayVersion -ne $Version -or $e[0].Publisher -ne 'GamehunterKaan' -or $e[0].URLInfoAbout -ne 'https://github.com/GamehunterKaan/PulseMap') {
        throw "test-msi: Add/Remove Programs has $($e.Count) PulseMap entries: $($e | ForEach-Object { "$($_.DisplayVersion) $($_.URLInfoAbout)" })"
    }
    # Its icon is the logo's .ico, kept by Windows Installer (D167). ARPPRODUCTICON is published as
    # the product's ProductIcon, the cached file's path, not as the Uninstall key's DisplayIcon.
    $i = New-Object -ComObject WindowsInstaller.Installer
    $icon = $i.GetType().InvokeMember('ProductInfo', 'GetProperty', $null, $i, @($e[0].PSChildName, 'ProductIcon'))
    if (-not $icon -or -not (Test-Path -LiteralPath $icon) -or
        (Get-FileHash -LiteralPath $icon).Hash -ne (Get-FileHash -LiteralPath (Join-Path $PSScriptRoot 'icon/pulsemap.ico')).Hash) {
        throw "test-msi: Add/Remove Programs icon is '$icon', not scripts/icon/pulsemap.ico"
    }
    # --nope is refused before the crash monitor starts (D160), so no second process holds the exe.
    # The exe is windowed (D197(3)): only a waiting start sees its exit code.
    $p = Start-Process $exe -ArgumentList '--nope' -Wait -PassThru
    if ($p.ExitCode -ne 2) { throw "test-msi: pulsemap.exe --nope exited $($p.ExitCode), want 2" }
}

# D18: what the app writes in the profile survives every step.
$markers = @((Join-Path $env:APPDATA 'PulseMap\test-msi-marker.txt'), (Join-Path $env:LOCALAPPDATA 'PulseMap\logs\test-msi-marker.txt'))
foreach ($m in $markers) { New-Item -ItemType Directory -Force (Split-Path $m) | Out-Null; Set-Content $m 'kept (D18)' }

$v, $vNext = (Get-MsiVersion $Msi), (Get-MsiVersion $Next)
if (Get-Entries) { throw 'test-msi: PulseMap is already installed here' }

Invoke-Msiexec i $Msi
Test-Installed $v
Write-Host "test-msi: $v installed, on PATH, in Add/Remove Programs, the exe runs"

Invoke-Msiexec i $Next
Test-Installed $vNext
Write-Host "test-msi: upgraded to $vNext, one entry"

Invoke-Msiexec i $Msi -MustFail
Test-Installed $vNext
Write-Host "test-msi: the downgrade to $v is refused"

Invoke-Msiexec x $Next
if (Test-Path $dir) { throw "test-msi: $dir is still there after uninstall" }
if (Test-Path (Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\PulseMap.lnk')) { throw 'test-msi: the shortcut is still there' }
$path = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment').Path -split ';'
if ($path -contains $dir -or $path -contains "$dir\") { throw "test-msi: $dir is still on the system PATH" }
if (Get-Entries) { throw 'test-msi: the Add/Remove Programs entry is still there' }
foreach ($m in $markers) {
    if (-not (Test-Path $m)) { throw "test-msi: uninstall removed $m (D18)" }
    Remove-Item $m
}
Write-Host 'test-msi: uninstalled; settings and logs kept' -ForegroundColor Green
