# Installs a PulseMap MSI, checks it, upgrades it with PulseMap running, refuses the downgrade and
# uninstalls with PulseMap running, then checks nothing is left (D163).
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
    $script:log = Join-Path $Logs "$step-$Action-$(Split-Path -Leaf $Package).log"
    $p = Start-Process msiexec.exe -ArgumentList "/$Action", "`"$Package`"", '/qn', '/norestart', '/l*v!', "`"$log`"" -Wait -PassThru
    $ok = $p.ExitCode -in 0, 3010
    if ($ok -eq [bool]$MustFail) { throw "test-msi: msiexec /$Action $(Split-Path -Leaf $Package) exited $($p.ExitCode) (log: $log)" }
    $p.ExitCode
}

function Get-App { @(Get-Process pulsemap -ErrorAction SilentlyContinue | Where-Object Path -eq $exe) }

# Starts the installed PulseMap and waits for its window; with it runs its crash monitor (D160).
function Start-App {
    $p = Start-Process $exe -PassThru
    for ($t = 0; $t -lt 30 -and $p.MainWindowHandle -eq 0; $t++) {
        if ($p.HasExited) { throw "test-msi: pulsemap.exe exited $($p.ExitCode) instead of showing its window" }
        Start-Sleep -Milliseconds 500
        $p.Refresh()
    }
    if ($p.MainWindowHandle -eq 0) { throw 'test-msi: pulsemap.exe showed no window in 15 s' }
    Write-Host "test-msi: PulseMap is running ($((Get-App).Count) processes: the window and its crash monitor)"
}

# What msiexec did about the running app: its exit code, the processes left, Restart Manager's lines.
function Write-Outcome([string]$What, [int]$Code) {
    Write-Host "test-msi: $What with PulseMap running: msiexec exited $Code, $((Get-App).Count) PulseMap processes left"
    Select-String -LiteralPath $log -Pattern 'RESTART MANAGER|in use|reboot|MsiRMFilesInUse' |
        Select-Object -First 20 | ForEach-Object { Write-Host "   $($_.Line.Trim())" }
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
$os = Get-CimInstance Win32_OperatingSystem
Write-Host "test-msi: on $($os.Caption) $($os.Version), $env:PROCESSOR_ARCHITECTURE"

try {
    $null = Invoke-Msiexec i $Msi
    Test-Installed $v
    Write-Host "test-msi: $v installed, on PATH, in Add/Remove Programs, the exe runs"

    # With PulseMap open, Restart Manager closes it (no UI to ask), upgrades and starts it again,
    # without a reboot; the old processes are gone, so no crash dialog holds one open.
    Start-App
    $t0 = Get-Date
    $code = Invoke-Msiexec i $Next
    # The old crash monitor ends on its own once its window has gone, a moment later.
    for ($t = 0; $t -lt 20; $t++) {
        $app = Get-App
        if ($app -and -not ($app | Where-Object StartTime -lt $t0)) { break }
        Start-Sleep -Milliseconds 500
    }
    Write-Outcome "upgrade to $vNext" $code
    if ($code -ne 0 -or -not (Select-String -LiteralPath $log -Pattern 'Successfully shut down all applications' -SimpleMatch -Quiet) -or
        -not $app -or ($app | Where-Object StartTime -lt $t0)) {
        throw 'test-msi: the upgrade with PulseMap open did not close it, upgrade and start it again without a reboot'
    }
    Test-Installed $vNext
    Write-Host "test-msi: upgraded to $vNext, one entry"

    $null = Invoke-Msiexec i $Msi -MustFail
    Test-Installed $vNext
    Write-Host "test-msi: the downgrade to $v is refused"

    # Uninstalled with PulseMap open, it is removed without a reboot; the open copy runs on until
    # closed, and Windows deletes its moved file at the next restart.
    if (-not (Get-App)) { Start-App }
    $code = Invoke-Msiexec x $Next
    Write-Outcome 'uninstall' $code
    if ($code -ne 0) { throw "test-msi: the uninstall with PulseMap open exited $code, wanting a reboot" }
} finally {
    Get-App | Stop-Process -Force -ErrorAction SilentlyContinue
}
if (Test-Path $dir) { throw "test-msi: $dir is still there after uninstall: $(Get-ChildItem $dir -Name)" }
if (Get-ChildItem (Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs') -Filter 'PulseMap*' -ErrorAction SilentlyContinue) { throw 'test-msi: a PulseMap shortcut is still in the Start menu' }
$path = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment').Path -split ';'
if ($path -contains $dir -or $path -contains "$dir\") { throw "test-msi: $dir is still on the system PATH" }
if (Get-Entries) { throw 'test-msi: the Add/Remove Programs entry is still there' }
foreach ($m in $markers) {
    if (-not (Test-Path $m)) { throw "test-msi: uninstall removed $m (D18)" }
    Remove-Item $m
}
Write-Host 'test-msi: uninstalled; settings and logs kept' -ForegroundColor Green
