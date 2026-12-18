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
    $p
}

# The version a run of PulseMap logged on its first line ("pulsemap <version>, …"); its log is
# named with its pid (D160).
function Get-RunVersion($Process) {
    $f = Get-ChildItem (Join-Path $env:LOCALAPPDATA 'PulseMap\logs') -Filter "pulsemap-*-$($Process.Id).log"
    if (-not $f) { throw "test-msi: no log for pid $($Process.Id)" }
    $m = Select-String -LiteralPath $f[0].FullName -Pattern 'pulsemap (\S+), windows/' | Select-Object -First 1
    if (-not $m) { throw "test-msi: $($f[0].Name) doesn't name the version" }
    $m.Matches[0].Groups[1].Value
}

# PendingFileRenameOperations naming PulseMap's folder: what would need a reboot to finish.
function Get-PendingRenames {
    @((Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -ErrorAction SilentlyContinue).PendingFileRenameOperations |
        Where-Object { $_ -like "*$dir*" })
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

# Open with PulseMap (D219): HKLM's keys as the MSI writes them, read in the 64-bit view.
$hklm = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', 'Registry64')
$exts = '.pcap', '.pcapng'
$standIn = 'PulseMapTest.StandIn'
function Get-RegValue([string]$Key, [string]$Name = '') {
    $k = $hklm.OpenSubKey($Key)
    if ($k) { try { $k.GetValue($Name) } finally { $k.Dispose() } }
}
function Test-RegValueNames([string]$Key, [string]$Name) {
    $k = $hklm.OpenSubKey($Key)
    if ($k) { try { $k.GetValueNames() -contains $Name } finally { $k.Dispose() } } else { $false }
}

function Test-OpenWith {
    $cmd = "`"$exe`" `"%1`""
    $want = @{
        'Software\Classes\PulseMap.Capture\shell\open\command'           = $cmd
        'Software\Classes\PulseMap.Capture\DefaultIcon'                  = "`"$exe`",0"
        'Software\Classes\Applications\pulsemap.exe\shell\open\command'  = $cmd
    }
    foreach ($key in $want.Keys) {
        if ((Get-RegValue $key) -ne $want[$key]) { throw "test-msi: HKLM\$key is '$(Get-RegValue $key)', want '$($want[$key])'" }
    }
    foreach ($ext in $exts) {
        if (-not (Test-RegValueNames "Software\Classes\$ext\OpenWithProgids" 'PulseMap.Capture')) { throw "test-msi: $ext's OpenWithProgids lacks PulseMap.Capture" }
        if (-not (Test-RegValueNames 'Software\Classes\Applications\pulsemap.exe\SupportedTypes' $ext)) { throw "test-msi: SupportedTypes lacks $ext" }
        if ((Get-RegValue 'Software\PulseMap\Capabilities\FileAssociations' $ext) -ne 'PulseMap.Capture') { throw "test-msi: Capabilities\FileAssociations\$ext isn't PulseMap.Capture" }
    }
    if ((Get-RegValue 'Software\RegisteredApplications' 'PulseMap') -ne 'Software\PulseMap\Capabilities') { throw 'test-msi: RegisteredApplications\PulseMap is missing or wrong' }
    Test-StandIn
}

# The extensions' own handler is never written: the stand-in set before installing stays.
function Test-StandIn {
    foreach ($ext in $exts) {
        if ((Get-RegValue "Software\Classes\$ext") -ne $standIn) { throw "test-msi: $ext's handler is '$(Get-RegValue "Software\Classes\$ext")', not the stand-in $standIn" }
    }
}

function Test-OpenWithGone {
    foreach ($key in 'Software\Classes\PulseMap.Capture', 'Software\Classes\Applications\pulsemap.exe', 'Software\PulseMap\Capabilities') {
        if ($k = $hklm.OpenSubKey($key)) { $k.Dispose(); throw "test-msi: HKLM\$key is still there after uninstall" }
    }
    foreach ($ext in $exts) {
        if (Test-RegValueNames "Software\Classes\$ext\OpenWithProgids" 'PulseMap.Capture') { throw "test-msi: $ext's OpenWithProgids still names PulseMap.Capture" }
    }
    if (Test-RegValueNames 'Software\RegisteredApplications' 'PulseMap') { throw 'test-msi: RegisteredApplications\PulseMap is still there' }
    Test-StandIn
}

# A capture in a folder with spaces opens through the ProgID's command, run as the shell runs it:
# its window then names the capture.
function Test-OpenCapture {
    $folder = Join-Path ([IO.Path]::GetTempPath()) 'Pulse Map test'
    New-Item -ItemType Directory -Force $folder | Out-Null
    $capture = Join-Path $folder 'a capture.pcap'
    Copy-Item (Join-Path $PSScriptRoot '..\testdata\small.pcap') $capture
    $cmd = Get-RegValue 'Software\Classes\PulseMap.Capture\shell\open\command'
    if ($cmd -notmatch '^"([^"]+)" (.+)$') { throw "test-msi: can't read the command '$cmd'" }
    $p = Start-Process $Matches[1] -ArgumentList $Matches[2].Replace('%1', $capture) -PassThru
    $title = "a capture.pcap $([char]0x2014) PulseMap"
    for ($t = 0; $t -lt 30 -and $p.MainWindowTitle -ne $title; $t++) {
        if ($p.HasExited) { throw "test-msi: opening '$capture' exited $($p.ExitCode)" }
        Start-Sleep -Milliseconds 500
        $p.Refresh()
    }
    if ($p.MainWindowTitle -ne $title) { throw "test-msi: opening '$capture' shows '$($p.MainWindowTitle)', not '$title'" }
    Write-Host "test-msi: '$capture' opens through the ProgID's command"
}

# D18: what the app writes in the profile survives every step.
$markers = @((Join-Path $env:APPDATA 'PulseMap\test-msi-marker.txt'), (Join-Path $env:LOCALAPPDATA 'PulseMap\logs\test-msi-marker.txt'))
foreach ($m in $markers) { New-Item -ItemType Directory -Force (Split-Path $m) | Out-Null; Set-Content $m 'kept (D18)' }

$v, $vNext = (Get-MsiVersion $Msi), (Get-MsiVersion $Next)
if (Get-Entries) { throw 'test-msi: PulseMap is already installed here' }
$os = Get-CimInstance Win32_OperatingSystem
Write-Host "test-msi: on $($os.Caption) $($os.Version), $env:PROCESSOR_ARCHITECTURE"

# A stand-in handler for both extensions, as Wireshark's would be; put back as it was at the end.
$saved = @{}
foreach ($ext in $exts) {
    $k = $hklm.CreateSubKey("Software\Classes\$ext")
    $saved[$ext] = @{ Existed = $k.GetValueNames() -contains ''; Value = $k.GetValue('') }
    $k.SetValue('', $standIn)
    $k.Dispose()
}

try {
    $null = Invoke-Msiexec i $Msi
    Test-Installed $v
    Test-OpenWith
    Write-Host "test-msi: $v installed, on PATH, in Add/Remove Programs, under Open with, the exe runs"

    # With PulseMap open, the upgrade completes without a reboot and leaves the open copy running:
    # Restart Manager finds nothing to close, as the old product's exe is moved aside (deleted at
    # the next restart) and the new one installed beside it. The next start is the new version.
    $old = Start-App
    $oldVersion = Get-RunVersion $old
    $before = @(Get-App | ForEach-Object Id)
    $code = Invoke-Msiexec i $Next
    Write-Outcome "upgrade to $vNext" $code
    $kept = @(Get-App | Where-Object Id -in $before)
    if ($code -ne 0 -or $kept.Count -ne $before.Count) {
        throw "test-msi: the upgrade with PulseMap open exited $code and left $($kept.Count) of its $($before.Count) processes running"
    }
    if ($pending = Get-PendingRenames) { throw "test-msi: the upgrade left renames for the next restart: $pending" }
    Test-Installed $vNext
    # The exe on disk is the new build (package.ps1 stamps the test's newer one "+next"): a second
    # start runs it, while the open copy still runs the old one.
    $new = Start-App
    $newVersion = Get-RunVersion $new
    if ($oldVersion -like '*+next' -or $newVersion -ne "$oldVersion+next") {
        throw "test-msi: before the upgrade PulseMap ran $oldVersion, after it $newVersion"
    }
    Write-Host "test-msi: the open copy runs on as $oldVersion; started again it is $newVersion"
    Test-OpenWith
    Test-OpenCapture
    Write-Host "test-msi: upgraded to $vNext, one entry"

    $null = Invoke-Msiexec i $Msi -MustFail
    Test-Installed $vNext
    Write-Host "test-msi: the downgrade to $v is refused"

    # Uninstalled with PulseMap open (still the copy from before the upgrade), it is removed
    # without a reboot; the open copy runs on until closed, its moved exe deleted at the next restart.
    if (-not (Get-App)) { $null = Start-App }
    $code = Invoke-Msiexec x $Next
    Write-Outcome 'uninstall' $code
    if ($code -ne 0) { throw "test-msi: the uninstall with PulseMap open exited $code, wanting a reboot" }
    if ($pending = Get-PendingRenames) { throw "test-msi: the uninstall left renames for the next restart: $pending" }
    Test-OpenWithGone
} finally {
    Get-App | Stop-Process -Force -ErrorAction SilentlyContinue
    foreach ($ext in $exts) {
        $k = $hklm.CreateSubKey("Software\Classes\$ext")
        if ($saved[$ext].Existed) { $k.SetValue('', $saved[$ext].Value) } else { $k.DeleteValue('', $false) }
        $k.Dispose()
    }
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
