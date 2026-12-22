# Installs a PulseMap MSI, checks it, has an upgrade fail and checks the MSI is still there (D333),
# upgrades it with PulseMap running, refuses the downgrade and uninstalls with PulseMap running,
# then checks nothing is left (D163).
# Needs an elevated shell: CI's runners are. Never run it where a PulseMap install matters.
# With -Previous, an older build is installed first and -Msi upgrades it: an existing handler it
# took must open its files again (D260).
# Usage: pwsh scripts/test-msi.ps1 -Msi <x.msi> -Next <one patch newer.msi> -Broken <newer, fails to install.msi> [-Previous <older.msi>] [-Logs msi-logs]
param(
    [Parameter(Mandatory)][string]$Msi,
    [Parameter(Mandatory)][string]$Next,
    [Parameter(Mandatory)][string]$Broken,
    [string]$Previous,
    [string]$Logs = 'msi-logs'
)
$ErrorActionPreference = 'Stop'
$Msi, $Next, $Broken = (Resolve-Path $Msi).Path, (Resolve-Path $Next).Path, (Resolve-Path $Broken).Path
if ($Previous) { $Previous = (Resolve-Path $Previous).Path }
New-Item -ItemType Directory -Force $Logs | Out-Null
$dir = Join-Path $env:ProgramFiles 'PulseMap'
$exe = Join-Path $dir 'pulsemap.exe'
$step = 0

# 3010 (done, restart needed) counts as success only with -MayReboot (D261). With -MustFail it must
# fail for that reason: exit 1603, with the given text in its log, so that a busy Windows Installer
# (1618) or an unreadable package (1619) doesn't pass for it.
function Invoke-Msiexec([string]$Action, [string]$Package, [string]$MustFail, [switch]$MayReboot) {
    $script:step++
    $script:log = Join-Path $Logs "$step-$Action-$(Split-Path -Leaf $Package).log"
    $p = Start-Process msiexec.exe -ArgumentList "/$Action", "`"$Package`"", '/qn', '/norestart', '/l*v!', "`"$log`"" -Wait -PassThru
    $ok = if ($MustFail) { $p.ExitCode -eq 1603 -and (Select-String -LiteralPath $log -SimpleMatch $MustFail -Quiet) }
        else { $p.ExitCode -eq 0 -or ($MayReboot -and $p.ExitCode -eq 3010) }
    if (-not $ok) { throw "test-msi: msiexec /$Action $(Split-Path -Leaf $Package) exited $($p.ExitCode) (log: $log)" }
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

function Get-MsiVersion([string]$Package) { Get-MsiProperty $Package 'ProductVersion' }

function Get-MsiProperty([string]$Package, [string]$Name) {
    $i = New-Object -ComObject WindowsInstaller.Installer
    $db = $i.GetType().InvokeMember('OpenDatabase', 'InvokeMethod', $null, $i, @($Package, 0))
    $view = $db.GetType().InvokeMember('OpenView', 'InvokeMethod', $null, $db, @("SELECT Value FROM Property WHERE Property='$Name'"))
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
$later = 'PulseMapTest.Later'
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
        # Not in the extension's OpenWithProgids: a second handler there leaves an extension with
        # no user choice undecided, and the shell opened PulseMap instead of its handler (#52).
        if (Test-RegValueNames "Software\Classes\$ext\OpenWithProgids" 'PulseMap.Capture') { throw "test-msi: $ext's OpenWithProgids names PulseMap.Capture" }
        if (-not (Test-RegValueNames 'Software\Classes\Applications\pulsemap.exe\SupportedTypes' $ext)) { throw "test-msi: SupportedTypes lacks $ext" }
        if ((Get-RegValue 'Software\PulseMap\Capabilities\FileAssociations' $ext) -ne 'PulseMap.Capture') { throw "test-msi: Capabilities\FileAssociations\$ext isn't PulseMap.Capture" }
    }
    if ((Get-RegValue 'Software\RegisteredApplications' 'PulseMap') -ne 'Software\PulseMap\Capabilities') { throw 'test-msi: RegisteredApplications\PulseMap is missing or wrong' }
}

# The extensions' own handlers (D250), HKLM's default values ($null for none), and what Windows
# makes of them: the ProgID a double-click opens, and whether Open with recommends PulseMap. A
# $null handler must not resolve to PulseMap. Keys alone passed while Windows opened PulseMap (#52).
function Test-Handlers([string]$When, [hashtable]$Want, [switch]$Installed) {
    foreach ($ext in $exts) {
        $got = Get-RegValue "Software\Classes\$ext"
        # "$x": a missing key gives no output, which [string] leaves $null.
        if ("$got" -ne "$($Want[$ext])") { throw "test-msi: $When, $ext's handler is '$got', want '$($Want[$ext])'" }
        $resolved, $recommended = & pwsh -NoProfile -File (Join-Path $PSScriptRoot 'assoc-query.ps1') $ext
        if ($Want[$ext] ? $resolved -ne $Want[$ext] : $resolved -eq 'PulseMap.Capture') {
            throw "test-msi: $When, a double-click on $ext opens '$resolved', want '$($Want[$ext] ?? 'anything but PulseMap')'"
        }
        if ($Installed.IsPresent -ne (($recommended -split ',') -contains 'pulsemap.exe')) {
            throw "test-msi: $When, Open with recommends '$recommended' for $ext"
        }
        Write-Host "test-msi: $When, $ext opens with $resolved; Open with recommends $recommended"
    }
}
# No handler: no default value, and the key itself gone where it holds nothing else.
function Set-Handler([string]$Ext, $Value) {
    $k = $hklm.CreateSubKey("Software\Classes\$Ext")
    if ($null -eq $Value) { $k.DeleteValue('', $false) } else { $k.SetValue('', $Value) }
    $empty = $k.ValueCount -eq 0 -and $k.SubKeyCount -eq 0
    $k.Dispose()
    if ($empty) { $hklm.DeleteSubKey("Software\Classes\$Ext") }
}

function Test-OpenWithGone {
    foreach ($key in 'Software\Classes\PulseMap.Capture', 'Software\Classes\Applications\pulsemap.exe', 'Software\PulseMap\Capabilities') {
        if ($k = $hklm.OpenSubKey($key)) { $k.Dispose(); throw "test-msi: HKLM\$key is still there after uninstall" }
    }
    foreach ($ext in $exts) {
        if (Test-RegValueNames "Software\Classes\$ext\OpenWithProgids" 'PulseMap.Capture') { throw "test-msi: $ext's OpenWithProgids still names PulseMap.Capture" }
    }
    if (Test-RegValueNames 'Software\RegisteredApplications' 'PulseMap') { throw 'test-msi: RegisteredApplications\PulseMap is still there' }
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

# D250's cases: .pcap has a handler before install (a stand-in, as Wireshark's would be), which
# stays; .pcapng has none, so PulseMap takes it and uninstall gives it back to none; a last install
# shows a handler set after PulseMap's surviving its uninstall. Both put back as they were at the end.
$saved = @{}
foreach ($ext in $exts) {
    if (Get-ItemProperty "HKCU:\Software\Classes\$ext" -Name '(default)' -ErrorAction SilentlyContinue) { throw "test-msi: HKCU gives $ext a handler here, so the cases can't run" }
    $k = $hklm.CreateSubKey("Software\Classes\$ext")
    $saved[$ext] = @{ Existed = $k.GetValueNames() -contains ''; Value = $k.GetValue('') }
    $k.Dispose()
}
# The stand-ins are real ProgIDs, so Windows resolves them; .pcap's is resolved once before
# install, as a handler in use would have been.
foreach ($id in $standIn, $later) {
    $k = $hklm.CreateSubKey("Software\Classes\$id\shell\open\command")
    $k.SetValue('', "`"$env:windir\System32\where.exe`" `"%1`"")
    $k.Dispose()
}
Set-Handler '.pcap' $standIn
Set-Handler '.pcapng' $null
$resolved = (& pwsh -NoProfile -File (Join-Path $PSScriptRoot 'assoc-query.ps1') '.pcap')[0]
if ($resolved -ne $standIn) { throw "test-msi: before install .pcap opens '$resolved', not $standIn" }
$pcapngKeyGone = -not ($k = $hklm.OpenSubKey('Software\Classes\.pcapng'))
if ($k) { $k.Dispose() }
# The handler searches are secure properties: under UAC the elevated server drops any other
# property the unelevated client's AppSearch set, and an unset one reads as "no handler".
$secure = (Get-MsiProperty $Msi 'SecureCustomProperties') -split ';'
foreach ($n in 'PCAP_HKLM', 'PCAP_HKCU', 'PCAPNG_HKLM', 'PCAPNG_HKCU') {
    if ($secure -notcontains $n) { throw "test-msi: $n isn't in SecureCustomProperties ($($secure -join ';'))" }
}
$taken = @{ '.pcap' = $standIn; '.pcapng' = 'PulseMap.Capture' }

try {
    if ($Previous) {
        $null = Invoke-Msiexec i $Previous
        $was = (& pwsh -NoProfile -File (Join-Path $PSScriptRoot 'assoc-query.ps1') '.pcap')[0]
        Write-Host "test-msi: $(Get-MsiVersion $Previous) installed first; with it .pcap opens with $was; $v upgrades it"
    }
    $null = Invoke-Msiexec i $Msi
    Test-Installed $v
    Test-OpenWith
    Test-Handlers 'after install' $taken -Installed
    Write-Host "test-msi: $v installed, on PATH, in Add/Remove Programs, under Open with, the exe runs; .pcapng taken, .pcap's handler kept"

    # An upgrade that fails, here at its very end, leaves the installed version as it was (D333).
    $null = Invoke-Msiexec i $Broken -MustFail 'CustomAction FailInstall returned actual error code 1'
    Test-Installed $v
    Test-OpenWith
    Test-Handlers 'after a failed upgrade' $taken -Installed
    Write-Host "test-msi: a failed upgrade leaves $v installed"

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
    Test-Handlers 'after the upgrade' $taken -Installed
    Test-OpenCapture
    Write-Host "test-msi: upgraded to $vNext, one entry"

    $null = Invoke-Msiexec i $Msi -MustFail 'A newer PulseMap is already installed.'
    Test-Installed $vNext
    Write-Host "test-msi: the downgrade to $v is refused"

    # Uninstalled with PulseMap open (still the copy from before the upgrade), it is removed
    # without a reboot; the open copy runs on until closed, its moved exe deleted at the next restart.
    # Windows Installer may instead leave the open exe in place, deleted at the next restart, and
    # exit 3010 (D261; seen on arm64 with v1.0.0): then everything else must be gone and the exe
    # named for deletion.
    if (-not (Get-App)) { $null = Start-App }
    $code = Invoke-Msiexec x $Next -MayReboot
    Write-Outcome 'uninstall' $code
    $pending = Get-PendingRenames
    if ($code -eq 3010) {
        $left = @(Get-ChildItem $dir -Recurse -Name -ErrorAction SilentlyContinue)
        if (($left -join ',') -ne 'pulsemap.exe' -or -not ($pending -like "*$exe")) {
            throw "test-msi: the uninstall with PulseMap open exited 3010, leaving '$($left -join ', ')' with renames for the next restart: $pending"
        }
        Write-Host 'test-msi: the open pulsemap.exe stays until the next restart, everything else is gone (D261)'
        # The rest reinstalls into the same folder: close the open copy, whose exe would be in use.
        Get-App | Stop-Process -Force
        for ($t = 0; $t -lt 20 -and (Get-App); $t++) { Start-Sleep -Milliseconds 500 }
    } elseif ($pending) { throw "test-msi: the uninstall left renames for the next restart: $pending" }
    Test-OpenWithGone
    Test-Handlers 'after uninstall' @{ '.pcap' = $standIn; '.pcapng' = $null }
    # Where PulseMap took .pcapng, its key may stay, empty (D260): it resolves as no key does.
    if ($pcapngKeyGone -and ($k = $hklm.OpenSubKey('Software\Classes\.pcapng'))) {
        $left = "$($k.GetValueNames() -join ',') / $($k.GetSubKeyNames() -join ',')"; $empty = $k.ValueCount -eq 0 -and $k.SubKeyCount -eq 0; $k.Dispose()
        if (-not $empty) { throw "test-msi: uninstall left values in an HKLM .pcapng key that wasn't there before: $left" }
    }
    Write-Host 'test-msi: uninstalled; .pcapng has no handler again, .pcap keeps its own'

    # A handler another program sets after PulseMap's survives PulseMap's uninstall.
    $null = Invoke-Msiexec i $Msi
    Test-Handlers 'after installing again' $taken -Installed
    Set-Handler '.pcapng' $later
    $null = Invoke-Msiexec x $Msi
    Test-OpenWithGone
    Test-Handlers 'after uninstalling again' @{ '.pcap' = $standIn; '.pcapng' = $later }
    Write-Host 'test-msi: a handler set after install is kept through uninstall'
} finally {
    Get-App | Stop-Process -Force -ErrorAction SilentlyContinue
    foreach ($ext in $exts) { Set-Handler $ext $(if ($saved[$ext].Existed) { $saved[$ext].Value } else { $null }) }
    foreach ($id in $standIn, $later) { $hklm.DeleteSubKeyTree("Software\Classes\$id", $false) }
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
