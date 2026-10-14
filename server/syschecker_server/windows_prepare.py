"""PowerShell-Skript zum Vorbereiten eines Windows-Templates (wird von windows.prepare_template_ps1 gefüllt)."""

PREPARE = r"""#Requires -RunAsAdministrator
# syschecker: Windows-Template vorbereiten (__EDITION_NAME__) – von syschecker erzeugt.
#
# In der Template-VM als Administrator ausführen (Anleitung: docs/windows.md):
#   powershell.exe -ExecutionPolicy Bypass -File .\prepare-template.ps1 [-ProductKey XXXXX-…] [-NoSysprep]
#
# Vorher installiert: Windows-Updates, virtio-win-guest-tools (Treiber + QEMU-Guest-Agent), cloudbase-init.
# Das Skript: Store-Apps entfernen, erste Anmeldung beschleunigen, Ballast abschalten, Energie, Ping/RDP, QEMU-GA,
# syschecker-CA, cloudbase-init + syschecker-Bootstrap, Antwortdatei, Bereinigung, sysprep.
param([switch]$NoSysprep, [string]$ProductKey = '')
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$Edition = __EDITION__
$ClientAdmin = __CLIENT_ADMIN__
$CaPem = __CA_PEM__
$Unattend = __UNATTEND__
$Bootstrap = __BOOTSTRAP__
$State = Join-Path $env:ProgramData 'syschecker'
New-Item -ItemType Directory -Force -Path $State | Out-Null
function Say([string]$m) { Write-Host "==> $m" -ForegroundColor Cyan }
function Warn([string]$m) { Write-Host "  ! $m" -ForegroundColor Yellow }
function Set-Reg([string]$Path, [string]$Name, $Value, [string]$Type = 'DWord') {
    try {
        if (-not (Test-Path $Path)) { New-Item -Path $Path -Force | Out-Null }
        New-ItemProperty -Path $Path -Name $Name -Value $Value -PropertyType $Type -Force | Out-Null
    } catch { Warn "$Path\$Name nicht gesetzt: $($_.Exception.Message)" }
}

# Store-Apps, die entfernt werden (für alle Benutzer und für neue Profile). Anpassen, wenn etwas bleiben soll.
# Bleiben immer: App Installer (winget), Store, Rechner, Editor, Fotos, Paint, Snipping Tool, Terminal, Sicherheit.
$RemoveApps = @(
    'Microsoft.BingNews', 'Microsoft.BingWeather', 'Microsoft.BingSearch', 'Microsoft.GamingApp', 'Microsoft.Xbox*',
    'Microsoft.XboxGameOverlay', 'Microsoft.XboxGamingOverlay', 'Microsoft.XboxIdentityProvider',
    'Microsoft.XboxSpeechToTextOverlay', 'Microsoft.Xbox.TCUI', 'Microsoft.ZuneMusic', 'Microsoft.ZuneVideo',
    'Microsoft.MicrosoftSolitaireCollection', 'Microsoft.People', 'Microsoft.WindowsMaps', 'Microsoft.GetHelp',
    'Microsoft.Getstarted', 'Microsoft.Todos', 'Microsoft.PowerAutomateDesktop', 'Microsoft.YourPhone',
    'Microsoft.windowscommunicationsapps', 'Microsoft.OutlookForWindows', 'Microsoft.MicrosoftOfficeHub',
    'Microsoft.Copilot', 'Microsoft.Windows.Ai.Copilot.Provider', 'Microsoft.WindowsFeedbackHub',
    'Microsoft.549981C3F5F10', 'Microsoft.MixedReality.Portal', 'Microsoft.SkypeApp', 'Microsoft.Wallet',
    'Microsoft.Messaging', 'Microsoft.OneConnect', 'Microsoft.Print3D', 'Microsoft.Microsoft3DViewer',
    'Microsoft.Windows.DevHome', 'MicrosoftCorporationII.MicrosoftFamily', 'MicrosoftCorporationII.QuickAssist',
    'Clipchamp.Clipchamp', 'MicrosoftTeams', 'MSTeams', 'Microsoft.MicrosoftJournal', 'Microsoft.Edge.GameAssist'
)

# --- 0. Voraussetzungen ---------------------------------------------------------------------------------------
$cb = Join-Path $env:ProgramFiles 'Cloudbase Solutions\Cloudbase-Init'
if (-not (Test-Path $cb)) {
    throw 'cloudbase-init ist nicht installiert (https://cloudbase.it/cloudbase-init/) – erst installieren, dann dieses Skript erneut starten.'
}
if (-not (Get-Service QEMU-GA -ErrorAction SilentlyContinue)) {
    Warn 'QEMU-Guest-Agent fehlt – virtio-win-guest-tools.exe von der virtio-win-ISO installieren (sonst kennt Proxmox die IP nicht).'
}
if ($ProductKey -and $ProductKey -notmatch '^[A-Z0-9]{5}(-[A-Z0-9]{5}){4}$') { throw 'Produktschlüssel: XXXXX-XXXXX-XXXXX-XXXXX-XXXXX' }

# --- 1. Passwort für das lokale Administrator-Konto -------------------------------------------------------------
Say ("Passwort für das lokale Administrator-Konto der neuen VMs" + $(if ($Edition -eq 'win11') { " (Administrator und $ClientAdmin)" } else { '' }))
Write-Host '    Mit Domäne und LAPS ersetzt Windows LAPS es nach dem Beitritt durch ein eigenes je VM.'
$s1 = Read-Host '    Passwort' -AsSecureString
$s2 = Read-Host '    wiederholen' -AsSecureString
$p1 = [Runtime.InteropServices.Marshal]::PtrToStringBSTR([Runtime.InteropServices.Marshal]::SecureStringToBSTR($s1))
$p2 = [Runtime.InteropServices.Marshal]::PtrToStringBSTR([Runtime.InteropServices.Marshal]::SecureStringToBSTR($s2))
if ($p1 -ne $p2) { throw 'Passwörter stimmen nicht überein' }
if ($p1.Length -lt 12) { throw 'Passwort: mindestens 12 Zeichen' }
$enc = { param($pw, $suffix) [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($pw + $suffix)) }
$xml = $Unattend.Replace('__ADMIN_PASSWORD__', (& $enc $p1 'AdministratorPassword')).Replace('__USER_PASSWORD__', (& $enc $p1 'Password'))
if ($ProductKey) { $xml = $xml.Replace('<!--PRODUCTKEY-->', "`r`n      <ProductKey>$ProductKey</ProductKey>") }
$p1 = $null; $p2 = $null

# --- 2. Store-Apps entfernen ------------------------------------------------------------------------------------
Say 'Entferne überflüssige Store-Apps (für alle Benutzer und neue Profile)'
$provisioned = Get-AppxProvisionedPackage -Online
foreach ($a in $RemoveApps) {
    foreach ($pkg in @(Get-AppxPackage -AllUsers -Name $a -ErrorAction SilentlyContinue)) {
        try { Remove-AppxPackage -Package $pkg.PackageFullName -AllUsers -ErrorAction Stop; Write-Host "    - $($pkg.Name)" }
        catch { Warn "$($pkg.Name): $($_.Exception.Message)" }
    }
    foreach ($pp in @($provisioned | Where-Object { $_.DisplayName -like $a })) {
        try { Remove-AppxProvisionedPackage -Online -PackageName $pp.PackageName -ErrorAction Stop | Out-Null }
        catch { Warn "$($pp.DisplayName): $($_.Exception.Message)" }
    }
}

# --- 3. Erste Anmeldung beschleunigen, Ballast abschalten -------------------------------------------------------
Say 'Erste Anmeldung beschleunigen (keine Begrüßungsanimation, keine Werbe-Apps, kein OneDrive-Setup)'
Set-Reg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'EnableFirstLogonAnimation' 0
Set-Reg 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' 'EnableFirstLogonAnimation' 0
Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CloudContent' 'DisableWindowsConsumerFeatures' 1
Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CloudContent' 'DisableConsumerAccountStateContent' 1
Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CloudContent' 'DisableSoftLanding' 1
Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\OOBE' 'DisablePrivacyExperience' 1
Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsCopilot' 'TurnOffWindowsCopilot' 1
Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Edge' 'HideFirstRunExperience' 1
Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Windows Chat' 'ChatIcon' 3
Set-Reg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Communications' 'ConfigureChatAutoInstall' 0
if ($Edition -eq 'server') {
    Set-Reg 'HKLM:\SOFTWARE\Microsoft\ServerManager' 'DoNotOpenServerManagerAtLogon' 1
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Server\ServerManager' 'DoNotOpenAtLogon' 1
}
# Standardprofil (Vorlage für jedes neue Benutzerprofil)
$hive = Join-Path $env:SystemDrive 'Users\Default\NTUSER.DAT'
cmd.exe /c "reg.exe load HKU\SyscheckerDefault `"$hive`" >nul 2>&1"
if ($LASTEXITCODE -eq 0) {
    cmd.exe /c 'reg.exe delete HKU\SyscheckerDefault\Software\Microsoft\Windows\CurrentVersion\Run /v OneDriveSetup /f >nul 2>&1'
    foreach ($v in 'ContentDeliveryAllowed', 'OemPreInstalledAppsEnabled', 'PreInstalledAppsEnabled', 'SilentInstalledAppsEnabled',
                   'SystemPaneSuggestionsEnabled', 'SubscribedContent-310093Enabled', 'SubscribedContent-338388Enabled',
                   'SubscribedContent-338389Enabled', 'SubscribedContent-353698Enabled') {
        cmd.exe /c "reg.exe add HKU\SyscheckerDefault\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager /v $v /t REG_DWORD /d 0 /f >nul 2>&1"
    }
    cmd.exe /c 'reg.exe add HKU\SyscheckerDefault\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced /v TaskbarMn /t REG_DWORD /d 0 /f >nul 2>&1'
    [gc]::Collect(); Start-Sleep -Seconds 1
    cmd.exe /c 'reg.exe unload HKU\SyscheckerDefault >nul 2>&1'
} else { Warn 'Standardprofil nicht geladen – OneDrive-Setup bleibt beim ersten Anmelden' }

# --- 4. Energie ------------------------------------------------------------------------------------------------
Say 'Energie: Höchstleistung, kein Ruhezustand, Bildschirm/Standby nie'
powercfg.exe /setactive 8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c | Out-Null
powercfg.exe /hibernate off | Out-Null
powercfg.exe /change standby-timeout-ac 0 | Out-Null
powercfg.exe /change monitor-timeout-ac 0 | Out-Null

# --- 5. Ping, Remotedesktop, QEMU-Guest-Agent ------------------------------------------------------------------
Say 'Ping und Remotedesktop (mit NLA) freigeben, QEMU-Guest-Agent automatisch starten'
cmd.exe /c 'netsh advfirewall firewall delete rule name="syschecker: Ping (ICMPv4)" >nul 2>&1'
cmd.exe /c 'netsh advfirewall firewall delete rule name="syschecker: Ping (ICMPv6)" >nul 2>&1'
netsh advfirewall firewall add rule name="syschecker: Ping (ICMPv4)" protocol=icmpv4:8,any dir=in action=allow profile=any | Out-Null
netsh advfirewall firewall add rule name="syschecker: Ping (ICMPv6)" protocol=icmpv6:128,any dir=in action=allow profile=any | Out-Null
Set-ItemProperty 'HKLM:\System\CurrentControlSet\Control\Terminal Server' -Name fDenyTSConnections -Value 0
Set-ItemProperty 'HKLM:\System\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' -Name UserAuthentication -Value 1
Enable-NetFirewallRule -Group '@FirewallAPI.dll,-28752'
if (Get-Service QEMU-GA -ErrorAction SilentlyContinue) { Set-Service QEMU-GA -StartupType Automatic }

# --- 6. syschecker-CA ------------------------------------------------------------------------------------------
if ($CaPem) {
    Say 'Interne CA von syschecker als vertrauenswürdig eintragen (HTTPS zum syschecker-Server)'
    $caFile = Join-Path $State 'syschecker-ca.crt'
    Set-Content -Path $caFile -Value $CaPem -Encoding Ascii
    Import-Certificate -FilePath $caFile -CertStoreLocation Cert:\LocalMachine\Root | Out-Null
}

# --- 7. cloudbase-init und syschecker-Bootstrap ----------------------------------------------------------------
Say 'cloudbase-init einrichten: Name, Netzwerk und Plattengröße aus Proxmox, danach syschecker-Einrichtung'
$conf = @"
[DEFAULT]
username=Admin
groups=Administrators
inject_user_password=false
config_drive_raw_hhd=true
config_drive_cdrom=true
config_drive_vfat=true
bsdtar_path=$cb\bin\bsdtar.exe
mtools_path=$cb\bin\
verbose=true
debug=false
logdir=$cb\log\
logfile=cloudbase-init.log
default_log_levels=comtypes=INFO,suds=INFO,iso8601=WARN,requests=WARN
mtu_use_dhcp_config=true
ntp_use_dhcp_config=true
local_scripts_path=$cb\LocalScripts\
metadata_services=cloudbaseinit.metadata.services.configdrive.ConfigDriveService
plugins=cloudbaseinit.plugins.common.mtu.MTUPlugin,cloudbaseinit.plugins.common.sethostname.SetHostNamePlugin,cloudbaseinit.plugins.common.networkconfig.NetworkConfigPlugin,cloudbaseinit.plugins.windows.extendvolumes.ExtendVolumesPlugin,cloudbaseinit.plugins.common.localscripts.LocalScriptsPlugin
netbios_host_name_compatibility=true
allow_reboot=true
stop_service_on_exit=false
check_latest_version=false
first_logon_behaviour=no
"@
Set-Content -Path (Join-Path $cb 'conf\cloudbase-init.conf') -Value $conf -Encoding Ascii
New-Item -ItemType Directory -Force -Path (Join-Path $cb 'LocalScripts') | Out-Null
Set-Content -Path (Join-Path $cb 'LocalScripts\syschecker.ps1') -Value $Bootstrap -Encoding UTF8
Set-Service cloudbase-init -StartupType Automatic

# --- 8. Antwortdatei und Aufräumen nach der Einrichtung ---------------------------------------------------------
$ua = Join-Path $State 'unattend.xml'
Set-Content -Path $ua -Value $xml -Encoding UTF8
$scripts = Join-Path $env:windir 'Setup\Scripts'
New-Item -ItemType Directory -Force -Path $scripts | Out-Null
$sc = Join-Path $scripts 'SetupComplete.cmd'
$lines = "@rem syschecker: Antwortdatei (enthält Passwörter) nach der Einrichtung löschen`r`n" +
         "del /q /f `"%WINDIR%\Panther\unattend.xml`" `"%WINDIR%\Panther\Unattend\unattend.xml`" `"%ProgramData%\syschecker\unattend.xml`" 2>nul`r`n"
if ((Test-Path $sc) -and -not ((Get-Content $sc -Raw) -match 'syschecker')) { Add-Content -Path $sc -Value $lines -Encoding Ascii }
elseif (-not (Test-Path $sc)) { Set-Content -Path $sc -Value ("@echo off`r`n" + $lines) -Encoding Ascii }

# --- 9. Bereinigen -----------------------------------------------------------------------------------------------
Say 'Komponentenspeicher bereinigen und Platz freigeben (dauert einige Minuten) – macht jeden Klon kleiner'
Dism.exe /Online /Cleanup-Image /StartComponentCleanup /ResetBase | Out-Null
Remove-Item -Recurse -Force -ErrorAction SilentlyContinue "$env:TEMP\*", "$env:windir\Temp\*"
try { Optimize-Volume -DriveLetter ($env:SystemDrive.TrimEnd(':')) -ReTrim -ErrorAction Stop | Out-Null } catch { }

# --- 10. sysprep -------------------------------------------------------------------------------------------------
$cmd = "$env:windir\System32\Sysprep\sysprep.exe /generalize /oobe /shutdown /unattend:$ua"
if ($NoSysprep) {
    Say "Fertig. Später sysprep starten mit:`n    $cmd"
    exit 0
}
$answer = Read-Host 'Jetzt sysprep ausführen (die VM fährt danach herunter)? [j/n]'
if ($answer -match '^[jJyY]') {
    Say 'sysprep läuft – danach die VM in Proxmox in ein Template umwandeln und NICHT mehr starten.'
    & "$env:windir\System32\Sysprep\sysprep.exe" /generalize /oobe /shutdown "/unattend:$ua"
} else {
    Say "sysprep nicht gestartet. Später:`n    $cmd"
}
"""
