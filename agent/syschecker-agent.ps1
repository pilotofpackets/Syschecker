# syschecker-Windows-Agent – meldet das Inventar an den syschecker-Server und führt freigegebene Jobs aus.
#
# Läuft als geplante Aufgabe „syschecker-agent“ unter SYSTEM (beim Start und alle 5 Minuten als Wächter; läuft er
# schon, startet keine zweite Instanz). Kein Dienst, kein offener Port: der Agent fragt den Server per HTTPS.
# Installation/Update/Entfernen: install-agent.ps1 (vom syschecker-Server, siehe docs/windows.md).
#
#   -Once            ein Durchlauf (Report + Jobs), dann beenden – zum Testen
#   -RunJob <datei>  interner Aufruf: einen Job in eigenem Prozess ausführen (das Lebenszeichen läuft weiter)
#
# Windows PowerShell 5.1 (Windows 10/11, Server 2016–2025).
param([switch]$Once, [string]$RunJob = '')

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$AgentVersion = '0.9.0-win'
$Dir = Join-Path $env:ProgramData 'syschecker'
$ConfFile = Join-Path $Dir 'agent.json'
$JobDir = Join-Path $Dir 'jobs'
$LogFile = Join-Path $Dir 'agent.log'
$UpdatesCache = Join-Path $Dir 'updates.json'
$SecurityCategory = '0fa1201d-4330-4fa8-8ae9-b877473b6441'      # Windows Update: „Sicherheitsupdates“
Add-Type -AssemblyName System.Security
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

function Write-Log([string]$Message) {
    try {
        if ((Test-Path $LogFile) -and (Get-Item $LogFile).Length -gt 2MB) { Move-Item $LogFile "$LogFile.1" -Force }
        Add-Content -Path $LogFile -Value "$(Get-Date -Format s) $Message"
    } catch { }
}

function Read-Config {
    if (-not (Test-Path $ConfFile)) { throw "Nicht registriert: $ConfFile fehlt – install-agent.ps1 ausführen" }
    $c = Get-Content $ConfFile -Raw | ConvertFrom-Json
    $bytes = [Security.Cryptography.ProtectedData]::Unprotect([Convert]::FromBase64String($c.token_dpapi), $null,
        [Security.Cryptography.DataProtectionScope]::LocalMachine)
    $c | Add-Member -NotePropertyName token -NotePropertyValue ([Text.Encoding]::UTF8.GetString($bytes)) -Force
    return $c
}

function Save-ServerUrl([string]$Url, [string]$Previous) {
    $c = Get-Content $ConfFile -Raw | ConvertFrom-Json
    $c.server_url = $Url
    $c | Add-Member -NotePropertyName server_url_previous -NotePropertyValue $Previous -Force
    Set-Content -Path $ConfFile -Value ($c | ConvertTo-Json) -Encoding UTF8
}

function Invoke-Api([string]$Method, [string]$Path, $Body = $null, [string]$Base = '') {
    if (-not $Base) { $Base = $script:Conf.server_url }
    $p = @{ Method = $Method; Uri = "$Base$Path"; UseBasicParsing = $true; TimeoutSec = 120
            Headers = @{ Authorization = "Bearer $($script:Conf.token)" } }
    if ($null -ne $Body) {
        $p.Body = [Text.Encoding]::UTF8.GetBytes(($Body | ConvertTo-Json -Depth 8 -Compress))
        $p.ContentType = 'application/json; charset=utf-8'
    }
    try {
        return Invoke-RestMethod @p
    } catch [System.Net.WebException] {
        # Server unter neuer Adresse nicht erreichbar: alte Adresse als Rückfall
        if (-not $Base.Equals($script:Conf.server_url) -or -not $script:Conf.server_url_previous -or
                $_.Exception.Response) { throw }
        $p.Uri = "$($script:Conf.server_url_previous)$Path"
        return Invoke-RestMethod @p
    }
}

# --------------------------------------------------------------------------
# Inventar
# --------------------------------------------------------------------------

function Get-Programs {
    $seen = @{}
    $roots = @(@{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'; Arch = 'x64' },
               @{ Path = 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall'; Arch = 'x86' })
    foreach ($r in $roots) {
        foreach ($k in @(Get-ChildItem $r.Path -ErrorAction SilentlyContinue)) {
            $v = Get-ItemProperty $k.PSPath -ErrorAction SilentlyContinue
            if (-not $v -or -not $v.DisplayName -or $v.SystemComponent -eq 1 -or $v.ParentKeyName) { continue }
            if ($v.ReleaseType -in @('Update', 'Hotfix', 'Security Update')) { continue }
            $name = ([string]$v.DisplayName).Trim()
            $seen["$name|$($r.Arch)"] = @{ name = $name.Substring(0, [Math]::Min(200, $name.Length))
                                           version = [string]$v.DisplayVersion; arch = $r.Arch }
        }
    }
    return @($seen.Values)
}

function Test-SecurityUpdate($u) {
    if ($u.MsrcSeverity) { return $true }
    foreach ($c in $u.Categories) { if ($c.CategoryID -eq $SecurityCategory) { return $true } }
    return $false
}

function Get-PendingUpdates {
    $s = New-Object -ComObject Microsoft.Update.Session
    $r = $s.CreateUpdateSearcher().Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
    $list = @()
    foreach ($u in $r.Updates) {
        $kb = ''
        if ($u.KBArticleIDs.Count -gt 0) { $kb = 'KB' + $u.KBArticleIDs.Item(0) }
        $title = [string]$u.Title
        $list += @{ name = $title.Substring(0, [Math]::Min(200, $title.Length)); arch = ''; current_version = ''
                    new_version = $kb; source = 'Windows Update'; security = (Test-SecurityUpdate $u) }
    }
    return $list
}

function Read-JsonList([string]$Path) {
    # Windows PowerShell 5.1 liefert ein JSON-Array als ein Objekt – foreach zählt in 5.1 und 7 gleich auf
    $parsed = Get-Content $Path -Raw | ConvertFrom-Json
    foreach ($x in $parsed) { $x }
}

function Get-CachedUpdates([switch]$Force) {
    # Die Suche bei Windows Update dauert – höchstens alle 6 Stunden (und nach Update-Jobs)
    if (-not $Force -and (Test-Path $UpdatesCache) -and
            ((Get-Date) - (Get-Item $UpdatesCache).LastWriteTime).TotalHours -lt 6) {
        return @(Read-JsonList $UpdatesCache)
    }
    try {
        $u = @(Get-PendingUpdates)
        Set-Content -Path $UpdatesCache -Value (ConvertTo-Json -InputObject $u -Depth 4) -Encoding UTF8
        return $u
    } catch {
        Write-Log "Windows Update nicht abfragbar: $($_.Exception.Message)"
        if (Test-Path $UpdatesCache) { return @(Read-JsonList $UpdatesCache) }
        return @()
    }
}

function Get-Net {
    $interfaces = @(); $flat = @()
    foreach ($a in @(Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.Status -ne 'Not Present' })) {
        $mac = ([string]$a.MacAddress).Replace('-', ':').ToLower()
        $addrs = @()
        foreach ($ip in @(Get-NetIPAddress -InterfaceIndex $a.ifIndex -ErrorAction SilentlyContinue)) {
            $fam = 'inet'; if ($ip.AddressFamily -eq 'IPv6') { $fam = 'inet6' }
            $addr = ([string]$ip.IPAddress).Split('%')[0]
            $scope = 'global'; if ($addr -like 'fe80*' -or $addr -like '169.254.*') { $scope = 'link' }
            $addrs += @{ family = $fam; address = $addr; prefix = [int]$ip.PrefixLength; scope = $scope
                         dynamic = ([string]$ip.PrefixOrigin -eq 'Dhcp') }
            $flat += @{ iface = $a.Name; address = $addr; family = $fam; mac = $mac }
        }
        $interfaces += @{ name = $a.Name; mac = $mac; state = ([string]$a.Status).ToLower(); mtu = [int]$a.MtuSize
                          speed = [string]$a.LinkSpeed; description = [string]$a.InterfaceDescription; addresses = $addrs }
    }
    $routes = @()
    foreach ($r in @(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue)) {
        $routes += @{ dst = 'default'; gateway = [string]$r.NextHop; dev = [string]$r.InterfaceAlias; family = 'inet'
                      metric = [int]$r.RouteMetric }
    }
    foreach ($r in @(Get-NetRoute -DestinationPrefix '::/0' -ErrorAction SilentlyContinue)) {
        $routes += @{ dst = 'default'; gateway = [string]$r.NextHop; dev = [string]$r.InterfaceAlias; family = 'inet6' }
    }
    $servers = @(Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
                 ForEach-Object { $_.ServerAddresses } | Select-Object -Unique)
    $search = @((Get-DnsClientGlobalSetting -ErrorAction SilentlyContinue).SuffixSearchList)
    $fw = @{}
    foreach ($p in @(Get-NetFirewallProfile -ErrorAction SilentlyContinue)) { $fw[[string]$p.Name] = [bool]$p.Enabled }
    $active = $fw.Count -gt 0 -and -not ($fw.Values -contains $false)
    return @{ flat = $flat; net = @{ interfaces = $interfaces; routes = $routes; listening = @()
                                     dns = @{ servers = $servers; search = $search }
                                     firewall = @{ tool = 'windows'; active = $active; profiles = $fw } } }
}

function Get-Accounts {
    $admins = @{}
    try {
        foreach ($m in @(Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction Stop)) { $admins[[string]$m.Name] = $m }
    } catch {
        # Bekannter Fehler bei nicht auflösbaren Mitgliedern: dann über net.exe
        $lines = @(net.exe localgroup (Get-LocalGroup -SID 'S-1-5-32-544').Name 2>$null)
        foreach ($l in $lines[6..($lines.Count - 3)]) { if ($l.Trim()) { $admins[$l.Trim()] = $null } }
    }
    $users = @()
    $builtin = @('DefaultAccount', 'WDAGUtilityAccount', 'Guest', 'Gast')
    foreach ($u in @(Get-LocalUser -ErrorAction SilentlyContinue)) {
        $full = "$env:COMPUTERNAME\$($u.Name)"
        $isAdmin = $admins.ContainsKey($full)
        $pw = 'set'; if (-not $u.PasswordLastSet) { $pw = 'none' }; if (-not $u.Enabled) { $pw = 'locked' }
        $users += @{ name = $u.Name; uid = [int](([string]$u.SID).Split('-')[-1]); admin = $isAdmin
                     login = [bool]$u.Enabled
                     system = (($builtin -contains $u.Name) -or (([string]$u.SID).EndsWith('-500') -and -not $u.Enabled))
                     password = $pw; groups = @(); ssh_keys = @() }
    }
    foreach ($name in $admins.Keys) {
        if ($name -like "$env:COMPUTERNAME\*") { continue }
        $users += @{ name = $name; admin = $true; login = $true; system = $false; password = 'unknown'; groups = @()
                     ssh_keys = @() }
    }
    return $users
}

function Get-Services {
    $map = @{ Auto = 'enabled'; Manual = 'manual'; Disabled = 'disabled'; Boot = 'enabled'; System = 'enabled' }
    $svcs = @(); $failed = @()
    foreach ($s in @(Get-CimInstance Win32_Service -ErrorAction SilentlyContinue)) {
        $active = 'inactive'; if ($s.State -eq 'Running') { $active = 'active' }
        $svcs += @{ name = $s.Name; enabled = $map[[string]$s.StartMode]; active = $active
                    sub = ([string]$s.State).ToLower(); description = [string]$s.DisplayName }
        # Automatisch gestartet, aber mit Fehler beendet (1077 = seit dem Start nie gelaufen – kein Fehler)
        if ($s.StartMode -eq 'Auto' -and $s.State -eq 'Stopped' -and $s.ExitCode -ne 0 -and $s.ExitCode -ne 1077) {
            $failed += $s.Name
        }
    }
    return @{ services = $svcs; failed = $failed }
}

function Get-WindowsFacts($os, $cs) {
    $f = @{ edition = [string]$os.Caption; build = [string]$os.BuildNumber; domain = [string]$cs.Domain
            part_of_domain = [bool]$cs.PartOfDomain; workgroup = [string]$cs.Workgroup }
    try {
        $f.rdp = ((Get-ItemProperty 'HKLM:\System\CurrentControlSet\Control\Terminal Server').fDenyTSConnections -eq 0)
        $f.rdp_nla = ((Get-ItemProperty 'HKLM:\System\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp').UserAuthentication -eq 1)
    } catch { }
    try {
        $d = Get-MpComputerStatus -ErrorAction Stop
        $f.defender = @{ enabled = [bool]$d.AntivirusEnabled; realtime = [bool]$d.RealTimeProtectionEnabled
                         signature_age_days = [int]$d.AntivirusSignatureAge; signature_version = [string]$d.AntivirusSignatureVersion }
    } catch { $f.defender = $null }
    $f.laps = [bool](Get-ItemProperty 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\LAPS' -ErrorAction SilentlyContinue)
    try {
        $hf = Get-HotFix -ErrorAction Stop | Where-Object { $_.InstalledOn } | Sort-Object InstalledOn -Descending | Select-Object -First 1
        if ($hf) { $f.last_hotfix = @{ id = [string]$hf.HotFixID; installed = ([DateTimeOffset]$hf.InstalledOn).ToUnixTimeSeconds() } }
    } catch { }
    try {
        $bl = @(Get-BitLockerVolume -ErrorAction Stop | ForEach-Object { @{ mount = [string]$_.MountPoint; status = [string]$_.ProtectionStatus } })
        $f.bitlocker = $bl
    } catch { }
    return $f
}

function Get-Report {
    $os = Get-CimInstance Win32_OperatingSystem
    $cs = Get-CimInstance Win32_ComputerSystem
    $csp = Get-CimInstance Win32_ComputerSystemProduct
    $cpu = @(Get-CimInstance Win32_Processor)
    $cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $boot = [DateTimeOffset]$os.LastBootUpTime
    $uptime = [int]((Get-Date) - $os.LastBootUpTime).TotalSeconds
    $reasons = @()
    if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') { $reasons += 'Windows Update' }
    if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') { $reasons += 'Komponenten-Wartung' }
    $net = Get-Net
    $svc = Get-Services
    $disks = @()
    foreach ($d in @(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' -ErrorAction SilentlyContinue)) {
        if (-not $d.Size) { continue }
        $disks += @{ device = [string]$d.DeviceID; mount = "$($d.DeviceID)\"; fstype = [string]$d.FileSystem
                     total = [int64]$d.Size; used = [int64]($d.Size - $d.FreeSpace); free = [int64]$d.FreeSpace }
    }
    $cores = [int]($cpu | Measure-Object -Property NumberOfLogicalProcessors -Sum).Sum
    $loadPct = [double](($cpu | Measure-Object -Property LoadPercentage -Average).Average)
    $load = [Math]::Round($loadPct * $cores / 100, 2)
    $vendor = [string]$cs.Manufacturer
    $virt = ''
    if ($vendor -match 'QEMU|Proxmox' -or [string]$cs.Model -match 'KVM|Standard PC') { $virt = 'kvm' }
    elseif ($vendor -match 'VMware') { $virt = 'vmware' } elseif ([string]$cs.Model -match 'Virtual Machine') { $virt = 'microsoft' }
    $fqdn = $env:COMPUTERNAME.ToLower()
    if ($cs.PartOfDomain) { $fqdn = "$($env:COMPUTERNAME.ToLower()).$($cs.Domain)" }
    return @{
        agent_version = $AgentVersion; collected_at = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
        machine_id = $script:Conf.machine_id; hostname = $env:COMPUTERNAME.ToLower(); fqdn = $fqdn
        os = @{ id = 'windows'; id_like = ''; version_id = [string]$os.Version; version_codename = [string]$cv.DisplayVersion
                pretty_name = "$($os.Caption) ($($cv.DisplayVersion), Build $($os.BuildNumber).$($cv.UBR))" }
        kernel = @{ release = "$($os.Version).$($cv.UBR)"; version = [string]$cv.DisplayVersion; installed = @() }
        arch = [string]$os.OSArchitecture; package_manager = 'windows'
        uptime_seconds = $uptime; boot_time = $boot.ToUnixTimeSeconds()
        reboot_required = ($reasons.Count -gt 0); reboot_reasons = $reasons
        hardware = @{ cpu = @{ model = [string]$cpu[0].Name.Trim(); cores = $cores }
                      memory_kb = [int64]$os.TotalVisibleMemorySize; virtualization = $virt; vendor = $vendor
                      uuid = ([string]$csp.UUID).ToLower(); product = [string]$cs.Model }
        disks = $disks; network = $net.flat; net = $net.net
        services = @($svc.services); failed_units = @($svc.failed); users = @(Get-Accounts)
        resources = @{ load = @($load, $load, $load); cores = $cores; mem_total_kb = [int64]$os.TotalVisibleMemorySize
                       mem_available_kb = [int64]$os.FreePhysicalMemory; swap_total_kb = [int64]$os.SizeStoredInPagingFiles
                       swap_free_kb = [int64]$os.FreeSpaceInPagingFiles }
        packages = @(Get-Programs); updates = @(Get-CachedUpdates); held_packages = @()
        windows = (Get-WindowsFacts $os $cs)
        agent_server_url = $script:Conf.server_url
    }
}

# --------------------------------------------------------------------------
# Jobs (jeder in eigenem Prozess)
# --------------------------------------------------------------------------

function Get-WingetPath {
    $w = Get-ChildItem "$env:ProgramFiles\WindowsApps\Microsoft.DesktopAppInstaller_*_x64__8wekyb3d8bbwe\winget.exe" -ErrorAction SilentlyContinue |
        Sort-Object { [version](($_.Directory.Name -split '_')[1]) } | Select-Object -Last 1
    if ($w) { return $w.FullName }
    $c = Get-Command winget.exe -ErrorAction SilentlyContinue
    if ($c) { return $c.Source }
    return $null
}

function Get-ChocoPath {
    $p = Join-Path $env:ProgramData 'chocolatey\bin\choco.exe'
    if (-not (Test-Path $p)) {
        Invoke-Expression ((New-Object Net.WebClient).DownloadString('https://community.chocolatey.org/install.ps1')) | Out-Null
    }
    if (Test-Path $p) { return $p }
    return $null
}

function Invoke-InstallPrograms($Programs) {
    $out = @(); $ok = $true
    foreach ($key in $Programs) {
        $manager, $id = ([string]$key).Split(':', 2)
        try {
            if ($manager -eq 'winget') {
                $exe = Get-WingetPath
                if (-not $exe) { throw 'winget ist auf diesem System nicht vorhanden (Windows Server 2022: Chocolatey verwenden)' }
                $text = & $exe install --exact --id $id --silent --accept-package-agreements --accept-source-agreements --source winget 2>&1 | Out-String
                $good = $LASTEXITCODE -in @(0, -1978335189, -1978335135)
            } elseif ($manager -eq 'choco') {
                $exe = Get-ChocoPath
                if (-not $exe) { throw 'Chocolatey konnte nicht installiert werden' }
                $text = & $exe install $id -y --no-progress 2>&1 | Out-String
                $good = $LASTEXITCODE -in @(0, 1641, 3010)
            } else { throw "unbekannte Quelle $manager" }
            $out += "== ${key}: $(if ($good) { 'installiert' } else { "Exitcode $LASTEXITCODE" })"
            $out += ($text.Trim() -split "`r?`n" | Select-Object -Last 15)
            if (-not $good) { $ok = $false }
        } catch { $out += "== ${key}: $($_.Exception.Message)"; $ok = $false }
    }
    return @{ ok = $ok; output = ($out -join "`n") }
}

function Invoke-WindowsUpdates([bool]$SecurityOnly) {
    $s = New-Object -ComObject Microsoft.Update.Session
    $res = $s.CreateUpdateSearcher().Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
    $coll = New-Object -ComObject Microsoft.Update.UpdateColl
    foreach ($u in $res.Updates) {
        if ($SecurityOnly -and -not (Test-SecurityUpdate $u)) { continue }
        if (-not $u.EulaAccepted) { $u.AcceptEula() }
        [void]$coll.Add($u)
    }
    if ($coll.Count -eq 0) { return @{ ok = $true; output = 'Keine Updates ausstehend' } }
    $dl = $s.CreateUpdateDownloader(); $dl.Updates = $coll; [void]$dl.Download()
    $inst = $s.CreateUpdateInstaller(); $inst.Updates = $coll
    $r = $inst.Install()
    $names = @{ 0 = 'nicht gestartet'; 1 = 'läuft'; 2 = 'ok'; 3 = 'ok mit Fehlern'; 4 = 'fehlgeschlagen'; 5 = 'abgebrochen' }
    $lines = @()
    for ($i = 0; $i -lt $coll.Count; $i++) {
        $lines += "$($names[[int]$r.GetUpdateResult($i).ResultCode]): $($coll.Item($i).Title)"
    }
    if ($r.RebootRequired) { $lines += 'Neustart erforderlich, um die Installation abzuschließen.' }
    return @{ ok = ([int]$r.ResultCode -in @(2, 3)); output = ($lines -join "`n") }
}

function Invoke-JobFile([string]$File) {
    $job = Get-Content $File -Raw | ConvertFrom-Json
    try {
        switch ([string]$job.type) {
            'refresh' { $res = @{ ok = $true; output = 'Inventar wird neu gemeldet' } }
            'upgrade' {
                $res = Invoke-WindowsUpdates ([bool]$job.params.security_only)
                Remove-Item $UpdatesCache -ErrorAction SilentlyContinue
            }
            'reboot' {
                $delay = [int]$job.params.delay_minutes
                shutdown.exe /r /t ([Math]::Max(5, $delay * 60)) /c "syschecker: Neustart (Job $($job.id))" | Out-Null
                $res = @{ ok = $true; output = "Neustart in $delay Minute(n)" }
            }
            'win_install' { $res = Invoke-InstallPrograms @($job.params.programs) }
            default { $res = @{ ok = $false; output = "Job-Typ $($job.type) gibt es für Windows nicht" } }
        }
    } catch { $res = @{ ok = $false; output = $_.Exception.Message } }
    $status = 'failed'; if ($res.ok) { $status = 'success' }
    $result = @{ id = $job.id; type = $job.type; status = $status; exit_code = $(if ($res.ok) { 0 } else { 1 }); output = [string]$res.output }
    Set-Content -Path ($File -replace '\.json$', '.result.json') -Value ($result | ConvertTo-Json -Compress) -Encoding UTF8
}

function Start-AgentJob($Job) {
    New-Item -ItemType Directory -Force -Path $JobDir | Out-Null
    $file = Join-Path $JobDir "job-$($Job.id).json"
    Set-Content -Path $file -Value ($Job | ConvertTo-Json -Depth 8 -Compress) -Encoding UTF8
    Start-Process -FilePath powershell.exe -WindowStyle Hidden -ArgumentList @(
        '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', "`"$PSCommandPath`"", '-RunJob', "`"$file`"") | Out-Null
    Write-Log "Job $($Job.id) ($($Job.type)) gestartet"
}

function Send-JobResults {
    foreach ($f in @(Get-ChildItem $JobDir -Filter 'job-*.result.json' -ErrorAction SilentlyContinue)) {
        $r = Get-Content $f.FullName -Raw | ConvertFrom-Json
        try {
            Invoke-Api 'POST' "/api/v1/agent/jobs/$($r.id)" @{ status = $r.status; exit_code = $r.exit_code; output = $r.output } | Out-Null
            Write-Log "Job $($r.id): $($r.status)"
        } catch {
            # Server nicht erreichbar oder Fehler: später erneut; 404 = Job dort nicht mehr offen -> verwerfen
            if (-not $_.Exception.Response -or [int]$_.Exception.Response.StatusCode -ne 404) { continue }
        }
        Remove-Item $f.FullName, ($f.FullName -replace '\.result\.json$', '.json') -Force -ErrorAction SilentlyContinue
        if ($r.type -in @('upgrade', 'win_install', 'refresh')) { $script:NextReport = [datetime]::MinValue }
    }
}

# --------------------------------------------------------------------------
# Hauptschleife
# --------------------------------------------------------------------------

if ($MyInvocation.InvocationName -eq '.') { return }      # per „. datei“ eingebunden (Tests): nur Funktionen laden
if ($RunJob) { Invoke-JobFile $RunJob; exit 0 }

$script:Conf = Read-Config
$script:NextReport = [datetime]::MinValue
$heartbeat = 10; $reportEvery = 300
Write-Log "Agent $AgentVersion gestartet (Server $($script:Conf.server_url))"
while ($true) {
    try {
        Send-JobResults
        if ((Get-Date) -ge $script:NextReport) {
            $resp = Invoke-Api 'POST' '/api/v1/agent/report' (Get-Report)
            if ($resp.report_interval) { $reportEvery = [int]$resp.report_interval }
            if ($resp.heartbeat_interval) { $heartbeat = [int]$resp.heartbeat_interval }
            $script:NextReport = (Get-Date).AddSeconds($reportEvery)
            if ($resp.server_url -and $resp.server_url -ne $script:Conf.server_url) {
                try {
                    Invoke-Api 'GET' '/api/v1/agent/ping' $null $resp.server_url | Out-Null
                    Save-ServerUrl $resp.server_url $script:Conf.server_url
                    Write-Log "Server-Adresse umgestellt: $($resp.server_url)"
                    $script:Conf = Read-Config
                } catch { Write-Log "Neue Server-Adresse $($resp.server_url) noch nicht erreichbar" }
            }
        }
        $jobs = Invoke-Api 'GET' '/api/v1/agent/jobs'
        foreach ($j in @($jobs.jobs)) { if ($j) { Start-AgentJob $j } }
        if ($jobs.heartbeat_interval) { $heartbeat = [int]$jobs.heartbeat_interval }
    } catch {
        Write-Log "Fehler: $($_.Exception.Message)"
        $heartbeat = [Math]::Min(60, [Math]::Max($heartbeat, 30))
    }
    if ($Once) { break }
    Start-Sleep -Seconds ([Math]::Max(5, $heartbeat))
}
