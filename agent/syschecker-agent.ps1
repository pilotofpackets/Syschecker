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
$AgentVersion = '0.14.4-win'
$Dir = Join-Path $env:ProgramData 'syschecker'
$ConfFile = Join-Path $Dir 'agent.json'
$JobDir = Join-Path $Dir 'jobs'
$LogFile = Join-Path $Dir 'agent.log'
$UpdatesCache = Join-Path $Dir 'updates.json'
$AppsCache = Join-Path $Dir 'apps.json'
$SeclogState = Join-Path $Dir 'seclog.json'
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
            $entry = @{ name = $name.Substring(0, [Math]::Min(200, $name.Length))
                        version = [string]$v.DisplayVersion; arch = $r.Arch }
            # Größe laut Hersteller-Eintrag (EstimatedSize in KB) – nicht jeder Installer setzt sie
            $kb = $v.EstimatedSize -as [int64]
            if ($kb -gt 0) { $entry.size = $kb * 1024 }
            $seen["$name|$($r.Arch)"] = $entry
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
        $cves = @(); foreach ($c in $u.CveIDs) { $cves += [string]$c }
        $list += @{ name = $title.Substring(0, [Math]::Min(200, $title.Length)); arch = ''; current_version = ''
                    new_version = $kb; source = 'Windows Update'; security = (Test-SecurityUpdate $u)
                    severity = [string]$u.MsrcSeverity; cves = $cves }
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
    # Herkunft: je Netzwerkkarte steht in der Registry, was fest eingetragen ist (NameServer, Domain) und was der
    # DHCP-Server vorgibt (DhcpNameServer, DhcpDomain)
    $dhcpDns = @(); $staticDns = @(); $dhcpDomains = @(); $staticDomains = @()
    foreach ($a in @(Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq 'Up' })) {
        try {
            $reg = Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\$($a.InterfaceGuid)" -ErrorAction Stop
            if ($reg.DhcpNameServer) { $dhcpDns += ([string]$reg.DhcpNameServer -split '[ ,]+' | Where-Object { $_ }) }
            if ($reg.NameServer) { $staticDns += ([string]$reg.NameServer -split '[ ,]+' | Where-Object { $_ }) }
            if ($reg.DhcpDomain) { $dhcpDomains += [string]$reg.DhcpDomain }
            if ($reg.Domain) { $staticDomains += [string]$reg.Domain }
        } catch { }
    }
    $searchSource = ''
    if ($search.Count -gt 0) { $searchSource = 'static' }                 # Suchliste fest eingetragen bzw. per GPO
    elseif ($dhcpDomains.Count -gt 0) { $search = @($dhcpDomains | Select-Object -Unique); $searchSource = 'dhcp' }
    elseif ($staticDomains.Count -gt 0) { $search = @($staticDomains | Select-Object -Unique); $searchSource = 'static' }
    # fest eingetragen (NameServer) hat Vorrang – ersetzt die DHCP-Vorgabe; ein Server kann zufällig in beiden stehen
    $serverSource = ''
    if ($servers.Count -gt 0) {
        $nStatic = @($servers | Where-Object { $staticDns -contains $_ }).Count
        $nDhcp = @($servers | Where-Object { $staticDns -notcontains $_ -and $dhcpDns -contains $_ }).Count
        if ($nStatic -eq $servers.Count) { $serverSource = 'static' }
        elseif ($nDhcp -eq $servers.Count) { $serverSource = 'dhcp' }
        elseif ($nStatic + $nDhcp -eq $servers.Count) { $serverSource = 'mixed' }
        elseif ($staticDns.Count -eq 0 -and $nDhcp -eq 0) { $serverSource = 'static' }
    }
    $fw = @{}; $defaultIn = 'deny'; $profDefault = @{}; $profRules = @{}
    foreach ($p in @(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction SilentlyContinue)) {
        $name = [string]$p.Name
        $fw[$name] = [bool]$p.Enabled
        $profDefault[$name] = 'block'
        if ([string]$p.DefaultInboundAction -eq 'Allow') { $defaultIn = 'allow'; $profDefault[$name] = 'allow' }
        $profRules[$name] = ([string]$p.AllowInboundRules -ne 'False')      # False = alle eingehenden Regeln aus
    }
    $active = $fw.Count -gt 0 -and -not ($fw.Values -contains $false)
    $netProfiles = @()
    foreach ($c in @(Get-NetConnectionProfile -ErrorAction SilentlyContinue)) {
        $cat = [string]$c.NetworkCategory
        if ($cat -eq 'DomainAuthenticated') { $cat = 'Domain' }
        if ($netProfiles -notcontains $cat) { $netProfiles += $cat }
    }
    return @{ flat = $flat; net = @{ interfaces = $interfaces; routes = $routes; listening = @(Get-Listening)
                                     dns = @{ servers = $servers; search = $search; servers_source = $serverSource
                                              search_source = $searchSource; servers_dhcp = @($dhcpDns | Select-Object -Unique)
                                              servers_static = @($staticDns | Select-Object -Unique) }
                                     firewall = @{ type = 'windows'; tool = 'windows'; active = $active; profiles = $fw
                                                   default_incoming = $defaultIn; profile_default_in = $profDefault
                                                   profile_allow_rules = $profRules; active_profiles = $netProfiles
                                                   rules = @(Get-FirewallRules) } } }
}

function Get-FirewallRules {
    # Eingeschaltete Eingangsregeln (lokal + GPO = ActiveStore) mit Ports, Gegenstellen, Programm und Dienst –
    # daraus wertet der Server aus, ob ein lauschender Port von außen erreichbar ist
    $store = @{ PolicyStore = 'ActiveStore'; ErrorAction = 'SilentlyContinue' }
    $pf = @{}; $af = @{}; $apf = @{}; $sf = @{}
    foreach ($f in @(Get-NetFirewallPortFilter @store)) { $pf[[string]$f.InstanceID] = $f }
    foreach ($f in @(Get-NetFirewallAddressFilter @store)) { $af[[string]$f.InstanceID] = $f }
    foreach ($f in @(Get-NetFirewallApplicationFilter @store)) { $apf[[string]$f.InstanceID] = $f }
    foreach ($f in @(Get-NetFirewallServiceFilter @store)) { $sf[[string]$f.InstanceID] = $f }
    $out = @()
    foreach ($r in @(Get-NetFirewallRule -Direction Inbound -Enabled True @store)) {
        $id = [string]$r.InstanceID
        if (-not $id) { $id = [string]$r.Name }
        $program = [string]$apf[$id].Program
        if ($program -and $program -ne 'Any') { $program = [Environment]::ExpandEnvironmentVariables($program) }
        $action = 'allow'; if ([string]$r.Action -eq 'Block') { $action = 'block' }
        $out += @{ name = [string]$r.DisplayName; group = [string]$r.DisplayGroup; action = $action; direction = 'in'
                   profiles = [string]$r.Profile; proto = [string]$pf[$id].Protocol
                   local_ports = (@($pf[$id].LocalPort) -join ','); remote = (@($af[$id].RemoteAddress) -join ',')
                   program = $program; service = [string]$sf[$id].Service }
        if ($out.Count -ge 3000) { break }
    }
    return $out
}

function Get-Listening {
    # Lauschende Ports (TCP im Zustand Listen, UDP-Endpunkte) mit Prozessname – für den Grundschutz (Telnet/FTP …)
    $names = @{}; $paths = @{}; $svcs = @{}
    foreach ($p in @(Get-Process -ErrorAction SilentlyContinue)) { $names[[int]$p.Id] = [string]$p.ProcessName; $paths[[int]$p.Id] = [string]$p.Path }
    foreach ($s in @(Get-CimInstance Win32_Service -Filter "State='Running'" -ErrorAction SilentlyContinue)) {
        $svcPid = [int]$s.ProcessId
        if (-not $svcs.ContainsKey($svcPid)) { $svcs[$svcPid] = @() }
        $svcs[$svcPid] += [string]$s.Name
    }
    $out = @(); $seen = @{}
    $tcp = @(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | ForEach-Object { @{ p = 'tcp'; e = $_ } })
    $udp = @(Get-NetUDPEndpoint -ErrorAction SilentlyContinue | ForEach-Object { @{ p = 'udp'; e = $_ } })
    foreach ($x in ($tcp + $udp)) {
        $addr = [string]$x.e.LocalAddress; $port = [int]$x.e.LocalPort
        $proto = $x.p; if ($addr.Contains(':')) { $proto += '6' }
        $key = "$proto|$addr|$port"
        if ($seen.ContainsKey($key)) { continue }
        $seen[$key] = $true
        $owner = [int]$x.e.OwningProcess
        $out += @{ proto = $proto; address = $addr; port = $port; process = [string]$names[$owner]
                   path = [string]$paths[$owner]; services = @($svcs[$owner] | Where-Object { $_ })
                   loopback = ($addr -like '127.*' -or $addr -eq '::1') }
        if ($out.Count -ge 500) { break }
    }
    return $out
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
    try { $f.smb1 = [bool](Get-SmbServerConfiguration -ErrorAction Stop).EnableSMB1Protocol } catch { $f.smb1 = $null }
    $sys = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -ErrorAction SilentlyContinue
    $f.uac = $null; if ($sys -and $null -ne $sys.EnableLUA) { $f.uac = ([int]$sys.EnableLUA -eq 1) }
    try { $f.secure_boot = [bool](Confirm-SecureBootUEFI -ErrorAction Stop) } catch { $f.secure_boot = $null }   # BIOS/kein UEFI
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

function Get-DhcpLeases {
    # Nur auf ausgewählten DHCP-Servern (der Server sagt es per collect_dhcp): Leases für „Gefundene Geräte“
    $out = New-Object System.Collections.Generic.List[object]
    try {
        foreach ($s in @(Get-DhcpServerv4Scope -ErrorAction Stop)) {
            foreach ($l in @(Get-DhcpServerv4Lease -ScopeId $s.ScopeId -ErrorAction SilentlyContinue)) {
                $exp = $null
                if ($l.LeaseExpiryTime) { $exp = ([DateTimeOffset]$l.LeaseExpiryTime).ToUnixTimeSeconds() }
                $out.Add(@{ ip = [string]$l.IPAddress; mac = [string]$l.ClientId; hostname = [string]$l.HostName
                            state = [string]$l.AddressState; expires = $exp })
                if ($out.Count -ge 20000) { return $out.ToArray() }
            }
        }
    } catch { Write-Log "DHCP-Leases nicht lesbar: $($_.Exception.Message)" }
    return $out.ToArray()
}

function Get-EventData($e) {
    $d = @{}
    try { foreach ($n in @(([xml]$e.ToXml()).Event.EventData.Data)) { $d[[string]$n.Name] = [string]$n.'#text' } } catch { }
    return $d
}

function ConvertTo-SecurityEvent($e, $d) {
    # Ereignis -> @{kind; user; source} (Arten wie beim Linux-Agent) oder $null
    $acct = ("$($d.TargetDomainName)\$($d.TargetUserName)").Trim('\')
    switch ([int]$e.Id) {
        4625 { return @{ kind = 'login_failed'; user = $acct; source = $d.IpAddress } }
        4624 { if ($d.LogonType -eq '10') { return @{ kind = 'login_remote'; user = $acct; source = $d.IpAddress } } }
        4740 { return @{ kind = 'account_locked'; user = $d.TargetUserName; source = $d.TargetDomainName } }
        4720 { return @{ kind = 'user_created'; user = $acct; source = $d.SubjectUserName } }
        4726 { return @{ kind = 'user_deleted'; user = $acct; source = $d.SubjectUserName } }
        { $_ -in 4722, 4725 } { return @{ kind = 'user_changed'; user = $acct; source = $d.SubjectUserName } }
        { $_ -in 4728, 4732, 4756 } {
            $admin = $d.TargetSid -eq 'S-1-5-32-544' -or $d.TargetSid -match '-(512|519)$'
            $member = if ($d.MemberName -and $d.MemberName -ne '-') { $d.MemberName } else { $d.MemberSid }
            return @{ kind = $(if ($admin) { 'admin_added' } else { 'group_added' }); user = $member; source = $d.TargetUserName }
        }
        { $_ -in 1102, 104 } { return @{ kind = 'log_cleared'; user = $d.SubjectUserName; source = $d.Channel } }
        4719 { return @{ kind = 'audit_policy'; user = $d.SubjectUserName; source = '' } }
        7045 { return @{ kind = 'service_installed'; user = $d.ServiceName; source = $d.ImagePath } }
        { $_ -in 1116, 1117 } { return @{ kind = 'malware'; user = $d.'Detection User'; source = $d.'Threat Name' } }
        5001 { return @{ kind = 'av_disabled'; user = ''; source = 'Defender-Echtzeitschutz' } }
    }
    return $null
}

function Get-SecurityEvents {
    # Ausgewählte Sicherheitsereignisse seit dem letzten bestätigten Bericht (beim ersten Mal: letzte Stunde)
    $since = (Get-Date).AddHours(-1)
    if (Test-Path $SeclogState) {
        try { $since = [datetime]::Parse((Get-Content $SeclogState -Raw | ConvertFrom-Json).since, $null, 'RoundtripKind') } catch { }
    }
    $until = Get-Date
    $out = New-Object System.Collections.Generic.List[object]
    $queries = @(
        @{ LogName = 'Security'; Id = 4625, 4624, 4740, 4720, 4722, 4725, 4726, 4728, 4732, 4756, 1102, 4719 },
        @{ LogName = 'System'; Id = 7045, 104 },
        @{ LogName = 'Microsoft-Windows-Windows Defender/Operational'; Id = 1116, 1117, 5001 })
    foreach ($q in $queries) {
        $q.StartTime = $since; $q.EndTime = $until
        foreach ($e in @(Get-WinEvent -FilterHashtable $q -MaxEvents 500 -ErrorAction SilentlyContinue)) {
            $ev = ConvertTo-SecurityEvent $e (Get-EventData $e)
            if (-not $ev) { continue }
            $ev.ts = ([DateTimeOffset]$e.TimeCreated).ToUnixTimeSeconds()
            $first = "$($e.Id): " + (([string]$e.Message) -split "`r?`n")[0]
            $ev.message = $first.Substring(0, [Math]::Min(300, $first.Length))
            $out.Add($ev)
        }
    }
    $script:SeclogPending = $until
    return @($out | Sort-Object { $_.ts } | Select-Object -Last 300)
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
    $report = @{
        agent_version = $AgentVersion; collected_at = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
        agent_update_key = (Get-KeyFingerprint ([string]$script:Conf.update_pubkey))
        machine_id = $script:Conf.machine_id; hostname = $env:COMPUTERNAME.ToLower(); fqdn = $fqdn
        os = @{ id = 'windows'; id_like = ''; version_id = [string]$os.Version; version_codename = [string]$cv.DisplayVersion
                pretty_name = "$($os.Caption) ($($cv.DisplayVersion), Build $($os.BuildNumber).$($cv.UBR))" }
        kernel = @{ release = "$($os.Version).$($cv.UBR)"; version = [string]$cv.DisplayVersion; installed = @() }
        arch = [string]$os.OSArchitecture; package_manager = 'windows'
        uptime_seconds = $uptime; boot_time = $boot.ToUnixTimeSeconds()
        reboot_required = ($reasons.Count -gt 0); reboot_reasons = $reasons
        hardware = @{ cpu = @{ model = [string]$cpu[0].Name.Trim(); cores = $cores }
                      memory_kb = [int64]$os.TotalVisibleMemorySize; virtualization = $virt; vendor = $vendor
                      uuid = ([string]$csp.UUID).ToLower(); product = [string]$cs.Model
                      serial = [string](Get-CimInstance Win32_BIOS -ErrorAction SilentlyContinue).SerialNumber }
        console_user = [string]$cs.UserName
        disks = $disks; network = $net.flat; net = $net.net
        services = @($svc.services); failed_units = @($svc.failed); users = @(Get-Accounts)
        resources = @{ load = @($load, $load, $load); cores = $cores; mem_total_kb = [int64]$os.TotalVisibleMemorySize
                       mem_available_kb = [int64]$os.FreePhysicalMemory; swap_total_kb = [int64]$os.SizeStoredInPagingFiles
                       swap_free_kb = [int64]$os.FreeSpaceInPagingFiles }
        packages = @(Get-Programs); updates = @(Get-CachedUpdates); held_packages = @()
        windows = (Get-WindowsFacts $os $cs)
        autoupdate = (Get-AutoUpdate)
        agent_server_url = $script:Conf.server_url
    }
    if ($script:CollectDhcp) { $report.dhcp_leases = @(Get-DhcpLeases) }
    if ($script:CollectSeclog) { $report.security_events = @(Get-SecurityEvents) }
    $apps = Get-AppUpdates
    if ($null -ne $apps) { $report.app_updates = @($apps.apps) }
    return $report
}

# --------------------------------------------------------------------------
# Ed25519-Prüfung (RFC 8032) in reinem PowerShell – für signierte Agent-Updates (gleicher Schlüssel wie Linux)
# --------------------------------------------------------------------------
$script:EdP = [System.Numerics.BigInteger]::Subtract([System.Numerics.BigInteger]::Pow(2, 255), 19)
$script:EdL = [System.Numerics.BigInteger]::Add([System.Numerics.BigInteger]::Pow(2, 252),
    [System.Numerics.BigInteger]::Parse('27742317777372353535851937790883648493'))
function Ed-Mod($a) {
    $r = [System.Numerics.BigInteger]::Remainder($a, $script:EdP)
    if ($r.Sign -lt 0) { $r = [System.Numerics.BigInteger]::Add($r, $script:EdP) }
    return $r
}
function Ed-Mul($a, $b) { return Ed-Mod ([System.Numerics.BigInteger]::Multiply($a, $b)) }
function Ed-Inv($x) { return [System.Numerics.BigInteger]::ModPow($x, [System.Numerics.BigInteger]::Subtract($script:EdP, 2), $script:EdP) }
$script:EdD = Ed-Mul ([System.Numerics.BigInteger]::new(-121665)) (Ed-Inv ([System.Numerics.BigInteger]::new(121666)))
$script:EdI = [System.Numerics.BigInteger]::ModPow(2, [System.Numerics.BigInteger]::Divide([System.Numerics.BigInteger]::Subtract($script:EdP, 1), 4), $script:EdP)

function Ed-Add($p, $q) {
    $a = Ed-Mul ([System.Numerics.BigInteger]::Subtract($p[1], $p[0])) ([System.Numerics.BigInteger]::Subtract($q[1], $q[0]))
    $b = Ed-Mul ([System.Numerics.BigInteger]::Add($p[1], $p[0])) ([System.Numerics.BigInteger]::Add($q[1], $q[0]))
    $c = Ed-Mul (Ed-Mul (Ed-Mul 2 $p[3]) $q[3]) $script:EdD
    $d = Ed-Mul (Ed-Mul 2 $p[2]) $q[2]
    $e = [System.Numerics.BigInteger]::Subtract($b, $a); $f = [System.Numerics.BigInteger]::Subtract($d, $c)
    $g = [System.Numerics.BigInteger]::Add($d, $c); $h = [System.Numerics.BigInteger]::Add($b, $a)
    return @((Ed-Mul $e $f), (Ed-Mul $g $h), (Ed-Mul $f $g), (Ed-Mul $e $h))
}
function Ed-ScalarMul($s, $p) {
    $q = @([System.Numerics.BigInteger]::Zero, [System.Numerics.BigInteger]::One, [System.Numerics.BigInteger]::One, [System.Numerics.BigInteger]::Zero)
    while ($s.Sign -gt 0) {
        if (-not $s.IsEven) { $q = Ed-Add $q $p }
        $p = Ed-Add $p $p
        $s = [System.Numerics.BigInteger]::Divide($s, 2)
    }
    return $q
}
function Ed-Int([byte[]]$Bytes) { return [System.Numerics.BigInteger]::new([byte[]]($Bytes + [byte]0)) }   # little-endian, positiv
function Ed-RecoverX($y, [int]$Sign) {
    if ($y.CompareTo($script:EdP) -ge 0) { return $null }
    $yy = Ed-Mul $y $y
    $x2 = Ed-Mul ([System.Numerics.BigInteger]::Subtract($yy, 1)) (Ed-Inv ([System.Numerics.BigInteger]::Add((Ed-Mul $script:EdD $yy), 1)))
    if ($x2.IsZero) { if ($Sign) { return $null } else { return [System.Numerics.BigInteger]::Zero } }
    $x = [System.Numerics.BigInteger]::ModPow($x2, [System.Numerics.BigInteger]::Divide([System.Numerics.BigInteger]::Add($script:EdP, 3), 8), $script:EdP)
    if (-not (Ed-Mod ([System.Numerics.BigInteger]::Subtract((Ed-Mul $x $x), $x2))).IsZero) { $x = Ed-Mul $x $script:EdI }
    if (-not (Ed-Mod ([System.Numerics.BigInteger]::Subtract((Ed-Mul $x $x), $x2))).IsZero) { return $null }
    if ([int]([System.Numerics.BigInteger]::Remainder($x, 2)) -ne $Sign) { $x = [System.Numerics.BigInteger]::Subtract($script:EdP, $x) }
    return $x
}
function Ed-Decompress([byte[]]$S) {
    if ($S.Length -ne 32) { return $null }
    $b = [byte[]]$S.Clone(); $sign = ($b[31] -band 0x80) -shr 7; $b[31] = $b[31] -band 0x7f
    $y = Ed-Int $b
    $x = Ed-RecoverX $y $sign
    if ($null -eq $x) { return $null }
    return @($x, $y, [System.Numerics.BigInteger]::One, (Ed-Mul $x $y))
}
$script:EdGy = Ed-Mul 4 (Ed-Inv ([System.Numerics.BigInteger]::new(5)))
$script:EdGx = Ed-RecoverX $script:EdGy 0
$script:EdG = @($script:EdGx, $script:EdGy, [System.Numerics.BigInteger]::One, (Ed-Mul $script:EdGx $script:EdGy))

function Test-Ed25519Signature([byte[]]$PublicKey, [byte[]]$Message, [byte[]]$Signature) {
    if ($PublicKey.Length -ne 32 -or $Signature.Length -ne 64) { return $false }
    $a = Ed-Decompress $PublicKey
    $r = Ed-Decompress ([byte[]]$Signature[0..31])
    if ($null -eq $a -or $null -eq $r) { return $false }
    $s = Ed-Int ([byte[]]$Signature[32..63])
    if ($s.CompareTo($script:EdL) -ge 0) { return $false }
    $sha = [System.Security.Cryptography.SHA512]::Create()
    $h = [System.Numerics.BigInteger]::Remainder((Ed-Int ($sha.ComputeHash([byte[]]($Signature[0..31] + $PublicKey + $Message)))), $script:EdL)
    $left = Ed-ScalarMul $s $script:EdG
    $right = Ed-Add $r (Ed-ScalarMul $h $a)
    $ok1 = (Ed-Mod ([System.Numerics.BigInteger]::Subtract((Ed-Mul $left[0] $right[2]), (Ed-Mul $right[0] $left[2])))).IsZero
    $ok2 = (Ed-Mod ([System.Numerics.BigInteger]::Subtract((Ed-Mul $left[1] $right[2]), (Ed-Mul $right[1] $left[2])))).IsZero
    return ($ok1 -and $ok2)
}

function Get-KeyFingerprint([string]$PubKey) {
    if (-not $PubKey) { return '' }
    $sha = [System.Security.Cryptography.SHA256]::Create()
    return (([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($PubKey.Trim())))).Replace('-', '').ToLower()).Substring(0, 16)
}

function Compare-AgentVersion([string]$A, [string]$B) {
    # -1/0/1 wie der Server (version_tuple): Zahlen vergleichen, Nicht-Zahlen zählen als 0
    $pa = @($A -split '[.\-+]' | ForEach-Object { if ($_ -match '^\d+$') { [int]$_ } else { 0 } })
    $pb = @($B -split '[.\-+]' | ForEach-Object { if ($_ -match '^\d+$') { [int]$_ } else { 0 } })
    for ($i = 0; $i -lt [Math]::Max($pa.Count, $pb.Count); $i++) {
        $x = if ($i -lt $pa.Count) { $pa[$i] } else { 0 }; $y = if ($i -lt $pb.Count) { $pb[$i] } else { 0 }
        if ($x -lt $y) { return -1 }; if ($x -gt $y) { return 1 }
    }
    return 0
}

function Invoke-SelfUpdate($Params) {
    # Agent-Datei samt Signatur laden, gegen den bei der Installation hinterlegten Schlüssel prüfen, austauschen
    $conf = Read-Config
    if (-not $conf.update_pubkey) { throw 'Kein update_pubkey in agent.json – Agent einmal mit install-agent.ps1 aktualisieren, danach geht es per Knopfdruck' }
    $script:Conf = $conf
    $tmp = Join-Path $Dir 'syschecker-agent.ps1.download'
    Invoke-WebRequest -Uri "$($conf.server_url)/windows/syschecker-agent.ps1" -OutFile $tmp -UseBasicParsing
    $code = [IO.File]::ReadAllBytes($tmp)
    $sigText = [string](Invoke-RestMethod -Uri "$($conf.server_url)/windows/syschecker-agent.ps1.sig" -UseBasicParsing)
    $ok = Test-Ed25519Signature ([Convert]::FromBase64String($conf.update_pubkey.Trim())) $code ([Convert]::FromBase64String($sigText.Trim()))
    if (-not $ok) { Remove-Item $tmp -Force; throw 'Signatur ungültig – Update abgelehnt' }
    $text = [Text.Encoding]::UTF8.GetString($code)
    if ($text -notmatch '(?m)^\$AgentVersion = ''([^'']+)''') { Remove-Item $tmp -Force; throw 'Agent-Datei ohne Versionsangabe – Update abgelehnt' }
    $new = $Matches[1]
    # kein Downgrade (ein übernommener Server könnte sonst eine ältere signierte Version mit Lücke zurückspielen)
    if ((Compare-AgentVersion $new $AgentVersion) -lt 0) { Remove-Item $tmp -Force; throw "Server bietet $new an, installiert ist $AgentVersion – kein Downgrade" }
    if ($new -eq $AgentVersion -and -not $Params.force) { Remove-Item $tmp -Force; return @{ ok = $true; output = "Agent $AgentVersion ist bereits aktuell." } }
    $t = $null; $e = $null
    [void][System.Management.Automation.Language.Parser]::ParseInput($text, [ref]$t, [ref]$e)
    if ($e.Count) { Remove-Item $tmp -Force; throw "Neue Agent-Datei fehlerhaft: $($e[0].Message)" }
    $target = Join-Path $env:ProgramFiles 'syschecker\syschecker-agent.ps1'
    if (Test-Path $target) { Copy-Item $target "$target.bak" -Force }
    Move-Item $tmp $target -Force
    return @{ ok = $true; restart = $true; output = "Agent $AgentVersion -> $new aktualisiert (Signatur geprüft). Vorherige Version: $target.bak" }
}

$AuKey = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU'

function Get-AutoUpdate {
    # Wie bei Linux (unattended-upgrades/dnf-automatic): installiert Windows Updates selbsttätig?
    $p = Get-ItemProperty $AuKey -ErrorAction SilentlyContinue
    if ($p -and $p.NoAutoUpdate -eq 1) { return @{ tool = 'Windows Update'; enabled = $false; detail = 'NoAutoUpdate = 1 (Richtlinie)' } }
    if ($p -and $p.AUOptions) {
        $names = @{ 2 = 'nur melden'; 3 = 'herunterladen, Installation von Hand'; 4 = 'automatisch installieren'; 5 = 'lokale Einstellung'; 7 = 'herunterladen, Neustart von Hand' }
        return @{ tool = 'Windows Update'; enabled = ([int]$p.AUOptions -in @(4, 5)); detail = "AUOptions = $($p.AUOptions) ($($names[[int]$p.AUOptions]))" }
    }
    return @{ tool = 'Windows Update'; enabled = $true; detail = 'Standard von Windows (keine Richtlinie)' }
}

function Set-AutoUpdate([bool]$Enabled) {
    if (-not (Test-Path $AuKey)) { New-Item -Path $AuKey -Force | Out-Null }
    Set-ItemProperty $AuKey -Name NoAutoUpdate -Value 0 -Type DWord
    Set-ItemProperty $AuKey -Name NoAutoRebootWithLoggedOnUsers -Value 1 -Type DWord
    if ($Enabled) {
        Set-ItemProperty $AuKey -Name AUOptions -Value 4 -Type DWord               # automatisch, täglich 03:00
        Set-ItemProperty $AuKey -Name ScheduledInstallDay -Value 0 -Type DWord
        Set-ItemProperty $AuKey -Name ScheduledInstallTime -Value 3 -Type DWord
        $text = 'Windows installiert Updates wieder selbst (täglich 03:00, kein Neustart bei angemeldeten Benutzern)'
    } else {
        Set-ItemProperty $AuKey -Name AUOptions -Value 2 -Type DWord               # nur melden – syschecker installiert
        $text = 'Windows meldet Updates nur noch – installiert wird nach syschecker-Plan (mit Snapshot vorher, falls eingerichtet)'
    }
    try { Restart-Service wuauserv -Force -ErrorAction Stop } catch { }
    return @{ ok = $true; output = $text + "`n" + (Get-AutoUpdate).detail }
}

function Test-LocalPort([int]$Port) {
    foreach ($h in @('127.0.0.1', '::1')) {
        $c = New-Object Net.Sockets.TcpClient
        try {
            $t = $c.ConnectAsync($h, $Port)
            if ($t.Wait(3000) -and $c.Connected) { return $true }
        } catch { } finally { $c.Close() }
    }
    return $false
}

function Invoke-Verify($Params) {
    # Funktionsprüfung nach Updates/Neustart: Dienste laufen, Ports offen, URLs antworten – ändert nichts
    $services = @($Params.services | Where-Object { $_ -match '^[A-Za-z0-9@._:-]{1,200}$' })
    $ports = @($Params.ports | Where-Object { "$_" -match '^\d+$' -and [int]$_ -gt 0 -and [int]$_ -lt 65536 } | ForEach-Object { [int]$_ })
    $urls = @($Params.urls | Where-Object { "$_" -match '^https?://' })
    $deadline = (Get-Date).AddSeconds([Math]::Max(0, [Math]::Min([int]$Params.wait_seconds, 900)))
    [Net.ServicePointManager]::ServerCertificateValidationCallback = { $true }   # nur ob der Dienst antwortet
    while ($true) {
        $lines = @(); $failed = 0
        foreach ($n in $services) {
            $svc = Get-Service -Name $n -ErrorAction SilentlyContinue
            $ok = $svc -and $svc.Status -eq 'Running'
            if (-not $ok) { $failed++ }
            $state = 'unbekannt'; if ($svc) { $state = [string]$svc.Status }
            $lines += "$(if ($ok) { 'OK    ' } else { 'FEHLER' }) Dienst ${n}: $state"
        }
        foreach ($port in $ports) {
            $ok = Test-LocalPort $port
            if (-not $ok) { $failed++ }
            $lines += "$(if ($ok) { 'OK    ' } else { 'FEHLER' }) Port ${port}: $(if ($ok) { 'offen' } else { 'nicht erreichbar' })"
        }
        foreach ($u in $urls) {
            try {
                $r = Invoke-WebRequest -Uri $u -UseBasicParsing -TimeoutSec 10 -MaximumRedirection 5
                $code = [int]$r.StatusCode
            } catch {
                $code = 0
                if ($_.Exception.Response) { $code = [int]$_.Exception.Response.StatusCode }
            }
            $ok = $code -gt 0 -and $code -lt 400
            if (-not $ok) { $failed++ }
            $lines += "$(if ($ok) { 'OK    ' } else { 'FEHLER' }) ${u}: HTTP $code"
        }
        if ($failed -eq 0 -or (Get-Date) -ge $deadline) { break }
        Start-Sleep -Seconds 10
    }
    $head = if ($failed) { "$failed von $($lines.Count) Prüfungen fehlgeschlagen." } else { "Alle $($lines.Count) Prüfungen bestanden." }
    return @{ ok = ($failed -eq 0); output = (@($head) + $lines) -join "`n" }
}

# --------------------------------------------------------------------------
# Diagnose (nur lesend, fest vorgegebene Befehle) und Härtung (Fix-Knöpfe des Grundschutzes)
# --------------------------------------------------------------------------

function Format-Block([string]$Title, $Value) {
    $text = ($Value | Out-String -Width 200).Trim()
    if (-not $text) { $text = '(keine Einträge)' }
    return "== $Title`n$text`n"
}

function Get-RecentEvents([string]$Log, [int]$Hours = 24, [int]$Max = 40, [int[]]$Levels = @(1, 2, 3), [string]$Provider = '') {
    $f = @{ LogName = $Log; StartTime = (Get-Date).AddHours(-$Hours) }
    if ($Levels.Count) { $f.Level = $Levels }
    if ($Provider) { $f.ProviderName = $Provider }
    try {
        return @(Get-WinEvent -FilterHashtable $f -MaxEvents $Max -ErrorAction Stop |
                 Select-Object TimeCreated, LevelDisplayName, ProviderName, Id,
                     @{ n = 'Message'; e = { ([string]$_.Message -split "`r?`n")[0] } } | Format-Table -AutoSize -Wrap)
    } catch { return '(keine Einträge)' }
}

function Invoke-Diagnose($Params) {
    $topic = [string]$Params.topic
    if (-not $script:Conf) { $script:Conf = Read-Config }      # Job läuft in eigenem Prozess
    $out = @()
    switch ($topic) {
        'errors' {
            $out += Format-Block 'System: Fehler/Warnungen (24 h)' (Get-RecentEvents 'System')
            $out += Format-Block 'Anwendung: Fehler (24 h)' (Get-RecentEvents 'Application' 24 40 @(1, 2))
        }
        'updates' {
            $out += Format-Block 'Dienst Windows Update' (Get-Service wuauserv | Format-List Name, Status, StartType)
            $out += Format-Block 'Automatische Updates' (Get-AutoUpdate | Format-List)
            $out += Format-Block 'Ausstehend (Cache)' (@(Get-CachedUpdates) | ForEach-Object { "$($_.new_version) $($_.name)" })
            $out += Format-Block 'Zuletzt installiert' (Get-HotFix -ErrorAction SilentlyContinue | Sort-Object InstalledOn -Descending |
                Select-Object -First 15 HotFixID, Description, InstalledOn | Format-Table -AutoSize)
            $out += Format-Block 'Windows-Update-Ereignisse (7 Tage)' (Get-RecentEvents 'Microsoft-Windows-WindowsUpdateClient/Operational' 168 40 @())
        }
        'network' {
            $out += Format-Block 'IP-Konfiguration' (Get-NetIPConfiguration -Detailed -ErrorAction SilentlyContinue)
            $out += Format-Block 'Routen' (Get-NetRoute -ErrorAction SilentlyContinue | Where-Object { $_.DestinationPrefix -in @('0.0.0.0/0', '::/0') } |
                Format-Table DestinationPrefix, NextHop, InterfaceAlias, RouteMetric -AutoSize)
            $u = [Uri]$script:Conf.server_url
            $port = $u.Port; if ($port -lt 1) { $port = 443 }
            $out += Format-Block "Verbindung zum Server $($u.Host):$port" (Test-NetConnection -ComputerName $u.Host -Port $port -WarningAction SilentlyContinue |
                Format-List ComputerName, RemoteAddress, RemotePort, TcpTestSucceeded, PingSucceeded)
        }
        'dns' {
            $out += Format-Block 'DNS-Server' (Get-DnsClientServerAddress -ErrorAction SilentlyContinue | Format-Table InterfaceAlias, AddressFamily, ServerAddresses -AutoSize)
            $out += Format-Block 'Suchdomänen' ((Get-DnsClientGlobalSetting).SuffixSearchList)
            $h = ([Uri]$script:Conf.server_url).Host
            try { $r = Resolve-DnsName $h -ErrorAction Stop | Format-Table Name, Type, IPAddress -AutoSize } catch { $r = $_.Exception.Message }
            $out += Format-Block "Auflösung $h" $r
        }
        'firewall' {
            $out += Format-Block 'Profile' (Get-NetFirewallProfile | Format-Table Name, Enabled, DefaultInboundAction, DefaultOutboundAction -AutoSize)
            $rules = @(Get-NetFirewallRule -Direction Inbound -Enabled True -Action Allow -ErrorAction SilentlyContinue)
            $out += Format-Block "Aktive Erlauben-Regeln eingehend ($($rules.Count), die ersten 60)" ($rules | Select-Object -First 60 |
                Format-Table DisplayName, Profile -AutoSize)
        }
        'ntp' {
            $out += Format-Block 'w32tm /query /status' (w32tm.exe /query /status 2>&1)
            $out += Format-Block 'w32tm /query /source' (w32tm.exe /query /source 2>&1)
            $out += Format-Block 'Dienst W32Time' (Get-Service W32Time | Format-List Name, Status, StartType)
        }
        'agent' {
            $out += Format-Block 'Geplante Aufgabe' (Get-ScheduledTask -TaskName syschecker-agent -ErrorAction SilentlyContinue |
                Get-ScheduledTaskInfo | Format-List LastRunTime, LastTaskResult, NextRunTime)
            $out += Format-Block "Agent $AgentVersion – Log (letzte 60 Zeilen)" (Get-Content $LogFile -Tail 60 -ErrorAction SilentlyContinue)
        }
        'disk' {
            $out += Format-Block 'Volumes' (Get-Volume -ErrorAction SilentlyContinue | Where-Object DriveLetter |
                Format-Table DriveLetter, FileSystemLabel, FileSystem, HealthStatus, SizeRemaining, Size -AutoSize)
            $out += Format-Block 'Datenträger' (Get-PhysicalDisk -ErrorAction SilentlyContinue | Format-Table FriendlyName, MediaType, HealthStatus, OperationalStatus, Size -AutoSize)
            $out += Format-Block 'Datenträger-Ereignisse (7 Tage)' (Get-RecentEvents 'System' 168 30 @(1, 2, 3) 'disk')
        }
        'unit' {
            $n = [string]$Params.unit
            $svc = Get-CimInstance Win32_Service -Filter "Name='$($n -replace "'", '')'" -ErrorAction SilentlyContinue
            if (-not $svc) { return @{ ok = $false; output = "Dienst $n nicht gefunden" } }
            $out += Format-Block "Dienst $n" ($svc | Format-List Name, DisplayName, State, StartMode, ExitCode, PathName, StartName)
            $evts = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Service Control Manager'; StartTime = (Get-Date).AddDays(-7) } -MaxEvents 300 -ErrorAction SilentlyContinue |
                Where-Object { [string]$_.Message -like "*$($svc.DisplayName)*" } | Select-Object -First 30 TimeCreated, Id,
                    @{ n = 'Message'; e = { ([string]$_.Message -split "`r?`n")[0] } })
            $out += Format-Block 'Dienststeuerung (7 Tage)' ($evts | Format-Table -AutoSize -Wrap)
        }
        'defender' {
            try {
                $out += Format-Block 'Status' (Get-MpComputerStatus -ErrorAction Stop | Format-List AMRunningMode, AntivirusEnabled, RealTimeProtectionEnabled,
                    AntivirusSignatureVersion, AntivirusSignatureLastUpdated, QuickScanEndTime, FullScanEndTime, IsTamperProtected)
                $out += Format-Block 'Erkennungen (letzte 10)' (Get-MpThreatDetection -ErrorAction SilentlyContinue | Sort-Object InitialDetectionTime -Descending |
                    Select-Object -First 10 InitialDetectionTime, ThreatID, ActionSuccess, Resources | Format-List)
            } catch { $out += "Defender nicht abfragbar: $($_.Exception.Message)" }
        }
        'rdp' {
            $ts = Get-ItemProperty 'HKLM:\System\CurrentControlSet\Control\Terminal Server' -ErrorAction SilentlyContinue
            $tcp = Get-ItemProperty 'HKLM:\System\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' -ErrorAction SilentlyContinue
            $out += Format-Block 'Einstellungen' ("Remotedesktop: $(if ($ts.fDenyTSConnections -eq 0) { 'an' } else { 'aus' })`nNLA: $(if ($tcp.UserAuthentication -eq 1) { 'an' } else { 'aus' })`nPort: $($tcp.PortNumber)")
            $out += Format-Block 'Dienst TermService' (Get-Service TermService | Format-List Name, Status, StartType)
            $out += Format-Block 'Firewall-Regeln Remotedesktop' (Get-NetFirewallRule -Group '@FirewallAPI.dll,-28752' -ErrorAction SilentlyContinue |
                Format-Table DisplayName, Enabled, Profile -AutoSize)
        }
        default { return @{ ok = $false; output = "Diagnose-Thema $topic gibt es für Windows nicht" } }
    }
    $text = $out -join "`n"
    if ($text.Length -gt 60000) { $text = $text.Substring(0, 60000) + "`n… gekürzt" }
    return @{ ok = $true; output = $text }
}

function Invoke-Harden($Params) {
    # Einzelne, fest vorgegebene Härtungen (Fix-Knöpfe im Grundschutz)
    switch ([string]$Params.action) {
        'firewall_on' {
            Set-NetFirewallProfile -Profile Domain, Private, Public -Enabled True
            $ts = Get-ItemProperty 'HKLM:\System\CurrentControlSet\Control\Terminal Server' -ErrorAction SilentlyContinue
            if ($ts -and $ts.fDenyTSConnections -eq 0) {
                # Remotedesktop ist an: Regelgruppe (sprachunabhängig) freigeben, damit RDP erreichbar bleibt
                Enable-NetFirewallRule -Group '@FirewallAPI.dll,-28752' -ErrorAction SilentlyContinue
            }
            return @{ ok = $true; output = 'Windows-Firewall für Domäne, Privat und Öffentlich eingeschaltet (vorhandene Regeln bleiben).' }
        }
        'smb1_off' {
            Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force -Confirm:$false
            return @{ ok = $true; output = 'SMBv1-Server abgeschaltet.' }
        }
        'rdp_nla_on' {
            Set-ItemProperty 'HKLM:\System\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' -Name UserAuthentication -Value 1 -Type DWord
            return @{ ok = $true; output = 'Remotedesktop nur noch mit Netzwerkebenen-Authentifizierung (NLA).' }
        }
        'guest_off' {
            $g = @(Get-LocalUser | Where-Object { ([string]$_.SID).EndsWith('-501') })
            foreach ($u in $g) { Disable-LocalUser -SID $u.SID }
            return @{ ok = $true; output = "Gastkonto deaktiviert ($(($g | ForEach-Object { $_.Name }) -join ', '))." }
        }
        'uac_on' {
            Set-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Name EnableLUA -Value 1 -Type DWord
            return @{ ok = $true; output = 'Benutzerkontensteuerung (UAC) eingeschaltet – wirksam nach dem nächsten Neustart.' }
        }
        'defender_on' {
            Set-MpPreference -DisableRealtimeMonitoring $false
            try { Update-MpSignature -ErrorAction Stop; $sig = 'Signaturen aktualisiert.' } catch { $sig = "Signaturen nicht aktualisiert: $($_.Exception.Message)" }
            return @{ ok = $true; output = "Defender-Echtzeitschutz eingeschaltet. $sig" }
        }
        default { return @{ ok = $false; output = "Unbekannte Härtung $($Params.action)" } }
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

function ConvertFrom-WingetTable([string[]]$Lines) {
    # Tabelle von „winget upgrade“ – sprachunabhängig über die Spaltenpositionen der Kopfzeile
    # (Name, ID, Version, Verfügbar/Available, Quelle/Source); $null = keine Tabelle gefunden
    $sep = -1
    for ($i = 1; $i -lt $Lines.Count; $i++) { if ($Lines[$i] -match '^\s*-{10,}\s*$') { $sep = $i; break } }
    if ($sep -lt 1) { return $null }
    $head = ($Lines[$sep - 1] -split "`r")[-1]                 # Fortschrittsanzeige vor der Kopfzeile weg
    $starts = @(0) + @([regex]::Matches($head, '(?<=\s)\S') | ForEach-Object { $_.Index })
    $starts = @($starts | Where-Object { $_ -eq 0 -or $head[$_ - 1] -eq ' ' })
    if ($starts.Count -lt 4) { return $null }
    $out = New-Object System.Collections.Generic.List[object]
    for ($i = $sep + 1; $i -lt $Lines.Count; $i++) {
        $l = ($Lines[$i] -split "`r")[-1]
        if ($l.Trim() -eq '' -or $l.Length -le $starts[3]) { break }  # Leerzeile oder „N Aktualisierungen verfügbar.“
        $cut = { param($a, $b) if ($a -ge $l.Length) { '' } elseif ($b -gt 0 -and $b -lt $l.Length) { $l.Substring($a, $b - $a).Trim() } else { $l.Substring($a).Trim() } }
        $end4 = if ($starts.Count -gt 4) { $starts[4] } else { 0 }
        $app = @{ name = (& $cut $starts[0] $starts[1]); id = (& $cut $starts[1] $starts[2])
                  installed = (& $cut $starts[2] $starts[3]); available = (& $cut $starts[3] $end4) }
        if ($app.name -and $app.available) { $out.Add($app) }
        if ($out.Count -ge 500) { break }
    }
    return ,$out.ToArray()
}

function Get-AppUpdates([switch]$Force) {
    # Veraltete Programme laut winget (Abstand vom Server, Standard 2 Stunden; nach Update-Jobs sofort);
    # $null = nicht abfragbar
    $hours = [Math]::Max(1, [Math]::Min(24, [int]$script:AppCheckHours))
    if (-not $Force -and (Test-Path $AppsCache) -and ((Get-Date) - (Get-Item $AppsCache).LastWriteTime).TotalHours -lt $hours) {
        return @{ apps = @(Read-JsonList $AppsCache) }
    }
    $exe = Get-WingetPath
    if (-not $exe) { return $null }
    try {
        try { [Console]::OutputEncoding = [Text.Encoding]::UTF8 } catch { }
        $lines = @(& $exe upgrade --source winget --accept-source-agreements --disable-interactivity 2>&1 | ForEach-Object { [string]$_ })
        $apps = ConvertFrom-WingetTable $lines
        if ($null -eq $apps) {
            if ($LASTEXITCODE -ne 0) { Write-Log "winget upgrade: Exitcode $LASTEXITCODE"; return $null }
            $apps = @()                                         # keine Tabelle: nichts veraltet
        }
        Set-Content -Path $AppsCache -Value (ConvertTo-Json -InputObject @($apps) -Depth 3) -Encoding UTF8
        return @{ apps = @($apps) }
    } catch {
        Write-Log "winget nicht abfragbar: $($_.Exception.Message)"
        return $null
    }
}

function Search-Packages($Params) {
    # Paketsuche für den Programmkatalog des Servers – nur lesen: „winget search“ in der Quelle winget.
    # Ausgabe: Kopfzeile, dann je Treffer „ID<TAB>Version<TAB>Name“ (der Server liest das)
    $q = [string]$Params.query
    if ($q -notmatch '^[A-Za-z0-9][A-Za-z0-9+._-]{1,63}$') { throw 'Suchbegriff: 2 bis 64 Zeichen, nur Buchstaben, Ziffern und + . _ -' }
    $limit = [Math]::Max(1, [Math]::Min(200, [int]$(if ($Params.limit) { $Params.limit } else { 200 })))
    $exe = Get-WingetPath
    if (-not $exe) { throw 'winget ist auf diesem System nicht vorhanden' }
    try { [Console]::OutputEncoding = [Text.Encoding]::UTF8 } catch { }
    $lines = @(& $exe search --query $q --source winget --count $limit --accept-source-agreements --disable-interactivity 2>&1 | ForEach-Object { [string]$_ })
    $rows = ConvertFrom-WingetSearch $lines
    if ($null -eq $rows) {
        if ($LASTEXITCODE -ne 0 -and $LASTEXITCODE -ne -1978335212) {   # 0x8A150014 = nichts gefunden
            return @{ ok = $false; output = "winget search: Exitcode $LASTEXITCODE`n" + (($lines | Select-Object -Last 10) -join "`n") }
        }
        $rows = @()
    }
    $out = @("#syschecker-pkg-search 1 manager=winget query=$q", "# $($rows.Count) Pakete gefunden")
    foreach ($r in $rows) { $out += "$($r.id)`t$($r.version)`t$($r.name)" }
    return @{ ok = $true; output = ($out -join "`n") }
}

function ConvertFrom-WingetSearch([string[]]$Lines) {
    # Tabelle von „winget search“ – sprachunabhängig über die Spaltenpositionen der Kopfzeile
    # (Name, ID, Version, ggf. Übereinstimmung/Match, Quelle/Source); $null = keine Tabelle gefunden
    $sep = -1
    for ($i = 1; $i -lt $Lines.Count; $i++) { if ($Lines[$i] -match '^\s*-{10,}\s*$') { $sep = $i; break } }
    if ($sep -lt 1) { return $null }
    $head = ($Lines[$sep - 1] -split "`r")[-1]
    $starts = @(0) + @([regex]::Matches($head, '(?<=\s)\S') | ForEach-Object { $_.Index })
    $starts = @($starts | Where-Object { $_ -eq 0 -or $head[$_ - 1] -eq ' ' })
    if ($starts.Count -lt 3) { return $null }
    $out = New-Object System.Collections.Generic.List[object]
    for ($i = $sep + 1; $i -lt $Lines.Count; $i++) {
        $l = ($Lines[$i] -split "`r")[-1]
        if ($l.Trim() -eq '' -or $l.Length -le $starts[2]) { break }
        $cut = { param($a, $b) if ($a -ge $l.Length) { '' } elseif ($b -gt 0 -and $b -lt $l.Length) { $l.Substring($a, $b - $a).Trim() } else { $l.Substring($a).Trim() } }
        $end3 = if ($starts.Count -gt 3) { $starts[3] } else { 0 }
        $row = @{ name = (& $cut $starts[0] $starts[1]); id = (& $cut $starts[1] $starts[2]); version = (& $cut $starts[2] $end3) }
        if ($row.id -match '^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$') { $out.Add($row) }   # gekürzte IDs („…“) weglassen
        if ($out.Count -ge 200) { break }
    }
    return ,$out.ToArray()
}

function Invoke-AppUpdates($Params) {
    # Veraltete Programme per winget aktualisieren (einzelne IDs oder alle)
    $exe = Get-WingetPath
    if (-not $exe) { throw 'winget ist auf diesem System nicht vorhanden' }
    $common = @('--silent', '--accept-package-agreements', '--accept-source-agreements', '--disable-interactivity', '--source', 'winget')
    $runs = @()
    if ($Params.all) { $runs += , @('upgrade', '--all') }
    else {
        foreach ($id in @($Params.ids)) {
            if ([string]$id -match '^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$') { $runs += , @('upgrade', '--exact', '--id', [string]$id) }
        }
    }
    if (-not $runs.Count) { throw 'Keine gültigen winget-IDs angegeben' }
    $out = @(); $ok = $true
    foreach ($r in $runs) {
        $wingetArgs = $r + $common
        $text = & $exe @wingetArgs 2>&1 | Out-String
        $good = $LASTEXITCODE -in @(0, -1978335189)            # 0x8A15002B: keine Aktualisierung nötig
        $out += "== winget $($r -join ' '): $(if ($good) { 'ok' } else { "Exitcode $LASTEXITCODE" })"
        $out += ($text.Trim() -split "`r?`n" | Where-Object { $_ -notmatch '^[\s\-\\|/█▒]*$' } | Select-Object -Last 15)
        if (-not $good) { $ok = $false }
    }
    Remove-Item $AppsCache -ErrorAction SilentlyContinue
    return @{ ok = $ok; output = ($out -join "`n") }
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
            'refresh' { Remove-Item $AppsCache -ErrorAction SilentlyContinue; $res = @{ ok = $true; output = 'Inventar wird neu gemeldet' } }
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
            'agent_update' { $res = Invoke-SelfUpdate $job.params }
            'verify' { $res = Invoke-Verify $job.params }
            'autoupdate_set' { $res = Set-AutoUpdate ([bool]$job.params.enabled) }
            'diagnose' { $res = Invoke-Diagnose $job.params }
            'win_harden' { $res = Invoke-Harden $job.params }
            'app_update' { $res = Invoke-AppUpdates $job.params }
            'pkg_search' { $res = Search-Packages $job.params }
            default { $res = @{ ok = $false; output = "Job-Typ $($job.type) gibt es für Windows nicht" } }
        }
    } catch { $res = @{ ok = $false; output = $_.Exception.Message } }
    $status = 'failed'; if ($res.ok) { $status = 'success' }
    $result = @{ id = $job.id; type = $job.type; status = $status; restart = [bool]$res.restart; exit_code = $(if ($res.ok) { 0 } else { 1 }); output = [string]$res.output }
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
        if ($r.type -in @('upgrade', 'win_install', 'refresh', 'app_update')) { $script:NextReport = [datetime]::MinValue }
        if ($r.restart) {
            # neue Agent-Version: Aufgabe neu starten (die laufende Instanz beendet sich)
            Write-Log 'Neustart nach Agent-Update'
            Start-Process -FilePath powershell.exe -WindowStyle Hidden -ArgumentList @('-NoProfile', '-Command',
                'Start-Sleep -Seconds 5; Start-ScheduledTask -TaskName syschecker-agent')
            exit 0
        }
    }
}

# --------------------------------------------------------------------------
# Auslastung: alle 30 s messen (im Akkubetrieb alle 2 min), je Minute Mittel und Spitze; der Bericht nimmt die
# fertigen Minuten mit, was nicht ankam, bleibt bis zu 24 h im Puffer
# --------------------------------------------------------------------------

$script:MetricMinutes = New-Object System.Collections.ArrayList
$script:MetricCur = $null
$script:LastSample = [datetime]::MinValue

function Add-MetricSample([int64]$At, [hashtable]$Values) {
    $minute = [int64]([Math]::Floor($At / 60) * 60)
    if ($script:MetricCur -and $script:MetricCur.ts -ne $minute) { Close-MetricMinute }
    if (-not $script:MetricCur) { $script:MetricCur = @{ ts = $minute; acc = @{} } }
    foreach ($k in $Values.Keys) {
        $v = [double]$Values[$k]
        if (-not $script:MetricCur.acc.ContainsKey($k)) { $script:MetricCur.acc[$k] = @(0.0, $v, 0) }
        $a = $script:MetricCur.acc[$k]
        $script:MetricCur.acc[$k] = @(($a[0] + $v), [Math]::Max($a[1], $v), ($a[2] + 1))
    }
}

function Close-MetricMinute {
    $cur = $script:MetricCur
    $script:MetricCur = $null
    if (-not $cur -or $cur.acc.Count -eq 0) { return }
    $item = @{ ts = $cur.ts }
    foreach ($k in $cur.acc.Keys) {
        $a = $cur.acc[$k]
        $item[$k] = [Math]::Round($a[0] / $a[2], 2)
        $item["$($k)_max"] = [Math]::Round($a[1], 2)
    }
    [void]$script:MetricMinutes.Add($item)
    while ($script:MetricMinutes.Count -gt 1440) { $script:MetricMinutes.RemoveAt(0) }
}

function Measure-Load {
    $since = ((Get-Date) - $script:LastSample).TotalSeconds
    if ($since -lt 30) { return }
    if ($since -lt 120) {                         # Akkubetrieb (Notebook entlädt): nur alle 2 min messen
        try {
            if (@(Get-CimInstance Win32_Battery -ErrorAction SilentlyContinue | Where-Object { $_.BatteryStatus -eq 1 }).Count) { return }
        } catch { }
    }
    $script:LastSample = Get-Date
    try {
        $vals = @{}
        $p = Get-CimInstance Win32_PerfFormattedData_PerfOS_Processor -Filter "Name='_Total'" -ErrorAction Stop
        $vals.cpu = [Math]::Min(100.0, [Math]::Max(0.0, [double]$p.PercentProcessorTime))
        $os = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
        if ([double]$os.TotalVisibleMemorySize -gt 0) {
            $vals.mem = 100.0 * ([double]$os.TotalVisibleMemorySize - [double]$os.FreePhysicalMemory) / [double]$os.TotalVisibleMemorySize
        }
        Add-MetricSample ([DateTimeOffset]::UtcNow.ToUnixTimeSeconds()) $vals
    } catch { }
}

function Get-MetricMinutes {
    $now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
    if ($script:MetricCur -and $script:MetricCur.ts -lt [Math]::Floor($now / 60) * 60) { Close-MetricMinute }
    return @($script:MetricMinutes.ToArray())
}

function Confirm-MetricMinutes($Items) {
    $sent = @{}
    foreach ($i in @($Items)) { if ($i) { $sent[[string]$i.ts] = $true } }
    $keep = @($script:MetricMinutes.ToArray() | Where-Object { -not $sent.ContainsKey([string]$_.ts) })
    $script:MetricMinutes = New-Object System.Collections.ArrayList
    foreach ($k in $keep) { [void]$script:MetricMinutes.Add($k) }
}

# --------------------------------------------------------------------------
# Hauptschleife
# --------------------------------------------------------------------------

if ($MyInvocation.InvocationName -eq '.') { return }      # per „. datei“ eingebunden (Tests): nur Funktionen laden
if ($RunJob) { Invoke-JobFile $RunJob; exit 0 }

$script:Conf = Read-Config
$script:NextReport = [datetime]::MinValue
$script:AppCheckHours = 2
$heartbeat = 10; $reportEvery = 300
$lastLoop = Get-Date; $planned = 0; $failed = $false
Write-Log "Agent $AgentVersion gestartet (Server $($script:Conf.server_url))"
while ($true) {
    if (((Get-Date) - $lastLoop).TotalSeconds -gt $planned + 120) {
        # Ruhezustand/Energiesparen vorbei (Laptop, Client): sofort melden
        Write-Log "Aufgewacht nach $([int]((Get-Date) - $lastLoop).TotalSeconds) s – melde sofort"
        $script:NextReport = [datetime]::MinValue
    }
    Measure-Load
    try {
        Send-JobResults
        if ((Get-Date) -ge $script:NextReport) {
            $rep = Get-Report
            $rep.metrics = @(Get-MetricMinutes)
            $resp = Invoke-Api 'POST' '/api/v1/agent/report' $rep
            Confirm-MetricMinutes $rep.metrics
            if ($resp.report_interval) { $reportEvery = [int]$resp.report_interval }
            if ($resp.heartbeat_interval) { $heartbeat = [int]$resp.heartbeat_interval }
            $script:CollectDhcp = [bool]$resp.collect_dhcp
            if ($script:SeclogPending) {                # erst nach bestätigtem Bericht weiterlesen
                Set-Content -Path $SeclogState -Value (@{ since = $script:SeclogPending.ToString('o') } | ConvertTo-Json) -Encoding UTF8
                $script:SeclogPending = $null
            }
            $script:CollectSeclog = [bool]$resp.collect_seclog
            if ($resp.app_check_hours) { $script:AppCheckHours = [int]$resp.app_check_hours }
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
        if ($failed) { $script:NextReport = [datetime]::MinValue; $failed = $false }   # Server wieder da (VPN)
    } catch {
        Write-Log "Fehler: $($_.Exception.Message)"
        $heartbeat = [Math]::Min(60, [Math]::Max($heartbeat, 30))
        $failed = $true
    }
    if ($Once) { break }
    $planned = [Math]::Max(5, $heartbeat); $lastLoop = Get-Date
    Start-Sleep -Seconds $planned
}
