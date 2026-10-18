"""Windows-VMs auf Proxmox: Template-Vorbereitung, Antwortdatei (sysprep) und Einrichtung beim ersten Start.

Ablauf:
1. Template (einmalig): Windows + VirtIO + QEMU-Guest-Agent + cloudbase-init installieren, dann
   ``prepare-template.ps1`` von syschecker ausführen. Es entfernt überflüssige Store-Apps, macht die erste Anmeldung
   schnell, richtet cloudbase-init ein (Name, Netzwerk und Plattengröße aus Proxmox), legt das syschecker-Bootstrap
   in ``LocalScripts`` ab, schreibt die Antwortdatei und startet sysprep.
2. Neue VM: cloudbase-init setzt Name und Netzwerk aus dem Bauplan; das Bootstrap liest das Einmal-Token aus der
   SMBIOS-Seriennummer (setzt syschecker beim Klonen) und holt per HTTPS das Einrichtungsskript dieser VM:
   Domänenbeitritt, RDP, lokale Administratoren, LAPS, Programme (winget/Chocolatey) und – bei eigenen VMs – der
   syschecker-Windows-Agent. Zugangsdaten (Beitrittskonto) liegen nur in syschecker und gehen einmalig an die VM.
"""

from __future__ import annotations

import base64
import json
import re

from .db import Database, now

EDITIONS = {"win11": "Windows 11 Pro", "server": "Windows Server 2022/2025"}
MANAGERS = {"winget": "winget", "choco": "Chocolatey"}
DEFAULTS = {
    "domain": "", "join_user": "", "join_password": "", "default_ou": "", "local_admins": [],
    "laps": True, "rdp": True, "timezone": "W. Europe Standard Time", "client_admin": "lokaladmin",
}
DOMAIN_RE = re.compile(r"^(?=.{3,253}$)[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$")
ACCOUNT_RE = re.compile(r"^[A-Za-z0-9._@\\ -]{1,104}$")
OU_RE = re.compile(r"^((OU|CN|DC)=[^,=\n\r'\"]{1,64},)*DC=[A-Za-z0-9-]{1,63}$", re.I)
PKG_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$")
TZ_RE = re.compile(r"^[A-Za-z0-9 .+()-]{2,60}$")
NAME_MAX = 15                     # NetBIOS-Name


class WindowsError(ValueError):
    pass


# --------------------------------------------------------------------------
# Einstellungen (Verwaltung → Windows)
# --------------------------------------------------------------------------

def config(db: Database) -> dict:
    cfg = dict(DEFAULTS)
    try:
        cfg.update(json.loads(db.get_setting("windows") or "{}"))
    except ValueError:
        pass
    return cfg


def masked(cfg: dict) -> dict:
    return {**cfg, "join_password": bool(cfg.get("join_password"))}


def parse_accounts(text) -> list[str]:
    items = text if isinstance(text, list) else re.split(r"[\n,;]+", str(text or ""))
    out = []
    for a in (str(x).strip() for x in items):
        if not a:
            continue
        if not ACCOUNT_RE.match(a):
            raise WindowsError(f"Konto „{a[:40]}“: erwartet FIRMA\\name oder name@firma.local")
        if a not in out:
            out.append(a)
    return out[:20]


def save_config(db: Database, form) -> dict:
    cfg = config(db)
    cfg["domain"] = str(form.get("domain") or "").strip().lower()
    if cfg["domain"] and not DOMAIN_RE.match(cfg["domain"]):
        raise WindowsError("Domäne: vollständiger DNS-Name, z. B. firma.local")
    cfg["join_user"] = str(form.get("join_user") or "").strip()
    if cfg["join_user"] and not ACCOUNT_RE.match(cfg["join_user"]):
        raise WindowsError("Beitrittskonto: FIRMA\\svc-domjoin oder svc-domjoin@firma.local")
    pw = str(form.get("join_password") or "")
    if pw:
        if "\n" in pw or len(pw) > 256:
            raise WindowsError("Passwort ungültig")
        cfg["join_password"] = pw
    if form.get("join_password_clear"):
        cfg["join_password"] = ""
    cfg["default_ou"] = str(form.get("default_ou") or "").strip()
    if cfg["default_ou"] and not OU_RE.match(cfg["default_ou"]):
        raise WindowsError("OU: z. B. OU=Server,DC=firma,DC=local")
    cfg["local_admins"] = parse_accounts(form.get("local_admins"))
    cfg["laps"] = bool(form.get("laps"))
    cfg["rdp"] = bool(form.get("rdp"))
    cfg["timezone"] = str(form.get("timezone") or DEFAULTS["timezone"]).strip()
    if not TZ_RE.match(cfg["timezone"]):
        raise WindowsError("Zeitzone: Windows-Name, z. B. W. Europe Standard Time")
    cfg["client_admin"] = str(form.get("client_admin") or "lokaladmin").strip()
    if not re.match(r"^[A-Za-z][A-Za-z0-9._-]{0,19}$", cfg["client_admin"]) or \
            cfg["client_admin"].lower() in ("administrator", "admin", "guest", "gast"):
        raise WindowsError("Lokales Konto (Windows 11): Buchstaben/Ziffern, nicht Administrator/Admin/Gast")
    db.set_setting("windows", json.dumps(cfg))
    return cfg


def domain_ready(cfg: dict) -> bool:
    return bool(cfg.get("domain") and cfg.get("join_user") and cfg.get("join_password"))


# --------------------------------------------------------------------------
# Programmkatalog (winget / Chocolatey)
# --------------------------------------------------------------------------

def programs(db: Database) -> list[dict]:
    return db.query("SELECT * FROM win_programs ORDER BY category COLLATE NOCASE, label COLLATE NOCASE")


def grouped_programs(db: Database) -> list[tuple[str, list[dict]]]:
    out: dict[str, list[dict]] = {}
    for p in programs(db):
        out.setdefault(p["category"] or "Allgemein", []).append(p)
    return list(out.items())


def program_key(p: dict) -> str:
    return f"{p['manager']}:{p['package_id']}"


def save_program(db: Database, form) -> str:
    manager = str(form.get("manager") or "")
    pkg = str(form.get("package_id") or "").strip()
    if manager not in MANAGERS:
        raise WindowsError("Quelle: winget oder Chocolatey")
    if not PKG_ID_RE.match(pkg):
        raise WindowsError("Paket-ID wie in winget/Chocolatey, z. B. Mozilla.Firefox bzw. firefox")
    label = str(form.get("label") or "").strip()[:80] or pkg
    category = str(form.get("category") or "").strip()[:40] or "Allgemein"
    db.execute("INSERT INTO win_programs(manager, package_id, label, category, created_at) VALUES(?, ?, ?, ?, ?) "
               "ON CONFLICT(manager, package_id) DO UPDATE SET label = excluded.label, category = excluded.category",
               (manager, pkg, label, category, now()))
    return f"{manager}:{pkg}"


def delete_program(db: Database, key: str) -> None:
    manager, _, pkg = key.partition(":")
    db.execute("DELETE FROM win_programs WHERE manager = ? AND package_id = ?", (manager, pkg))


def resolve_programs(db: Database, keys) -> list[dict]:
    """Ausgewählte Katalogeinträge (manager:paket) -> [{manager, id, label}]; unbekannte -> Fehler."""
    known = {program_key(p): p for p in programs(db)}
    out = []
    for k in keys or []:
        k = str(k).strip()
        if not k:
            continue
        if k not in known:
            raise WindowsError(f"Programm {k} steht nicht im Windows-Programmkatalog")
        p = known[k]
        out.append({"manager": p["manager"], "id": p["package_id"], "label": p["label"]})
    return out


# --------------------------------------------------------------------------
# Bauplan-Teil „windows“
# --------------------------------------------------------------------------

def normalize_plan(win: dict | None, hostname: str) -> dict:
    win = dict(win or {})
    out = {
        "edition": win.get("edition") if win.get("edition") in EDITIONS else "server",
        "domain": bool(win.get("domain")),
        "ou": str(win.get("ou") or "").strip(),
        "local_admins": parse_accounts(win.get("local_admins") or []),
        "rdp": win.get("rdp", True) not in (False, "0", "false", "", None),
        "programs": [str(p).strip() for p in win.get("programs") or [] if str(p).strip()][:50],
    }
    if out["ou"] and not OU_RE.match(out["ou"]):
        raise WindowsError("OU: z. B. OU=Server,DC=firma,DC=local")
    for p in out["programs"]:
        m, _, pid = p.partition(":")
        if m not in MANAGERS or not PKG_ID_RE.match(pid):
            raise WindowsError(f"Programm {p[:40]}: ungültig")
    if len(hostname.split(".")[0]) > NAME_MAX:
        raise WindowsError(f"Windows-Computername höchstens {NAME_MAX} Zeichen (NetBIOS) – "
                           f"„{hostname.split('.')[0]}“ ist zu lang")
    return out


# --------------------------------------------------------------------------
# PowerShell-Bausteine
# --------------------------------------------------------------------------

def ps(value) -> str:
    """Wert als PowerShell-Literal (einfache Anführungszeichen)."""
    if isinstance(value, bool):
        return "$true" if value else "$false"
    if isinstance(value, (list, tuple)):
        return "@(" + ", ".join(ps(v) for v in value) + ")"
    if isinstance(value, dict):
        return "@{" + "; ".join(f"{k} = {ps(v)}" for k, v in value.items()) + "}"
    return "'" + str(value).replace("'", "''").replace("‘", "''").replace("’", "''") + "'"


BOOTSTRAP = r"""# syschecker-Bootstrap (cloudbase-init LocalScripts) – von syschecker erzeugt.
# Holt beim ersten Start einer VM aus einem syschecker-Bauplan die Einrichtung dieser VM vom syschecker-Server.
# VMs, die nicht von syschecker erstellt wurden (keine Bauplan-Seriennummer), bleiben unberührt.
$Server = __SERVER__
$State = Join-Path $env:ProgramData 'syschecker'
if (Test-Path (Join-Path $State 'setup-done')) { exit 0 }
$serial = ''
try { $serial = (Get-CimInstance Win32_ComputerSystemProduct).IdentifyingNumber } catch { }
if ($serial -notmatch '^pl_[A-Za-z0-9_-]{20,200}$') {
    try { $serial = (Get-CimInstance Win32_BIOS).SerialNumber } catch { }
}
if ($serial -notmatch '^pl_[A-Za-z0-9_-]{20,200}$') { exit 0 }
New-Item -ItemType Directory -Force -Path $State | Out-Null
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$body = [Text.Encoding]::UTF8.GetBytes((@{ token = $serial; hostname = $env:COMPUTERNAME } | ConvertTo-Json -Compress))
$script = $null
for ($i = 0; $i -lt 60 -and -not $script; $i++) {
    try {
        $script = Invoke-RestMethod -Method Post -Uri "$Server/api/v1/windows/setup" -Body $body `
            -ContentType 'application/json; charset=utf-8' -UseBasicParsing -TimeoutSec 60
    } catch {
        $last = $_.Exception.Message
        Start-Sleep -Seconds 10
    }
}
if (-not $script) {
    Add-Content -Path (Join-Path $State 'setup.log') -Value "$(Get-Date -Format s) Server nicht erreichbar: $last"
    exit 1002      # cloudbase-init: beim nächsten Start erneut versuchen
}
try {
    $code = & ([scriptblock]::Create($script)) -Token $serial -Server $Server
    if ($code -is [array]) { $code = $code[-1] }
    exit [int]$code
} catch {
    Add-Content -Path (Join-Path $State 'setup.log') -Value "$(Get-Date -Format s) Einrichtung abgebrochen: $($_.Exception.Message)"
    exit 0
}
"""

SETUP = r"""# syschecker: Einrichtung beim ersten Start – für diese VM vom syschecker-Server erzeugt.
param([string]$Token, [string]$Server)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$State = Join-Path $env:ProgramData 'syschecker'
New-Item -ItemType Directory -Force -Path $State | Out-Null
$C = __CONFIG__
$script:failed = 0

function Send-Log([string]$Step, [bool]$Ok, [string]$Message) {
    Add-Content -Path (Join-Path $State 'setup.log') -Value ("{0} [{1}] {2}: {3}" -f (Get-Date -Format s), $(if ($Ok) { 'ok' } else { 'FEHLER' }), $Step, $Message)
    if (-not $Ok) { $script:failed++ }
    try {
        $b = [Text.Encoding]::UTF8.GetBytes((@{ token = $Token; step = $Step; ok = $Ok; message = $Message } | ConvertTo-Json -Compress))
        Invoke-RestMethod -Method Post -Uri "$Server/api/v1/windows/setup/log" -Body $b -ContentType 'application/json; charset=utf-8' -UseBasicParsing -TimeoutSec 30 | Out-Null
    } catch { }
}
function Test-Step([string]$Name) { Test-Path (Join-Path $State "step-$Name") }
function Set-Step([string]$Name) { Set-Content -Path (Join-Path $State "step-$Name") -Value (Get-Date -Format s) }

# 1. Domäne (danach Neustart, cloudbase-init ruft das Skript erneut auf)
if ($C.Domain -and -not (Test-Step 'domain')) {
    $cs = Get-CimInstance Win32_ComputerSystem
    if ($cs.PartOfDomain -and $cs.Domain -ieq $C.Domain) {
        Set-Step 'domain'
    } else {
        $err = ''
        for ($i = 1; $i -le 5; $i++) {
            try {
                $cred = New-Object System.Management.Automation.PSCredential($C.JoinUser, (ConvertTo-SecureString $C.JoinPassword -AsPlainText -Force))
                $p = @{ DomainName = $C.Domain; Credential = $cred; Force = $true }
                if ($C.OU) { $p.OUPath = $C.OU }
                if ($env:COMPUTERNAME -ne $C.Name) { $p.NewName = $C.Name }
                Add-Computer @p
                Set-Step 'domain'
                Send-Log 'Domäne' $true "$($C.Name) ist der Domäne $($C.Domain) beigetreten$(if ($C.OU) { " (OU $($C.OU))" }) – Neustart"
                return 1003
            } catch { $err = $_.Exception.Message; Start-Sleep -Seconds 20 }
        }
        Set-Step 'domain'
        Send-Log 'Domäne' $false "Beitritt zu $($C.Domain) fehlgeschlagen: $err"
    }
}

# 2. Remotedesktop (mit NLA; Firewall-Gruppe sprachunabhängig)
if ($C.Rdp -and -not (Test-Step 'rdp')) {
    try {
        Set-ItemProperty 'HKLM:\System\CurrentControlSet\Control\Terminal Server' -Name fDenyTSConnections -Value 0
        Set-ItemProperty 'HKLM:\System\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' -Name UserAuthentication -Value 1
        Enable-NetFirewallRule -Group '@FirewallAPI.dll,-28752'
        Set-Step 'rdp'; Send-Log 'RDP' $true 'Remotedesktop aktiv (nur mit Netzwerkebenen-Authentifizierung)'
    } catch { Send-Log 'RDP' $false $_.Exception.Message }
}

# 3. Lokale Administratoren (Gruppe per SID – sprachunabhängig)
foreach ($m in $C.Admins) {
    if (Test-Step ("admin-" + ($m -replace '[\\/:*?"<>|@ ]', '_'))) { continue }
    try {
        Add-LocalGroupMember -SID 'S-1-5-32-544' -Member $m -ErrorAction Stop
        Send-Log 'Administratoren' $true "$m ist lokaler Administrator"
    } catch {
        if ($_.FullyQualifiedErrorId -like 'MemberExists*') { Send-Log 'Administratoren' $true "$m war schon lokaler Administrator" }
        else { Send-Log 'Administratoren' $false "$m – $($_.Exception.Message)" }
    }
    Set-Step ("admin-" + ($m -replace '[\\/:*?"<>|@ ]', '_'))
}

# 4. Windows LAPS (lokale Richtlinie – eine Domänen-GPO hat Vorrang)
if ($C.Laps -and -not (Test-Step 'laps')) {
    try {
        $k = 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\LAPS'
        New-Item -Path $k -Force | Out-Null
        Set-ItemProperty $k -Name BackupDirectory -Value 2 -Type DWord        # Active Directory
        Set-ItemProperty $k -Name PasswordAgeDays -Value 30 -Type DWord
        Set-ItemProperty $k -Name PasswordLength -Value 20 -Type DWord
        Set-ItemProperty $k -Name PasswordComplexity -Value 4 -Type DWord
        if ($C.LapsAccount) { Set-ItemProperty $k -Name AdministratorAccountName -Value $C.LapsAccount -Type String }
        if (Get-Command Invoke-LapsPolicyProcessing -ErrorAction SilentlyContinue) {
            Invoke-LapsPolicyProcessing
            Send-Log 'LAPS' $true "Windows LAPS verwaltet das Passwort von $(if ($C.LapsAccount) { $C.LapsAccount } else { 'Administrator' }) (in AD gesichert)"
        } else {
            Send-Log 'LAPS' $false 'Windows LAPS fehlt (Update ab April 2023 installieren) – Richtlinie ist gesetzt'
        }
        Set-Step 'laps'
    } catch { Send-Log 'LAPS' $false $_.Exception.Message; Set-Step 'laps' }
}

# 5. Programme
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
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
        Invoke-Expression ((New-Object Net.WebClient).DownloadString('https://community.chocolatey.org/install.ps1')) | Out-Null
    }
    if (Test-Path $p) { return $p } else { return $null }
}
foreach ($pkg in $C.Programs) {
    $step = "pkg-" + $pkg.Manager + "-" + $pkg.Id
    if (Test-Step $step) { continue }
    try {
        if ($pkg.Manager -eq 'winget') {
            $exe = Get-WingetPath
            if (-not $exe) { throw 'winget ist auf diesem System nicht vorhanden (Windows Server 2022: Chocolatey verwenden)' }
            $out = & $exe install --exact --id $pkg.Id --silent --accept-package-agreements --accept-source-agreements --source winget 2>&1 | Out-String
            $ok = $LASTEXITCODE -in @(0, -1978335189, -1978335135)
        } else {
            $exe = Get-ChocoPath
            if (-not $exe) { throw 'Chocolatey konnte nicht installiert werden' }
            $out = & $exe install $pkg.Id -y --no-progress 2>&1 | Out-String
            $ok = $LASTEXITCODE -in @(0, 1641, 3010)
        }
        $tail = (($out -split "`n" | Where-Object { $_.Trim() }) | Select-Object -Last 2) -join ' / '
        Send-Log 'Programme' $ok "$($pkg.Label) ($($pkg.Manager) $($pkg.Id)): $(if ($ok) { 'installiert' } else { "Exitcode $LASTEXITCODE – $tail" })"
    } catch { Send-Log 'Programme' $false "$($pkg.Label): $($_.Exception.Message)" }
    Set-Step $step
}

# 6. Abschluss (Antwortdatei mit Passwörtern entfernen)
Remove-Item -Force -ErrorAction SilentlyContinue "$env:windir\Panther\unattend.xml", "$env:windir\Panther\Unattend\unattend.xml", (Join-Path $State 'unattend.xml')
Set-Content -Path (Join-Path $State 'setup-done') -Value (Get-Date -Format s)
Send-Log 'fertig' ($script:failed -eq 0) $(if ($script:failed) { "Einrichtung abgeschlossen, $($script:failed) Fehler – Details oben" } else { 'Einrichtung abgeschlossen' })
__AGENT__
return 0
"""

AGENT_STEP = r"""
# 7. syschecker-Windows-Agent (meldet Software, Netzwerk, Updates; holt Jobs)
try {
    $tmp = Join-Path $State 'install-agent.ps1'
    Invoke-WebRequest -Uri "$Server/windows/install-agent.ps1" -OutFile $tmp -UseBasicParsing
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $tmp -Server $Server -Token $Token
    Remove-Item -Force $tmp -ErrorAction SilentlyContinue
} catch { Add-Content -Path (Join-Path $State 'setup.log') -Value "$(Get-Date -Format s) Agent: $($_.Exception.Message)" }
"""


def bootstrap_ps1(server_url: str) -> str:
    return BOOTSTRAP.replace("__SERVER__", ps(server_url.rstrip("/")))


def setup_ps1(db: Database, plan: dict) -> str:
    """Einrichtungsskript für eine VM aus ihrem Bauplan (enthält das Passwort des Beitrittskontos)."""
    cfg = config(db)
    win = plan.get("windows") or {}
    join = bool(win.get("domain")) and domain_ready(cfg)
    conf = {
        "Name": plan["hostname"].split(".")[0][:NAME_MAX],
        "Domain": cfg["domain"] if join else "",
        "JoinUser": cfg["join_user"] if join else "",
        "JoinPassword": cfg["join_password"] if join else "",
        "OU": (win.get("ou") or cfg["default_ou"]) if join else "",
        "Rdp": bool(win.get("rdp", True)),
        "Admins": list(win.get("local_admins") or []),
        "Laps": bool(cfg.get("laps")) and join,
        "LapsAccount": cfg["client_admin"] if win.get("edition") == "win11" else "",
    }
    progs = []
    for p in resolve_programs(db, win.get("programs") or []):
        progs.append({"Manager": p["manager"], "Id": p["id"], "Label": p["label"]})
    body = ps(conf)[:-1] + "; Programs = @(" + ", ".join(ps(p) for p in progs) + ")}"
    agent = AGENT_STEP if plan.get("managed") else ""
    return SETUP.replace("__CONFIG__", body).replace("__AGENT__", agent)


def _b64_password(pw: str, kind: str) -> str:
    """Passwort im Format der Antwortdatei (PlainText=false): Base64(UTF-16LE(Passwort + Feldname)).
    prepare-template.ps1 rechnet genauso; hier für Tests."""
    return base64.b64encode((pw + kind).encode("utf-16-le")).decode()


def unattend_xml(edition: str, timezone: str = DEFAULTS["timezone"], client_admin: str = "lokaladmin",
                 password_placeholder: str = "__ADMIN_PASSWORD__") -> str:
    """Antwortdatei für sysprep. Das Administrator-Passwort setzt prepare-template.ps1 (Platzhalter)."""
    local = ""
    if edition == "win11":
        local = f"""
        <LocalAccounts>
          <LocalAccount wcm:action="add">
            <Name>{client_admin}</Name>
            <Group>Administrators</Group>
            <Password><Value>__USER_PASSWORD__</Value><PlainText>false</PlainText></Password>
          </LocalAccount>
        </LocalAccounts>"""
    hide_local = "\n        <HideLocalAccountScreen>true</HideLocalAccountScreen>" if edition == "win11" else ""
    return f"""<?xml version="1.0" encoding="utf-8"?>
<!--
  syschecker: Antwortdatei für sysprep ({EDITIONS.get(edition, edition)}, 64 Bit) – erzeugt von syschecker.
  Wird von prepare-template.ps1 mit dem Administrator-Passwort gefüllt und an sysprep übergeben (Anleitung: docs/windows.md).
  - Deutsch (Sprache, Tastatur, Formate), Zeitzone {timezone}
  - Ping (ICMPv4/ICMPv6) und Remotedesktop (mit NLA) in der Firewall frei – sprachunabhängig
  - QEMU-Guest-Agent startet automatisch; erstes Hochfahren ohne Rückfragen
  Name, Netzwerk, Domäne, Programme: kommen je VM aus dem syschecker-Bauplan (cloudbase-init + syschecker-Bootstrap).
-->
<unattend xmlns="urn:schemas-microsoft-com:unattend" xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State">
  <settings pass="specialize">
    <component name="Microsoft-Windows-Shell-Setup" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35"
               language="neutral" versionScope="nonSxS">
      <ComputerName>*</ComputerName>
      <TimeZone>{timezone}</TimeZone><!--PRODUCTKEY-->
    </component>
    <component name="Microsoft-Windows-TerminalServices-LocalSessionManager" processorArchitecture="amd64"
               publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS">
      <fDenyTSConnections>false</fDenyTSConnections>
    </component>
    <component name="Microsoft-Windows-TerminalServices-RDP-WinStationExtensions" processorArchitecture="amd64"
               publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS">
      <UserAuthentication>1</UserAuthentication>
    </component>
    <component name="Networking-MPSSVC-Svc" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35"
               language="neutral" versionScope="nonSxS">
      <FirewallGroups>
        <FirewallGroup wcm:action="add" wcm:keyValue="RemoteDesktop">
          <Active>true</Active>
          <Group>@FirewallAPI.dll,-28752</Group>
          <Profile>all</Profile>
        </FirewallGroup>
      </FirewallGroups>
    </component>
    <component name="Microsoft-Windows-Deployment" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35"
               language="neutral" versionScope="nonSxS">
      <RunSynchronous>
        <RunSynchronousCommand wcm:action="add">
          <Order>1</Order>
          <Description>syschecker: Ping (ICMPv4) erlauben</Description>
          <Path>netsh advfirewall firewall add rule name="syschecker: Ping (ICMPv4)" protocol=icmpv4:8,any dir=in action=allow profile=any</Path>
        </RunSynchronousCommand>
        <RunSynchronousCommand wcm:action="add">
          <Order>2</Order>
          <Description>syschecker: Ping (ICMPv6) erlauben</Description>
          <Path>netsh advfirewall firewall add rule name="syschecker: Ping (ICMPv6)" protocol=icmpv6:128,any dir=in action=allow profile=any</Path>
        </RunSynchronousCommand>
        <RunSynchronousCommand wcm:action="add">
          <Order>3</Order>
          <Description>syschecker: QEMU-Guest-Agent automatisch starten (falls installiert)</Description>
          <Path>cmd.exe /c sc.exe config QEMU-GA start= auto &amp; exit /b 0</Path>
        </RunSynchronousCommand>
      </RunSynchronous>
    </component>
  </settings>
  <settings pass="oobeSystem">
    <component name="Microsoft-Windows-International-Core" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35"
               language="neutral" versionScope="nonSxS">
      <InputLocale>0407:00000407</InputLocale>
      <SystemLocale>de-DE</SystemLocale>
      <UILanguage>de-DE</UILanguage>
      <UILanguageFallback>en-US</UILanguageFallback>
      <UserLocale>de-DE</UserLocale>
    </component>
    <component name="Microsoft-Windows-Shell-Setup" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35"
               language="neutral" versionScope="nonSxS">
      <OOBE>
        <HideEULAPage>true</HideEULAPage>
        <HideOEMRegistrationScreen>true</HideOEMRegistrationScreen>
        <HideOnlineAccountScreens>true</HideOnlineAccountScreens>
        <HideWirelessSetupInOOBE>true</HideWirelessSetupInOOBE>{hide_local}
        <ProtectYourPC>3</ProtectYourPC>
      </OOBE>
      <UserAccounts>
        <AdministratorPassword>
          <Value>{password_placeholder}</Value>
          <PlainText>false</PlainText>
        </AdministratorPassword>{local}
      </UserAccounts>
    </component>
  </settings>
</unattend>
"""


def prepare_template_ps1(edition: str, server_url: str, ca_pem: str = "", timezone: str = DEFAULTS["timezone"],
                         client_admin: str = "lokaladmin") -> str:
    from .windows_prepare import PREPARE
    unattend = unattend_xml(edition, timezone, client_admin)
    return (PREPARE
            .replace("__EDITION__", ps(edition))
            .replace("__EDITION_NAME__", EDITIONS.get(edition, edition))
            .replace("__CLIENT_ADMIN__", ps(client_admin))
            .replace("__CA_PEM__", ps(ca_pem.strip()))
            .replace("__UNATTEND__", ps(unattend))
            .replace("__BOOTSTRAP__", ps(bootstrap_ps1(server_url))))


INSTALL_AGENT = r"""#Requires -RunAsAdministrator
# syschecker: Windows-Agent installieren, aktualisieren oder entfernen – von syschecker erzeugt.
#
#   Neu registrieren:   .\install-agent.ps1 -Token <Registrierungs- oder Bauplan-Token>
#   Aktualisieren:      .\install-agent.ps1            (behält die Registrierung)
#   Entfernen:          .\install-agent.ps1 -Uninstall
#
# Der Agent läuft als geplante Aufgabe „syschecker-agent“ unter SYSTEM (beim Start, Wächter alle 5 Minuten),
# meldet sich per HTTPS beim Server und braucht keinen offenen Port.
param([string]$Server = __SERVER__, [string]$Token = '', [switch]$Uninstall)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$CaPem = __CA_PEM__
$UpdatePubKey = __PUBKEY__        # öffentlicher Schlüssel für signierte Agent-Updates (wie update_pubkey bei Linux)
$Prog = Join-Path $env:ProgramFiles 'syschecker'
$Dir = Join-Path $env:ProgramData 'syschecker'
$Conf = Join-Path $Dir 'agent.json'
$Task = 'syschecker-agent'
Add-Type -AssemblyName System.Security
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

if ($Uninstall) {
    Unregister-ScheduledTask -TaskName $Task -Confirm:$false -ErrorAction SilentlyContinue
    Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" | Where-Object { $_.CommandLine -like '*syschecker-agent.ps1*' } |
        ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
    Remove-Item -Recurse -Force $Prog -ErrorAction SilentlyContinue
    Remove-Item -Force $Conf -ErrorAction SilentlyContinue
    Write-Host 'syschecker-Agent entfernt. Den Host in syschecker unter Hosts entfernen.'
    exit 0
}

# Interne CA (falls syschecker eine nutzt) als vertrauenswürdig eintragen
if ($CaPem) {
    New-Item -ItemType Directory -Force -Path $Dir | Out-Null
    $caFile = Join-Path $Dir 'syschecker-ca.crt'
    Set-Content -Path $caFile -Value $CaPem -Encoding Ascii
    Import-Certificate -FilePath $caFile -CertStoreLocation Cert:\LocalMachine\Root | Out-Null
}

# Verzeichnisse: Konfiguration nur für SYSTEM und Administratoren
New-Item -ItemType Directory -Force -Path $Prog, $Dir, (Join-Path $Dir 'jobs') | Out-Null
icacls.exe $Dir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null

# Agent laden
Invoke-WebRequest -Uri "$Server/windows/syschecker-agent.ps1" -OutFile (Join-Path $Prog 'syschecker-agent.ps1.new') -UseBasicParsing
Move-Item -Force (Join-Path $Prog 'syschecker-agent.ps1.new') (Join-Path $Prog 'syschecker-agent.ps1')

# Registrieren (nur mit Token; sonst bleibt die bestehende Registrierung)
if ($Token) {
    $machineId = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Cryptography').MachineGuid
    $body = @{ enroll_token = $Token; machine_id = "win-$machineId"; hostname = $env:COMPUTERNAME.ToLower() }
    if (Test-Path $Conf) {               # erneut registrieren: bisheriges Token beweist, dass es derselbe Rechner ist
        try {
            $old = Get-Content $Conf -Raw | ConvertFrom-Json
            $body.previous_token = [Text.Encoding]::UTF8.GetString([Security.Cryptography.ProtectedData]::Unprotect(
                [Convert]::FromBase64String($old.token_dpapi), $null, [Security.Cryptography.DataProtectionScope]::LocalMachine))
        } catch { }
    }
    $r = Invoke-RestMethod -Method Post -Uri "$Server/api/v1/agent/enroll" -ContentType 'application/json; charset=utf-8' `
        -Body ([Text.Encoding]::UTF8.GetBytes(($body | ConvertTo-Json -Compress))) -UseBasicParsing
    $enc = [Security.Cryptography.ProtectedData]::Protect([Text.Encoding]::UTF8.GetBytes([string]$r.agent_token), $null,
        [Security.Cryptography.DataProtectionScope]::LocalMachine)
    @{ server_url = $Server.TrimEnd('/'); token_dpapi = [Convert]::ToBase64String($enc); host_id = [string]$r.host_id
       machine_id = "win-$machineId"; update_pubkey = $UpdatePubKey } | ConvertTo-Json | Set-Content -Path $Conf -Encoding UTF8
    if ($r.pending) { Write-Host 'Registriert – wartet auf Freigabe durch einen Admin (Maschinen → Server, Abschnitt Freigabe).' }
    else { Write-Host "Registriert als Host $($r.host_id)." }
} elseif (-not (Test-Path $Conf)) {
    throw 'Noch nicht registriert: mit -Token <Registrierungs-Token> aufrufen'
} else {
    # bestehende Registrierung: Update-Schlüssel nur ergänzen, nie still austauschen
    $c = Get-Content $Conf -Raw | ConvertFrom-Json
    if (-not $c.update_pubkey -and $UpdatePubKey) {
        $c | Add-Member -NotePropertyName update_pubkey -NotePropertyValue $UpdatePubKey -Force
        $c | ConvertTo-Json | Set-Content -Path $Conf -Encoding UTF8
    }
}

# Geplante Aufgabe: beim Start und alle 5 Minuten (läuft der Agent schon, startet keine zweite Instanz)
$action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument ('-NoProfile -NonInteractive -ExecutionPolicy Bypass ' +
    "-WindowStyle Hidden -File `"$Prog\syschecker-agent.ps1`"")
$triggers = @((New-ScheduledTaskTrigger -AtStartup),
              (New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes 5)))
$principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -ExecutionTimeLimit ([TimeSpan]::Zero) `
    -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" | Where-Object { $_.CommandLine -like '*syschecker-agent.ps1*' -and $_.CommandLine -notlike '*-RunJob*' } |
    ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }     # alte Version beenden
Register-ScheduledTask -TaskName $Task -Action $action -Trigger $triggers -Principal $principal -Settings $settings `
    -Description 'syschecker: meldet Inventar und führt freigegebene Jobs aus' -Force | Out-Null
Start-ScheduledTask -TaskName $Task
Write-Host "syschecker-Agent läuft (Aufgabe $Task, Protokoll $Dir\agent.log)."
"""


def install_agent_ps1(server_url: str, ca_pem: str = "", pubkey: str = "") -> str:
    return (INSTALL_AGENT.replace("__SERVER__", ps(server_url.rstrip("/"))).replace("__CA_PEM__", ps(ca_pem.strip()))
            .replace("__PUBKEY__", ps(pubkey.strip())))


# --------------------------------------------------------------------------
# Agent per GPO verteilen (Computer-Startskript)
# --------------------------------------------------------------------------

GPO_SCRIPT = r"""# syschecker: Windows-Agent per GPO (Computer-Startskript) – von syschecker erzeugt.
#
# Läuft bei jedem Rechnerstart als SYSTEM und sorgt dafür, dass der Agent da ist, läuft und aktuell ist:
#   - nicht installiert            -> installieren und mit dem Client-Token registrieren
#   - Datei oder Aufgabe fehlt     -> reparieren (Registrierung bleibt)
#   - Aufgabe deaktiviert          -> wieder einschalten
#   - ältere Version als am Server -> neu laden (Registrierung bleibt; sonst aktualisiert sich der Agent selbst)
# Protokoll: C:\ProgramData\syschecker\gpo.log
#
# Enthält das Client-Token: nur für Domänencomputer lesbar ablegen (siehe Anleitung in syschecker, Clients → GPO).
$Server = __SERVER__
$Token = __TOKEN__
$CaPem = __CA_PEM__
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$Dir = Join-Path $env:ProgramData 'syschecker'
$Log = Join-Path $Dir 'gpo.log'
$Prog = Join-Path $env:ProgramFiles 'syschecker\syschecker-agent.ps1'
$Conf = Join-Path $Dir 'agent.json'
New-Item -ItemType Directory -Force -Path $Dir | Out-Null
function Write-GpoLog([string]$Message) {
    if ((Test-Path $Log) -and (Get-Item $Log).Length -gt 512KB) { Remove-Item $Log -Force }
    Add-Content -Path $Log -Value "$(Get-Date -Format s) $Message" -Encoding UTF8
}
function Get-AgentVersion([string]$Text) {
    $m = [regex]::Match($Text, "(?m)^\`$AgentVersion = '([^']+)'")
    if ($m.Success) { return [version](($m.Groups[1].Value -replace '-win$', '')) }
    return [version]'0.0'
}

try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    if ($CaPem) {                      # interne CA, damit der Download per HTTPS klappt
        $caFile = Join-Path $Dir 'syschecker-ca.crt'
        Set-Content -Path $caFile -Value $CaPem -Encoding Ascii
        Import-Certificate -FilePath $caFile -CertStoreLocation Cert:\LocalMachine\Root | Out-Null
    }
    # Netzwerk beim Start ggf. noch nicht da: bis zu 2 Minuten auf den Server warten
    for ($i = 0; $i -lt 24; $i++) {
        try { $remote = Invoke-RestMethod -Uri "$Server/windows/agent-version" -UseBasicParsing -TimeoutSec 10; break }
        catch { Start-Sleep -Seconds 5 }
    }
    if (-not $remote) { Write-GpoLog "Server $Server nicht erreichbar – nächster Versuch beim nächsten Start"; exit 0 }
    $task = Get-ScheduledTask -TaskName 'syschecker-agent' -ErrorAction SilentlyContinue
    $need = ''
    if (-not (Test-Path $Conf)) { $need = 'register' }
    elseif (-not (Test-Path $Prog) -or -not $task) { $need = 'repair' }
    elseif ((Get-AgentVersion (Get-Content $Prog -Raw)) -lt [version](([string]$remote.version) -replace '-win$', '')) { $need = 'repair' }
    if ($need) {
        $tmp = Join-Path $env:TEMP 'syschecker-install-agent.ps1'
        Invoke-WebRequest -Uri "$Server/windows/install-agent.ps1" -OutFile $tmp -UseBasicParsing
        $psArgs = @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', $tmp)
        if ($need -eq 'register') { $psArgs += @('-Token', $Token) }
        $out = & powershell.exe @psArgs 2>&1 | Out-String
        Write-GpoLog "${need}: Exitcode $LASTEXITCODE $($out.Trim() -replace '\s+', ' ')"
        Remove-Item $tmp -Force -ErrorAction SilentlyContinue
    } else {
        if ($task.State -eq 'Disabled') { Enable-ScheduledTask -TaskName 'syschecker-agent' | Out-Null; Write-GpoLog 'Aufgabe wieder eingeschaltet' }
        Start-ScheduledTask -TaskName 'syschecker-agent' -ErrorAction SilentlyContinue
    }
} catch {
    Write-GpoLog "Fehler: $($_.Exception.Message)"
}
exit 0
"""


def gpo_script(server_url: str, token: str, ca_pem: str = "") -> str:
    return (GPO_SCRIPT.replace("__SERVER__", ps(server_url.rstrip("/"))).replace("__TOKEN__", ps(token))
            .replace("__CA_PEM__", ps(ca_pem.strip())))
