"""Windows-Firewall: Eingangsregeln je Profil auswerten – welche lauschenden Ports sind von außen erreichbar?"""

import json
import os
import subprocess

import pytest
from fastapi.testclient import TestClient

from conftest import enroll
from syschecker_server import firewall
from test_windows_agent import PWSH, REPO, win_report


def rule(name, action="allow", proto="TCP", ports="Any", remote="Any", profiles="Any", program="Any",
         service="Any"):
    return {"name": name, "group": "", "action": action, "direction": "in", "proto": proto, "local_ports": ports,
            "remote": remote, "profiles": profiles, "program": program, "service": service}


RULES = [
    rule("Remotedesktop - Benutzermodus (TCP eingehend)", ports="3389", profiles="Domain, Private",
         service="TermService"),
    rule("SQL Server", ports="1433", remote="10.0.0.0/255.255.255.0,LocalSubnet"),
    rule("Datei- und Druckerfreigabe (SMB eingehend)", ports="445", profiles="Domain"),
    rule("SMB von Gästen sperren", action="block", ports="445", remote="Any", profiles="Public"),
    rule("Web-App", proto="Any", program=r"C:\Program Files\WebApp\webapp.exe"),
    rule("RPC-Endpunktzuordnung", ports="RPCEPMap", service="RpcSs"),
    rule("Schlüsselwort ohne Programm", ports="IPHTTPSIn"),
    rule("Telnet sperren", action="block", ports="23"),
    rule("Telnet erlauben", ports="23"),
]
FW = {"type": "windows", "tool": "windows", "active": True, "default_incoming": "deny",
      "profiles": {"Domain": True, "Private": True, "Public": True},
      "profile_default_in": {"Domain": "block", "Private": "block", "Public": "block"},
      "profile_allow_rules": {"Domain": True, "Private": True, "Public": True},
      "active_profiles": ["Domain"], "rules": RULES}


def ev(port, proto="tcp", fw=None, **listen):
    return firewall.evaluate_port(fw or FW, port, proto, listen.pop("address", "0.0.0.0"), listen)


def test_evaluate_rules_per_profile():
    s, d = ev(3389, process="svchost", services=["TermService"])
    assert s == firewall.OPEN and "Remotedesktop" in d and d.startswith("Profil Domäne:")
    assert ev(3389, process="svchost", services=["Dnscache"])[0] == firewall.BLOCKED      # anderer Dienst
    s, d = ev(1433, process="sqlservr")
    assert s == firewall.LIMITED and "10.0.0.0/255.255.255.0" in d and "LocalSubnet" in d
    assert ev(445, process="System")[0] == firewall.OPEN
    s, d = ev(445, fw=dict(FW, active_profiles=["Public"]), process="System")
    assert s == firewall.BLOCKED and "SMB von Gästen sperren" in d
    # Programmregel: Pfad entscheidet, ohne Pfad der Dateiname
    assert ev(8080, path=r"C:\Program Files\WebApp\webapp.exe", process="webapp")[0] == firewall.OPEN
    assert ev(8080, path=r"C:\Other\webapp.exe", process="webapp")[0] == firewall.BLOCKED
    assert ev(8080, "udp", process="webapp")[0] == firewall.OPEN                              # proto Any
    assert ev(135, process="svchost", services=["RpcSs"])[0] == firewall.OPEN
    assert ev(443, process="svchost")[0] == firewall.BLOCKED                  # IPHTTPSIn: Ports unbekannt → nicht
    s, d = ev(23, process="tlntsvr")
    assert s == firewall.BLOCKED and "Telnet sperren" in d                    # Blockieren gewinnt
    assert ev(9999)[1].endswith("Standard eingehend: blockieren, keine passende Regel")
    assert ev(9999, address="127.0.0.1")[0] == firewall.LOCAL


def test_profile_settings():
    # mehrere verbundene Netze: das offenste Ergebnis zählt
    s, d = ev(3389, fw=dict(FW, active_profiles=["Public", "Private"]), services=["TermService"])
    assert s == firewall.OPEN and "Privat" in d
    # Standardaktion „zulassen“ im aktiven Profil
    fw = dict(FW, profile_default_in={"Domain": "allow", "Private": "block", "Public": "block"})
    assert ev(9999, fw=fw) == (firewall.OPEN, "Profil Domäne: Standard eingehend: zulassen")
    # „Alle eingehenden Verbindungen blockieren“ (AllowInboundRules = False)
    fw = dict(FW, profile_allow_rules={"Domain": False, "Private": True, "Public": True})
    assert ev(3389, fw=fw, services=["TermService"])[0] == firewall.BLOCKED
    # Firewall im aktiven Profil aus, in den anderen an
    fw = dict(FW, profiles={"Domain": False, "Private": True, "Public": True}, active=False)
    assert ev(9999, fw=fw) == (firewall.OPEN, "Profil Domäne: Firewall im Profil aus")
    fw = dict(FW, profiles={"Domain": True, "Private": True, "Public": False}, active=False)
    assert ev(9999, fw=fw)[0] == firewall.BLOCKED                         # Öffentlich aus, aber nicht verbunden
    # alle Profile aus / alter Agent ohne Regeln
    fw = dict(FW, profiles={"Domain": False, "Private": False, "Public": False}, active=False)
    assert ev(9999, fw=fw)[0] == firewall.NO_FIREWALL
    old = {k: v for k, v in FW.items() if k != "rules"}
    assert ev(3389, fw=old)[0] == firewall.WINDOWS
    # Regeltext für die Änderungshistorie
    assert firewall.rule_key(RULES[0]) == ("ALLOW IN Remotedesktop - Benutzermodus (TCP eingehend) "
                                           "(TCP 3389, TermService) from Any [Domain, Private]")


def test_report_exposure_and_rule_changes(app, client, web, api):
    db = app.state.db
    creds = enroll(client, "win-app01")
    a = TestClient(app)
    a.headers["Authorization"] = f"Bearer {creds['agent_token']}"
    rep = win_report()
    rep["net"]["listening"] = [
        {"proto": "tcp", "address": "0.0.0.0", "port": 3389, "process": "svchost",
         "path": r"C:\Windows\System32\svchost.exe", "services": ["TermService"], "loopback": False},
        {"proto": "tcp", "address": "0.0.0.0", "port": 1433, "process": "sqlservr", "path": "", "services": [],
         "loopback": False},
        {"proto": "tcp", "address": "0.0.0.0", "port": 5985, "process": "System", "path": "", "services": [],
         "loopback": False}]
    rep["net"]["firewall"]["type"] = "windows"
    a.post("/api/v1/agent/report", json=rep)                                  # alter Agent: ohne Regeln
    assert {r["port"]: r["exposure"] for r in db.query("SELECT port, exposure FROM listening_ports")} == {
        3389: firewall.WINDOWS, 1433: firewall.WINDOWS, 5985: firewall.WINDOWS}
    rep["net"]["firewall"] = json.loads(json.dumps(FW))
    a.post("/api/v1/agent/report", json=rep)
    got = {r["port"]: r["exposure"] for r in db.query("SELECT port, exposure FROM listening_ports")}
    assert got == {3389: firewall.OPEN, 1433: firewall.LIMITED, 5985: firewall.BLOCKED}
    assert db.get_host(creds["host_id"])["exposed_ports"] == 1
    assert not db.query("SELECT 1 FROM inventory_events WHERE kind = 'firewall'")      # erster Bericht: keine Flut
    page = web.get(f"/hosts/{creds['host_id']}?tab=network").text
    assert "Remotedesktop - Benutzermodus" in page and "9 eingeschaltete Eingangsregeln" in page and "Profil Domäne" in page and "TermService" in page
    # Regel kommt hinzu → Änderung
    rep["net"]["firewall"]["rules"].append(rule("WinRM HTTP", ports="5985"))
    a.post("/api/v1/agent/report", json=rep)
    ev_ = db.query("SELECT name, action FROM inventory_events WHERE kind = 'firewall'")
    assert ev_ == [{"name": "ALLOW IN WinRM HTTP (TCP 5985) from Any [Any]", "action": "added"}]
    assert {r["port"]: r["exposure"] for r in db.query("SELECT port, exposure FROM listening_ports")}[5985] == \
        firewall.OPEN


@pytest.mark.skipif(not PWSH, reason="PowerShell (pwsh) nicht installiert")
def test_agent_collects_rules(tmp_path):
    """Get-FirewallRules verbindet Regeln und Filter über die InstanceID (Cmdlets hier nachgebildet)."""
    agent = os.path.join(REPO, "agent", "syschecker-agent.ps1")
    script = f""". '{agent}'
function Get-NetFirewallRule {{ @(
  [pscustomobject]@{{ InstanceID = 'RemoteDesktop-UserMode-In-TCP'; Name = 'RemoteDesktop-UserMode-In-TCP';
    DisplayName = 'Remotedesktop (TCP)'; DisplayGroup = 'Remotedesktop'; Action = 'Allow'; Profile = 'Domain, Private' }},
  [pscustomobject]@{{ InstanceID = '{{ABC}}'; Name = '{{ABC}}'; DisplayName = 'App'; DisplayGroup = '';
    Action = 'Block'; Profile = 'Any' }}) }}
function Get-NetFirewallPortFilter {{ @(
  [pscustomobject]@{{ InstanceID = 'RemoteDesktop-UserMode-In-TCP'; Protocol = 'TCP'; LocalPort = '3389' }},
  [pscustomobject]@{{ InstanceID = '{{ABC}}'; Protocol = 'Any'; LocalPort = @('80', '8000-8010') }}) }}
function Get-NetFirewallAddressFilter {{ @(
  [pscustomobject]@{{ InstanceID = 'RemoteDesktop-UserMode-In-TCP'; RemoteAddress = 'Any' }},
  [pscustomobject]@{{ InstanceID = '{{ABC}}'; RemoteAddress = @('LocalSubnet', '10.0.0.0/8') }}) }}
function Get-NetFirewallApplicationFilter {{ @(
  [pscustomobject]@{{ InstanceID = 'RemoteDesktop-UserMode-In-TCP'; Program = '%SystemRoot%\\system32\\svchost.exe' }},
  [pscustomobject]@{{ InstanceID = '{{ABC}}'; Program = 'Any' }}) }}
function Get-NetFirewallServiceFilter {{ @(
  [pscustomobject]@{{ InstanceID = 'RemoteDesktop-UserMode-In-TCP'; Service = 'termservice' }},
  [pscustomobject]@{{ InstanceID = '{{ABC}}'; Service = 'Any' }}) }}
$env:SystemRoot = 'C:\\Windows'
ConvertTo-Json -InputObject @(Get-FirewallRules) -Depth 4 -Compress
"""
    (tmp_path / "t.ps1").write_text(script, encoding="utf-8")
    env = dict(os.environ, ProgramData=str(tmp_path))
    r = subprocess.run([PWSH, "-NoProfile", "-File", str(tmp_path / "t.ps1")], capture_output=True, text=True,
                       timeout=120, env=env)
    rules = json.loads(r.stdout.strip().splitlines()[-1])
    assert len(rules) == 2, r.stdout + r.stderr
    rdp, app = sorted(rules, key=lambda x: x["name"], reverse=True)
    assert rdp == {"name": "Remotedesktop (TCP)", "group": "Remotedesktop", "action": "allow", "direction": "in",
                   "profiles": "Domain, Private", "proto": "TCP", "local_ports": "3389", "remote": "Any",
                   "program": "C:\\Windows\\system32\\svchost.exe", "service": "termservice"}
    assert app["action"] == "block" and app["local_ports"] == "80,8000-8010" and app["remote"] == "LocalSubnet,10.0.0.0/8"
    fw = dict(FW, rules=rules)
    assert ev(3389, fw=fw, path=r"C:\Windows\System32\svchost.exe", services=["TermService"])[0] == firewall.OPEN
    assert ev(8005, fw=fw)[0] == firewall.BLOCKED
