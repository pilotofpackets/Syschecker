"""syschecker-Windows-Agent: Registrierung, Report im Windows-Format, eigene Host-Seite, Job-Regeln, Downloads."""

import os
import shutil
import subprocess

import pytest
from fastapi.testclient import TestClient

from conftest import enroll
from test_windows_setup import pve, setup_windows, win_form  # noqa: F401 – Fixture wird genutzt

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def win_report(hostname="win-app01", updates=None):
    """So, wie syschecker-agent.ps1 meldet (Get-Report)."""
    return {
        "agent_version": "0.9.0-win", "collected_at": 1760000000, "machine_id": "win-" + hostname,
        "hostname": hostname, "fqdn": hostname + ".firma.local",
        "os": {"id": "windows", "id_like": "", "version_id": "10.0.20348", "version_codename": "21H2",
               "pretty_name": "Microsoft Windows Server 2022 Standard (21H2, Build 20348.2700)"},
        "kernel": {"release": "10.0.20348.2700", "version": "21H2", "installed": []},
        "arch": "64-Bit", "package_manager": "windows", "uptime_seconds": 3600, "boot_time": 1759996400,
        "reboot_required": True, "reboot_reasons": ["Windows Update"],
        "hardware": {"cpu": {"model": "QEMU Virtual CPU", "cores": 4}, "memory_kb": 8 << 20, "virtualization": "kvm",
                     "vendor": "QEMU", "uuid": "1234", "product": "Standard PC (Q35 + ICH9, 2009)"},
        "disks": [{"device": "C:", "mount": "C:\\", "fstype": "NTFS", "total": 64 << 30, "used": 20 << 30,
                   "free": 44 << 30}],
        "network": [{"iface": "Ethernet", "address": "10.0.0.50", "family": "inet", "mac": "bc:24:11:aa:00:64"}],
        "net": {"interfaces": [{"name": "Ethernet", "mac": "bc:24:11:aa:00:64", "state": "up", "mtu": 1500,
                                "speed": "10 Gbps", "description": "Red Hat VirtIO Ethernet Adapter",
                                "addresses": [{"family": "inet", "address": "10.0.0.50", "prefix": 24,
                                               "scope": "global", "dynamic": False}]}],
                "routes": [{"dst": "default", "gateway": "10.0.0.1", "dev": "Ethernet", "family": "inet"}],
                "listening": [], "dns": {"servers": ["10.0.0.10"], "search": ["firma.local"]},
                "firewall": {"tool": "windows", "active": True, "profiles": {"Domain": True, "Private": True,
                                                                             "Public": True}}},
        "services": [{"name": "W32Time", "enabled": "manual", "active": "active", "sub": "running",
                      "description": "Windows-Zeitgeber"},
                     {"name": "Spooler", "enabled": "enabled", "active": "inactive", "sub": "stopped",
                      "description": "Druckwarteschlange"}],
        "failed_units": ["Spooler"],
        "users": [{"name": "Administrator", "uid": 500, "admin": True, "login": True, "system": False,
                   "password": "set", "groups": [], "ssh_keys": []},
                  {"name": "FIRMA\\admin1", "admin": True, "login": True, "system": False, "password": "unknown",
                   "groups": [], "ssh_keys": []}],
        "resources": {"load": [0.4, 0.4, 0.4], "cores": 4, "mem_total_kb": 8 << 20, "mem_available_kb": 4 << 20,
                      "swap_total_kb": 1 << 20, "swap_free_kb": 1 << 20},
        "packages": [{"name": "Mozilla Firefox (x64 de)", "version": "131.0", "arch": "x64"},
                     {"name": "7-Zip 24.08 (x64)", "version": "24.08", "arch": "x64"}],
        "updates": updates if updates is not None else [
            {"name": "2024-10 Kumulatives Update für Microsoft Server 2022 (KB5044281)", "arch": "",
             "current_version": "", "new_version": "KB5044281", "source": "Windows Update", "security": True}],
        "held_packages": [],
        "windows": {"edition": "Microsoft Windows Server 2022 Standard", "build": "20348", "domain": "firma.local",
                    "part_of_domain": True, "rdp": True, "rdp_nla": True, "laps": True,
                    "defender": {"enabled": True, "realtime": True, "signature_age_days": 0}},
    }


def test_windows_host_report_and_page(app, client, web):
    creds = enroll(client, "win-app01")
    a = TestClient(app)
    a.headers["Authorization"] = f"Bearer {creds['agent_token']}"
    r = a.post("/api/v1/agent/report", json=win_report())
    assert r.status_code == 200, r.text
    host = app.state.db.get_host(creds["host_id"])
    assert host["os_id"] == "windows" and host["security_count"] == 1 and host["reboot_required"]
    page = web.get(f"/hosts/{creds['host_id']}").text
    assert "⊞ Windows" in page and "firma.local" in page and "Defender" in page and "mit NLA" in page
    assert "Windows-Updates installieren" in page and "Kernel (installiert)" not in page       # nicht die Linux-Seite
    assert "KB5044281" in web.get(f"/hosts/{creds['host_id']}?tab=updates").text
    assert "Mozilla Firefox" in web.get(f"/hosts/{creds['host_id']}?tab=software&q=fire").text
    net = web.get(f"/hosts/{creds['host_id']}?tab=network").text
    assert "10.0.0.50/24" in net and "10.0.0.10" in net
    svc = web.get(f"/hosts/{creds['host_id']}?tab=services").text
    assert "Druckwarteschlange" in svc and "mit Fehler beendet: Spooler" in svc
    assert "FIRMA\\admin1" in web.get(f"/hosts/{creds['host_id']}?tab=accounts").text


def test_windows_job_rules(app, client, web, api):
    creds = enroll(client, "win-app01")
    a = TestClient(app)
    a.headers["Authorization"] = f"Bearer {creds['agent_token']}"
    a.post("/api/v1/agent/report", json=win_report())
    hid = creds["host_id"]
    r = api.post(f"/api/v1/hosts/{hid}/jobs", json={"type": "install", "params": {"packages": ["htop"]}})
    assert r.status_code == 400 and "gibt es für Windows-Hosts nicht" in r.json()["detail"]
    r = api.post(f"/api/v1/hosts/{hid}/jobs", json={"type": "win_install", "params": {"programs": ["winget:Fehlt"]}})
    assert r.status_code == 400 and "Windows-Programmkatalog" in r.json()["detail"]
    web.post("/package-catalog/windows", data={"label": "7-Zip", "manager": "choco", "package_id": "7zip"})
    r = web.post(f"/hosts/{hid}/jobs", data={"type": "win_install", "win_pick": ["choco:7zip"], "back": "software"})
    assert "Job angelegt" in r.text
    r = api.post(f"/api/v1/hosts/{hid}/jobs", json={"type": "upgrade", "params": {"security_only": True}})
    assert r.status_code == 200
    jobs = a.get("/api/v1/agent/jobs").json()["jobs"]
    assert [(j["type"], j["params"]) for j in jobs] == [("win_install", {"programs": ["choco:7zip"]}),
                                                        ("upgrade", {"security_only": True})]
    linux = enroll(client, "web01")
    r = api.post(f"/api/v1/hosts/{linux['host_id']}/jobs", json={"type": "win_install",
                                                                "params": {"programs": ["choco:7zip"]}})
    assert r.status_code == 400 and "nur auf Windows-Hosts" in r.json()["detail"]


def test_managed_windows_plan_installs_agent_and_links(app, web, client, pve):  # noqa: F811
    db = app.state.db
    setup_windows(web)
    r = web.post("/plans", data=win_form(managed="1"), follow_redirects=False)
    pid = int(r.headers["location"].split("/")[2].split("?")[0])
    token = db.get_plan(pid)["enroll_token"]
    script = client.post("/api/v1/windows/setup", json={"token": token}).text
    assert "install-agent.ps1" in script and "-Token $Token" in script
    client.post("/api/v1/windows/setup/log", json={"token": token, "step": "fertig", "ok": True, "message": "ok"})
    assert db.get_plan(pid)["enroll_token"] == token                  # mit Agent: Token bleibt für die Registrierung
    r = client.post("/api/v1/agent/enroll", json={"enroll_token": token, "machine_id": "win-guid-1",
                                                  "hostname": "win-app01"})
    assert r.status_code == 200, r.text
    row = db.get_plan(pid)
    assert row["status"] == "verbunden" and row["host_id"] == r.json()["host_id"]
    assert not db.query("SELECT * FROM jobs WHERE host_id = ?", (row["host_id"],))   # keine Linux-Jobs
    assert "Einrichtung war bereits beim ersten Start erfolgt" in row["log"]


def test_agent_downloads(client):
    r = client.get("/windows/install-agent.ps1")
    assert r.status_code == 200 and r.content.startswith(b"\xef\xbb\xbf")
    text = r.content.decode("utf-8-sig")
    assert "Register-ScheduledTask" in text and "/api/v1/agent/enroll" in text and "ProtectedData" in text
    r = client.get("/windows/syschecker-agent.ps1")
    assert r.status_code == 200 and "Invoke-WindowsUpdates" in r.content.decode("utf-8-sig")


PWSH = os.environ.get("SYSCHECKER_PWSH") or shutil.which("pwsh")


@pytest.mark.skipif(not PWSH, reason="PowerShell (pwsh) nicht installiert")
def test_powershell_scripts_parse(tmp_path):
    """Alle erzeugten PowerShell-Skripte sind syntaktisch korrekt (Windows PowerShell 5.1 ist eine Teilmenge)."""
    from syschecker_server import windows
    files = {"agent.ps1": open(os.path.join(REPO, "agent", "syschecker-agent.ps1"), encoding="utf-8").read(),
             "install.ps1": windows.install_agent_ps1("https://sc.lan", "PEM"),
             "bootstrap.ps1": windows.bootstrap_ps1("https://sc.lan"),
             "prep-win11.ps1": windows.prepare_template_ps1("win11", "https://sc.lan"),
             "prep-server.ps1": windows.prepare_template_ps1("server", "https://sc.lan")}
    for name, text in files.items():
        (tmp_path / name).write_text(text, encoding="utf-8")
    check = ("$bad = 0; foreach ($f in Get-ChildItem '%s' -Filter *.ps1) { $t = $null; $e = $null; "
             "[void][System.Management.Automation.Language.Parser]::ParseFile($f.FullName, [ref]$t, [ref]$e); "
             "foreach ($x in $e) { $bad++; Write-Output \"$($f.Name):$($x.Extent.StartLineNumber): $($x.Message)\" } }; "
             "exit $bad") % tmp_path
    r = subprocess.run([PWSH, "-NoProfile", "-Command", check], capture_output=True, text=True, timeout=120)
    assert r.returncode == 0, r.stdout + r.stderr
