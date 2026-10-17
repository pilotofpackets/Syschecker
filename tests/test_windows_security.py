"""Windows auf Linux-Niveau: Grundschutz mit eigenen Prüfungen und Fixes, Lücken aus fehlenden Sicherheitsupdates,
Support-Ende der Windows-Versionen, Diagnose."""

import copy
import os
import subprocess
from datetime import date

import pytest
from fastapi.testclient import TestClient

from conftest import enroll, make_report
from syschecker_server import baseline, eol
from test_windows_agent import PWSH, REPO, win_report

CU = {"name": "2026-10 Kumulatives Update für Microsoft Server 2022 (KB5066782)", "arch": "", "current_version": "",
      "new_version": "KB5066782", "source": "Windows Update", "security": True, "severity": "Critical",
      "cves": ["CVE-2026-1001", "CVE-2026-1002", "kaputt"]}
DEF = {"name": "Security Intelligence-Update für Microsoft Defender (KB2267602)", "arch": "", "current_version": "",
       "new_version": "KB2267602", "source": "Windows Update", "security": False, "severity": "", "cves": []}


def hardened(**windows):
    r = win_report(updates=[])
    r["agent_version"] = "0.10.0-win"
    r["net"]["firewall"].update(type="windows", default_incoming="deny")
    r["net"]["listening"] = [{"proto": "tcp", "address": "0.0.0.0", "port": 3389, "process": "svchost",
                              "loopback": False},
                             {"proto": "tcp", "address": "127.0.0.1", "port": 47001, "process": "System",
                              "loopback": True}]
    r["users"][0]["login"] = False                                      # eingebauter Administrator aus
    r["users"].append({"name": "Gast", "uid": 501, "admin": False, "login": False, "system": True, "password": "locked",
                       "groups": [], "ssh_keys": []})
    r["windows"].update(smb1=False, uac=True, secure_boot=True, bitlocker=[{"mount": "C:", "status": "On"}])
    r["windows"].update(windows)
    r["autoupdate"] = {"tool": "Windows Update", "enabled": True, "detail": "Standard"}
    return r


def agent(app, client, name="win-app01"):
    creds = enroll(client, name)
    a = TestClient(app)
    a.headers["Authorization"] = f"Bearer {creds['agent_token']}"
    return creds["host_id"], a


def checks(app, hid):
    return {c["id"]: c["status"] for c in baseline.evaluate(app.state.db, app.state.db.get_host(hid))["checks"]}


def test_windows_baseline_all_good(app, client, api):
    hid, a = agent(app, client)
    assert a.post("/api/v1/agent/report", json=hardened()).status_code == 200
    got = checks(app, hid)
    assert "ssh_root" not in got and "win_smb1" in got                 # Windows-Prüfungen statt Linux-Prüfungen
    assert {k: v for k, v in got.items() if v != "pass"} == {"reboot": "partial"}
    host = app.state.db.get_host(hid)
    assert host["baseline_score"] >= 95 and host["fw_type"] == "windows"
    b = api.get(f"/api/v1/hosts/{hid}/baseline").json()
    assert any(c["id"] == "win_defender" and c["status"] == "pass" for c in b["checks"])
    ports = {p["port"]: p for p in app.state.db.query("SELECT * FROM listening_ports WHERE host_id = ?", (hid,))}
    assert ports[3389]["exposure"] == "Firewall-Regeln" and ports[47001]["exposure"] == "nur lokal"


def test_windows_baseline_failures_and_fixes(app, client, web, api):
    hid, a = agent(app, client)
    a.post("/api/v1/agent/report", json=hardened())                      # erster Bericht: Grundlage
    bad = hardened(smb1=True, uac=False, rdp_nla=False,
                   defender={"enabled": True, "realtime": False, "signature_age_days": 9})
    bad["net"]["firewall"]["profiles"]["Public"] = False
    bad["users"][0]["login"] = True
    bad["windows"]["laps"] = False
    bad["users"][2]["login"] = True                                     # Gast aktiv
    bad["net"]["listening"].append({"proto": "tcp", "address": "0.0.0.0", "port": 23, "process": "tlntsvr",
                                    "loopback": False})
    a.post("/api/v1/agent/report", json=bad)
    got = checks(app, hid)
    assert got["win_smb1"] == got["win_uac"] == got["win_rdp_nla"] == got["win_defender"] == got["win_guest"] == "fail"
    assert got["firewall"] == "partial" and got["win_admin"] == "partial" and got["insecure_services"] == "fail"
    assert app.state.db.get_host(hid)["baseline_score"] < 60
    page = web.get(f"/hosts/{hid}?tab=security").text
    assert "SMBv1-Server ist eingeschaltet" in page and "Fix vorbereiten" in page and "win:smb1_off" in page
    fixes = {c["check_id"]: c["fix"] for c in api.get(f"/api/v1/hosts/{hid}/issues").json()["baseline"]}
    assert fixes["win_smb1"] == "win:smb1_off" and fixes["firewall"] == "firewall_on"
    # Fix als Entwurf: Windows bekommt win_harden statt der Linux-Firewall
    r = api.post(f"/api/v1/hosts/{hid}/fix", json={"key": "firewall_on"})
    assert r.status_code == 200, r.text
    job = app.state.db.get_job(r.json()["job_id"])
    assert job["type"] == "win_harden" and job["status"] == "draft"
    assert job["params"] == {"action": "firewall_on"}
    r = web.post(f"/hosts/{hid}/fix", data={"key": "win:uac_on"}, follow_redirects=False)
    assert r.headers["location"].startswith("/jobs/")
    # Linux-Host bekommt keine Windows-Härtung
    linux = enroll(client, "web01")
    la = TestClient(app)
    la.headers["Authorization"] = f"Bearer {linux['agent_token']}"
    la.post("/api/v1/agent/report", json=make_report("web01"))
    assert api.post(f"/api/v1/hosts/{linux['host_id']}/fix", json={"key": "win:smb1_off"}).status_code == 400
    assert api.post(f"/api/v1/hosts/{linux['host_id']}/jobs",
                    json={"type": "win_harden", "params": {"action": "smb1_off"}}).status_code == 400
    assert api.post(f"/api/v1/hosts/{hid}/jobs",
                    json={"type": "win_harden", "params": {"action": "format_c"}}).status_code == 400


def test_windows_autoupdate_off_needs_schedule(app, client, web):
    hid, a = agent(app, client)
    r = hardened()
    r["autoupdate"] = {"tool": "Windows Update", "enabled": False, "detail": "AUOptions = 2"}
    a.post("/api/v1/agent/report", json=r)
    assert checks(app, hid)["autoupdate"] == "fail"
    web.post("/schedules", data={"name": "Patchnacht", "job_type": "upgrade", "target": "all", "days": ["0"],
                                 "time": "03:00", "security_only": "1"})
    assert app.state.db.query("SELECT id FROM schedules WHERE job_type = 'upgrade'")
    assert checks(app, hid)["autoupdate"] == "pass"


def test_missing_security_updates_are_vulnerabilities(app, client, web, api):
    hid, a = agent(app, client)
    r = hardened()
    r["updates"] = [CU, DEF]
    a.post("/api/v1/agent/report", json=r)
    db = app.state.db
    host = db.get_host(hid)
    assert host["vuln_count"] == 1
    upd = db.one("SELECT cves, severity FROM updates WHERE host_id = ? AND new_version = 'KB5066782'", (hid,))
    assert upd["cves"] == "CVE-2026-1001,CVE-2026-1002" and upd["severity"] == "critical"
    v = api.get(f"/api/v1/hosts/{hid}/vulns").json()
    assert v["covered"] is True and v["hits"][0]["advisory_id"] == "KB5066782"
    assert v["hits"][0]["severity"] == "critical" and "CVE-2026-1002" in v["hits"][0]["cves"]
    adv = db.one("SELECT * FROM vuln_advisories WHERE id = 'KB5066782'")
    assert adv["bucket"] == "Windows Update" and adv["url"].endswith("/5066782")
    assert checks(app, hid)["vulns"] == "fail"
    page = web.get(f"/hosts/{hid}?tab=security").text
    assert "KB5066782" in page and "CVE-2026-1001" in page and "1 fehlende Sicherheitsupdates" in web.get(
        f"/hosts/{hid}").text
    assert "KB5066782" in web.get("/vulns").text
    # installiert -> Lücke weg, Meldung aufgeräumt
    r["updates"] = [DEF]
    a.post("/api/v1/agent/report", json=r)
    assert db.get_host(hid)["vuln_count"] == 0
    assert db.one("SELECT COUNT(*) AS n FROM vuln_advisories WHERE bucket = 'Windows Update'")["n"] == 0


def test_windows_eol_keys_and_dates(app, client, web):
    assert eol.windows_key("Microsoft Windows Server 2022 Standard (21H2, Build 20348.2700)") == "windows-server 2022"
    assert eol.windows_key("Microsoft Windows Server 2025 Datacenter (24H2, Build 26100.1)") == "windows-server 2025"
    assert eol.windows_key("Microsoft Windows 11 Pro (24H2, Build 26100.4061)") == "windows-11 24h2"
    assert eol.windows_key("Microsoft Windows 11 Enterprise (23H2, Build 22631.1)") == "windows-11-e 23h2"
    assert eol.windows_key("Microsoft Windows 10 Pro (22H2, Build 19045.1)") == "windows-10 22h2"
    assert eol.windows_key("irgendwas") == "windows"
    db = app.state.db
    assert eol.eol_for(db, "windows", "10.0.26100", "Microsoft Windows 11 Pro (24H2, Build 26100.1)") == \
        ("2026-10-13", "eingebaut")
    hid, a = agent(app, client)
    r = hardened()
    r["os"]["pretty_name"] = "Microsoft Windows 10 Pro (22H2, Build 19045.6000)"
    a.post("/api/v1/agent/report", json=r)
    assert date.today() > date(2025, 10, 14)
    assert checks(app, hid)["eol"] == "fail"                            # Windows 10 ohne ESU
    page = web.get("/settings/health").text
    assert "windows-10 22h2" in page
    r2 = web.post("/settings/eol", data={"overrides": "windows-10 22h2 = 2026-10-13\n"})
    assert r2.status_code == 200
    assert eol.eol_for(db, "windows", "", "Microsoft Windows 10 Pro (22H2, Build 19045.6000)")[1] == "eigener Eintrag"


def test_windows_diagnose(app, client, web, api):
    hid, a = agent(app, client)
    a.post("/api/v1/agent/report", json=hardened())
    r = api.post(f"/api/v1/hosts/{hid}/diagnose", json={"topic": "defender"})
    assert r.status_code == 200, r.text
    r = api.post(f"/api/v1/hosts/{hid}/diagnose", json={"topic": "unit", "unit": "Spooler"})
    assert r.status_code == 200
    assert api.post(f"/api/v1/hosts/{hid}/diagnose", json={"topic": "ssh"}).status_code == 400
    jobs = [(j["type"], j["params"]) for j in a.get("/api/v1/agent/jobs").json()["jobs"]]
    assert jobs == [("diagnose", {"topic": "defender"}), ("diagnose", {"topic": "unit", "unit": "Spooler"})]
    page = web.get(f"/hosts/{hid}?tab=jobs").text
    assert 'value="rdp"' in page and 'value="cloud-init"' not in page
    linux = enroll(client, "web01")
    assert api.post(f"/api/v1/hosts/{linux['host_id']}/diagnose", json={"topic": "rdp"}).status_code == 400
    assert "defender" in api.get("/api/v1/diagnose-topics").json()


def test_old_agent_without_new_fields(app, client):
    """Agent 0.9.0-win: kein smb1/uac/Ports – Prüfungen „nicht anwendbar“, Firewall-Typ aus „tool“."""
    hid, a = agent(app, client)
    r = copy.deepcopy(win_report())
    a.post("/api/v1/agent/report", json=r)
    got = checks(app, hid)
    assert got["win_smb1"] == got["win_uac"] == "na" and got["firewall"] == "pass"
    assert app.state.db.get_host(hid)["fw_type"] == "windows"
    assert app.state.db.get_host(hid)["vuln_count"] == 1                 # Sicherheitsupdate ohne CVE-Angaben


@pytest.mark.skipif(not PWSH, reason="PowerShell (pwsh) nicht installiert")
def test_powershell_diagnose_and_harden_reject_unknown(tmp_path):
    """Unbekannte Themen/Härtungen führt der Agent nicht aus; Format-Block liefert lesbaren Text."""
    agent = os.path.join(REPO, "agent", "syschecker-agent.ps1")
    script = (f". '{agent}'\n"
              "$script:Conf = @{ server_url = 'https://syschecker.firma.local' }\n"
              "$d = Invoke-Diagnose @{ topic = 'rm -rf' }; \"D:$($d.ok):$($d.output)\"\n"
              "$h = Invoke-Harden @{ action = 'format_c' }; \"H:$($h.ok):$($h.output)\"\n"
              "Format-Block 'Titel' @('a', 'b')\n")
    (tmp_path / "t.ps1").write_text(script, encoding="utf-8")
    env = dict(os.environ, ProgramData=str(tmp_path))
    r = subprocess.run([PWSH, "-NoProfile", "-File", str(tmp_path / "t.ps1")], capture_output=True, text=True,
                       timeout=120, env=env)
    out = r.stdout
    assert "D:False:Diagnose-Thema rm -rf gibt es für Windows nicht" in out, out + r.stderr
    assert "H:False:Unbekannte Härtung format_c" in out
    assert "== Titel\na\nb" in out.replace("\r", "")
