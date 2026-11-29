"""Windows-Baupläne: Domänenbeitritt, lokale Admins, RDP, Programme – Einrichtung beim ersten Start per Bauplan-Token."""

import shutil
import xml.etree.ElementTree as ET

import pytest

from fake_pve import FakePve
from syschecker_server import windows
from test_plans import configure_pve, plan_form


@pytest.fixture
def pve(tmp_path, web):
    if not shutil.which("openssl"):
        pytest.skip("openssl fehlt")
    f = FakePve(tmp_path)
    configure_pve(web, f)
    yield f
    f.close()


def setup_windows(web, **kw):
    data = {"domain": "firma.local", "join_user": "FIRMA\\svc-domjoin", "join_password": "Ge'heim$1-lang",
            "default_ou": "OU=Server,DC=firma,DC=local", "local_admins": "FIRMA\\admin1\nFIRMA\\admin2",
            "laps": "1", "rdp": "1", "timezone": "W. Europe Standard Time", "client_admin": "lokaladmin"}
    data.update(kw)
    return web.post("/settings/windows", data=data)


def win_form(**kw):
    data = dict(method="proxmox", hostname="win-app01", os="windows", ipv6_mode="auto", px_node="pve1",
                px_template="9000", profile="", win_edition="server", win_domain="1", win_rdp="1",
                win_admins="FIRMA\\admin1\nFIRMA\\it-admins", managed="0")
    data.update(kw)
    return plan_form(**data)


def test_settings_validation_and_secret_masking(app, web):
    assert "Gespeichert" in setup_windows(web).text
    page = web.get("/settings/windows").text
    assert web.get("/settings/windows/agent").text.count("syschecker-Windows-Agent</h2>") == 1
    assert "prepare-template-win11.ps1" in web.get("/settings/windows/template").text
    assert "<title>Windows" in page.replace("\n", "") and 'href="/settings/windows/agent"' in page
    assert "<div" not in page.split("<title>")[1].split("</title>")[0]
    assert "firma.local" in page and "Ge&#39;heim" not in page and "Ge'heim" not in page and "gesetzt" in page
    assert "Domäne: vollständiger" in setup_windows(web, domain="firma").text
    assert "OU:" in setup_windows(web, default_ou="Server").text
    assert "FIRMA\\admin1" in web.get("/plans/new").text            # Voreinstellung im Bauplan
    cfg = windows.config(app.state.db)
    assert cfg["join_password"] == "Ge'heim$1-lang" and cfg["local_admins"] == ["FIRMA\\admin1", "FIRMA\\admin2"]
    setup_windows(web, join_password="", join_password_clear="1")
    assert not windows.domain_ready(windows.config(app.state.db))


def test_windows_program_catalog(app, web):
    r = web.post("/package-catalog/windows", data={"label": "Firefox", "manager": "winget",
                                                   "package_id": "Mozilla.Firefox", "category": "Web"})
    assert "im Windows-Programmkatalog" in r.text
    web.post("/package-catalog/windows", data={"label": "7-Zip", "manager": "choco", "package_id": "7zip"})
    assert "Paket-ID" in web.post("/package-catalog/windows", data={"manager": "winget", "package_id": "a b"}).text
    page = web.get("/package-catalog").text
    assert "Mozilla.Firefox" in page and "Chocolatey" in page
    web.post("/package-catalog/windows/delete", data={"key": "choco:7zip"})
    assert [p["package_id"] for p in windows.programs(app.state.db)] == ["Mozilla.Firefox"]


def test_plan_validation(app, web, pve):
    r = web.post("/plans", data=win_form())
    assert "zuerst unter Verwaltung → Windows" in r.text           # Domäne gewünscht, aber nicht eingerichtet
    setup_windows(web)
    r = web.post("/plans", data=win_form(win_programs="winget:Fehlt.Programm"))
    assert "nicht im Windows-Programmkatalog" in r.text
    r = web.post("/plans", data=win_form(hostname="sehr-langer-windowsname"))
    assert "höchstens 15 Zeichen" in r.text


def test_setup_api_flow(app, web, client, pve):
    db = app.state.db
    setup_windows(web)
    web.post("/package-catalog/windows", data={"label": "Firefox", "manager": "winget", "package_id": "Mozilla.Firefox"})
    web.post("/package-catalog/windows", data={"label": "7-Zip", "manager": "choco", "package_id": "7zip"})
    r = web.post("/plans", data=win_form(win_programs=["winget:Mozilla.Firefox", "choco:7zip"],
                                         win_ou="OU=Apps,DC=firma,DC=local"), follow_redirects=False)
    assert r.status_code == 303, r.text
    pid = int(r.headers["location"].split("/")[2].split("?")[0])
    row = db.get_plan(pid)
    win = row["plan"]["windows"]
    assert win["domain"] and win["local_admins"] == ["FIRMA\\admin1", "FIRMA\\it-admins"]
    assert win["programs"] == ["winget:Mozilla.Firefox", "choco:7zip"] and row["plan"]["users"] == []
    token = row["enroll_token"]
    # wie in Wirklichkeit: Windows meldet sich erst, wenn die VM fertig erstellt und gestartet ist – sonst
    # überschreibt das noch laufende Erstellen („wird erstellt“) den Status nachträglich (wackelte auf PostgreSQL)
    import time
    from syschecker_server import proxmox
    for _ in range(200):
        if not proxmox.is_building(db, pid) and db.get_plan(pid)["status"] != "wird erstellt":
            break
        time.sleep(0.05)
    assert client.post("/api/v1/windows/setup", json={"token": "pl_falsch"}).status_code == 403
    r = client.post("/api/v1/windows/setup", json={"token": token, "hostname": "WIN-ABC"})
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/plain")
    script = r.text
    assert "DomainName = $C.Domain" in script and "Domain = 'firma.local'" in script
    assert "JoinPassword = 'Ge''heim$1-lang'" in script and "OU = 'OU=Apps,DC=firma,DC=local'" in script
    assert "Admins = @('FIRMA\\admin1', 'FIRMA\\it-admins')" in script
    assert "Id = 'Mozilla.Firefox'" in script and "Manager = 'choco'" in script and "Name = 'win-app01'" in script
    assert "install-agent.ps1" not in script                              # ohne Agent
    assert client.post("/api/v1/windows/setup/log", json={"token": token, "step": "Domäne", "ok": True,
                                                         "message": "beigetreten"}).status_code == 200
    client.post("/api/v1/windows/setup/log", json={"token": token, "step": "fertig", "ok": True,
                                                  "message": "Einrichtung abgeschlossen"})
    row = db.get_plan(pid)
    assert "Windows Domäne: beigetreten" in row["log"] and row["status"] == "eingerichtet"
    assert row["enroll_token"] == ""                                     # verbraucht
    assert client.post("/api/v1/windows/setup", json={"token": token}).status_code == 403


def test_linux_plan_token_cannot_fetch_windows_setup(app, web, client, pve):
    r = web.post("/plans", data=plan_form(method="proxmox", px_node="pve1", px_template="9000", ipv6_mode="auto"),
                 follow_redirects=False)
    pid = int(r.headers["location"].split("/")[2].split("?")[0])
    token = app.state.db.get_plan(pid)["enroll_token"]
    assert client.post("/api/v1/windows/setup", json={"token": token}).status_code == 403


def test_prepare_script_download(web):
    r = web.get("/windows/prepare-template.ps1?edition=win11")
    assert r.status_code == 200 and r.content.startswith(b"\xef\xbb\xbf")             # UTF-8 mit BOM
    text = r.content.decode("utf-8-sig")
    assert "Remove-AppxProvisionedPackage" in text and "EnableFirstLogonAnimation" in text
    assert "LocalScriptsPlugin" in text and "/api/v1/windows/setup" in text and "sysprep.exe" in text
    assert "Microsoft.DesktopAppInstaller" not in text                                # winget bleibt
    # Antwortdatei im Skript: gültiges XML, Passwort-Platzhalter für Administrator und lokales Konto
    start = text.index("$Unattend = '") + len("$Unattend = '")
    xml = text[start:text.index("'\n$Bootstrap")].replace("''", "'")
    root = ET.fromstring(xml.encode())
    assert "__ADMIN_PASSWORD__" in xml and "__USER_PASSWORD__" in xml and root is not None


def test_unattend_password_encoding():
    assert windows._b64_password("Passw0rd!", "AdministratorPassword") == \
        "UABhAHMAcwB3ADAAcgBkACEAQQBkAG0AaQBuAGkAcwB0AHIAYQB0AG8AcgBQAGEAcwBzAHcAbwByAGQA"
