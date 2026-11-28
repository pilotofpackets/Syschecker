"""Veraltete Programme: Windows über winget (vom Agent), macOS gegen den Homebrew-Katalog; riskante als Lücke."""

import json
import os
import subprocess
import time

import pytest
from fastapi.testclient import TestClient

from conftest import enroll
from syschecker_server import appupdates
from test_windows_agent import PWSH, REPO, win_report

CASKS = [
    {"token": "google-chrome", "version": "130.0.6723.92", "name": ["Google Chrome"],
     "artifacts": [{"app": ["Google Chrome.app"]}, {"zap": [{"trash": "~/x"}]}]},
    {"token": "zoom", "version": "6.2.5.41234", "name": ["Zoom"], "artifacts": [{"app": ["zoom.us.app"]}]},
    {"token": "vlc", "version": "3.0.21", "name": ["VLC"], "artifacts": [{"app": ["VLC.app"]}]},
    {"token": "anything", "version": "latest", "artifacts": [{"app": ["Anything.app"]}]},
    {"token": "old", "version": "1.0", "deprecated": True, "artifacts": [{"app": ["Old.app"]}]},
    {"token": "keka", "version": "1.4.4,5530", "artifacts": [{"app": ["Keka.app"]}]},
]
WINGET = [
    {"name": "Google Chrome", "id": "Google.Chrome", "installed": "129.0.6668.90", "available": "130.0.6723.92"},
    {"name": "Notepad3", "id": "Rizonesoft.Notepad3", "installed": "6.23", "available": "6.24"},
    {"name": "Ein sehr langer Name…", "id": "Vendor.VeryLongProductNam…", "installed": "1.0", "available": "2.0"},
    {"name": "kaputt"},
]


def test_risky_patterns():
    cfg = appupdates.DEFAULTS
    assert appupdates.is_risky("Opera Stable 113.0", cfg) and not appupdates.is_risky("Operations Manager", cfg)
    assert appupdates.is_risky("Notepad++ (64-bit x64)", cfg) and appupdates.is_risky("zoom.us", cfg)
    assert appupdates.is_risky("Microsoft Edge WebView2 Runtime", cfg) and not appupdates.is_risky("Knowledge", cfg)


def test_versions_and_catalog():
    assert appupdates.is_older("129.0.6668.90", "130.0.6723.92")
    assert not appupdates.is_older("6.2.5 (41234)", "6.2.5.41234")
    assert not appupdates.is_older("6.2.5", "6.2.5.41234")                  # gemeinsame Länge gleich
    assert appupdates.is_older("6.2.4 (40000)", "6.2.5.41234")
    assert not appupdates.is_older("", "1.0") and not appupdates.is_older("2.0", "1.9")
    cat = appupdates.parse_casks(CASKS)
    assert set(cat) == {"google chrome", "zoom.us", "vlc", "keka"} and cat["keka"]["version"] == "1.4.4"


def windows_host(app, client, name="pc-0815"):
    creds = enroll(client, name)
    a = TestClient(app)
    a.headers["Authorization"] = f"Bearer {creds['agent_token']}"
    rep = win_report(name, updates=[])
    rep["app_updates"] = WINGET
    assert a.post("/api/v1/agent/report", json=rep).status_code == 200
    return creds["host_id"], a, rep


def test_windows_outdated_apps(app, client, api, web):
    db = app.state.db
    hid, a, rep = windows_host(app, client)
    rows = {r["name"]: r for r in appupdates.outdated(db, hid)}
    assert set(rows) == {"Google Chrome", "Notepad3", "Ein sehr langer Name…"}
    assert rows["Google Chrome"]["risky"] == 1 and rows["Notepad3"]["risky"] == 0
    assert rows["Ein sehr langer Name…"]["app_id"] == ""                       # abgeschnittene ID verworfen
    assert db.get_host(hid)["outdated_apps"] == 3
    # Lücke: nur riskante
    hits = db.query("SELECT package, fixed, source FROM vuln_hits WHERE host_id = ?", (hid,))
    assert hits == [{"package": "Google Chrome", "fixed": "130.0.6723.92", "source": "Veraltetes Programm"}]
    # alle als Lücke
    r = api.put("/api/v1/settings/appupdates", json={"scope": "all"})
    assert r.status_code == 200 and r.json()["scope"] == "all"
    assert db.one("SELECT COUNT(*) AS n FROM vuln_hits WHERE host_id = ?", (hid,))["n"] == 3
    assert api.put("/api/v1/settings/appupdates", json={"scope": "x"}).status_code == 400
    api.put("/api/v1/settings/appupdates", json={"scope": "risky", "risky_patterns": "# Kommentar\nnotepad3\nopera"})
    assert {r["name"] for r in appupdates.outdated(db, hid) if r["risky"]} == {"Notepad3"}
    assert [h["package"] for h in db.query("SELECT package FROM vuln_hits WHERE host_id = ?", (hid,))] == ["Notepad3"]
    api.put("/api/v1/settings/appupdates", json={"risky_patterns": appupdates.RISKY_DEFAULT})
    # Agent meldet nichts (winget fehlt): Liste bleibt
    rep.pop("app_updates")
    a.post("/api/v1/agent/report", json=rep)
    assert len(appupdates.outdated(db, hid)) == 3
    # Job: einzelne IDs, alle, ungültige
    r = api.post(f"/api/v1/hosts/{hid}/jobs", json={"type": "app_update", "params": {"ids": ["Google.Chrome"]}})
    assert r.status_code == 200, r.text
    assert api.post(f"/api/v1/hosts/{hid}/jobs", json={"type": "app_update", "params": {"ids": ["x; rm"]}}).status_code == 400
    assert api.post(f"/api/v1/hosts/{hid}/jobs", json={"type": "app_update", "params": {}}).status_code == 400
    web.post(f"/hosts/{hid}/jobs", data={"type": "app_update", "app_all": "1", "back": "updates"})
    params = [json.loads(j["params_json"]) for j in db.query("SELECT params_json FROM jobs WHERE type = 'app_update' "
                                                             "ORDER BY id")]
    assert params == [{"ids": ["Google.Chrome"]}, {"all": True}]
    assert "Rizonesoft.Notepad3" in web.get(f"/hosts/{hid}?tab=updates").text
    # Flottenweit
    groups = api.get("/api/v1/apps/outdated").json()
    assert groups[0]["name"] == "Google Chrome" and groups[0]["risky"]
    db.execute("DELETE FROM jobs")
    assert api.post("/api/v1/apps/outdated/update", json={"name": "Google Chrome"}).json() == {"jobs": 1}
    page = web.get("/apps/outdated").text
    assert "Google Chrome" in page and "Windows aktualisieren" in page and "riskant" in page
    # nicht für Linux/macOS
    linux = enroll(client, "srv01")
    assert api.post(f"/api/v1/hosts/{linux['host_id']}/jobs",
                    json={"type": "app_update", "params": {"all": True}}).status_code == 400


def test_macos_outdated_apps(app, client, api, web):
    db = app.state.db
    assert appupdates.sync_casks(db, fetch=lambda url: json.dumps(CASKS).encode()) == 4
    creds = enroll(client, "macbook-anna")
    a = TestClient(app)
    a.headers["Authorization"] = f"Bearer {creds['agent_token']}"
    rep = win_report("macbook-anna", updates=[])
    rep.pop("windows")
    rep.update(os={"id": "macos", "version_id": "14.6.1", "pretty_name": "macOS Sonoma 14.6.1 (23G93)"},
               package_manager="macos",
               packages=[{"name": "Google Chrome", "version": "129.0.6668.90", "arch": "", "source": "identified_developer"},
                         {"name": "zoom.us", "version": "6.2.5 (41234)", "arch": ""},
                         {"name": "VLC", "version": "3.0.20", "arch": ""},
                         {"name": "Safari", "version": "17.6", "arch": "", "source": "apple"}])
    a.post("/api/v1/agent/report", json=rep)
    hid = creds["host_id"]
    rows = {r["name"]: r for r in appupdates.outdated(db, hid)}
    assert set(rows) == {"Google Chrome", "VLC"} and rows["VLC"]["source"] == "homebrew" and rows["VLC"]["risky"]
    assert {h["package"] for h in db.query("SELECT package FROM vuln_hits WHERE host_id = ?", (hid,))} == \
        {"Google Chrome", "VLC"}
    page = web.get(f"/hosts/{hid}?tab=updates").text
    assert "Benutzer erinnern" in page and "laut Homebrew-Katalog" in page
    web.post(f"/hosts/{hid}/jobs", data={"type": "mac_notify", "back": "updates"})
    job = db.one("SELECT * FROM jobs WHERE type = 'mac_notify'")
    msg = json.loads(job["params_json"])["message"]
    assert "Google Chrome" in msg and "VLC" in msg
    # je Programm eine kurze Mitteilung (macOS kürzt lange ab)
    items = json.loads(job["params_json"])["items"]
    assert [i["title"] for i in items] == ["Update: Google Chrome", "Update: VLC"]
    assert "129.0.6668.90 → " in items[0]["message"] and items[0]["message"].endswith("bitte aktualisieren")
    # „Erinnern“ aus der Programmliste: nur dieses Programm
    api.post("/api/v1/apps/outdated/remind", json={"name": "VLC"})
    last = db.one("SELECT params_json FROM jobs WHERE type = 'mac_notify' ORDER BY id DESC LIMIT 1")
    assert [i["title"] for i in json.loads(last["params_json"])["items"]] == ["Update: VLC"]
    db.execute("DELETE FROM jobs WHERE type = 'mac_notify'")
    # Validierung: höchstens 10, Steuerzeichen raus
    r = api.post(f"/api/v1/hosts/{hid}/jobs", json={"type": "mac_notify", "params": {
        "message": "x", "items": [{"title": "a", "message": "b"}] * 11}})
    assert r.status_code == 400
    r = api.post(f"/api/v1/hosts/{hid}/jobs", json={"type": "mac_notify", "params": {
        "message": "x", "items": [{"title": "Up\ndate", "message": "neu"}]}})
    assert r.status_code == 200
    stored = db.one("SELECT params_json FROM jobs WHERE id = ?", (r.json()["job_id"],))["params_json"]
    assert json.loads(stored)["items"] == [{"title": "Up date", "message": "neu"}]
    assert api.post(f"/api/v1/hosts/{hid}/jobs", json={"type": "app_update", "params": {"all": True}}).status_code == 400
    # Apples eigene Programme nie gegen gleichnamige Fremdprogramme im Katalog („Batteries“ 1.0 ≠ Cask 3.1.5)
    db.execute("INSERT INTO cask_catalog(app, token, version) VALUES('batteries', 'batteries', '3.1.5')")
    db.execute("INSERT INTO cask_catalog(app, token, version) VALUES('safari', 'safari-x', '99.0')")
    db.execute("INSERT INTO packages(host_id, name, arch, version, source, path) VALUES(?, 'Batteries', '', '1.0', "
               "NULL, '/System/Library/CoreServices/Batteries.app')", (hid,))
    appupdates.compute_macos(db, hid)
    assert {r["name"] for r in appupdates.outdated(db, hid)} == {"Google Chrome", "VLC"}
    # Katalog neu: VLC aktuell
    appupdates.sync_casks(db, fetch=lambda url: json.dumps(CASKS[:2]).encode())
    assert {r["name"] for r in appupdates.outdated(db, hid)} == {"Google Chrome"}
    st = api.get("/api/v1/settings/appupdates").json()
    assert st["cask_count"] == 2 and st["macs"] == 1


@pytest.mark.skipif(not PWSH, reason="PowerShell (pwsh) nicht installiert")
def test_winget_table_parsing(tmp_path):
    """„winget upgrade“-Tabelle (deutsch, mit Fortschrittsanzeige, abgeschnittenem Namen, Zusammenfassung)."""
    agent = os.path.join(REPO, "agent", "syschecker-agent.ps1")
    lines = ["   - `r   \\ `r",
             "Name                                   ID                         Version       Verfügbar     Quelle",
             "-" * 102,
             "Google Chrome                          Google.Chrome              129.0.6668.90 130.0.6723.92 winget",
             "7-Zip 24.07 (x64)                      7zip.7zip                  24.07         24.08         winget",
             "Ein sehr langer Programmname der abg…  Vendor.VeryLongProductNam… 1.0           2.0           winget",
             "3 Aktualisierungen verfügbar.", "", "1 Paket hat eine Pin-Anweisung"]
    script = (f". '{agent}'\n$lines = @(" + ", ".join('"' + l.replace('"', '`"') + '"' for l in lines) + ")\n"
              "ConvertTo-Json -InputObject (ConvertFrom-WingetTable $lines) -Compress\n"
              "\"NULL=$($null -eq (ConvertFrom-WingetTable @('Kein installiertes Paket gefunden.')))\"\n")
    (tmp_path / "t.ps1").write_text(script, encoding="utf-8")
    r = subprocess.run([PWSH, "-NoProfile", "-File", str(tmp_path / "t.ps1")], capture_output=True, text=True,
                       timeout=120, env=dict(os.environ, ProgramData=str(tmp_path)))
    out = r.stdout.strip().splitlines()
    apps = json.loads(out[0])
    assert [(x["name"], x["id"], x["installed"], x["available"]) for x in apps] == [
        ("Google Chrome", "Google.Chrome", "129.0.6668.90", "130.0.6723.92"),
        ("7-Zip 24.07 (x64)", "7zip.7zip", "24.07", "24.08"),
        ("Ein sehr langer Programmname der abg…", "Vendor.VeryLongProductNam…", "1.0", "2.0")], r.stderr
    assert out[1] == "NULL=True"


def test_intervals(app, client, api, web):
    """winget- und Homebrew-Abstand: Standard 2 Stunden, im Webinterface und per API einstellbar."""
    db = app.state.db
    cfg = api.get("/api/v1/settings/appupdates").json()
    assert cfg["winget_hours"] == 2 and cfg["cask_hours"] == 2
    hid, a, rep = windows_host(app, client)
    assert a.post("/api/v1/agent/report", json=rep).json()["app_check_hours"] == 2
    assert api.put("/api/v1/settings/appupdates", json={"winget_hours": 6, "cask_hours": 12}).status_code == 200
    assert a.post("/api/v1/agent/report", json=rep).json()["app_check_hours"] == 6
    for bad in ({"winget_hours": 0}, {"cask_hours": 25}, {"winget_hours": "x"}):
        assert api.put("/api/v1/settings/appupdates", json=bad).status_code == 400
    web.post("/settings/appupdates", data={"enabled": "1", "cask_sync": "1", "scope": "risky", "winget_hours": "3",
                                           "cask_hours": "4", "risky_patterns": "chrome"})
    assert (appupdates.config(db)["winget_hours"], appupdates.config(db)["cask_hours"]) == (3, 4)
    page = web.get("/apps/outdated").text
    assert 'name="winget_hours"' in page and "alle 3 Stunden" in page and "alle 4 Stunden" in page
    assert "Benutzerprofil" in page and "Homebrew-Katalog nicht kennt" in page              # Grenzen sichtbar
    assert "nur im Benutzerprofil installiert" in web.get(f"/hosts/{hid}?tab=updates").text
    # Homebrew-Katalog: nach Ablauf des Abstands neu laden
    calls = []
    monkey = appupdates._http_get
    appupdates._http_get = lambda url: calls.append(url) or json.dumps(CASKS).encode()
    try:
        enroll(client, "mac1")
        db.execute("UPDATE hosts SET os_id = 'macos' WHERE hostname = 'mac1'")
        tick = appupdates.scheduled_task(db)
        now = time.time()
        db.set_setting("appupdates_cask_sync", str(int(now - 3 * 3600)))
        tick(now)
        assert calls == []                                           # 3 h her, Abstand 4 h
        db.set_setting("appupdates_cask_sync", str(int(now - 5 * 3600)))
        tick(now)
        assert calls == [appupdates.CASK_API]
        assert api.put("/api/v1/settings/appupdates", json={"enabled": False}).status_code == 200
        assert "app_check_hours" not in a.post("/api/v1/agent/report", json=rep).json()
    finally:
        appupdates._http_get = monkey
