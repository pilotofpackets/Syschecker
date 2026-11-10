"""Englische API: Accept-Language: en übersetzt Texte der JSON-Antworten, Kennungen bleiben unverändert."""

import json
import subprocess
import sys
import time
from pathlib import Path

from fastapi.testclient import TestClient

from syschecker_server import api_app, i18n

EN = {"Accept-Language": "en-US,en;q=0.9,de;q=0.5"}


def test_pick_language():
    assert i18n.pick(None) == "de"
    assert i18n.pick("en-GB") == "en"
    assert i18n.pick("de-DE,de;q=0.9,en;q=0.8") == "de"
    assert i18n.pick("fr-FR,en;q=0.5") == "en"
    assert i18n.pick("en;q=0.2,de;q=0.9") == "de"
    assert i18n.pick("de", "en") == "en"                         # ?lang=en hat Vorrang
    assert i18n.pick("xx") == "de"


def test_catalog_strings_and_patterns():
    assert i18n.t("Benutzer nicht gefunden", "en") == "User not found"
    assert i18n.t("Zertifikat web.lan läuft in 12 Tag(en) ab (2026-11-07)", "en") == \
        "Certificate web.lan expires in 12 day(s) (2026-11-07)"
    # eingesetzte Werte, die selbst feste Texte sind, werden mit übersetzt
    assert i18n.t("Rollout ist bereits angehalten (Fehler)", "en") == "Rollout is already stopped (error)"
    # mehrere Gründe, mit „; “ verbunden
    assert i18n.t("Host meldet sich nicht; Neustart erforderlich", "en") == "Host is not reporting; Reboot required"
    # Unbekanntes bleibt, Deutsch bleibt Deutsch
    assert i18n.t("web01.firma.lan", "en") == "web01.firma.lan"
    assert i18n.t("Benutzer nicht gefunden", "de") == "Benutzer nicht gefunden"


def test_identifiers_are_not_translated():
    data = {"name": "Datenbank", "category": "Datenbank", "status": "Neustart", "label": "Datenbank",
            "items": [{"kind": "disk", "message": "Festplatte fast voll"}], "host_id": "Neustart"}
    out = i18n.translate(data, "en")
    assert out["name"] == out["category"] == "Datenbank" and out["status"] == out["host_id"] == "Neustart"
    assert out["label"] == "Database" and out["items"][0]["message"] == "Disk almost full"


def test_errors_and_labels_in_english(api, client):
    client.headers.update(EN)
    r = api.get("/api/v1/hosts/gibtsnicht")
    assert r.status_code == 404 and r.json()["detail"] == "Host not found"
    assert r.headers["content-language"] == "en" and "Accept-Language" in r.headers["vary"]
    labels = {k["kind"]: k["label"] for k in api.get("/api/v1/app/events").json()["kinds"]}
    assert labels["offline"] == "Host stopped reporting"
    health = api.get("/api/v1/health").json()
    assert health["kinds"]["disk"] == "Disk space" and set(health["kinds"]) >= {"disk", "unit", "eol"}
    # ohne Header: wie bisher deutsch
    del client.headers["Accept-Language"]
    r = api.get("/api/v1/hosts/gibtsnicht")
    assert r.json()["detail"] == "Host nicht gefunden" and r.headers["content-language"] == "de"


def test_generated_messages_in_english(api, client, app):
    from conftest import make_report
    tok = client.post("/api/v1/agent/enroll", json={"enroll_token": "enroll-123", "machine_id": "m-i18n",
                                                    "hostname": "web01"}).json()["agent_token"]
    client.post("/api/v1/agent/report", json=make_report("web01"), headers={"Authorization": f"Bearer {tok}"})
    client.headers["Authorization"] = "Bearer api-456"
    db = app.state.db
    host = api.get("/api/v1/hosts").json()[0]
    now = int(time.time())
    db.execute("INSERT OR REPLACE INTO host_health(host_id, key, kind, severity, message, since, updated_at) "
               "VALUES(?,?,?,?,?,?,?)", (host["id"], "disk:/var", "disk", "critical", "/var zu 96 % voll (noch 1 GB frei)",
                                          now, now))
    api.patch(f"/api/v1/hosts/{host['id']}", json={"update_lock": True, "update_lock_reason": "Abschluss"})
    jid = db.create_job(host["id"], "upgrade", {"packages": [], "security_only": False}, created_by="admin")
    client.headers.update(EN)
    issue = api.get("/api/v1/health").json()["issues"][0]
    assert issue["message"] == "/var 96 % full (1 GB free)" and issue["kind"] == "disk"
    job = api.get(f"/api/v1/jobs/{jid}").json()
    assert job["held_until"] == "– host locked: Abschluss" and job["status"] == "pending" and job["type"] == "upgrade"
    # Kennungen der Hosts bleiben, auch wenn sie wie deutsche Wörter aussehen
    assert api.get("/api/v1/hosts").json()[0]["hostname"] == "web01"


def test_feed_and_stream_in_english(app, monkeypatch):
    from test_app_api import app_login, bearer
    monkeypatch.setattr(api_app, "STREAM_MAX_SECONDS", 0.5)
    monkeypatch.setattr(api_app, "STREAM_POLL", 0.05)
    d = app_login(app).json()
    feed = bearer(app, d["feed_token"])
    feed.headers.update(EN)
    start = feed.get("/api/v1/app/feed").json()["last_id"]
    app.state.notifier.emit("offline", "Host meldet sich nicht mehr", "Zertifikat web.lan läuft in 3 Tag(en) ab (x)",
                            {"id": "h1", "hostname": "web01"})
    events = feed.get(f"/api/v1/app/feed?after={start}").json()["events"]
    assert events[-1]["title"] == "Host stopped reporting" and events[-1]["kind"] == "offline"
    with feed.stream("GET", f"/api/v1/app/stream?after={start}") as r:
        text = "".join(r.iter_text())
    data = [json.loads(line[6:]) for line in text.splitlines() if line.startswith("data: ")]
    assert data and data[-1]["title"] == "Host stopped reporting"
    assert data[-1]["body"] == "Certificate web.lan expires in 3 day(s) (x)" and data[-1]["hostname"] == "web01"


def test_agent_paths_stay_german(client):
    r = client.post("/api/v1/agent/report", json={}, headers={"Authorization": "Bearer falsch", **EN})
    assert "content-language" not in r.headers


def test_catalog_covers_all_server_texts():
    """Jeder neue deutsche Text im Server braucht eine Übersetzung (tools/i18n_check.py zeigt, welche fehlen)."""
    root = Path(__file__).resolve().parents[1]
    r = subprocess.run([sys.executable, str(root / "tools" / "i18n_check.py")], capture_output=True, text=True)
    assert r.returncode == 0, r.stdout[-3000:]


def test_web_stays_german(web):
    page = web.get("/dashboard", headers=EN)
    assert page.status_code == 200 and "Übersicht" in page.text


def test_unknown_client_language_is_german(app):
    c = TestClient(app)
    r = c.get("/api/v1/hosts", headers={"Accept-Language": "fr"})
    assert r.status_code == 401 and r.headers["content-language"] == "de"


def test_composed_and_short_texts():
    """Zusammengesetzte Meldungen, Muster nur aus kurzen Wörtern und „Name: Meldung“ werden vollständig übersetzt."""
    t = lambda s: i18n.t(s, "en")  # noqa: E731
    assert t("Jeden Tag um 03:00 Uhr") == "Every day at 03:00"
    assert t("So 04:00 für 2 h") == "Sun 04:00 for 2 h"
    assert t("Mo, Di um 03:00 Uhr") == "Mon, Tue at 03:00"
    assert t("web02: Dienst nginx.service ist fehlgeschlagen") == "web02: Service nginx.service failed"
    assert t("Zum Einschalten fehlt: Team-ID, Schlüssel") == "Missing to turn on: Team ID, Key"
    assert t("nur von 10.0.0.0/8, 192.168.1.0/24") == "only from 10.0.0.0/8, 192.168.1.0/24"
    assert t("2 Job(s) angelegt, 1 gesperrte(r) Host(s) übersprungen") == "2 job(s) created, 1 locked host(s) skipped"
    assert t("web01") == "web01" and t("Ubuntu 24.04 LTS") == "Ubuntu 24.04 LTS"


def test_label_maps_translated(api):
    """Bezeichnungs-Listen, deren Kennungen wie Feldnamen heißen („team“, „packages“, „unit“), kommen übersetzt."""
    h = EN
    assert api.get("/api/v1/settings/notify", headers=h).json()["route_modes"]["team"].startswith("only to")
    assert api.get("/api/v1/exports", headers=h).json()["packages"] == "Installed packages per host"
    assert api.get("/api/v1/diagnose-topics", headers=h).json()["unit"] == "Service"
