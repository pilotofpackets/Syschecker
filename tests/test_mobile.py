"""iPhone/iPad im Gerätemodus der App: QR-Code, Anmeldung, Bericht, Prüfpunkte, Erinnerung, keine Aufträge."""

import json
import time

from fastapi.testclient import TestClient

from syschecker_server import apppush, mobile

FEED = {"UpdateHash": "x", "OSVersions": [
    {"OSVersion": "18", "Latest": {"ProductVersion": "18.3.1", "ReleaseDate": "2026-11-01T00:00:00Z"}},
    {"OSVersion": "iOS 17", "Latest": {"ProductVersion": "17.7.5"}},
    {"OSVersion": "kaputt", "Latest": {"ProductVersion": "nope"}}]}


def report(**mob):
    m = {"model": "iPhone16,1", "model_name": "iPhone 15 Pro", "device_name": "iPhone von Max", "passcode": True,
         "biometry": "faceID", "battery_level": 0.8, "battery_state": "unplugged", "low_power": False,
         "app_version": "1.4.0", "via": "open",
         "push_token": "ab" * 32, "push_env": "production"}
    m.update(mob)
    return {"hostname": "iPhone von Max", "agent_version": "ios-1.4.0",
            "os": {"id": "ios", "version_id": m.pop("os_version", "18.3.1"), "pretty_name": "iOS"}, "mobile": m}


def enroll_device(app, web):
    db = app.state.db
    page = web.post("/provisioning/mobile-qr", data={"label": "Max"}).text
    assert "<svg" in page and "Gerätemodus" in page
    qr = mobile.enroll_qr(db, app.state.settings, "https://sc.example", "admin", "Max")
    data = json.loads(qr["payload"])
    assert data["url"].startswith("http") and data["device_token"].startswith("ot_") and "ca_sha256" in data
    c = TestClient(app)
    r = c.post("/api/v1/agent/enroll", json={"enroll_token": data["device_token"], "machine_id": "ios-1234",
                                             "hostname": "iPhone von Max"})
    assert r.status_code == 200 and not r.json().get("pending"), r.text          # Einmal-Token: gleich freigegeben
    c.headers["Authorization"] = f"Bearer {r.json()['agent_token']}"
    # das Token gilt nur einmal
    again = TestClient(app).post("/api/v1/agent/enroll", json={"enroll_token": data["device_token"],
                                                                "machine_id": "ios-5678", "hostname": "x"})
    assert again.status_code == 403
    return r.json()["host_id"], c


def test_feed_parsing_and_version_state(app):
    db = app.state.db
    assert mobile.parse_feed(FEED) == {"latest": {"18": "18.3.1", "17": "17.7.5"}, "newest": "18.3.1"}
    assert mobile.parse_feed({"nix": 1}) == {"latest": {}, "newest": ""}
    st = mobile.refresh_feed(db, fetch=lambda url: json.dumps(FEED).encode())
    assert st["newest"] == "18.3.1" and not st["error"]
    assert mobile.version_state(db, "18.3.1")["state"] == "current"
    assert mobile.version_state(db, "18.1")["state"] == "outdated"
    assert mobile.version_state(db, "17.7.5")["state"] == "current"          # ältere Hauptversion mit Updates
    assert mobile.version_state(db, "16.7.10")["state"] == "unsupported"
    st = mobile.refresh_feed(db, fetch=lambda url: (_ for _ in ()).throw(OSError("kein Netz")))
    assert st["newest"] == "18.3.1" and "kein Netz" in st["error"]            # alter Stand bleibt


def test_enroll_report_issues_and_page(app, web, api):
    db = app.state.db
    mobile.refresh_feed(db, fetch=lambda url: json.dumps(FEED).encode())
    hid, c = enroll_device(app, web)
    r = c.post("/api/v1/agent/report", json=report(os_version="18.1", passcode=False))
    assert r.status_code == 200, r.text
    dev = r.json()["device"]
    msgs = " | ".join(i["message"] for i in dev["issues"])
    assert not dev["ok"] and "18.3.1 installieren" in msgs and "Keine Code-Sperre" in msgs
    h = db.get_host(hid)
    assert h["os_id"] == "ios" and h["role"] == "client" and h["baseline_score"] is None
    assert "push_token" not in json.dumps(h["facts"])                          # Push-Token nicht in den Fakten
    assert "ab" * 32 not in json.dumps(api.get(f"/api/v1/hosts/{hid}").json())
    page = web.get(f"/hosts/{hid}").text
    assert "iPhone 15 Pro" in page and "veraltet – 18.3.1 verfügbar" in page and "Erinnerung senden" in page
    assert "Keine Code-Sperre" in page
    # in Ordnung
    r = c.post("/api/v1/agent/report", json=report())
    assert r.json()["device"]["ok"] is True
    assert "alles in Ordnung" in web.get(f"/hosts/{hid}").text
    # Aufträge gibt es für iPhones nicht
    r = api.post(f"/api/v1/hosts/{hid}/jobs", json={"type": "upgrade"})
    assert r.status_code in (400, 422) and "iPhone" in r.text


def test_stale_and_reminder(app, web, api, monkeypatch):
    db = app.state.db
    hid, c = enroll_device(app, web)
    c.post("/api/v1/agent/report", json=report())
    tick = mobile.scheduled_task(db)
    monkeypatch.setattr(mobile, "refresh_feed", lambda db_, fetch=None: {})
    tick(time.time() + 9 * 86400)
    assert any("Meldet sich seit 9 Tagen nicht" in i["message"] for i in
               db.query("SELECT message FROM host_health WHERE host_id = ?", (hid,)))
    # Erinnerung: ohne Apple Push -> Hinweis; mit -> ein Push ohne Inhalt
    r = api.post(f"/api/v1/hosts/{hid}/remind")
    assert r.status_code == 409 and "Apple Push" in r.text
    monkeypatch.setattr(apppush, "load", lambda db_: {"enabled": True, "team_id": "T", "key_id": "K",
                                                      "bundle_id": "de.syschecker.app", "private_key": "x"})
    monkeypatch.setattr(apppush, "active", lambda cfg: True)
    monkeypatch.setattr(apppush, "provider_token", lambda cfg: "jwt")
    sent = []
    monkeypatch.setattr(apppush, "transport", lambda url, headers, body: sent.append((url, body)) or (200, ""))
    assert api.post(f"/api/v1/hosts/{hid}/remind").json() == {"sent": True}
    url, body = sent[0]
    assert url.endswith("/3/device/" + "ab" * 32) and b"DEVICE_REMIND_BODY" in body and b"iPhone" not in body
    r = web.post(f"/hosts/{hid}/remind", follow_redirects=True)
    assert "Erinnerung gesendet" in r.text
