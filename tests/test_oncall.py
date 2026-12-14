"""Bereitschaft: Plan mit Rotation und Vertretungen, Alarme aus Ereignissen, Eskalation, Bestätigen, Erledigen."""

from datetime import datetime
from zoneinfo import ZoneInfo

import pytest
from conftest import enroll

from syschecker_server import notify, oncall

BERLIN = ZoneInfo("Europe/Berlin")


def ts(*args) -> int:
    return int(datetime(*args, tzinfo=BERLIN).timestamp())


@pytest.fixture
def db(app):
    d = app.state.db
    d.set_setting("timezone", "Europe/Berlin")
    for name, role, email in (("anna", "operator", "anna@example.org"), ("ben", "viewer", "ben@example.org"),
                              ("carl", "viewer", ""), ("admin2", "admin", "boss@example.org")):
        d.execute("INSERT INTO users(username, password_hash, role, email, created_at) VALUES(?, 'x', ?, ?, 0)",
                  (name, role, email))
    return d


@pytest.fixture
def mails(app, monkeypatch):
    sent = []
    cfg = notify.load_config(app.state.db)
    cfg["email"].update(enabled=True, host="smtp.example.org", sender="sc@example.org")
    cfg["public_url"] = "https://checker.example.org"
    notify.save_config(app.state.db, cfg)
    app.state.notifier.email_transport = lambda conf, rcpts, subject, body: sent.append((rcpts, subject, body))
    pushes = []
    monkeypatch.setattr(oncall, "transport_ntfy", lambda url, title, body, link, urgent: pushes.append(
        (url, title, link, urgent)))
    return sent, pushes


def setup(db, **kw):
    body = {"enabled": True, "members": ["anna", "ben", "carl"], "period": "week", "handover_day": 0,
            "handover_time": "09:00", "anchor": "2026-11-02",
            "steps": [{"after": 0, "to": "oncall"}, {"after": 15, "to": "backup"}, {"after": 30, "to": "admins"}],
            "repeat": 30, "contacts": {"ben": {"ntfy": "https://ntfy.example.org/ben-alarm"}}}
    body.update(kw)
    return oncall.save_config(db, body, "admin")


def test_rotation_weekly_daily_and_overrides(db):
    setup(db)
    # Mo 2.11. 09:00 beginnt anna, Mo 9.11. ben, Mo 16.11. carl, dann wieder anna
    assert oncall.who(db, ts(2026, 11, 2, 9, 0))["user"] == "anna"
    assert oncall.who(db, ts(2026, 11, 9, 8, 59))["user"] == "anna"
    w = oncall.who(db, ts(2026, 11, 9, 9, 0))
    assert (w["user"], w["backup"], w["until"]) == ("ben", "carl", ts(2026, 11, 16, 9, 0))
    assert oncall.who(db, ts(2026, 11, 23, 12, 0))["user"] == "anna"
    # über die Zeitumstellung (29.3.2026) bleibt der Wechsel um 09:00 Ortszeit
    setup(db, anchor="2026-03-23")
    assert oncall.who(db, ts(2026, 3, 30, 9, 0))["user"] == "ben"
    assert oncall.who(db, ts(2026, 3, 30, 8, 59))["user"] == "anna"
    setup(db, period="day", anchor="2030-11-10")
    assert [s["user"] for s in oncall.shifts(db, 4, ts(2030, 11, 10, 10, 0))] == ["anna", "ben", "carl", "anna"]

    oid = oncall.add_override(db, "admin2", ts(2030, 11, 11, 0, 0), ts(2030, 11, 12, 0, 0), "Tausch", "anna")
    w = oncall.who(db, ts(2030, 11, 11, 12, 0))
    assert (w["user"], w["backup"], w["rotation_user"]) == ("admin2", "ben", "ben")
    with pytest.raises(ValueError):
        oncall.add_override(db, "niemand", ts(2030, 11, 11), ts(2030, 11, 12), "", "anna")
    with pytest.raises(ValueError):
        oncall.add_override(db, "anna", ts(2030, 11, 12), ts(2030, 11, 11), "", "anna")
    assert oncall.delete_override(db, oid, "anna")


def test_settings_validation(db):
    with pytest.raises(ValueError, match="Unbekannte Benutzer"):
        oncall.save_config(db, {"members": ["anna", "zoe"]}, "admin")
    with pytest.raises(ValueError, match="HH:MM"):
        oncall.save_config(db, {"handover_time": "25:00"}, "admin")
    with pytest.raises(ValueError, match="Eskalationsziel"):
        oncall.save_config(db, {"steps": [{"after": 0, "to": "irgendwer"}]}, "admin")
    with pytest.raises(ValueError, match="ntfy"):
        oncall.save_config(db, {"contacts": {"anna": {"ntfy": "kein-link"}}}, "admin")
    cfg = oncall.save_config(db, {"steps": [{"after": 20, "to": "admins"}, {"after": 0, "to": "user:anna"}]}, "admin")
    assert [s["to"] for s in cfg["steps"]] == ["user:anna", "admins"]          # nach Wartezeit sortiert
    assert "contacts" not in oncall.public_config(cfg, False)


def test_alert_escalation_ack_and_announce(app, client, db, mails):
    sent, pushes = mails
    setup(db)
    notifier = app.state.notifier
    host = {"id": enroll(client, "web01")["host_id"], "hostname": "web01"}
    notifier.emit("offline", "web01 meldet sich nicht mehr", "seit 30 min", host)
    a = db.one("SELECT * FROM alerts")
    assert a["status"] == "open" and a["kind"] == "offline"
    notifier.emit("offline", "web01 meldet sich nicht mehr", "seit 60 min", host)       # gleicher Alarm, mitzählen
    assert db.one("SELECT COUNT(*) AS n FROM alerts")["n"] == 1
    assert db.one("SELECT count FROM alerts")["count"] == 2
    notifier.emit("new_host", "Neuer Host", "", host)                                  # nicht kritisch: kein Alarm
    assert db.one("SELECT COUNT(*) AS n FROM alerts")["n"] == 1
    # Platte: nur die Warnung (in 13 Tagen voll) weckt niemanden, kritisch schon
    notifier.emit("disk_full", "web01: Systemplatte (/) zu 90 % voll", "", host, severity="warning")
    assert db.one("SELECT COUNT(*) AS n FROM alerts")["n"] == 1
    notifier.emit("disk_full", "web01: Systemplatte (/) zu 97 % voll", "", host, severity="critical")
    assert db.one("SELECT COUNT(*) AS n FROM alerts")["n"] == 2
    db.execute("DELETE FROM alerts WHERE kind = 'disk_full'")

    t0 = a["opened_at"]
    on_duty = oncall.who(db, t0)["user"]
    oncall.escalate(db, t0, notifier)                                        # Stufe 1: Bereitschaft
    assert {r[0] for r, *_ in sent} <= {"anna@example.org", "ben@example.org"}
    first = oncall.get_alert(db, a["id"])
    assert first["paged"] == [on_duty] and first["level"] == 1 and first["next_at"] == t0 + 15 * 60
    oncall.escalate(db, t0 + 60, notifier)                                   # noch nicht fällig
    assert oncall.get_alert(db, a["id"])["level"] == 1
    oncall.escalate(db, t0 + 15 * 60, notifier)                              # Stufe 2: Vertretung
    second = oncall.get_alert(db, a["id"])
    # Stufe 2 holt die Vertretung, die *dann* gilt (der Test kann kurz vor einer Übergabe laufen)
    backup = oncall.who(db, t0 + 15 * 60)["backup"]
    assert second["paged"] == [on_duty, backup] and second["level"] == 2
    oncall.escalate(db, t0 + 30 * 60, notifier)                              # Stufe 3: Admins
    third = oncall.get_alert(db, a["id"])
    assert "admin2" in third["paged"] and "admin" in third["paged"]
    assert third["next_at"] == t0 + 60 * 60                                 # Erinnerung in 30 min
    assert any("Alarm eskaliert" in s for _, s, _ in sent)
    assert any(p[0].endswith("ben-alarm") and p[3] for p in pushes) == ("ben" in third["paged"])
    assert any("https://checker.example.org/oncall/alerts/" in b for _, _, b in sent)

    sent.clear()
    oncall.ack(db, a["id"], "anna")
    with pytest.raises(ValueError, match="Schon bestätigt"):
        oncall.ack(db, a["id"], "ben")
    oncall.escalate(db, t0 + 60 * 60, notifier)                              # keine Erinnerung, nur „übernommen“
    assert sent and all("Übernommen von anna" in s for _, s, _ in sent)
    assert all(r != ["anna@example.org"] for r, _, _ in sent)
    log = [entry["action"] for entry in oncall.get_alert(db, a["id"])["log"]]
    assert log[:2] == ["opened", "paged"] and "acked" in log

    # Entwarnung schließt den Alarm
    notifier.emit("online", "web01 wieder erreichbar", "", host)
    done = oncall.get_alert(db, a["id"])
    assert done["status"] == "resolved" and done["resolved_by"] == "syschecker"
    assert "Entwarnung" in done["resolve_note"]
    # erneut offline: neuer Alarm
    notifier.emit("offline", "web01 meldet sich nicht mehr", "", host)
    assert db.one("SELECT COUNT(*) AS n FROM alerts WHERE status = 'open'")["n"] == 1


def test_disabled_and_maintenance_no_alert(app, db):
    notifier = app.state.notifier
    notifier.emit("offline", "x offline", "", None)
    assert db.one("SELECT COUNT(*) AS n FROM alerts")["n"] == 0             # Bereitschaft aus
    setup(db, kinds=["backup_failed"])
    notifier.emit("offline", "x offline", "", None)
    notifier.emit("backup_failed", "Backup fehlgeschlagen", "", None)
    assert [a["kind"] for a in oncall.list_alerts(db)] == ["backup_failed"]


def test_nobody_reachable_goes_to_admins(db):
    setup(db, members=[])
    a = {"id": 1, "host_id": None}
    assert set(oncall.targets(db, oncall.config(db), "oncall", a)) == {"admin", "admin2"}


def test_web_pages_and_permissions(app, db, web):
    setup(db)
    page = web.get("/oncall")
    assert page.status_code == 200 and "Jetzt im Dienst" in page.text
    assert web.get("/oncall?edit=settings").status_code == 200
    app.state.notifier.emit("backup_failed", "Backup von vm 100 fehlgeschlagen", "", None)
    aid = db.one("SELECT id FROM alerts")["id"]
    assert "1 Alarm" in web.get("/dashboard").text                          # Hinweis in der Kopfzeile
    r = web.post(f"/oncall/alerts/{aid}/ack", data={"back": "/oncall"}, follow_redirects=False)
    assert r.status_code == 303 and oncall.get_alert(db, aid)["acked_by"] == "admin"
    detail = web.get(f"/oncall/alerts/{aid}")
    assert detail.status_code == 200 and "Bestätigt" in detail.text
    r = web.post(f"/oncall/alerts/{aid}/resolve", data={"note": "Speicher erweitert"}, follow_redirects=False)
    assert r.status_code == 303 and oncall.get_alert(db, aid)["resolve_note"] == "Speicher erweitert"

    # Fehler beim Speichern: Eingaben bleiben im Formular stehen
    r = web.post("/oncall/settings", data={"enabled": "1", "member": ["anna", "ben"], "member_ntfy": ["", "kaputt"],
                                           "period": "week", "handover_day": "2", "handover_time": "07:30",
                                           "step_after": ["0"], "step_to": ["oncall"], "repeat": "10"})
    assert r.status_code == 200 and "ntfy-Thema für ben" in r.text
    assert 'value="07:30"' in r.text and 'value="kaputt"' in r.text
    r = web.post("/oncall/overrides", data={"username": "ben", "starts": "2026-12-02T10:00", "ends": "2026-12-01T10:00",
                                            "note": "Urlaub Anna"})
    assert r.status_code == 200 and "Urlaub Anna" in r.text and "nach dem Beginn" in r.text
    r = web.post("/oncall/overrides", data={"username": "ben", "starts": "2030-12-01T10:00", "ends": "2030-12-02T10:00"},
                 follow_redirects=False)
    assert r.status_code == 303
    en = web.get("/oncall?lang=en").text
    assert "On call now" in en and "Alerts" in en and "Weekly handover, Monday at 09:00" in en


def test_api(app, api, db):
    setup(db)
    body = api.get("/api/v1/oncall").json()
    assert body["enabled"] and body["now"]["user"] in ("anna", "ben", "carl") and body["shifts"]
    assert "contacts" in body["settings"]                                    # API-Token ist Admin
    app.state.notifier.emit("unit_failed", "web01: nginx.service fehlgeschlagen", "", None)
    alerts = api.get("/api/v1/alerts").json()
    assert len(alerts) == 1 and alerts[0]["status"] == "open"
    aid = alerts[0]["id"]
    assert api.post(f"/api/v1/alerts/{aid}/ack").json()["status"] == "acked"
    assert api.post(f"/api/v1/alerts/{aid}/ack").status_code == 409
    done = api.post(f"/api/v1/alerts/{aid}/resolve", json={"note": "neu gestartet"}).json()
    assert done["status"] == "resolved" and done["log"][-1]["action"] == "resolved"
    assert api.get("/api/v1/alerts", params={"status": "resolved"}).json()[0]["id"] == aid
    assert api.get("/api/v1/alerts", params={"status": "kaputt"}).status_code == 422
    r = api.put("/api/v1/oncall", json={"repeat": 5, "members": ["anna"]})
    assert r.status_code == 200 and r.json()["repeat"] == 5
    assert api.put("/api/v1/oncall", json={"members": ["zoe"]}).status_code == 422
    ov = api.post("/api/v1/oncall/overrides", json={"username": "carl", "starts_at": 4_000_000_000,
                                                    "ends_at": 4_000_086_400}).json()
    assert api.delete(f"/api/v1/oncall/overrides/{ov['id']}").json() == {"ok": True}


def test_page_push_has_no_content(app, db, monkeypatch):
    """Apple Push trägt auch beim Ruf keinen Inhalt – nur feste Texte der App und die Alarm-ID."""
    from syschecker_server import apppush
    setup(db, members=["anna"], contacts={})
    sent = []
    monkeypatch.setattr(apppush, "active", lambda cfg: True)
    monkeypatch.setattr(apppush, "send", lambda db_, cfg, dev, body: sent.append(body) or "")
    tid = db.execute("INSERT INTO api_tokens(username, name, token_hash, prefix, role, expires_at, created_at) "
                     "VALUES('anna', 'App', 'h', 'sc_x', 'operator', 9999999999, 0)").lastrowid
    db.execute("INSERT INTO devices(username, name, platform, token_id, apns_token, apns_env, created_at) "
               "VALUES('anna', 'iPhone', 'ios', ?, 'tok', 'production', 0)", (tid,))
    app.state.notifier.emit("unit_failed", "geheim01: nginx.service fehlgeschlagen", "Details", None)
    aid = db.one("SELECT id FROM alerts")["id"]
    oncall.escalate(db, db.one("SELECT opened_at FROM alerts")["opened_at"], app.state.notifier)
    assert sent and sent[0]["sc"] == {"alert": aid}
    assert "geheim01" not in str(sent[0]) and sent[0]["aps"]["alert"]["loc-key"] == "PAGE_BODY"
