"""Einrichtung Schritt für Schritt: Stand wird aus der Konfiguration erkannt, Hinweis auf dem Dashboard."""

from conftest import enroll

from syschecker_server import notify, oncall, setupwizard


def _by_key(items):
    return {s["key"]: s for s in items}


def test_steps_follow_configuration(app, client):
    db, settings = app.state.db, app.state.settings
    items = _by_key(setupwizard.steps(db, settings, "admin"))
    assert not items["hosts"]["done"] and not items["notify"]["done"] and not items["server"]["done"]  # http://
    assert items["proxmox"]["optional"] and not items["mfa"]["done"]
    p = setupwizard.progress(list(items.values()))
    assert p["total"] == 6 and not p["complete"] and p["next"] == "mfa"

    enroll(client, "web01")
    cfg = notify.load_config(db)
    cfg["email"].update(enabled=True, host="smtp.example.org")
    notify.save_config(db, cfg)
    settings.public_url = "https://checker.example.org"
    db.execute("UPDATE users SET mfa_method = 'totp' WHERE username = 'admin'")
    oncall.save_config(db, {"enabled": True, "members": ["admin"]}, "admin")
    items = _by_key(setupwizard.steps(db, settings, "admin"))
    assert all(items[k]["done"] for k in ("hosts", "notify", "server", "mfa", "oncall"))
    assert items["notify"]["detail"] == "Aktiv: E-Mail"
    assert items["server"]["detail"][0] == "https://checker.example.org"
    assert setupwizard.progress(list(items.values()))["next"] == "backup"


def test_page_banner_dismiss_and_api(app, web, api):
    page = web.get("/setup")
    assert page.status_code == 200 and "Erste Maschine anbinden" in page.text and "von" in page.text
    dash = web.get("/dashboard").text
    assert "Weiter einrichten" in dash
    r = web.post("/setup/dismiss", follow_redirects=False)
    assert r.status_code == 303
    assert "Weiter einrichten" not in web.get("/dashboard").text
    assert "Hinweis auf dem Dashboard wieder zeigen" in web.get("/setup").text
    web.post("/setup/show")
    assert "Weiter einrichten" in web.get("/dashboard").text
    body = api.get("/api/v1/setup").json()
    assert body["progress"]["total"] == 6 and {s["key"] for s in body["steps"]} >= {"mfa", "hosts", "backup"}
    en = web.get("/setup?lang=en").text
    assert "Connect the first machine" in en and "steps done" in en


def test_viewer_has_no_setup(app):
    from fastapi.testclient import TestClient

    from syschecker_server.security import hash_password
    app.state.db.create_user("leser", hash_password("leser-passwort-1"), "viewer")
    c = TestClient(app)
    c.post("/login", data={"username": "leser", "password": "leser-passwort-1", "next": "/"})
    assert c.get("/setup", follow_redirects=False).status_code in (303, 403)
    assert "Weiter einrichten" not in c.get("/dashboard").text
