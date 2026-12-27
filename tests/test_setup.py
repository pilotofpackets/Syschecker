"""Einrichtung Schritt für Schritt: Stand wird aus der Konfiguration erkannt, Hinweis auf dem Dashboard."""

import re
from urllib.parse import unquote

import pytest
from conftest import enroll

from syschecker_server import mfa, notify, offsite, oncall, proxmox, selfupdate, setupwizard, web_server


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
    page = web.get("/setup?step=done")
    assert page.status_code == 200 and "Erste Maschine anbinden" in page.text and "von" in page.text
    dash = web.get("/dashboard").text
    assert "Weiter einrichten" in dash
    r = web.post("/setup/dismiss", follow_redirects=False)
    assert r.status_code == 303
    assert "Weiter einrichten" not in web.get("/dashboard").text
    assert "Hinweis auf dem Dashboard wieder zeigen" in web.get("/setup?step=done").text
    web.post("/setup/show")
    assert "Weiter einrichten" in web.get("/dashboard").text
    body = api.get("/api/v1/setup").json()
    assert body["progress"]["total"] == 6 and {s["key"] for s in body["steps"]} >= {"mfa", "hosts", "backup"}
    en = web.get("/setup?step=done&lang=en").text
    assert "Connect the first machine" in en and "steps done" in en


def test_viewer_has_no_setup(app):
    from fastapi.testclient import TestClient

    from syschecker_server.security import hash_password
    app.state.db.create_user("leser", hash_password("leser-passwort-1"), "viewer")
    c = TestClient(app)
    c.post("/login", data={"username": "leser", "password": "leser-passwort-1", "next": "/"})
    assert c.get("/setup", follow_redirects=False).status_code in (303, 403)
    assert "Weiter einrichten" not in c.get("/dashboard").text


# --- Assistent ---------------------------------------------------------------------------------------------------

def _post(web, step, **data):
    r = web.post(f"/setup/{step}", data=data, follow_redirects=False)
    assert r.status_code == 303, r.text[:300]
    return unquote(r.headers["location"])


def test_login_opens_setup_only_on_a_fresh_server(app, client):
    from fastapi.testclient import TestClient

    def target(nxt="/"):
        return TestClient(app).post("/login", data={"username": "admin", "password": "secret", "next": nxt},
                                    follow_redirects=False).headers["location"]
    db = app.state.db
    assert target() == "/setup" and target("/jobs") == "/jobs"
    setupwizard.end_intro(db)
    assert target() == "/"
    db.execute("DELETE FROM settings WHERE key = 'setup_intro'")
    enroll(client, "web01")                                     # bestehende Installation: nie ungefragt
    assert target() == "/" and setupwizard.position(db) == "done"


@pytest.mark.parametrize("step", setupwizard.WIZARD_KEYS)
def test_every_step_opens_in_both_languages(web, step):
    for lang in ("de", "en"):
        r = web.get("/setup", params={"step": step, "lang": lang})
        assert r.status_code == 200 and 'aria-current="step"' in r.text


def test_continues_where_left_off_and_later(app, web):
    assert "Willkommen bei syschecker" in web.get("/setup").text
    web.get("/setup?step=backup")
    assert "syschecker selbst sichern" in web.get("/setup").text
    assert "Später weitermachen" in web.get("/setup").text
    assert web.post("/setup/later", follow_redirects=False).headers["location"].startswith("/servers?msg=")
    assert not setupwizard.first_run(app.state.db)
    assert "Weiter einrichten" in web.get("/").text             # Hinweis, solange noch keine Maschine da ist


def test_welcome_sets_language_and_timezone(app, web):
    db = app.state.db
    assert "err=Unbekannte Zeitzone" in _post(web, "welcome", language="de", timezone="Mars/Olympus")
    db.update_user("admin", language="de")
    assert _post(web, "welcome", language="en", timezone="Europe/Vienna") == "/setup?step=mfa"
    assert db.get_setting("timezone") == "Europe/Vienna" and db.get_setting("language") == "en"
    assert "Protect account" in web.get("/setup?step=mfa").text


def test_mfa_shows_recovery_codes_once(app, web, monkeypatch):
    db = app.state.db
    assert _post(web, "mfa", action="totp_start") == "/setup?step=mfa"
    assert "<svg" in web.get("/setup?step=mfa").text and db.get_user("admin")["totp_pending"]
    assert "Code passt nicht" in _post(web, "mfa", action="totp_confirm", code="000")
    assert not db.get_user("admin")["mfa_method"]
    monkeypatch.setattr(mfa, "verify_totp", lambda secret, code, *a: 1)
    page = web.post("/setup/mfa", data={"action": "totp_confirm", "code": "123456"})
    assert page.status_code == 200 and "<div data-once" in page.text and db.get_user("admin")["mfa_method"] == "totp"
    assert "<div data-once" not in web.get("/setup?step=mfa").text
    old = db.get_user("admin")["totp_secret"]
    assert "schon aktiv" in _post(web, "mfa", action="totp_start") and db.get_user("admin")["totp_secret"] == old


def test_server_address_is_checked(app, web, monkeypatch):
    monkeypatch.setattr(web_server, "probe", lambda url: "Name unbekannt")
    loc = _post(web, "server", url="https://checker.example.org")
    assert "force=1" in loc and "nicht erreichbar" in loc and app.state.settings.public_url == "http://checker.test"
    assert "Trotzdem speichern" in web.get("/setup?step=server&force=1").text
    assert _post(web, "server", url="https://checker.example.org", action="force").startswith("/setup?step=notify")
    assert app.state.settings.public_url == "https://checker.example.org"


def test_channel_is_only_enabled_after_a_successful_test(app, web, monkeypatch):
    db, sent = app.state.db, []
    form = {"channel": "email", "smtp_host": "smtp.example.org", "smtp_port": "2525", "smtp_security": "none",
            "smtp_sender": "a@example.org"}
    assert "Kein Empfänger" in _post(web, "notify", **form)
    form["recipients"] = "b@example.org"

    def refuse(*a):
        raise OSError("verweigert")
    monkeypatch.setattr(app.state.notifier, "email_transport", refuse)
    assert "Test fehlgeschlagen: verweigert" in _post(web, "notify", **form)
    cfg = notify.load_config(db)
    assert cfg["email"]["host"] == "smtp.example.org" and not notify.active(cfg, "email")
    before = notify.channel_events(cfg, "email")
    monkeypatch.setattr(app.state.notifier, "email_transport", lambda *a: sent.append(a[1]))
    assert "verschickt" in _post(web, "notify", **form)
    cfg = notify.load_config(db)
    assert sent == [["b@example.org"]] and notify.active(cfg, "email")
    assert notify.channel_events(cfg, "email") == before        # Auswahl der Ereignisse bleibt


def test_first_machine_appears_and_can_be_approved(app, client, web):
    page = web.get("/setup?step=hosts").text
    assert "install.sh?token=enroll-123" in page and '<meta name="sc-refresh" content="5"' in page
    assert "install-agent.ps1" in web.get("/setup?step=hosts&os=windows").text
    app.state.db.set_setting("host_approval", "1")
    client.post("/api/v1/agent/enroll", json={"enroll_token": "enroll-123", "machine_id": "m1", "hostname": "db01"})
    pid = re.search(r"/setup/pending/([^/]+)/approve", web.get("/setup?step=hosts").text).group(1)
    assert "db01 freigegeben" in _post(web, f"pending/{pid}/approve")
    page = web.get("/setup?step=hosts").text
    assert "angebunden" in page and '<meta name="sc-refresh" content="5"' not in page
    assert "gibt es nicht mehr" in _post(web, f"pending/{pid}/approve")


def test_proxmox_is_saved_only_when_it_connects(app, web, monkeypatch):
    db = app.state.db
    form = {"name": "Standort A", "url": "https://pve.example.org:8006", "token_id": "root@pam!syschecker"}
    assert "ausfüllen" in _post(web, "proxmox", **form)
    form["token_secret"] = "geheim-1"
    monkeypatch.setattr(proxmox.ProxmoxClient, "peer_fingerprints", lambda self: ({form["url"]: "AB:CD"}, []))

    def denied(self):
        raise proxmox.ProxmoxError("401 abgelehnt")
    monkeypatch.setattr(proxmox.ProxmoxClient, "version", denied)
    assert "401 abgelehnt" in _post(web, "proxmox", **form) and not proxmox.list_clusters(db)
    monkeypatch.setattr(proxmox.ProxmoxClient, "version", lambda self: {"version": "9.0"})
    assert "test=" in _post(web, "proxmox", **form)
    page = web.get("/setup?step=proxmox").text
    assert "Standort A" in page and "geheim-1" not in page


def test_backup_second_place_needs_a_passed_test(app, web, tmp_path):
    db = app.state.db
    assert "Passphrase" in _post(web, "backup", action="settings", enabled="1", time="03:15", encrypt="all")
    assert "Gespeichert" in _post(web, "backup", action="settings", enabled="1", time="03:15", encrypt="off")
    assert db.get_setting("backup_time") == "03:15"
    target = tmp_path / "kopie"
    form = {"action": "test", "enabled": "1", "type": "dir", "dir_path": str(target), "keep_days": "30"}
    assert "err=" in _post(web, "backup", **form) and not offsite.config(db)["enabled"]
    assert offsite.config(db)["dir_path"] == str(target)
    target.mkdir()
    assert "msg=" in _post(web, "backup", **form) and offsite.config(db)["enabled"]


def test_updater_token_shown_once(app, web):
    page = web.post("/setup/updater", data={"action": "token"}).text
    token = re.search(r"--token (upd_[\w-]+)", page).group(1)
    assert selfupdate.check_token(app.state.db, token) and "<div data-once" in page
    page = web.get("/setup?step=updater").text
    assert token not in page and "Warte auf den Updater" in page and '<meta name="sc-refresh" content="5"' in page
    r = web.post("/setup/updater", data={"action": "signers", "keys": "-----BEGIN OPENSSH PRIVATE KEY-----\nabc"})
    assert "private Schlüssel" in r.text and "abc</textarea>" not in r.text


def test_finish(app, web):
    assert web.post("/setup/finish", follow_redirects=False).headers["location"] == "/dashboard"
    assert not setupwizard.first_run(app.state.db)


def test_wizard_is_for_admins_only(app):
    from fastapi.testclient import TestClient

    from syschecker_server.security import hash_password
    app.state.db.create_user("leser", hash_password("leser-passwort-1"), "viewer")
    c = TestClient(app)
    r = c.post("/login", data={"username": "leser", "password": "leser-passwort-1", "next": "/"}, follow_redirects=False)
    assert r.headers["location"] == "/"
    for path in ("later", "finish", "welcome", "mfa", "server", "notify", "proxmox", "backup", "updater",
                 "pending/x/approve"):
        assert c.post(f"/setup/{path}", follow_redirects=False).status_code == 403, path
