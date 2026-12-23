"""Ablaufdatum für syschecker-Konten: anlegen, ändern, sofortige Sperre, deaktivieren und löschen."""

import re
import time

import pytest
from fastapi.testclient import TestClient

from syschecker_server import adminops, userexpiry
from syschecker_server.db import now

PW = "langes-passwort-1"
DAY = 86400


def login(app, name, password=PW):
    c = TestClient(app)
    r = c.post("/login", data={"username": name, "password": password, "next": "/"}, follow_redirects=False)
    return c if r.status_code == 303 else None


def make(db, name, role="viewer", expiry=(None, "")):
    return adminops.create_user(db, "admin", name, PW, role, "", expiry)


def expire(db, name):
    db.execute("UPDATE users SET expires_at = ? WHERE username = ?", (now() - 5, name))


def test_create_and_edit_in_the_web(app, web):
    db = app.state.db
    web.cookies.set("sc_tz", "Europe%2FBerlin")
    r = web.post("/users", data={"username": "gast", "password": PW, "role": "viewer", "expires_action": "delete",
                                 "expires": "2031-07-01T18:30"}, follow_redirects=False)
    assert "msg=" in r.headers["location"]
    u = db.get_user("gast")
    assert u["expires_action"] == "delete" and time.gmtime(u["expires_at"])[:5] == (2031, 7, 1, 16, 30)    # MESZ
    page = web.get("/users").text
    assert "wird gelöscht am 01.07.2031 18:30" in page and 'value="2031-07-01T18:30"' in page
    # Ohne die Felder (z. B. altes Formular) bleibt das Datum, mit „nie“ verschwindet es
    web.post("/users/gast", data={"role": "viewer", "email": "g@example.org"})
    assert db.get_user("gast")["expires_at"] == u["expires_at"]
    web.post("/users/gast", data={"role": "viewer", "expires_set": "1", "expires_action": "disable",
                                 "expires": "2031-08-01T08:00"})
    assert db.get_user("gast")["expires_action"] == "disable"
    assert "läuft ab am 01.08.2031 08:00" in web.get("/users").text
    web.post("/users/gast", data={"role": "viewer", "expires_set": "1", "expires_action": ""})
    assert (db.get_user("gast")["expires_at"], db.get_user("gast")["expires_action"]) == (None, "")
    details = " | ".join(a["detail"] for a in db.list_audit(20))
    assert "läuft ab am 01.08.2031" in details and "Ablaufdatum entfernt" in details


@pytest.mark.parametrize("action,when,text", [
    ("delete", "", "Tag+und+Uhrzeit"), ("delete", "2020-01-01T10:00", "Vergangenheit"), ("weg", "2031-01-01T10:00", "Aktion+beim+Ablauf"),
    ("disable", "2150-01-01T10:00", "zu+weit")])
def test_bad_input_creates_nothing(app, web, action, when, text):
    r = web.post("/users", data={"username": "gast", "password": PW, "role": "viewer", "expires_action": action,
                                 "expires": when}, follow_redirects=False)
    assert "err=" in r.headers["location"] and text in r.headers["location"].replace("%20", "+")
    assert not app.state.db.get_user("gast")


def test_expired_account_is_locked_out_at_once(app, web):
    """Ohne den Hintergrund-Dienst: Sitzung, Anmeldung und Token gelten ab dem Zeitpunkt nicht mehr."""
    db = app.state.db
    make(db, "gast", expiry=(now() + DAY, "disable"))
    c = login(app, "gast")
    token = db.create_api_token("gast", "t", "viewer", now() + 30 * DAY)
    head = {"Authorization": f"Bearer {token}"}
    assert c.get("/dashboard").status_code == 200 and TestClient(app).get("/api/v1/hosts", headers=head).status_code == 200
    expire(db, "gast")
    assert c.get("/dashboard", follow_redirects=False).status_code in (302, 303)
    assert TestClient(app).get("/api/v1/hosts", headers=head).status_code == 401
    assert login(app, "gast") is None


def test_run_due_disables_and_deletes_and_shows_up_in_jobs(app, web):
    db = app.state.db
    make(db, "alt", expiry=(now() + DAY, "disable"))
    make(db, "weg", expiry=(now() + DAY, "delete"))
    make(db, "bleibt", expiry=(now() + DAY, "delete"))
    db.create_api_token("weg", "t", "viewer", now() + DAY)
    db.execute("INSERT INTO teams(name, member_users, created_at) VALUES('Betrieb', 'weg,admin', ?)", (now(),))
    assert userexpiry.run_due(db) == 0
    expire(db, "alt"), expire(db, "weg")
    assert userexpiry.run_due(db) == 2 and userexpiry.run_due(db) == 0
    assert db.get_user("alt")["disabled"] == 1 and not db.get_user("weg") and db.get_user("bleibt")
    assert not db.query("SELECT 1 FROM api_tokens WHERE username = 'weg'")
    rows = {t["title"]: t for t in db.query("SELECT * FROM tasks WHERE kind = 'user_expiry'")}
    assert rows["alt"]["message"] == "Konto deaktiviert" and rows["weg"]["message"] == "Konto gelöscht"
    assert "Mitglied im Team Betrieb" in rows["weg"]["output"]
    assert "Benutzer abgelaufen" in web.get("/jobs").text
    assert {a["action"] for a in db.list_audit(20)} >= {"user.expired"}
    assert "abgelaufen am" in web.get("/users").text


def test_reactivating_needs_a_new_date(app, web):
    db = app.state.db
    make(db, "alt", expiry=(now() + DAY, "disable"))
    expire(db, "alt")
    userexpiry.run_due(db)
    with pytest.raises(ValueError, match="neues Ablaufdatum"):
        adminops.update_user(db, "admin", "alt", "viewer", "", False)
    adminops.update_user(db, "admin", "alt", "viewer", "a@example.org", True)          # nur E-Mail: geht weiter
    adminops.update_user(db, "admin", "alt", "viewer", "", False, expiry=(None, ""))
    assert login(app, "alt")


def test_someone_always_stays_admin(app, web):
    db = app.state.db
    with pytest.raises(adminops.Conflict, match="eigenes Ablaufdatum"):
        adminops.update_user(db, "admin", "admin", "admin", "", False, expiry=(now() + DAY, "disable"))
    make(db, "chef", "admin", (now() + DAY, "delete"))
    # „admin“ ist der einzige Admin ohne Ablaufdatum: weder befristen noch deaktivieren noch löschen
    with pytest.raises(adminops.Conflict, match="ohne Ablaufdatum"):
        adminops.update_user(db, "chef", "admin", "admin", "", False, expiry=(now() + DAY, "disable"))
    with pytest.raises(adminops.Conflict, match="ohne Ablaufdatum"):
        adminops.delete_user(db, "chef", "admin")
    # Ist trotzdem nur noch ein ablaufender übrig (Verzeichnis, Datenbank), bleibt er aktiv
    db.execute("UPDATE users SET disabled = 1 WHERE username = 'admin'")
    expire(db, "chef")
    assert login(app, "chef")
    assert userexpiry.run_due(db) == 0 and db.get_user("chef")["expires_at"] is None
    row = db.one("SELECT * FROM tasks WHERE kind = 'user_expiry'")
    assert row["status"] == "failed" and "Letzter aktiver Admin" in row["message"]


def test_directory_accounts_are_only_disabled(app, web):
    db = app.state.db
    make(db, "ldapper")
    db.execute("UPDATE users SET source = 'ldap' WHERE username = 'ldapper'")
    with pytest.raises(ValueError, match="nur deaktivieren"):
        adminops.update_user(db, "admin", "ldapper", "viewer", "", False, expiry=(now() + DAY, "delete"))
    adminops.update_user(db, "admin", "ldapper", "viewer", "", False, expiry=(now() + DAY, "disable"))
    page = web.get("/users").text
    drawer = next(d for d in page.split("<dialog")[1:] if 'action="/users/ldapper"' in d)
    assert ">Konto deaktivieren</option>" in drawer and ">Konto löschen</option>" not in drawer


def test_api(api, app):
    at = now() + DAY
    r = api.post("/api/v1/users", json={"username": "gast", "password": PW, "expires_at": at})
    assert r.status_code == 201 and (r.json()["expires_at"], r.json()["expires_action"]) == (at, "disable")
    assert api.patch("/api/v1/users/gast", json={"expires_action": "delete"}).json()["expires_at"] == at
    assert api.patch("/api/v1/users/gast", json={"email": "g@example.org"}).json()["expires_action"] == "delete"
    for bad in ({"expires_at": now() - 5}, {"expires_at": "morgen"}, {"expires_at": True}, {"expires_action": "weg"}):
        assert api.patch("/api/v1/users/gast", json=bad).status_code == 400, bad
    r = api.patch("/api/v1/users/gast", json={"expires_at": None})
    assert (r.json()["expires_at"], r.json()["expires_action"]) == (None, "")
    assert api.patch("/api/v1/users/gast", json={"expires_action": "delete"}).status_code == 400


def test_editing_keeps_the_language(app, web):
    """Das Fenster zeigte immer „Standard“; diese Wahl wiederum wurde beim Speichern ignoriert."""
    db = app.state.db
    make(db, "eva")
    db.update_user("eva", language="en")
    page = web.get("/users").text
    drawer = next(d for d in page.split("<dialog")[1:] if 'action="/users/eva"' in d)
    assert re.search(r'<option value="en" selected>', drawer) and 'name="language_set"' in drawer
    web.post("/users/eva", data={"role": "viewer", "language": "", "language_set": "1"})
    assert not db.get_user("eva")["language"]


def test_reset_password_on_the_console_opens_an_expired_account(app, monkeypatch, capsys):
    from syschecker_server import main
    db = app.state.db
    make(db, "alt", expiry=(now() + DAY, "disable"))
    expire(db, "alt")
    userexpiry.run_due(db)
    monkeypatch.setattr(main, "Settings", lambda: app.state.settings)
    assert main.cli(["reset-password", "alt"]) == 0
    assert login(app, "alt", capsys.readouterr().out.split(": ")[-1].strip())


def test_switch_off_and_on_again_from_the_list(app, web):
    db = app.state.db
    make(db, "eva", "operator")
    db.execute("UPDATE users SET host_groups = 'web' WHERE username = 'eva'")
    head = {"Authorization": f"Bearer {db.create_api_token('eva', 't', 'viewer', now() + DAY)}"}
    c = login(app, "eva")

    def switch(name, on, who=web):
        return who.post(f"/users/{name}/enabled", data={"enabled": on}, follow_redirects=False)
    assert "/users/eva/enabled" in web.get("/users").text and "/users/admin/enabled" not in web.get("/users").text
    assert "msg=" in switch("eva", "").headers["location"]
    assert c.get("/dashboard", follow_redirects=False).status_code == 303 and login(app, "eva") is None
    assert TestClient(app).get("/api/v1/hosts", headers=head).status_code == 401
    assert ">Aktivieren<" in web.get("/users").text
    assert "msg=" in switch("eva", "1").headers["location"]
    row = db.get_user("eva")
    assert (row["role"], row["host_groups"], row["disabled"]) == ("operator", "web", 0)
    c = login(app, "eva")
    assert c and TestClient(app).get("/api/v1/hosts", headers=head).status_code == 200
    assert switch("eva", "", c).status_code == 403                                          # nur Admins
    assert "err=" in switch("admin", "").headers["location"] and not db.get_user("admin")["disabled"]
    assert switch("gibtsnicht", "1").status_code == 404
    # abgelaufenes Konto: Einschalten entfernt das überschrittene Datum
    db.execute("UPDATE users SET expires_at = ?, expires_action = 'disable' WHERE username = 'eva'", (now() - 5,))
    userexpiry.run_due(db)
    assert "abgelaufene" in switch("eva", "1").headers["location"] and login(app, "eva")
    assert db.get_user("eva")["expires_at"] is None
