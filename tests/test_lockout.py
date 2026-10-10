"""Kontosperre nach Fehlversuchen."""

import time

from fastapi.testclient import TestClient

from test_users import login, make_user


def attempt(app, user, password, ip="testclient"):
    c = TestClient(app, client=(ip, 50000))
    return c.post("/login", data={"username": user, "password": password, "next": "/"}, follow_redirects=False)


def test_lock_after_five_failures_and_admin_unlock(app, web):
    make_user(web, "otto", "operator")
    for _ in range(4):
        assert "falsch" in attempt(app, "otto", "nein", ip="10.6.6.6").text
    assert attempt(app, "otto", "langes-passwort-1", ip="10.0.0.5").status_code == 303   # Zähler zurückgesetzt
    for _ in range(5):
        attempt(app, "otto", "nein", ip="10.6.6.6")
    r = attempt(app, "otto", "langes-passwort-1", ip="10.6.6.6")          # richtiges Passwort hilft nicht
    assert r.status_code == 200 and "vorübergehend gesperrt" in r.text
    # von seiner bekannten Adresse kommt otto trotzdem herein – Aussperren durch Fremde klappt nicht
    assert attempt(app, "otto", "langes-passwort-1", ip="10.0.0.5").status_code == 303
    for _ in range(5):
        attempt(app, "otto", "nein", ip="10.6.6.6")
    page = web.get("/users").text
    assert "gesperrt bis" in page
    actions = [a["action"] for a in app.state.db.list_audit(50)]
    assert "login.lock" in actions and "login.locked" in actions
    web.post("/users/otto/unlock")
    assert attempt(app, "otto", "langes-passwort-1", ip="10.6.6.7").status_code == 303


def test_ip_lock_independent_of_username(app, web):
    db = app.state.db
    make_user(web, "otto", "operator")
    for i in range(10):                                   # verschiedene (auch erfundene) Namen, eine Adresse
        attempt(app, f"name{i}", "x", ip="10.9.9.9")
    r = attempt(app, "otto", "langes-passwort-1", ip="10.9.9.9")
    assert r.status_code == 200 and "von dieser Adresse" in r.text
    assert attempt(app, "otto", "langes-passwort-1", ip="10.0.0.5").status_code == 303   # andere Adresse geht
    assert "10.9.9.9" in web.get("/users").text
    web.post("/login-blocks/unlock", data={"ip": "10.9.9.9"})
    assert db.ip_locked_until("10.9.9.9") is None
    assert attempt(app, "otto", "langes-passwort-1", ip="10.9.9.9").status_code == 303


def test_lock_expires_and_relocks_on_next_failure(app, web):
    db = app.state.db
    make_user(web, "otto", "operator")
    for _ in range(5):
        attempt(app, "otto", "nein")
    db.execute("UPDATE users SET locked_until = ? WHERE username = 'otto'", (int(time.time()) - 1,))
    assert "falsch" in attempt(app, "otto", "nein").text                    # Sperre abgelaufen …
    assert "gesperrt" in attempt(app, "otto", "langes-passwort-1").text      # … aber sofort wieder gesperrt


def test_unknown_users_and_viewer_cannot_unlock(app, web):
    assert "falsch" in attempt(app, "gibtsnicht", "x").text
    make_user(web, "vera", "viewer")
    v = login(app, "vera", "langes-passwort-1")
    assert v.post("/users/vera/unlock").status_code == 403


def test_mfa_failures_count_too(app, web):
    from syschecker_server import mfa
    db = app.state.db
    make_user(web, "otto", "operator")
    secret = mfa.new_totp_secret() if hasattr(mfa, "new_totp_secret") else "JBSWY3DPEHPK3PXP"
    db.execute("UPDATE users SET mfa_method = 'totp', totp_secret = ? WHERE username = 'otto'", (secret,))
    c = TestClient(app)
    c.post("/login", data={"username": "otto", "password": "langes-passwort-1", "next": "/"})
    for _ in range(5):
        c.post("/login/2fa", data={"code": "000000", "next": "/"})
    assert (db.get_user("otto")["locked_until"] or 0) > time.time()
