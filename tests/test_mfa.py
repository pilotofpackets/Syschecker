import re
import time

from fastapi.testclient import TestClient

from syschecker_server import mfa, notify

RFC_SECRET = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"  # "12345678901234567890"


def recovery_codes(html: str) -> list[str]:
    """Wiederherstellungscodes nur aus dem angezeigten Codes-Block (nicht aus Skripten der Seite)."""
    block = html.split("Wiederherstellungscodes", 1)[-1].split("<pre data-once>", 1)[-1].split("</pre>", 1)[0]
    return re.findall(r"[a-z2-9]{4}-[a-z2-9]{4}-[a-z2-9]{4}", block)


def test_totp_rfc6238_vectors():
    # RFC 6238, Anhang B (SHA1), letzte 6 Stellen
    for t, code in ((59, "287082"), (1111111109, "081804"), (1111111111, "050471"), (1234567890, "005924"),
                    (2000000000, "279037")):
        assert mfa.totp_at(RFC_SECRET, t // 30) == code
    assert mfa.verify_totp(RFC_SECRET, "287082", at=59) == 1
    assert mfa.verify_totp(RFC_SECRET, "287082", last_counter=1, at=59) is None   # keine Wiederverwendung
    assert mfa.verify_totp(RFC_SECRET, "123456", at=59) is None
    assert mfa.verify_totp(RFC_SECRET, "abc", at=59) is None


def login(app, username="admin", password="secret"):
    c = TestClient(app)
    r = c.post("/login", data={"username": username, "password": password, "next": "/"}, follow_redirects=False)
    return c, r


def setup_totp(web):
    web.post("/account/2fa/totp/start")
    page = web.get("/account").text
    secret = re.search(r"<code>([A-Z2-7]{32})</code>", page).group(1)
    assert "<svg" in page                                   # QR-Code
    r = web.post("/account/2fa/totp/confirm", data={"code": mfa.totp_at(secret, int(time.time() // 30))})
    codes = recovery_codes(r.text)
    assert len(codes) == 10
    return secret, codes


def test_totp_login_flow(app, web):
    secret, codes = setup_totp(web)
    c, r = login(app)
    assert r.status_code == 200 and "Authenticator-App" in r.text      # zweiter Schritt statt Session
    assert c.get("/", follow_redirects=False).status_code == 303        # noch nicht angemeldet
    r = c.post("/login/2fa", data={"code": "000000", "next": "/"}, follow_redirects=False)
    assert r.status_code == 200 and "ungültig" in r.text
    # bereits bei der Einrichtung benutzter Code wird nicht noch einmal akzeptiert -> nächster Zeitschritt
    code = mfa.totp_at(secret, int(time.time() // 30) + 1)
    r = c.post("/login/2fa", data={"code": code, "next": "/"}, follow_redirects=False)
    assert r.status_code == 303 and c.get("/").status_code == 200

    # Wiederherstellungscode funktioniert genau einmal
    c2, _ = login(app)
    assert c2.post("/login/2fa", data={"code": codes[0]}, follow_redirects=False).status_code == 303
    c3, _ = login(app)
    assert c3.post("/login/2fa", data={"code": codes[0]}, follow_redirects=False).status_code == 200


def test_mfa_cookie_cannot_be_used_as_session(app, web):
    setup_totp(web)
    c, _ = login(app)
    assert c.get("/api/v1/hosts").status_code == 401


def test_email_mfa_flow(app, web):
    mails = []
    db = app.state.db
    cfg = notify.load_config(db)
    cfg["email"].update(enabled=True, host="mail.test")
    notify.save_config(db, cfg)
    app.state.notifier.email_transport = lambda cfg, rcpts, subject, body: mails.append((rcpts, body))
    web.post("/account", data={"current_password": "secret", "email": "admin@test"})
    web.post("/account/2fa/email/start")
    code = re.search(r"\b(\d{6})\b", mails[-1][1]).group(1)
    r = web.post("/account/2fa/email/confirm", data={"code": code})
    assert "Wiederherstellungscodes" in r.text
    c, r = login(app)
    assert "per E-Mail" in r.text and mails[-1][0] == ["admin@test"]
    code = re.search(r"\b(\d{6})\b", mails[-1][1]).group(1)
    for _ in range(mfa.MAX_ATTEMPTS):
        c.post("/login/2fa", data={"code": "999999"})
    # nach zu vielen Fehlversuchen ist auch der richtige Code gesperrt
    assert c.post("/login/2fa", data={"code": code}, follow_redirects=False).status_code == 200
    # die Fehlversuche haben außerdem das Konto gesperrt (Kontosperre zählt auch 2FA-Codes)
    assert (db.get_user("admin")["locked_until"] or 0) > 0
    db.unlock_user("admin")
    c, _ = login(app)
    code = re.search(r"\b(\d{6})\b", mails[-1][1]).group(1)
    assert c.post("/login/2fa", data={"code": code}, follow_redirects=False).status_code == 303


def test_policy_forces_setup_and_admin_reset(app, web):
    web.post("/users", data={"username": "otto", "password": "langes-passwort-1", "role": "operator"})
    web.post("/users/settings/mfa", data={"required_role": "operator"})
    # Richtlinie gilt auch für den Admin selbst: ohne 2FA wird er zur Einrichtung umgeleitet
    r = web.post("/users/otto/reset-2fa", follow_redirects=False)
    assert r.headers["location"].startswith("/account")
    setup_totp(web)
    o, r = login(app, "otto", "langes-passwort-1")
    r = o.get("/", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"].startswith("/account")
    assert o.get("/api/v1/hosts").status_code == 403
    assert o.get("/account").status_code == 200
    secret, _ = setup_totp(o)
    assert o.get("/").status_code == 200
    r = o.post("/account/2fa/disable", data={"password": "langes-passwort-1"}, follow_redirects=False)
    assert "err=" in r.headers["location"]                     # Pflicht -> nicht abschaltbar
    web.post("/users/otto/reset-2fa")
    assert o.get("/", follow_redirects=False).status_code == 303   # Sessions beendet
    assert app.state.db.get_user("otto")["mfa_method"] == ""
