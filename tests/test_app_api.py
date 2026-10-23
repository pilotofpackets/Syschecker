"""App-API: Anmeldung wie im Web, Geräte- und Feed-Token, Geräte, Meldungs-Feed, Stream, Apple Push, Koppeln."""

import base64
import hashlib
import json
import time

import pytest
from fastapi.testclient import TestClient

from syschecker_server import api_app, appdevices, apppush, mfa, notify
from test_users import make_user

DEV = {"device_name": "iPhone von Otto", "platform": "ios", "model": "iPhone17,1", "app_version": "1.0 (1)"}


@pytest.fixture(autouse=True)
def no_sleep(monkeypatch):
    monkeypatch.setattr(time, "sleep", lambda s: None)          # Fehlversuche bremsen sonst je 1 s


def app_login(app, username="admin", password="secret", ip="10.99.0.5", **kw):
    c = TestClient(app, client=(ip, 50000))
    return c.post("/api/v1/auth/login", json={"username": username, "password": password, **DEV, **kw})


def bearer(app, token, ip="10.99.0.5"):
    c = TestClient(app, client=(ip, 50000))
    c.headers["Authorization"] = f"Bearer {token}"
    return c


def test_login_returns_device_and_feed_token(app):
    r = app_login(app)
    assert r.status_code == 200, r.text
    d = r.json()
    assert d["token"].startswith("sc_") and d["feed_token"].startswith("sc_") and d["role"] == "admin"
    assert d["expires_at"] > time.time() + 89 * 86400
    full, feed = bearer(app, d["token"]), bearer(app, d["feed_token"])
    assert full.get("/api/v1/hosts").status_code == 200
    # Feed-Token: nur Meldungen lesen
    assert feed.get("/api/v1/hosts").status_code == 403
    assert feed.post("/api/v1/account/tokens", json={"name": "x"}).status_code == 403
    assert feed.get("/api/v1/app/feed").status_code == 200
    assert feed.get("/api/v1/app/device").json()["current"] is True
    assert feed.patch("/api/v1/app/device", json={"name": "böse"}).status_code == 403
    # sichtbar unter Mein Konto → API-Tokens und in der Geräteliste
    kinds = {t["kind"] for t in full.get("/api/v1/account/tokens").json()}
    assert {"device", "feed"} <= kinds
    devs = full.get("/api/v1/account/devices").json()
    assert len(devs) == 1 and devs[0]["name"] == "iPhone von Otto" and devs[0]["current"]
    actions = [a["action"] for a in app.state.db.list_audit(20)]
    assert "device.register" in actions and "login" in actions


def test_wrong_password_and_lockouts(app, web):
    make_user(web, "otto", "operator")
    r = app_login(app, "otto", "falsch", ip="10.6.6.6")
    assert r.status_code == 401 and "falsch" in r.json()["detail"] and "mfa_required" not in r.json()
    for _ in range(5):
        app_login(app, "otto", "falsch", ip="10.6.6.6")
    r = app_login(app, "otto", "langes-passwort-1", ip="10.6.6.6")
    assert r.status_code == 423 and r.json()["locked_until"] > time.time()
    for i in range(10):
        app_login(app, f"name{i}", "x", ip="10.7.7.7")
    r = app_login(app, "otto", "langes-passwort-1", ip="10.7.7.7")
    assert r.status_code == 429 and "Adresse" in r.json()["detail"]


def test_totp_two_steps_and_recovery_code(app, web):
    from test_mfa import setup_totp
    secret, codes = setup_totp(web)
    r = app_login(app)
    assert r.status_code == 401 and r.json()["mfa_required"] == "totp"
    r = app_login(app, otp="000000")
    assert r.status_code == 401 and r.json()["mfa_required"] == "totp" and "ungültig" in r.json()["detail"]
    r = app_login(app, otp=mfa.totp_at(secret, int(time.time() // 30) + 1))
    assert r.status_code == 200
    assert app_login(app, otp=codes[0]).status_code == 200
    assert app_login(app, otp=codes[0]).status_code == 401              # nur einmal


def test_email_code(app, web):
    import re
    mails = []
    db = app.state.db
    cfg = notify.load_config(db)
    cfg["email"].update(enabled=True, host="mail.test")
    notify.save_config(db, cfg)
    app.state.notifier.email_transport = lambda cfg, rcpts, subject, body: mails.append(body)
    web.post("/account", data={"current_password": "secret", "email": "admin@test"})
    web.post("/account/2fa/email/start")
    web.post("/account/2fa/email/confirm", data={"code": re.search(r"\b(\d{6})\b", mails[-1]).group(1)})
    r = app_login(app)
    assert r.status_code == 401 and r.json()["mfa_required"] == "email" and len(mails) == 2
    r = app_login(app, otp=re.search(r"\b(\d{6})\b", mails[-1]).group(1))
    assert r.status_code == 200


def test_mfa_mandatory_and_sso_and_disabled(app, web):
    db = app.state.db
    make_user(web, "otto", "operator")
    db.set_setting("mfa_required_role", "operator")
    r = app_login(app, "otto", "langes-passwort-1")
    assert r.status_code == 403 and "Weboberfläche" in r.json()["detail"]
    db.set_setting("mfa_required_role", "")
    db.execute("UPDATE users SET disabled = 1 WHERE username = 'otto'")
    assert app_login(app, "otto", "langes-passwort-1").status_code == 401


def test_device_token_follows_role_changes(app, web):
    make_user(web, "otto", "operator")
    tok = app_login(app, "otto", "langes-passwort-1").json()["token"]
    c = bearer(app, tok)
    assert c.get("/api/v1/account").json()["role"] == "operator"
    web.post("/users/otto", data={"role": "viewer", "email": ""})
    assert c.post("/api/v1/hosts/x/maintenance", json={"minutes": 5}).status_code == 403
    app.state.db.execute("UPDATE users SET disabled = 1 WHERE username = 'otto'")
    assert c.get("/api/v1/hosts").status_code == 401


def test_app_tokens_renew_on_use(app):
    d = app_login(app).json()
    db = app.state.db
    db.execute("UPDATE api_tokens SET expires_at = ?, last_used = 0 WHERE id IN (?, ?)",
               (int(time.time()) + 86400, d["token_id"], d["feed_token_id"]))
    bearer(app, d["token"]).get("/api/v1/hosts")
    bearer(app, d["feed_token"]).get("/api/v1/app/feed")
    for tid in (d["token_id"], d["feed_token_id"]):
        assert db.one("SELECT expires_at FROM api_tokens WHERE id = ?", (tid,))["expires_at"] > time.time() + 89 * 86400
    # persönliche Tokens verlängern sich nicht
    tok = bearer(app, d["token"]).post("/api/v1/account/tokens", json={"name": "skript", "days": 1}).json()
    db.execute("UPDATE api_tokens SET last_used = 0 WHERE id = ?", (tok["id"],))
    bearer(app, tok["token"]).get("/api/v1/hosts")
    assert db.one("SELECT expires_at FROM api_tokens WHERE id = ?", (tok["id"],))["expires_at"] < time.time() + 2 * 86400


def test_logout_and_revoke(app, web):
    a = app_login(app).json()
    b = app_login(app, device_name="iPad").json()
    ca = bearer(app, a["token"])
    devs = ca.get("/api/v1/account/devices").json()
    other = next(d for d in devs if not d["current"])
    assert ca.delete(f"/api/v1/account/devices/{other['id']}").json() == {"ok": True}
    assert bearer(app, b["token"]).get("/api/v1/hosts").status_code == 401
    assert bearer(app, b["feed_token"]).get("/api/v1/app/feed").status_code == 401
    assert ca.post("/api/v1/auth/logout").json() == {"ok": True}
    assert ca.get("/api/v1/hosts").status_code == 401
    assert bearer(app, a["feed_token"]).get("/api/v1/app/feed").status_code == 401
    assert app.state.db.query("SELECT * FROM devices") == []
    # Geräte-Token unter „API-Tokens“ widerrufen: Gerät und Feed-Token sind auch weg
    c = app_login(app).json()
    assert bearer(app, c["token"]).delete(f"/api/v1/account/tokens/{c['token_id']}").status_code == 200
    assert bearer(app, c["feed_token"]).get("/api/v1/app/feed").status_code == 401
    assert app.state.db.query("SELECT * FROM devices") == []


def test_admin_device_list_and_other_users(app, web):
    make_user(web, "otto", "operator")
    o = app_login(app, "otto", "langes-passwort-1").json()
    co = bearer(app, o["token"])
    assert co.get("/api/v1/devices").status_code == 403
    a = bearer(app, app_login(app).json()["token"])
    devs = a.get("/api/v1/devices").json()
    assert {d["username"] for d in devs} == {"admin", "otto"}
    otto_dev = next(d for d in devs if d["username"] == "otto")
    assert co.delete(f"/api/v1/account/devices/{otto_dev['id'] + 1}").status_code == 404   # fremdes Gerät
    assert a.delete(f"/api/v1/devices/{otto_dev['id']}").json() == {"ok": True}
    assert co.get("/api/v1/hosts").status_code == 401


def test_device_settings(app):
    d = app_login(app).json()
    c = bearer(app, d["token"])
    r = c.patch("/api/v1/app/device", json={"events": ["offline", "security"], "min_severity": "critical",
                                            "apns_token": "AB" * 32, "apns_env": "sandbox", "name": "Mein iPhone"})
    assert r.status_code == 200, r.text
    p = r.json()["push"]
    assert p["events"] == ["offline", "security"] and p["min_severity"] == "critical" and p["apns"]
    assert p["apns_env"] == "sandbox" and r.json()["name"] == "Mein iPhone"
    for bad in ({"events": ["gibtsnicht"]}, {"min_severity": "egal"}, {"apns_token": "xyz"}, {"name": " "}):
        assert c.patch("/api/v1/app/device", json=bad).status_code == 400
    kinds = c.get("/api/v1/app/events").json()
    assert any(k["kind"] == "offline" and k["label"] for k in kinds["kinds"])
    assert any(k["kind"] == "account_locked" for k in kinds["kinds"])           # Admin sieht Kontoereignisse


def emit(app, kind, title, host=None):
    app.state.notifier.emit(kind, title, "Details", host)


def test_feed_cursor_visibility_and_maintenance(app, web):
    db = app.state.db
    make_user(web, "vera", "viewer")
    v = bearer(app, app_login(app, "vera", "langes-passwort-1").json()["feed_token"])
    a = bearer(app, app_login(app).json()["feed_token"])
    start = v.get("/api/v1/app/feed").json()["last_id"]
    emit(app, "offline", "web01: offline", {"id": "h1", "hostname": "web01"})
    emit(app, "account_locked", "Web-Konto otto gesperrt")
    emit(app, "security", "db01: Sicherheitsupdates")
    r = v.get(f"/api/v1/app/feed?after={start}").json()
    assert [e["title"] for e in r["events"]] == ["web01: offline", "db01: Sicherheitsupdates"]
    assert r["events"][0]["hostname"] == "web01" and r["events"][0]["severity"] == "critical"
    assert v.get(f"/api/v1/app/feed?after={r['last_id']}").json()["events"] == []
    assert len(a.get(f"/api/v1/app/feed?after={start}").json()["events"]) == 3      # Admin sieht alles
    # Cursor überspringt unsichtbare Ereignisse auch am Ende einer Seite
    r = v.get(f"/api/v1/app/feed?after={start}&limit=1").json()
    r2 = v.get(f"/api/v1/app/feed?after={r['last_id']}&limit=1").json()
    assert [e["title"] for e in r2["events"]] == ["db01: Sicherheitsupdates"]
    # Wartungsmodus: nichts für die App
    db.execute("INSERT INTO hosts(id, machine_id, hostname, token_hash, first_seen, last_seen, maintenance_until) "
               "VALUES('h9', 'm9', 'wart01', 'x', 0, 0, ?)", (int(time.time()) + 600,))
    last = a.get("/api/v1/app/feed").json()["last_id"]
    emit(app, "offline", "wart01: offline", {"id": "h9", "hostname": "wart01"})
    assert a.get(f"/api/v1/app/feed?after={last}").json()["events"] == []
    # alte Ereignisse werden aufgeräumt
    db.execute("UPDATE app_events SET ts = 0")
    appdevices.prune(db)
    assert a.get("/api/v1/app/feed").json()["events"] == []


def test_stream_sends_matching_events(app, monkeypatch):
    monkeypatch.setattr(api_app, "STREAM_MAX_SECONDS", 0.5)
    monkeypatch.setattr(api_app, "STREAM_POLL", 0.05)
    d = app_login(app).json()
    bearer(app, d["token"]).patch("/api/v1/app/device", json={"min_severity": "critical"})
    feed = bearer(app, d["feed_token"])
    start = feed.get("/api/v1/app/feed").json()["last_id"]
    emit(app, "new_host", "neu01 registriert")                                 # info → nicht gewünscht
    emit(app, "offline", "web01: offline", {"id": "h1", "hostname": "web01"})
    with feed.stream("GET", f"/api/v1/app/stream?after={start}") as r:
        assert r.headers["content-type"].startswith("text/event-stream")
        text = "".join(r.iter_text())
    assert "retry: 5000" in text and "web01: offline" in text and "neu01" not in text
    ids = [line[4:] for line in text.splitlines() if line.startswith("id: ")]
    assert len(ids) == 1
    dev = feed.get("/api/v1/app/device").json()
    assert dev["push"]["local_push_connected"] is True
    # Last-Event-ID: nichts doppelt
    with feed.stream("GET", "/api/v1/app/stream", headers={"Last-Event-ID": ids[0]}) as r:
        assert "web01" not in "".join(r.iter_text())


def _p8():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    key = ec.generate_private_key(ec.SECP256R1())
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                            serialization.NoEncryption()).decode()
    return key, pem


def test_app_push_settings(api):
    _, pem = _p8()
    assert api.get("/api/v1/settings/app-push").json()["key_set"] is False
    bad = [{"enabled": True}, {"team_id": "kurz"}, {"bundle_id": "ohne punkt"}, {"private_key": "kein schlüssel"}]
    for body in bad:
        assert api.put("/api/v1/settings/app-push", json=body).status_code == 400
    r = api.put("/api/v1/settings/app-push", json={"enabled": True, "team_id": "ABCDE12345", "key_id": "KEY1234567",
                                                  "bundle_id": "de.firma.syschecker", "private_key": pem})
    assert r.status_code == 200 and r.json()["key_set"] and "private_key" not in r.json()
    r = api.put("/api/v1/settings/app-push", json={"team_id": "ABCDE12345", "private_key": ""})
    assert r.json()["key_set"]                                                 # leer = Schlüssel behalten
    assert api.get("/api/v1/app/info").json()["push"]["apns"] is True


def test_apns_delivery_is_content_free_and_bundled(app, api, monkeypatch):
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
    db = app.state.db
    key, pem = _p8()
    api.put("/api/v1/settings/app-push", json={"enabled": True, "team_id": "ABCDE12345", "key_id": "KEY1234567",
                                              "bundle_id": "de.firma.syschecker", "private_key": pem})
    d = app_login(app).json()
    bearer(app, d["token"]).patch("/api/v1/app/device", json={"apns_token": "ab" * 32, "apns_env": "sandbox"})
    sent = []
    monkeypatch.setattr(apppush, "transport", lambda url, headers, body: (sent.append((url, headers, body)) or
                                                                            (200, "")))
    apppush.deliver(db)                                   # erster Lauf: nur Startpunkt merken, nichts nachschicken
    assert sent == []
    emit(app, "offline", "geheim01: offline", {"id": "h1", "hostname": "geheim01"})
    emit(app, "security", "geheim02: Sicherheitsupdates")
    emit(app, "new_host", "neu: info")                    # unter der Mindest-Schwere (warning)
    assert apppush.deliver(db) == 1 and len(sent) == 1
    url, headers, body = sent[0]
    assert url == "https://api.sandbox.push.apple.com/3/device/" + "ab" * 32
    assert headers["apns-topic"] == "de.firma.syschecker" and headers["apns-push-type"] == "alert"
    assert b"geheim" not in body and b"offline" not in body                    # nichts Inhaltliches an Apple
    p = json.loads(body)
    assert p["aps"]["alert"]["loc-key"] == "PUSH_BODY_N" and p["aps"]["alert"]["loc-args"] == ["2"]
    assert p["aps"]["mutable-content"] == 1 and p["aps"]["interruption-level"] == "time-sensitive"
    feed = bearer(app, d["feed_token"]).get(f"/api/v1/app/feed?after={p['sc']['after']}").json()
    assert feed["events"][0]["title"] == "geheim01: offline"                  # Details nur über den Feed
    # JWT mit dem Schlüssel signiert (ES256, kid/iss)
    jwt = headers["authorization"].split()[1]
    h, c, sig = jwt.split(".")
    pad = lambda s: base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))  # noqa: E731
    assert json.loads(pad(h)) == {"alg": "ES256", "kid": "KEY1234567"} and json.loads(pad(c))["iss"] == "ABCDE12345"
    raw = pad(sig)
    key.public_key().verify(encode_dss_signature(int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:], "big")),
                            f"{h}.{c}".encode(), ec.ECDSA(hashes.SHA256()))
    assert apppush.deliver(db) == 0                                            # nichts Neues
    # Gerät von Apple abgemeldet: Token wird gelöscht
    monkeypatch.setattr(apppush, "transport", lambda url, headers, body: (410, "Unregistered"))
    emit(app, "offline", "web02: offline")
    apppush.deliver(db)
    dev = bearer(app, d["token"]).get("/api/v1/app/device").json()
    assert dev["push"]["apns"] is False and "ungültig" in dev["push"]["last_push_error"]


def test_apns_test_send(app, api, monkeypatch):
    _, pem = _p8()
    api.put("/api/v1/settings/app-push", json={"team_id": "ABCDE12345", "key_id": "KEY1234567",
                                              "bundle_id": "de.firma.syschecker", "private_key": pem})
    d = app_login(app).json()
    c = bearer(app, d["token"])
    assert c.post("/api/v1/settings/app-push/test").status_code == 400         # noch kein Gerät mit Push
    c.patch("/api/v1/app/device", json={"apns_token": "cd" * 32})
    monkeypatch.setattr(apppush, "transport", lambda url, headers, body: (200, ""))
    assert c.post("/api/v1/settings/app-push/test").json() == {"sent": 1, "errors": []}


def test_info_and_pairing_with_internal_ca(app, tmp_path):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    import datetime
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test-CA")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(1).not_valid_before(now).not_valid_after(now + datetime.timedelta(days=30))
            .sign(key, hashes.SHA256()))
    (tmp_path / "ca.crt").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    app.state.settings.ca_file = str(tmp_path / "ca.crt")
    fp = hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()
    info = TestClient(app).get("/api/v1/app/info").json()                     # ohne Anmeldung
    assert info["ca_sha256"] == fp and info["api"] == 1 and info["login"]["local"]
    c = bearer(app, app_login(app).json()["token"])
    p = c.get("/api/v1/account/pairing").json()
    assert p["url"] == "http://checker.test" and p["ca_sha256"] == fp
    assert json.loads(p["payload"]) == {"url": "http://checker.test", "ca_sha256": fp, "name": "syschecker"}


def test_web_pages(app, web, api, monkeypatch):
    d = app_login(app).json()
    page = web.get("/account").text
    assert "App verbinden" in page and "<svg" in page and "iPhone von Otto" in page and "nur Meldungen" in page
    dev_id = app.state.db.one("SELECT id FROM devices")["id"]
    assert "iPhone von Otto" in web.get("/settings/devices").text
    assert "Apple Push (App)" in web.get("/settings/notifications").text
    _, pem = _p8()
    r = web.post("/settings/notifications/app-push", data={"team_id": "ABCDE12345", "key_id": "KEY1234567",
                                                          "bundle_id": "de.firma.syschecker", "private_key": pem,
                                                          "enabled": "1"}, follow_redirects=False)
    assert "msg=" in r.headers["location"]
    page = web.get("/settings/notifications/app-push").text
    assert "aktiv" in page and "BEGIN PRIVATE KEY" not in page.split("placeholder")[0]
    r = web.post("/settings/notifications/app-push", data={"team_id": "x", "action": "save"}, follow_redirects=False)
    assert "err=" in r.headers["location"]
    bearer(app, d["token"]).patch("/api/v1/app/device", json={"apns_token": "ef" * 32})
    monkeypatch.setattr(apppush, "transport", lambda url, headers, body: (200, ""))
    r = web.post("/settings/notifications/app-push", data={"team_id": "ABCDE12345", "key_id": "KEY1234567",
                                                          "bundle_id": "de.firma.syschecker", "enabled": "1",
                                                          "action": "test"}, follow_redirects=False)
    assert "Testmitteilung" in r.headers["location"] or "Testmitteilung" in __import__("urllib.parse").parse.unquote(
        r.headers["location"])
    web.post(f"/account/devices/{dev_id}/revoke")
    assert bearer(app, d["token"]).get("/api/v1/hosts").status_code == 401
    d2 = app_login(app).json()
    web.post(f"/settings/devices/{d2['device_id']}/revoke")
    assert bearer(app, d2["feed_token"]).get("/api/v1/app/feed").status_code == 401


def test_new_device_gets_default_events(app, web):
    make_user(web, "vera", "viewer")
    c = bearer(app, app_login(app, "vera", "langes-passwort-1").json()["token"])
    events = c.get("/api/v1/app/device").json()["push"]["events"]
    assert "offline" in events and "cron_added" not in events and "account_locked" not in events
    admin = bearer(app, app_login(app).json()["token"]).get("/api/v1/app/device").json()["push"]["events"]
    assert "account_locked" in admin
