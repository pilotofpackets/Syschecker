"""REST-API für Verwaltung und Einstellungen (api_admin)."""

import json
import time

import pytest
from fastapi.testclient import TestClient

from conftest import enroll
from test_users import login
from syschecker_server import backup, forward, web_server

PW = "langes-passwort-1"


def bearer(app, token):
    c = TestClient(app)
    c.headers["Authorization"] = f"Bearer {token}"
    return c


def user_with_token(app, api, name, role):
    """Benutzer über die API anlegen, anmelden und per API ein persönliches Token holen."""
    r = api.post("/api/v1/users", json={"username": name, "password": PW, "role": role})
    assert r.status_code == 201, r.text
    r = login(app, name, PW).post("/api/v1/account/tokens", json={"name": "skript", "role": role, "days": 30})
    assert r.status_code == 201, r.text
    return bearer(app, r.json()["token"])


def last_audit(app):
    return app.state.db.list_audit(1)[0]


# --------------------------------------------------------------------------
# Benutzer
# --------------------------------------------------------------------------

def test_user_crud_and_protections(app, api, web):
    db = app.state.db
    r = api.post("/api/v1/users", json={"username": "Otto", "password": PW, "role": "operator", "email": "o@x.de"})
    assert r.status_code == 201 and r.json()["username"] == "otto" and r.json()["role"] == "operator"
    assert "password_hash" not in r.json()
    assert api.post("/api/v1/users", json={"username": "otto", "password": PW}).status_code == 409
    assert api.post("/api/v1/users", json={"username": "api", "password": PW}).status_code == 400
    assert api.post("/api/v1/users", json={"username": "x!", "password": PW}).status_code == 400
    assert api.post("/api/v1/users", json={"username": "kurz", "password": "kurz"}).status_code == 400
    assert api.post("/api/v1/users", json={"username": "rolle", "password": PW, "role": "gott"}).status_code == 400
    users = api.get("/api/v1/users").json()
    assert {u["username"] for u in users} == {"admin", "otto"}
    assert all("password_hash" not in u and "totp_secret" not in u for u in users)
    assert api.get("/api/v1/users/otto").json()["email"] == "o@x.de"
    assert api.get("/api/v1/users/nobody").status_code == 404
    assert "totp_secret" not in api.get("/api/v1/users/admin").json()

    # Teiländerung: nur Rolle; E-Mail bleibt
    r = api.patch("/api/v1/users/otto", json={"role": "viewer"})
    assert r.status_code == 200 and r.json()["role"] == "viewer" and r.json()["email"] == "o@x.de"
    assert last_audit(app)["action"] == "user.update" and last_audit(app)["username"] == "api"
    # Passwort setzen -> Anmeldung mit neuem Passwort, zu kurz -> 400
    assert api.patch("/api/v1/users/otto", json={"password": "kurz"}).status_code == 400
    assert api.patch("/api/v1/users/otto", json={"password": "neues-passwort-2"}).status_code == 200
    login(app, "otto", "neues-passwort-2")
    assert "neues-passwort" not in json.dumps(db.list_audit(20))
    # Hostgruppen (nur bekannte), Sperren
    assert api.patch("/api/v1/users/otto", json={"host_groups": "x"}).status_code == 400
    assert api.patch("/api/v1/users/otto", json={"disabled": "ja"}).status_code == 400
    r = api.patch("/api/v1/users/otto", json={"disabled": True, "host_groups": ["gibtsnicht"]})
    assert r.json()["disabled"] is True and r.json()["host_groups"] == []
    assert api.patch("/api/v1/users/nobody", json={"role": "viewer"}).status_code == 404

    # letzter Admin: nicht herabstufen/deaktivieren/löschen
    assert api.patch("/api/v1/users/admin", json={"role": "viewer"}).status_code == 409
    assert api.patch("/api/v1/users/admin", json={"disabled": True}).status_code == 409
    assert api.delete("/api/v1/users/admin").status_code == 409
    # Admin über persönliches Token: sich selbst nicht herabstufen/deaktivieren/löschen
    api.post("/api/v1/users", json={"username": "anna", "password": PW, "role": "admin"})
    anna = bearer(app, login(app, "anna", PW).post("/api/v1/account/tokens",
                                                     json={"name": "t", "role": "admin"}).json()["token"])
    assert anna.patch("/api/v1/users/anna", json={"role": "viewer"}).status_code == 409
    assert anna.patch("/api/v1/users/anna", json={"disabled": True}).status_code == 409
    assert anna.delete("/api/v1/users/anna").status_code == 409
    assert anna.patch("/api/v1/users/anna", json={"email": "a@x.de"}).status_code == 200
    # ... aber andere schon
    assert anna.patch("/api/v1/users/admin", json={"role": "operator"}).status_code == 200
    assert last_audit(app)["username"] == "anna"
    assert anna.delete("/api/v1/users/otto").json()["deleted"] == "otto"
    assert db.get_user("otto") is None
    assert anna.delete("/api/v1/users/otto").status_code == 404


def test_reset_2fa_unlock_and_login_blocks(app, api, client):
    db = app.state.db
    api.post("/api/v1/users", json={"username": "otto", "password": PW, "role": "viewer"})
    db.execute("UPDATE users SET mfa_method = 'totp', totp_secret = 'ABC', failed_logins = 9, locked_until = ? "
               "WHERE username = 'otto'", (int(time.time()) + 3600,))
    assert api.post("/api/v1/users/otto/reset-2fa").json() == {"ok": True}
    assert db.get_user("otto")["mfa_method"] == "" and db.get_user("otto")["totp_secret"] is None
    assert api.post("/api/v1/users/otto/unlock").status_code == 200
    assert db.get_user("otto")["locked_until"] is None and db.get_user("otto")["failed_logins"] == 0
    assert api.post("/api/v1/users/nobody/unlock").status_code == 404
    assert api.post("/api/v1/users/nobody/reset-2fa").status_code == 404
    db.ip_failed("10.9.9.9", 1, 15)
    assert [b["ip"] for b in api.get("/api/v1/login-blocks").json()] == ["10.9.9.9"]
    assert api.post("/api/v1/login-blocks/unlock", json={"ip": ""}).status_code == 400
    assert api.post("/api/v1/login-blocks/unlock", json={"ip": "10.9.9.9"}).json()["ip"] == "10.9.9.9"
    assert api.get("/api/v1/login-blocks").json() == []
    assert last_audit(app)["action"] == "login.ip_unlock"


def test_user_settings_mfa_policy_and_global_token(app, api):
    r = api.get("/api/v1/settings/users").json()
    assert r["mfa_required_role"] == "" and r["global_api_token_enabled"] is True
    assert api.put("/api/v1/settings/users", json={"mfa_required_role": "gott"}).status_code == 400
    assert api.put("/api/v1/settings/users", json={"mfa_required_role": "admin"}).json()["mfa_required_role"] == "admin"
    assert app.state.db.get_setting("mfa_required_role") == "admin"
    api.put("/api/v1/settings/users", json={"mfa_required_role": ""})
    # globales Token abschalten (über das globale Token selbst) -> danach 401
    r = api.put("/api/v1/settings/users", json={"global_api_token_enabled": False})
    assert r.status_code == 200 and r.json()["global_api_token_enabled"] is False
    assert api.get("/api/v1/users").status_code == 401
    app.state.db.set_setting("global_api_token_disabled", "0")
    assert api.get("/api/v1/users").status_code == 200


def test_roles_admin_only(app, api):
    viewer = user_with_token(app, api, "vera", "viewer")
    operator = user_with_token(app, api, "otto", "operator")
    admin_paths = ["/api/v1/users", "/api/v1/tokens", "/api/v1/settings/users", "/api/v1/settings/notify",
                   "/api/v1/settings/provisioning", "/api/v1/provisioning/tokens", "/api/v1/pending",
                   "/api/v1/settings/backup", "/api/v1/backups", "/api/v1/settings/backup/offsite",
                   "/api/v1/settings/auth", "/api/v1/settings/forward", "/api/v1/settings/health",
                   "/api/v1/settings/eol", "/api/v1/settings/baseline", "/api/v1/settings/vulns",
                   "/api/v1/settings/server", "/api/v1/settings/windows", "/api/v1/login-blocks",
                   "/api/v1/notifications"]
    for path in admin_paths:
        assert api.get(path).status_code == 200, path
        assert viewer.get(path).status_code == 403, path
        assert operator.get(path).status_code == 403, path
    for method, path in [("post", "/api/v1/users"), ("patch", "/api/v1/users/vera"), ("delete", "/api/v1/users/vera"),
                         ("post", "/api/v1/provisioning/tokens/rotate"), ("put", "/api/v1/settings/backup"),
                         ("post", "/api/v1/backups"), ("put", "/api/v1/settings/server")]:
        assert getattr(operator, method)(path, **({} if method == "delete" else {"json": {}})).status_code == 403
    assert TestClient(app).get("/api/v1/users").status_code == 401
    # Sicherheitslücken: lesen ab viewer, Abgleich ab operator
    assert viewer.get("/api/v1/vulns").status_code == 200
    assert viewer.post("/api/v1/vulns/sync").status_code == 403


# --------------------------------------------------------------------------
# Persönliche Tokens und eigenes Konto
# --------------------------------------------------------------------------

def test_personal_tokens_via_api(app, api, web):
    db = app.state.db
    otto = user_with_token(app, api, "otto", "operator")
    # Token kann höchstens die eigene Rolle haben
    assert otto.post("/api/v1/account/tokens", json={"name": "x", "role": "admin"}).status_code == 400
    assert otto.post("/api/v1/account/tokens", json={"name": " ", "role": "viewer"}).status_code == 400
    r = otto.post("/api/v1/account/tokens", json={"name": "lesen", "role": "viewer", "days": 400})
    assert r.status_code == 201 and r.json()["token"].startswith("sc_") and r.json()["role"] == "viewer"
    ro = bearer(app, r.json()["token"])
    # ein Viewer-Token kann kein Operator-Token erzeugen und lebt nie länger als das aufrufende Token
    assert ro.post("/api/v1/account/tokens", json={"name": "mehr", "role": "operator"}).status_code == 400
    caller = db.one("SELECT expires_at FROM api_tokens WHERE name = 'skript'")["expires_at"]
    child = ro.post("/api/v1/account/tokens", json={"name": "kind", "role": "viewer", "days": 365}).json()
    assert child["expires_at"] <= caller
    mine = otto.get("/api/v1/account/tokens").json()
    assert {t["name"] for t in mine} == {"skript", "lesen", "kind"}
    assert all("token" not in t and "token_hash" not in t for t in mine)
    # fremdes Token lässt sich über /account nicht widerrufen, über /tokens nur als Admin
    admin_tid = db.list_api_tokens("admin") or None
    assert admin_tid is None
    web_tok = web.post("/account/tokens", data={"name": "admin-token", "role": "admin"})
    assert web_tok.status_code == 200
    tid = db.list_api_tokens("admin")[0]["id"]
    assert otto.delete(f"/api/v1/account/tokens/{tid}").status_code == 404
    assert otto.delete(f"/api/v1/tokens/{tid}").status_code == 403
    all_tokens = api.get("/api/v1/tokens").json()
    assert {t["username"] for t in all_tokens} == {"admin", "otto"}
    assert "token_hash" not in json.dumps(all_tokens)
    assert api.delete(f"/api/v1/tokens/{tid}").status_code == 200
    assert api.delete(f"/api/v1/tokens/{tid}").status_code == 404
    # eigenes Token widerrufen
    kid = next(t["id"] for t in mine if t["name"] == "kind")
    assert otto.delete(f"/api/v1/account/tokens/{kid}").status_code == 200
    assert bearer(app, child["token"]).get("/api/v1/hosts").status_code == 401
    # globales Token hat kein Konto
    assert api.get("/api/v1/account/tokens").status_code == 400
    assert api.post("/api/v1/account/tokens", json={"name": "x"}).status_code == 400


def test_own_account_via_api(app, api):
    otto = user_with_token(app, api, "otto", "operator")
    me = otto.get("/api/v1/account").json()
    assert me["username"] == "otto" and me["role"] == "operator" and me["mfa_method"] == ""
    assert "password_hash" not in me and "totp_secret" not in me
    assert otto.patch("/api/v1/account", json={"current_password": "falsch", "email": "x@y"}).status_code == 400
    r = otto.patch("/api/v1/account", json={"current_password": PW, "email": "otto@firma.de"})
    assert r.json() == {"ok": True, "password_changed": False}
    assert otto.get("/api/v1/account").json()["email"] == "otto@firma.de"
    assert otto.patch("/api/v1/account", json={"current_password": PW, "new_password": "kurz"}).status_code == 400
    r = otto.patch("/api/v1/account", json={"current_password": PW, "new_password": "ganz-neues-pw-3"})
    assert r.json()["password_changed"] is True
    login(app, "otto", "ganz-neues-pw-3")
    assert otto.get("/api/v1/account").json()["email"] == "otto@firma.de"     # E-Mail bleibt
    assert api.get("/api/v1/account").status_code == 400


# --------------------------------------------------------------------------
# Benachrichtigungen
# --------------------------------------------------------------------------

def test_notify_settings_masked_and_partial(app, api, web):
    r = api.put("/api/v1/settings/notify", json={
        "email": {"enabled": True, "host": "smtp.firma.lan", "port": 465, "security": "ssl", "username": "u",
                  "password": "SMTP-GEHEIM", "sender": "s@firma.lan", "recipients": ["a@firma.lan", "b@firma.lan"],
                  "events": {"offline": True, "security": False}},
        "slack": {"enabled": True, "webhook_url": "https://hooks.slack.test/GEHEIM", "events": {"offline": False}}})
    assert r.status_code == 200, r.text
    out = r.json()
    text = json.dumps(out) + api.get("/api/v1/settings/notify").text
    assert "SMTP-GEHEIM" not in text and "hooks.slack.test" not in text
    assert out["email"]["password_set"] is True and out["slack"]["webhook_url_set"] is True
    assert out["email"]["events"]["offline"] is True and out["email"]["events"]["security"] is False
    assert out["slack"]["events"]["offline"] is False and out["email"]["port"] == 465
    assert "offline" in out["events_available"]
    # Teiländerung ohne Geheimnisse -> bleiben erhalten
    r = api.put("/api/v1/settings/notify", json={"email": {"port": 587}, "route_mode": "team"})
    cfg = json.loads(app.state.db.get_setting("notify_config"))
    assert cfg["email"]["password"] == "SMTP-GEHEIM" and cfg["slack"]["webhook_url"].endswith("GEHEIM")
    assert cfg["email"]["host"] == "smtp.firma.lan" and cfg["email"]["port"] == 587 and cfg["route_mode"] == "team"
    assert cfg["email"]["events"]["offline"] is True and cfg["slack"]["enabled"] is True
    assert last_audit(app)["action"] == "settings.notify" and "GEHEIM" not in last_audit(app)["detail"]
    # „…_set“ aus dem GET zurückschicken ändert nichts; Löschen ausdrücklich
    api.put("/api/v1/settings/notify", json=api.get("/api/v1/settings/notify").json())
    assert json.loads(app.state.db.get_setting("notify_config"))["email"]["password"] == "SMTP-GEHEIM"
    api.put("/api/v1/settings/notify", json={"email": {"password_clear": True}})
    assert api.get("/api/v1/settings/notify").json()["email"]["password_set"] is False
    # Fehler
    assert api.put("/api/v1/settings/notify", json={"email": {"port": "abc"}}).status_code == 400
    assert api.put("/api/v1/settings/notify", json={"slack": {"webhook_url": "http://x"}}).status_code == 400
    assert api.put("/api/v1/settings/notify", json={"email": "x"}).status_code == 400
    # Web-Formular funktioniert weiter wie bisher
    r = web.post("/settings/notifications", data={"email_enabled": "1", "smtp_port": "25", "slack_webhook": "http://x"},
                 follow_redirects=False)
    assert "Slack-Webhook" in r.headers["location"]


def test_notify_test_and_log(app, api):
    sent = []
    app.state.notifier.slack_transport = lambda url, text: sent.append(url)
    api.put("/api/v1/settings/notify", json={"slack": {"enabled": True, "webhook_url": "https://hooks.test/x"}})
    assert api.post("/api/v1/settings/notify/test/slack").json()["ok"] is True and sent == ["https://hooks.test/x"]
    assert api.post("/api/v1/settings/notify/test/fax").status_code == 404

    def boom(*a):
        raise OSError("kaputt")
    app.state.notifier.slack_transport = boom
    r = api.post("/api/v1/settings/notify/test/slack")
    assert r.status_code == 502 and "kaputt" in r.json()["detail"]
    app.state.notifier.emit("offline", "web01 offline", "", None)
    assert any(n["title"] == "web01 offline" for n in api.get("/api/v1/notifications?limit=5").json())


# --------------------------------------------------------------------------
# Provisionierung, Registrierungs-Tokens, Freigabe
# --------------------------------------------------------------------------

def test_provisioning_settings_and_enroll_tokens(app, api, client):
    db = app.state.db
    s = api.get("/api/v1/settings/provisioning").json()
    assert s["enroll_token_set"] is True and "enroll-123" not in json.dumps(s)
    assert s["global_enroll_enabled"] is True and s["host_approval"] is False and s["pxe_unknown_action"] == "menu"
    assert api.put("/api/v1/settings/provisioning", json={"default_profile": "gibtsnicht"}).status_code == 400
    assert api.put("/api/v1/settings/provisioning", json={"pxe_unknown_action": "boom"}).status_code == 400
    s = api.put("/api/v1/settings/provisioning", json={"pxe_unknown_action": "install", "host_approval": True,
                                                       "global_enroll_enabled": False}).json()
    assert s["pxe_unknown_action"] == "install" and s["host_approval"] is True and s["global_enroll_enabled"] is False
    assert {"host_approval", "enroll_token.global", "provisioning.settings"} <= {a["action"] for a in db.list_audit(5)}
    # globales Token aus -> Registrierung damit abgelehnt
    r = client.post("/api/v1/agent/enroll", json={"enroll_token": "enroll-123", "machine_id": "m", "hostname": "x"})
    assert r.status_code in (401, 403)
    api.put("/api/v1/settings/provisioning", json={"global_enroll_enabled": True, "host_approval": False})

    # Einmal-Token
    r = api.post("/api/v1/provisioning/tokens", json={"label": "neu", "profile": "ubuntu-24.04", "uses": 1})
    assert r.status_code == 201
    tok = r.json()
    assert tok["token"].startswith("ot_") and "install.sh?token=" + tok["token"] in tok["command"]
    assert "profile=ubuntu-24.04" in tok["command"]
    listed = api.get("/api/v1/provisioning/tokens").json()
    assert listed[0]["label"] == "neu" and tok["token"] not in json.dumps(listed)
    assert api.post("/api/v1/provisioning/tokens", json={"profile": "nix"}).status_code == 400
    enroll_r = client.post("/api/v1/agent/enroll", json={"enroll_token": tok["token"], "machine_id": "m1",
                                                         "hostname": "ot01"})
    assert enroll_r.status_code == 200
    tok2 = api.post("/api/v1/provisioning/tokens", json={"label": "weg"}).json()
    assert api.delete(f"/api/v1/provisioning/tokens/{tok2['id']}").status_code == 200
    assert api.delete("/api/v1/provisioning/tokens/9999").status_code == 404
    r = client.post("/api/v1/agent/enroll", json={"enroll_token": tok2["token"], "machine_id": "m2", "hostname": "x"})
    assert r.status_code in (401, 403)

    # globales Token: ist per Umgebungsvariable festgelegt (Test-Settings) -> rotieren nicht möglich
    assert api.post("/api/v1/provisioning/tokens/rotate").status_code == 409
    db.set_setting("enroll_token_from_env", "")
    new = api.post("/api/v1/provisioning/tokens/rotate").json()["token"]
    assert new and new != "enroll-123" and db.get_setting("enroll_token") == new
    assert api.post("/api/v1/provisioning/tokens/global/reveal").json()["token"] == new
    assert last_audit(app)["action"] == "enroll_token.reveal" and new not in last_audit(app)["detail"]
    assert new not in api.get("/api/v1/settings/provisioning").text


def test_pending_hosts_approve_and_reject(app, api, client):
    db = app.state.db
    api.put("/api/v1/settings/provisioning", json={"host_approval": True})
    a = client.post("/api/v1/agent/enroll", json={"enroll_token": "enroll-123", "machine_id": "n1-mid",
                                                  "hostname": "neu01"}).json()
    b = client.post("/api/v1/agent/enroll", json={"enroll_token": "enroll-123", "machine_id": "n2-mid",
                                                  "hostname": "neu02"}).json()
    assert a["pending"] and b["pending"]
    pending = api.get("/api/v1/pending").json()
    assert {p["hostname"] for p in pending} == {"neu01", "neu02"} and "token_hash" not in json.dumps(pending)
    assert api.post(f"/api/v1/pending/{a['host_id']}/vielleicht").status_code == 404
    assert api.post("/api/v1/pending/gibtsnicht/approve").status_code == 404
    r = api.post(f"/api/v1/pending/{a['host_id']}/approve").json()
    assert r["host_id"] == a["host_id"] and r["hostname"] == "neu01"
    assert db.get_host(a["host_id"]) and [j["type"] for j in db.list_jobs(a["host_id"])] == ["refresh"]
    assert api.post(f"/api/v1/pending/{b['host_id']}/reject").json()["host_id"] is None
    assert api.get("/api/v1/pending").json() == [] and db.get_host(b["host_id"]) is None
    assert [x["action"] for x in db.list_audit(2)] == ["host.reject", "host.approve"]


# --------------------------------------------------------------------------
# Server-Backup
# --------------------------------------------------------------------------

def test_backup_settings_run_download_delete(app, api, tmp_path):
    s = api.get("/api/v1/settings/backup").json()
    assert s["passphrase_set"] is False and s["enabled"] is True
    assert api.put("/api/v1/settings/backup", json={"time": "25:99"}).status_code == 400
    assert api.put("/api/v1/settings/backup", json={"encrypt": "all"}).status_code == 400      # ohne Passphrase
    assert api.put("/api/v1/settings/backup", json={"passphrase": "kurz"}).status_code == 400
    s = api.put("/api/v1/settings/backup", json={"time": "04:15", "keep_days": 30, "passphrase": "GEHEIME-PASSPHRASE",
                                                 "encrypt": "offsite"}).json()
    assert s["time"] == "04:15" and s["keep_days"] == 30 and s["encrypt"] == "offsite" and s["passphrase_set"] is True
    assert "GEHEIME" not in api.get("/api/v1/settings/backup").text
    assert "GEHEIME" not in json.dumps(app.state.db.list_audit(5))
    # Passphrase leer = unverändert
    api.put("/api/v1/settings/backup", json={"enabled": False})
    assert app.state.db.get_setting("backup_passphrase") == "GEHEIME-PASSPHRASE"
    assert backup.config(app.state.db)["enabled"] == "0"

    r = api.post("/api/v1/backups")
    assert r.status_code == 201, r.text
    name = r.json()["name"]
    assert [b["name"] for b in api.get("/api/v1/backups").json()] == [name]
    r = api.get(f"/api/v1/backups/{name}")
    assert r.status_code == 200 and r.content[:2] == b"\x1f\x8b"
    assert api.get("/api/v1/backups/..%2Fsyschecker.db").status_code == 404
    assert api.get("/api/v1/backups/etc-passwd").status_code == 404
    assert api.delete(f"/api/v1/backups/{name}").status_code == 200
    assert api.get("/api/v1/backups").json() == []
    assert api.delete(f"/api/v1/backups/{name}").status_code == 404


def test_offsite_masked_partial_and_copy(app, api, tmp_path):
    db = app.state.db
    r = api.put("/api/v1/settings/backup/offsite", json={"type": "s3", "s3_endpoint": "https://s3.example",
                                                          "s3_bucket": "b", "s3_access_key": "AK",
                                                          "s3_secret_key": "S3-GEHEIM"})
    assert r.status_code == 200 and r.json()["s3_secret_key_set"] is True and "S3-GEHEIM" not in r.text
    assert "s3_secret_key" not in r.json() and "S3-GEHEIM" not in api.get("/api/v1/settings/backup/offsite").text
    api.put("/api/v1/settings/backup/offsite", json={"keep_days": 10})                     # Geheimnis bleibt
    assert json.loads(db.get_setting("offsite"))["s3_secret_key"] == "S3-GEHEIM"
    assert json.loads(db.get_setting("offsite"))["type"] == "s3"
    assert api.put("/api/v1/settings/backup/offsite", json={"s3_endpoint": "http://x"}).status_code == 400
    assert api.put("/api/v1/settings/backup/offsite", json={"type": "ftp"}).status_code == 400
    # Verzeichnis als zweiter Ort
    target = tmp_path / "offsite"
    target.mkdir()
    api.put("/api/v1/settings/backup/offsite", json={"enabled": True, "type": "dir", "dir_path": str(target)})
    assert api.post("/api/v1/settings/backup/offsite/copy_latest").status_code == 409     # noch kein Backup
    assert api.post("/api/v1/settings/backup/offsite/unbekannt").status_code == 404
    api.post("/api/v1/backups")
    r = api.post("/api/v1/settings/backup/offsite/copy_latest")
    assert r.status_code == 200, r.text
    assert any(p.name.startswith("syschecker-") for p in target.iterdir())
    assert api.post("/api/v1/settings/backup/offsite/test").status_code == 200


# --------------------------------------------------------------------------
# LDAP/SSO, Weiterleitung, Windows: Geheimnisse
# --------------------------------------------------------------------------

def test_auth_settings_masked_and_test(app, api):
    db = app.state.db
    r = api.put("/api/v1/settings/auth", json={"ldap_urls": "ldaps://dc1.firma.lan", "ldap_user_base": "dc=firma",
                                                "ldap_bind_dn": "cn=svc", "ldap_bind_password": "LDAP-GEHEIM",
                                                "oidc_issuer": "https://idp.firma.lan", "oidc_client_id": "sc",
                                                "oidc_client_secret": "OIDC-GEHEIM"})
    assert r.status_code == 200, r.text
    out = r.json()
    assert out["ldap_bind_password_set"] is True and out["oidc_client_secret_set"] is True
    assert "GEHEIM" not in r.text and "GEHEIM" not in api.get("/api/v1/settings/auth").text
    assert out["redirect_uri"].endswith("/login/sso/callback") and out["user_counts"]["local"] == 1
    # Teiländerung, Geheimnisse bleiben; *_clear löscht
    api.put("/api/v1/settings/auth", json={"ldap_bind_dn": "cn=svc2", "ldap_bind_password": ""})
    cfg = json.loads(db.get_setting("auth_config"))
    assert cfg["ldap_bind_password"] == "LDAP-GEHEIM" and cfg["ldap_bind_dn"] == "cn=svc2"
    assert cfg["oidc_issuer"] == "https://idp.firma.lan"
    api.put("/api/v1/settings/auth", json={"oidc_client_secret_clear": True})
    assert api.get("/api/v1/settings/auth").json()["oidc_client_secret_set"] is False
    assert api.put("/api/v1/settings/auth", json={"ldap_urls": "ldap://unsicher.lan"}).status_code == 400
    assert api.put("/api/v1/settings/auth", json={"default_role": "gott"}).status_code == 400
    assert last_audit(app)["action"] == "auth.config"
    # Test gegen einen nicht erreichbaren Server
    api.put("/api/v1/settings/auth", json={"ldap_urls": "ldaps://localhost:1"})
    r = api.post("/api/v1/settings/auth/test", json={"what": "ldap"}).json()
    assert r["ok"] is False and any(line.startswith("Fehler") for line in r["lines"])
    assert api.post("/api/v1/settings/auth/test", json={"what": "kerberos"}).status_code == 400


def test_forward_settings_masked_test_and_fingerprint(app, api, monkeypatch):
    db = app.state.db
    r = api.put("/api/v1/settings/forward", json={"splunk_enabled": True, "splunk_url": "https://splunk.firma.lan:8088",
                                                   "splunk_token": "HEC-GEHEIM", "http_url": "https://siem.firma.lan",
                                                   "http_header_name": "X-Key", "http_header_value": "HDR-GEHEIM"})
    assert r.status_code == 200, r.text
    assert r.json()["splunk_token_set"] is True and r.json()["http_header_value_set"] is True
    assert "GEHEIM" not in r.text and "GEHEIM" not in api.get("/api/v1/settings/forward").text
    api.put("/api/v1/settings/forward", json={"syslog_port": 1514})
    cfg = json.loads(db.get_setting("forward"))
    assert cfg["splunk_token"] == "HEC-GEHEIM" and cfg["splunk_enabled"] is True and cfg["syslog_port"] == 1514
    assert api.put("/api/v1/settings/forward", json={"syslog_protocol": "smtp"}).status_code == 400
    sent = []
    monkeypatch.setattr(forward, "send", lambda target, cfg, recs, server: sent.append(target))
    assert api.post("/api/v1/settings/forward/test/splunk").json()["ok"] is True and sent == ["splunk"]
    assert api.post("/api/v1/settings/forward/test/fax").status_code == 404

    def fail(*a):
        raise forward.ForwardError("HTTP 403")
    monkeypatch.setattr(forward, "send", fail)
    assert api.post("/api/v1/settings/forward/test/splunk").status_code == 502
    fp = ":".join(["AB"] * 32)
    monkeypatch.setattr(forward, "peer_fingerprint", lambda host, port: fp if host == "splunk.firma.lan" else "")
    assert api.post("/api/v1/settings/forward/fingerprint/splunk").json()["fingerprint"] == fp
    assert json.loads(db.get_setting("forward"))["splunk_fingerprint"] == fp
    assert json.loads(db.get_setting("forward"))["splunk_token"] == "HEC-GEHEIM"
    assert api.post("/api/v1/settings/forward/fingerprint/fax").status_code == 404


def test_windows_settings_never_return_join_password(app, api):
    db = app.state.db
    r = api.put("/api/v1/settings/windows", json={"domain": "firma.local", "join_user": "FIRMA\\svc-join",
                                                   "join_password": "JOIN-GEHEIM", "local_admins": ["FIRMA\\admins"]})
    assert r.status_code == 200, r.text
    out = r.json()
    assert out["join_password_set"] is True and "join_password" not in out and "JOIN-GEHEIM" not in r.text
    assert out["domain_ready"] is True
    assert "JOIN-GEHEIM" not in api.get("/api/v1/settings/windows").text
    api.put("/api/v1/settings/windows", json={"rdp": False})
    cfg = json.loads(db.get_setting("windows"))
    assert cfg["join_password"] == "JOIN-GEHEIM" and cfg["domain"] == "firma.local" and cfg["rdp"] is False
    assert cfg["local_admins"] == ["FIRMA\\admins"]
    assert api.put("/api/v1/settings/windows", json={"domain": "x"}).status_code == 400
    api.put("/api/v1/settings/windows", json={"join_password_clear": True})
    assert api.get("/api/v1/settings/windows").json()["join_password_set"] is False
    assert "JOIN-GEHEIM" not in json.dumps(db.list_audit(10))


# --------------------------------------------------------------------------
# Grenzwerte, EOL, Grundcheck, Sicherheitslücken, Server-Adresse
# --------------------------------------------------------------------------

def test_health_eol_and_baseline_settings(app, api, monkeypatch):
    db = app.state.db
    assert api.put("/api/v1/settings/health", json={"disk_warn": 90, "disk_crit": 80}).status_code == 400
    r = api.put("/api/v1/settings/health", json={"disk_warn": 80, "disk_crit": 90})
    assert r.status_code == 200 and r.json()["config"]["disk_warn"] == 80 and r.json()["config"]["cert_warn"] == 21
    api.put("/api/v1/settings/health", json={"cert_warn": 30})
    assert api.get("/api/v1/settings/health").json()["config"]["disk_warn"] == 80          # bleibt

    assert api.put("/api/v1/settings/eol", json={"overrides": "quatsch"}).status_code == 400
    r = api.put("/api/v1/settings/eol", json={"overrides": {"ubuntu 20.04": "2030-04-30"}, "sync_enabled": False})
    assert r.json()["overrides"] == {"ubuntu 20.04": "2030-04-30"} and r.json()["sync_enabled"] is False
    from syschecker_server import eol
    monkeypatch.setattr(eol, "sync", lambda db: 7)
    assert api.post("/api/v1/settings/eol/sync").json()["entries"] == 7

    def down(db):
        raise OSError("offline")
    monkeypatch.setattr(eol, "sync", down)
    assert api.post("/api/v1/settings/eol/sync").status_code == 502

    checks = api.get("/api/v1/settings/baseline").json()["checks"]
    assert all(c["enabled"] for c in checks) and any(c["id"] == "ntp" for c in checks)
    assert api.put("/api/v1/settings/baseline", json={"disabled": ["gibtsnicht"]}).status_code == 400
    assert api.put("/api/v1/settings/baseline", json={"disabled": "ntp"}).status_code == 400
    assert api.put("/api/v1/settings/baseline", json={"disabled": ["ntp", "x11"]}).json()["disabled"] == ["ntp", "x11"]
    assert json.loads(db.get_setting("baseline_disabled")) == ["ntp", "x11"]
    assert api.put("/api/v1/settings/baseline", json={"enabled": ["ntp"]}).json()["checks"][0]["enabled"] is False


def test_vulns_settings_list_and_sync(app, api, client, monkeypatch):
    db = app.state.db
    assert api.put("/api/v1/settings/vulns", json={"url": "ftp://x"}).status_code == 400
    r = api.put("/api/v1/settings/vulns", json={"enabled": False, "url": "file:///srv/osv/"}).json()
    assert r == {"enabled": False, "url": "file:///srv/osv", "url_custom": "file:///srv/osv"}
    api.put("/api/v1/settings/vulns", json={"enabled": True})
    assert api.get("/api/v1/settings/vulns").json()["url"] == "file:///srv/osv"            # bleibt
    hid = enroll(client, "web01")["host_id"]
    db.execute("INSERT INTO vuln_advisories(id, bucket, summary, cves, severity, published) "
               "VALUES('USN-1', 'Ubuntu', 'openssl', 'CVE-2026-1', 'high', '2026-01-01')")
    db.execute("INSERT INTO vuln_hits(host_id, advisory_id, package, source, installed, fixed, first_seen) "
               "VALUES(?, 'USN-1', 'openssl', 'openssl', '1', '2', 1)", (hid,))
    out = api.get("/api/v1/vulns").json()
    assert [a["id"] for a in out["advisories"]] == ["USN-1"] and out["advisories"][0]["hosts"] == 1
    assert api.get("/api/v1/vulns?severity=critical").json()["advisories"] == []
    assert api.get(f"/api/v1/vulns?host={hid}").json()["advisories"][0]["id"] == "USN-1"
    detail = api.get("/api/v1/vulns/USN-1").json()
    assert detail["hits"][0]["hostname"] == "web01"
    assert api.get("/api/v1/vulns/USN-2").status_code == 404
    from syschecker_server import vulns
    monkeypatch.setattr(vulns, "start_background", lambda db, settings, notifier=None: True)
    operator = user_with_token(app, api, "otto", "operator")
    r = operator.post("/api/v1/vulns/sync")
    assert r.status_code == 202 and r.json()["started"] is True
    assert last_audit(app)["action"] == "vulns.sync" and last_audit(app)["username"] == "otto"


def test_server_address_move(app, api, client, monkeypatch):
    s = app.state.settings
    out = api.get("/api/v1/settings/server").json()
    assert out["current"] == "http://checker.test" and out["overridden"] is False
    assert api.put("/api/v1/settings/server", json={"url": "syschecker"}).status_code == 400
    monkeypatch.setattr(web_server, "probe", lambda url: "Name or service not known")
    r = api.post("/api/v1/settings/server/test", json={"url": "https://neu.firma.lan"}).json()
    assert r["reachable"] is False and "Name or service" in r["problem"]
    r = api.put("/api/v1/settings/server", json={"url": "https://neu.firma.lan"})
    assert r.status_code == 409 and "nicht erreichbar" in r.json()["detail"]
    assert s.public_url == "http://checker.test"
    r = api.put("/api/v1/settings/server", json={"url": "https://neu.firma.lan/", "force": True})
    assert r.status_code == 200 and r.json()["url"] == "https://neu.firma.lan"
    assert s.public_url == "https://neu.firma.lan" and app.state.db.get_setting("public_url") == s.public_url
    enroll(client, "app01")
    out = api.get("/api/v1/settings/server").json()
    assert out["overridden"] is True and [h["hostname"] for h in out["pending"]] == ["app01"]
    monkeypatch.setattr(web_server, "probe", lambda url: "")
    assert api.put("/api/v1/settings/server", json={"url": "https://10.10.10.5"}).json()["reachable"] is True
    assert api.get("/api/v1/settings/server").json()["ip_based"] is True
    r = api.post("/api/v1/settings/server/reset").json()
    assert app.state.db.get_setting("public_url") is None and r["ok"] is True
    assert last_audit(app)["action"] == "server.url_reset"


@pytest.mark.parametrize("path", ["/api/v1/settings/notify", "/api/v1/settings/backup/offsite",
                                  "/api/v1/settings/auth", "/api/v1/settings/forward", "/api/v1/settings/windows",
                                  "/api/v1/settings/provisioning", "/api/v1/settings/backup"])
def test_get_never_contains_secret_keys(app, api, path):
    """Generisch: kein Feld mit Geheimnis-Namen im GET – höchstens als „…_set“ (bool)."""
    secret_names = {"password", "webhook_url", "ldap_bind_password", "oidc_client_secret", "splunk_token",
                    "http_header_value", "s3_secret_key", "sftp_key", "smb_password", "join_password",
                    "enroll_token", "passphrase"}

    def walk(obj):
        if isinstance(obj, dict):
            for k, v in obj.items():
                assert k not in secret_names, (path, k)
                if k.endswith("_set"):
                    assert isinstance(v, bool), (path, k)
                walk(v)
        elif isinstance(obj, list):
            for v in obj:
                walk(v)
    walk(api.get(path).json())
