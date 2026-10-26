"""API kann, was das Formular kann: Profil-Passwörter (gehasht, beibehalten, löschen) und Baupläne bearbeiten."""

from syschecker_server.cryptutil import is_crypt_hash


def _profile(api, name="p1"):
    return api.get(f"/api/v1/profiles/{name}").json()


def test_profile_passwords_like_the_form(api, app):
    base = _profile(api, "ubuntu-24.04")
    base["install"].update(password="hauptpasswort1",
                           users=[{"name": "ops", "password": "opspasswort1", "ssh_keys": []}],
                           root={"ssh": "no", "password": "rootpasswort1"})
    assert api.put("/api/v1/profiles/p1", json=base).status_code == 200
    inst = app.state.db.get_profile("p1")["install"]
    first = (inst["password_hash"], inst["users"][0]["password_hash"], inst["root"]["password_hash"])
    assert all(is_crypt_hash(h) for h in first) and "password" not in inst
    # ohne neues Passwort (oder mit „***“ wie bei maskierten Daten): bisherige Hashes bleiben
    again = _profile(api, "p1")
    again["install"].pop("password_hash")
    again["install"]["users"][0]["password_hash"] = "***"
    again["install"]["root"]["password_hash"] = ""
    again["description"] = "geändert"
    assert api.put("/api/v1/profiles/p1", json=again).status_code == 200
    inst = app.state.db.get_profile("p1")["install"]
    assert (inst["password_hash"], inst["users"][0]["password_hash"], inst["root"]["password_hash"]) == first
    # löschen
    again["install"]["password_clear"] = True
    again["install"]["root"]["password_clear"] = True
    assert api.put("/api/v1/profiles/p1", json=again).status_code == 200
    inst = app.state.db.get_profile("p1")["install"]
    assert inst["password_hash"] == "" and inst["root"]["password_hash"] == ""
    assert inst["users"][0]["password_hash"] == first[1]
    bad = _profile(api, "p1")
    bad["install"]["users"] = [{"name": "ops", "password": "kurz"}]
    assert api.put("/api/v1/profiles/p1", json=bad).status_code == 400
    assert any(a["action"] == "profile.save" for a in app.state.db.list_audit(20))


def test_plan_update(api, app):
    r = api.post("/api/v1/plans", json={"hostname": "web05", "method": "iso", "profile": "ubuntu-24.04",
                                        "network": {"ipv4": {"mode": "dhcp"}, "ipv6": {"mode": "auto"}},
                                        "users": [{"name": "ops", "password": "opspasswort1"}]})
    assert r.status_code == 200, r.text
    pid = r.json()["plan_id"]
    old_hash = app.state.db.get_plan(pid)["plan"]["users"][0]["password_hash"]
    plan = api.get(f"/api/v1/plans/{pid}").json()["plan"]
    plan["hostname"] = "web06"
    plan["users"][0].pop("password_hash", None)
    r = api.put(f"/api/v1/plans/{pid}", json=plan)
    assert r.status_code == 200, r.text
    assert r.json()["plan"]["hostname"] == "web06"
    row = app.state.db.get_plan(pid)
    assert row["plan"]["users"][0]["password_hash"] == old_hash and row["status"] == "geplant"
    plan["network"] = {"ipv4": {"mode": "static", "address": "kaputt"}}
    assert api.put(f"/api/v1/plans/{pid}", json=plan).status_code == 400
    assert api.put("/api/v1/plans/9999", json=plan).status_code == 404


def test_proxmox_health_shows_stage_for_viewers(app, web):
    from fastapi.testclient import TestClient
    from syschecker_server import proxmox
    from test_users import make_user
    db = app.state.db
    proxmox.save_cluster(db, {"name": "Test-Cluster", "url": "https://pve.test:8006", "token_id": "a@pve!t",
                              "token_secret": "x", "stage": "test", "node_stages": "pve9 = dev"})
    make_user(web, "vera", "viewer")
    c = TestClient(app)
    c.post("/login", data={"username": "vera", "password": "langes-passwort-1", "next": "/"})
    env = c.get("/api/v1/proxmox/health").json()[0]
    assert env["stage"] == "test" and env["node_stages"] == {}         # Nodes erst nach der ersten Prüfung


def test_group_preview_api(api, client):
    from conftest import make_report
    r = client.post("/api/v1/agent/enroll", json={"enroll_token": "enroll-123", "machine_id": "m-web", "hostname": "web01"})
    tok = r.json()["agent_token"]
    client.post("/api/v1/agent/report", json=make_report("web01"), headers={"Authorization": f"Bearer {tok}"})
    r = api.post("/api/v1/groups/preview", json={"hostnames": ["web*"], "os": []})
    assert r.status_code == 200, r.text
    assert r.json()["count"] == 1 and r.json()["hosts"][0]["hostname"] == "web01"
    assert api.post("/api/v1/groups/preview", json={"hostnames": "db*"}).json() == {"count": 0, "hosts": []}


def test_summary_has_all_dashboard_tiles(api):
    s = api.get("/api/v1/summary").json()
    for key in ("patch_overdue", "eol_soon", "vm_backup_missing", "drift_hosts", "maintenance", "container_problems",
                "container_updates"):
        assert key in s and isinstance(s[key], int)


def test_push_key_rotate_api(api, app):
    old = api.get("/api/v1/clients/push/key").json()["public_key"]
    r = api.post("/api/v1/clients/push/key/rotate")
    assert r.status_code == 200 and r.json()["public_key"] != old and r.json()["public_key"].startswith("ssh-")


def test_clear_password_even_if_hash_is_echoed(api, app):
    base = _profile(api, "ubuntu-24.04")
    base["install"].update(users=[{"name": "ops", "password": "opspasswort1"}], root={"ssh": "no",
                                                                                      "password": "rootpasswort1"})
    api.put("/api/v1/profiles/p2", json=base)
    full = _profile(api, "p2")                                    # Admin bekommt die echten Hashes
    assert full["install"]["users"][0]["password_hash"].startswith("$6$")
    full["install"]["users"][0]["password_clear"] = True
    full["install"]["users"][0]["ssh_keys"] = []
    full["install"]["users"][0]["password_hash"] = full["install"]["users"][0]["password_hash"]
    full["install"]["root"]["password_clear"] = True
    # ohne Passwort und Key wäre der Benutzer ungültig – mit Key geht das Entfernen
    from test_plans import ssh_key
    full["install"]["users"][0]["ssh_keys"] = [ssh_key()]
    assert api.put("/api/v1/profiles/p2", json=full).status_code == 200
    inst = app.state.db.get_profile("p2")["install"]
    assert inst["users"][0]["password_hash"] == "" and inst["root"]["password_hash"] == ""


def test_plan_update_keeps_extra_nic_settings_from_get(api, app):
    r = api.post("/api/v1/plans", json={"hostname": "web07", "method": "iso", "profile": "ubuntu-24.04",
                                        "network": {"ipv4": {"mode": "dhcp"}, "ipv6": {"mode": "auto"}},
                                        "extra_nics": [{"interface": "eth1", "vlan": 20, "mtu": 9000,
                                                        "ipv4": {"mode": "static", "address": "10.20.0.5/24"}}]})
    assert r.status_code == 200, r.text
    pid = r.json()["plan_id"]
    plan = api.get(f"/api/v1/plans/{pid}").json()["plan"]
    assert plan["extra_nics"][0]["net"]["mtu"] == 9000
    plan["hostname"] = "web08"
    assert api.put(f"/api/v1/plans/{pid}", json=plan).status_code == 200
    nic = app.state.db.get_plan(pid)["plan"]["extra_nics"][0]
    assert nic["net"]["mtu"] == 9000 and nic["net"]["ipv4"]["address"].startswith("10.20.0.5") and nic["vlan"] == 20


def test_downloads_have_filenames(api):
    assert 'filename="inventar.csv"' in api.get("/api/v1/inventory", params={"format": "csv"}).headers[
        "content-disposition"]
    assert 'filename="syschecker-gpo.ps1"' in api.get("/api/v1/clients/gpo-script").headers["content-disposition"]


def test_fleet_health_api(api):
    r = api.get("/api/v1/health")
    assert r.status_code == 200, r.text
    body = r.json()
    assert set(body["counts"]) == set(body["kinds"]) and isinstance(body["issues"], list) and "vm_backup" in body
    assert api.get("/api/v1/health", params={"kind": "disk"}).status_code == 200


def test_jobs_show_hold_and_hosts_drift(api, client):
    from conftest import make_report
    tok = client.post("/api/v1/agent/enroll", json={"enroll_token": "enroll-123", "machine_id": "m-db",
                                                    "hostname": "db01"}).json()["agent_token"]
    client.post("/api/v1/agent/report", json=make_report("db01"), headers={"Authorization": f"Bearer {tok}"})
    client.headers["Authorization"] = "Bearer api-456"
    host = api.get("/api/v1/hosts").json()[0]
    assert isinstance(host["drift_count"], int)
    api.patch(f"/api/v1/hosts/{host['id']}", json={"update_lock": True, "update_lock_reason": "Abschluss"})
    from syschecker_server.scheduling import annotate_jobs
    app_db = api.app.state.db
    jid = app_db.create_job(host["id"], "upgrade", {"packages": [], "security_only": False}, created_by="admin")
    jobs = api.get("/api/v1/jobs").json()
    assert all("snapshot_note" in j for j in jobs)
    job = next(j for j in jobs if j["id"] == jid)
    assert "gesperrt" in job["held_until"] and "Abschluss" in job["held_until"]
    assert annotate_jobs(app_db, [dict(job)])[0]["held_until"] == job["held_until"]
    assert api.get(f"/api/v1/jobs/{jid}").json()["held_until"] == job["held_until"]


def test_account_2fa_via_api(app, web):
    import time
    from syschecker_server import mfa
    st = web.get("/api/v1/account/2fa").json()
    assert st["method"] == "" and st["required"] is False and st["source"] == "local"
    assert web.post("/api/v1/account/2fa/totp/confirm", json={"code": "123456"}).status_code == 400
    start = web.post("/api/v1/account/2fa/totp/start").json()
    assert start["otpauth_uri"].startswith("otpauth://totp/") and start["secret"] in start["otpauth_uri"]
    assert web.get("/api/v1/account/2fa").json()["totp_pending"] is True
    assert web.post("/api/v1/account/2fa/totp/confirm", json={"code": "000000"}).status_code == 400
    r = web.post("/api/v1/account/2fa/totp/confirm",
                 json={"code": mfa.totp_at(start["secret"], int(time.time() // 30))})
    assert r.status_code == 200, r.text
    assert r.json()["method"] == "totp" and len(r.json()["recovery_codes"]) >= 8
    st = web.get("/api/v1/account/2fa").json()
    assert st["method"] == "totp" and st["recovery_codes_left"] == len(r.json()["recovery_codes"])
    assert web.post("/api/v1/account/2fa/totp/start").status_code == 409
    # neue Wiederherstellungscodes nur mit Passwort
    assert web.post("/api/v1/account/2fa/recovery-codes", json={"password": "falsch"}).status_code == 403
    new = web.post("/api/v1/account/2fa/recovery-codes", json={"password": "secret"}).json()["recovery_codes"]
    assert set(new).isdisjoint(r.json()["recovery_codes"])
    # Pflicht für die Rolle -> nicht abschaltbar
    web.post("/users/settings/mfa", data={"required_role": "admin"})
    assert web.post("/api/v1/account/2fa/disable", json={"password": "secret"}).status_code == 400
    web.post("/users/settings/mfa", data={"required_role": ""})
    assert web.post("/api/v1/account/2fa/disable", json={"password": "falsch"}).status_code == 403
    assert web.post("/api/v1/account/2fa/disable", json={"password": "secret"}).status_code == 200
    assert app.state.db.get_user("admin")["mfa_method"] == ""
    actions = [a["action"] for a in app.state.db.list_audit(50)]
    assert {"mfa.enable", "mfa.recovery_regenerated", "mfa.disable"} <= set(actions)


def test_account_2fa_email_via_api(app, web):
    import re
    from syschecker_server import notify
    mails = []
    db = app.state.db
    cfg = notify.load_config(db)
    cfg["email"].update(enabled=True, host="mail.test")
    notify.save_config(db, cfg)
    app.state.notifier.email_transport = lambda cfg, rcpts, subject, body: mails.append((rcpts, body))
    assert web.get("/api/v1/account/2fa").json()["email_available"] is False      # noch keine Adresse
    web.post("/account", data={"current_password": "secret", "email": "admin@test"})
    assert web.get("/api/v1/account/2fa").json()["email_available"] is True
    assert web.post("/api/v1/account/2fa/email/start").status_code == 200
    code = re.search(r"\b(\d{6})\b", mails[-1][1]).group(1)
    assert web.post("/api/v1/account/2fa/email/confirm", json={"code": "999999"}).status_code == 400
    r = web.post("/api/v1/account/2fa/email/confirm", json={"code": code})
    assert r.status_code == 200 and r.json()["method"] == "email"
    assert web.post("/api/v1/account/2fa/email/start").status_code == 409


def test_account_2fa_needs_user_account(api):
    assert api.get("/api/v1/account/2fa").status_code == 400            # globales Token gehört zu keinem Konto


def test_windows_template_downloads_via_api(api):
    r = api.get("/api/v1/windows/prepare-template.ps1", params={"edition": "win11"})
    assert r.status_code == 200 and 'filename="prepare-template-win11.ps1"' in r.headers["content-disposition"]
    r = api.get("/api/v1/windows/unattend.xml", params={"edition": "server"})
    assert r.status_code == 200 and r.text.lstrip().startswith("<?xml")
    assert api.get("/api/v1/windows/unattend.xml", params={"edition": "dos"}).status_code == 404
