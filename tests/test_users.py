from fastapi.testclient import TestClient

from conftest import enroll, make_report


def login(app, username, password):
    c = TestClient(app)
    r = c.post("/login", data={"username": username, "password": password, "next": "/"}, follow_redirects=False)
    assert r.status_code == 303, r.text
    return c


def make_user(web, name, role, password="langes-passwort-1"):
    r = web.post("/users", data={"username": name, "password": password, "role": role}, follow_redirects=False)
    assert "msg=" in r.headers["location"], r.headers["location"]


def test_bootstrap_admin_and_login_failures(app, client):
    r = client.post("/login", data={"username": "admin", "password": "falsch"})
    assert "falsch" in r.text
    c = login(app, "admin", "secret")
    assert "admin · Admin" in c.get("/").text


def test_viewer_is_read_only(app, client, web):
    make_user(web, "vera", "viewer")
    creds = enroll(client, "web01")
    agent = TestClient(app)
    agent.headers["Authorization"] = f"Bearer {creds['agent_token']}"
    agent.post("/api/v1/agent/report", json=make_report())
    v = login(app, "vera", "langes-passwort-1")
    hid = creds["host_id"]

    for page in ("/", f"/hosts/{hid}", "/packages", "/containers", "/jobs", "/profiles", "/profiles/ubuntu-24.04"):
        assert v.get(page).status_code == 200, page
    page = v.get(f"/hosts/{hid}").text
    assert "Updates installieren" not in page and "Host entfernen" not in page
    assert "Massenaktion" not in v.get("/").text and "Massenaktion" not in v.get("/jobs").text

    assert v.post(f"/hosts/{hid}/jobs", data={"type": "reboot"}).status_code == 403
    assert v.post("/bulk", data={"target": "all", "type": "reboot"}).status_code == 403
    assert v.get("/provisioning").status_code == 403
    assert v.get("/users").status_code == 403
    assert v.post("/profiles/ubuntu-24.04", data={"os_id": "ubuntu"}).status_code == 403
    # API mit Session: lesen ja, schreiben nein; Passwort-Hash und Token nicht sichtbar
    assert v.get("/api/v1/hosts").status_code == 200
    assert v.post(f"/api/v1/hosts/{hid}/jobs", json={"type": "reboot"}).status_code == 403
    assert "enroll-123" not in v.get("/profiles/ubuntu-24.04").text
    assert "password_hash" not in v.get("/api/v1/profiles/ubuntu-24.04").json()["install"]


def test_operator_can_run_jobs_but_not_admin_things(app, client, web):
    make_user(web, "otto", "operator")
    creds = enroll(client, "web01")
    o = login(app, "otto", "langes-passwort-1")
    r = o.post(f"/hosts/{creds['host_id']}/jobs", data={"type": "refresh"}, follow_redirects=False)
    assert r.status_code == 303
    assert o.get("/provisioning").status_code == 200
    assert "enroll-123" not in o.get("/provisioning").text
    assert o.post(f"/hosts/{creds['host_id']}/delete").status_code == 403
    assert o.post("/provisioning/settings", data={"pxe_unknown_action": "install"}).status_code == 403
    assert o.get("/users").status_code == 403
    job = o.get("/api/v1/jobs").json()[0]
    assert job["created_by"] == "otto"


def test_role_change_and_disable_take_effect_immediately(app, web):
    make_user(web, "eva", "operator")
    e = login(app, "eva", "langes-passwort-1")
    assert e.get("/provisioning").status_code == 200
    web.post("/users/eva", data={"role": "viewer", "email": ""})
    assert e.get("/provisioning").status_code == 403          # Rolle sofort wirksam
    web.post("/users/eva", data={"role": "viewer", "disabled": "1"})
    assert e.get("/", follow_redirects=False).status_code == 303  # Session ungültig
    r = TestClient(app).post("/login", data={"username": "eva", "password": "langes-passwort-1"})
    assert "falsch" in r.text


def test_password_change_invalidates_other_sessions(app, web):
    make_user(web, "paul", "viewer")
    s1 = login(app, "paul", "langes-passwort-1")
    s2 = login(app, "paul", "langes-passwort-1")
    r = s1.post("/account", data={"current_password": "langes-passwort-1", "new_password": "neues-passwort-22"},
                follow_redirects=False)
    assert "msg=" in r.headers["location"]
    assert s1.get("/").status_code == 200                      # neue Session bleibt gültig
    assert s2.get("/", follow_redirects=False).status_code == 303
    login(app, "paul", "neues-passwort-22")
    r = s1.post("/account", data={"current_password": "falsch", "new_password": "x" * 12}, follow_redirects=False)
    assert "err=" in r.headers["location"]


def test_last_admin_protected_and_validation(app, web):
    r = web.post("/users/admin", data={"role": "viewer"}, follow_redirects=False)
    assert "err=" in r.headers["location"]
    r = web.post("/users", data={"username": "kurz", "password": "kurz", "role": "viewer"}, follow_redirects=False)
    assert "err=" in r.headers["location"]
    r = web.post("/users", data={"username": "Böse:Name", "password": "langes-passwort-1", "role": "viewer"},
                 follow_redirects=False)
    assert "err=" in r.headers["location"]
    make_user(web, "admin2", "admin")
    assert "msg=" in web.post("/users/admin2/delete", follow_redirects=False).headers["location"]
    audit = web.get("/users").text
    assert "user.create" in audit and "user.delete" in audit


def test_api_token_is_admin(api):
    assert api.put("/api/v1/profiles/x", json={"os_id": "ubuntu"}).status_code == 200
    assert "password_hash" in api.get("/api/v1/profiles/ubuntu-24.04").json()["install"]


def test_cli_reset_password(app, tmp_path, monkeypatch, capsys):
    from syschecker_server import main
    monkeypatch.setenv("SYSCHECKER_DB", app.state.settings.db_path)
    monkeypatch.setenv("SYSCHECKER_DATABASE_URL", app.state.settings.database_url)   # Testlauf gegen PostgreSQL
    assert main.cli(["reset-password", "admin"]) == 0
    new_pw = capsys.readouterr().out.strip().rsplit(" ", 1)[-1]
    login(app, "admin", new_pw)
    assert main.cli(["reset-password", "gibtsnicht"]) == 1


def test_admin_cannot_demote_or_disable_self(app, web):
    db = app.state.db
    web.post("/users", data={"username": "zweit", "password": "sehr-geheim-123", "role": "admin"})
    assert db.get_user("zweit")["role"] == "admin"            # zweiter Admin vorhanden – trotzdem gesperrt
    r = web.post("/users/admin", data={"role": "viewer"})
    assert "eigene Rolle kannst du nicht ändern" in r.text and db.get_user("admin")["role"] == "admin"
    r = web.post("/users/admin", data={"role": "admin", "disabled": "1"})
    assert "eigene Rolle kannst du nicht ändern" in r.text and not db.get_user("admin")["disabled"]
    assert "Du kannst dich nicht selbst löschen" in web.post("/users/admin/delete").text
    page = web.get("/users").text
    assert "(eigene Rolle)" in page
    # einen anderen Admin herabstufen geht weiterhin
    web.post("/users/zweit", data={"role": "operator"})
    assert db.get_user("zweit")["role"] == "operator"
