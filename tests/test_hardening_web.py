"""Härtung Web/Anmeldung (Review): XSS, Token-Nebenwirkungen, Geheimnisse, 2FA, Sitzungen."""

from fastapi.testclient import TestClient

from conftest import enroll, make_report
from test_plans import create_plan, profiles  # noqa: F401  (Fixture)
from test_users import login, make_user


def test_confirm_texts_are_not_javascript(app, client, web):
    creds = enroll(client, "web01")
    a = TestClient(app)
    a.headers["Authorization"] = f"Bearer {creds['agent_token']}"
    rep = make_report("web01")
    rep["cron_command_edit"] = True
    rep["cron"] = [{"id": "x1", "kind": "crontab", "source": "/etc/crontab", "line": 1, "schedule": "0 3 * * *",
                    "user": "x');alert(document.cookie);//", "command": "/bin/true", "enabled": True}]
    a.post("/api/v1/agent/report", json=rep)
    page = web.get(f"/hosts/{creds['host_id']}?tab=cron").text
    assert "confirm('" not in page and "onsubmit=" not in page
    assert "data-confirm=\"Befehl ändern? Er läuft als x&#39;);alert(document.cookie);//.\"" in page


def test_plan_page_does_not_rearm_token(app, web, profiles):
    db = app.state.db
    pid = create_plan(web, profile="debian-13", hostname="db1", method="iso")
    db.execute("UPDATE host_plans SET enroll_token = '' WHERE id = ?", (pid,))
    make_user(web, "vera", "viewer")
    v = login(app, "vera", "langes-passwort-1")
    assert v.get(f"/plans/{pid}").status_code == 200
    assert db.get_plan(pid)["enroll_token"] == ""


def test_secrets_hidden_from_viewers(app, client, web, api, profiles):
    db = app.state.db
    creds = enroll(client, "web01")
    jid = db.create_job(creds["host_id"], "user_ensure", {"name": "kunde", "password_hash": "$6$salz$hash"}, "admin")
    make_user(web, "vera", "viewer")
    v = login(app, "vera", "langes-passwort-1")
    assert "$6$salz$hash" not in v.get(f"/api/v1/jobs/{jid}").text
    assert "$6$salz$hash" not in v.get("/api/v1/jobs").text
    assert "$6$salz$hash" in api.get(f"/api/v1/jobs/{jid}").text            # Admin sieht es
    prof = api.get("/api/v1/profiles/debian-13").json()
    prof["install"]["users"] = [{"name": "ops", "password_hash": "$6$x$geheim"}]
    api.put("/api/v1/profiles/debian-13", json=prof)
    assert "$6$x$geheim" not in v.get("/api/v1/profiles/debian-13").text


def test_plan_token_only_for_own_profile(app, client, web, profiles):
    db = app.state.db
    pid = create_plan(web, profile="debian-13", hostname="db1", method="iso")
    token = db.get_plan(pid)["enroll_token"]
    assert client.get(f"/provision/{token}/cloud-init/debian-13").status_code == 200
    assert client.get(f"/provision/{token}/cloud-init/rocky-9").status_code == 403


def test_mfa_required_blocks_personal_tokens(app, web):
    db = app.state.db
    make_user(web, "otto", "operator")
    o = login(app, "otto", "langes-passwort-1")
    import re
    token = re.search(r"(sc_[A-Za-z0-9_\-]+)", o.post("/account/tokens", data={"name": "t", "role": "operator",
                                                                               "days": "30"}).text).group(1)
    db.set_setting("mfa_required_role", "operator")
    api = TestClient(app)
    api.headers["Authorization"] = f"Bearer {token}"
    assert api.get("/api/v1/hosts").status_code == 403
    o2 = login(app, "otto", "langes-passwort-1")
    r = o2.post("/account/tokens", data={"name": "t2", "role": "operator", "days": "30"}, follow_redirects=False)
    assert "err=" in r.headers["location"]


def test_logout_invalidates_cookie_and_reserved_names(app, web):
    make_user(web, "otto", "operator")
    o = login(app, "otto", "langes-passwort-1")
    cookies = dict(o.cookies)
    o.post("/logout")
    stolen = TestClient(app, cookies=cookies)
    assert stolen.get("/", follow_redirects=False).status_code in (303, 307)
    r = web.post("/users", data={"username": "api", "password": "langes-passwort-1", "role": "operator"},
                 follow_redirects=False)
    assert "reserviert" in r.headers["location"] or "err=" in r.headers["location"]
