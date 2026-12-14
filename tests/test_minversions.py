from fastapi.testclient import TestClient

from conftest import enroll, make_report
from syschecker_server import minversions, notify


def agent(app, token):
    c = TestClient(app)
    c.headers["Authorization"] = f"Bearer {token}"
    return c


def report(name, openssl, os_version="24.04", os_id="ubuntu", pm="apt"):
    r = make_report(name, packages=[{"name": "openssl", "version": openssl, "arch": "amd64"}], updates=[],
                    os_version=os_version)
    r["os"]["id"] = os_id
    r["package_manager"] = pm
    return r


def test_os_filter():
    h = {"os_id": "ubuntu", "os_version": "24.04"}
    assert minversions.os_matches("", h)
    assert minversions.os_matches("ubuntu", h)
    assert minversions.os_matches("ubuntu 24.04", h)
    assert minversions.os_matches("debian 13, ubuntu 24.04", h)
    assert not minversions.os_matches("ubuntu 22.04", h)
    assert minversions.os_matches("rocky 9", {"os_id": "rocky", "os_version": "9.4"})


def test_min_version_flow(app, client, api, web):
    hosts = {}
    for name, ver, osv in (("old", "3.0.13-0ubuntu3.1", "24.04"), ("new", "3.0.13-0ubuntu3.10", "24.04"),
                           ("jammy", "3.0.2-0ubuntu1.18", "22.04")):
        creds = enroll(client, name)
        agent(app, creds["agent_token"]).post("/api/v1/agent/report", json=report(name, ver, osv))
        hosts[name] = creds
    rocky = enroll(client, "rocky")
    agent(app, rocky["agent_token"]).post("/api/v1/agent/report",
                                          json=report("rocky", "1:3.0.7-27.el9", "9.4", "rocky", "dnf"))

    r = web.post("/min-versions", data={"package": "openssl", "min_version": "3.0.13-0ubuntu3.4",
                                        "os_filter": "ubuntu 24.04", "reason": "CVE-2024-0727"},
                 follow_redirects=False)
    assert "1%20Host" in r.headers["location"]       # nur "old" (3.1 < 3.4; 3.10 > 3.4 numerisch)
    api.post("/api/v1/min-versions", json={"package": "openssl", "min_version": "1:3.0.7-28.el9",
                                           "os_filter": "rocky", "severity": "warning"})
    rules = api.get("/api/v1/min-versions").json()
    assert [a["hostname"] for a in rules[0]["affected"] + rules[1]["affected"]] in (["old", "rocky"], ["rocky", "old"])

    issues = api.get(f"/api/v1/hosts/{hosts['old']['host_id']}").json()["issues"]
    assert any(i["kind"] == "min_version" and "CVE-2024-0727" in i["message"] for i in issues)
    assert not any(i["kind"] == "min_version" for i in
                   api.get(f"/api/v1/hosts/{hosts['jammy']['host_id']}").json()["issues"])

    page = web.get("/min-versions").text
    assert "openssl ≥ 3.0.13-0ubuntu3.4" in page and "Betroffene aktualisieren" in page
    assert "unter Mindestversion" in web.get("/").text
    r = web.post(f"/min-versions/{rules[0]['id']}/upgrade", follow_redirects=False)
    assert "Update-Job" in r.headers["location"] or "Update" in r.headers["location"]

    # Update eingespielt -> Verstoß verschwindet
    agent(app, hosts["old"]["agent_token"]).post("/api/v1/agent/report", json=report("old", "3.0.13-0ubuntu3.5"))
    assert app.state.db.one("SELECT COUNT(*) AS n FROM min_version_hits WHERE host_id = ?",
                            (hosts["old"]["host_id"],))["n"] == 0


def test_min_version_notifications_only_for_new_violations(app, client, api):
    sent = []
    cfg = notify.load_config(app.state.db)
    cfg["slack"].update(enabled=True, webhook_url="https://example.invalid/hook")
    notify.save_config(app.state.db, cfg)
    app.state.notifier.slack_transport = lambda url, text: sent.append(text)
    creds = enroll(client, "old")
    a = agent(app, creds["agent_token"])
    a.post("/api/v1/agent/report", json=report("old", "3.0.13-0ubuntu3.1"))
    api.post("/api/v1/min-versions", json={"package": "openssl", "min_version": "3.0.13-0ubuntu3.4"})
    a.post("/api/v1/agent/report", json=report("old", "3.0.13-0ubuntu3.1"))   # gleicher Verstoß
    app.state.notifier.deliver_pending()
    rows = app.state.db.query("SELECT * FROM notifications WHERE kind = 'min_version'")
    assert len(rows) == 1
    assert len(sent) == 1 and "3.0.13-0ubuntu3.1 &lt; 3.0.13-0ubuntu3.4" in sent[0]       # Slack: < maskiert


def test_min_version_permissions_and_validation(app, api, web):
    assert api.post("/api/v1/min-versions", json={"package": "$(id)", "min_version": "1"}).status_code == 400
    assert api.post("/api/v1/min-versions", json={"package": "x", "min_version": "1 2"}).status_code == 400
    web.post("/users", data={"username": "vera", "password": "langes-passwort-1", "role": "viewer"})
    v = TestClient(app)
    v.post("/login", data={"username": "vera", "password": "langes-passwort-1"})
    assert v.get("/min-versions").status_code == 200
    assert v.post("/min-versions", data={"package": "a", "min_version": "1"}).status_code == 403
