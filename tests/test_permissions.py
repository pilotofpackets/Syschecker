"""Rechte pro Hostgruppe und direkte Gruppenzuweisung."""

from fastapi.testclient import TestClient

from conftest import enroll, make_report
from syschecker_server import groups
from test_users import login, make_user


def host(app, client, name, tags=""):
    creds = enroll(client, name)
    a = TestClient(app)
    a.headers["Authorization"] = f"Bearer {creds['agent_token']}"
    a.post("/api/v1/agent/report", json=make_report(name))
    if tags:
        app.state.db.update_host_meta(creds["host_id"], tags=tags)
    return creds["host_id"]


def test_operator_limited_to_groups(app, client, web):
    db = app.state.db
    mine = host(app, client, "web01", "team-a")
    other = host(app, client, "db01", "team-b")
    web.post("/groups", data={"name": "Team A", "tags": "team-a"})
    make_user(web, "otto", "operator")
    web.post("/users/otto", data={"role": "operator", "groups_set": "1", "host_groups": ["Team A"]})
    assert db.get_user("otto")["host_groups"] == "Team A"
    o = login(app, "otto", "langes-passwort-1")
    assert o.post(f"/hosts/{mine}/jobs", data={"type": "refresh"}, follow_redirects=False).status_code == 303
    assert o.post(f"/hosts/{other}/jobs", data={"type": "refresh"}).status_code == 403
    page = o.get(f"/hosts/{other}").text
    assert "keiner deiner Gruppen" in page and "Updates installieren</button>" not in page
    assert "Updates installieren</button>" in o.get(f"/hosts/{mine}").text
    o.post("/bulk", data={"target": "all", "type": "refresh"})
    assert {j["host_id"] for j in db.list_jobs()} == {mine}
    r = o.post("/schedules", data={"name": "x", "job_type": "upgrade", "target": "all", "time": "03:00",
                                   "days": ["0"]}, follow_redirects=False)
    assert "err=" in r.headers["location"]
    r = o.post("/schedules", data={"name": "x", "job_type": "upgrade", "target": "group", "group_name": "Team A",
                                   "time": "03:00", "days": ["0"]}, follow_redirects=False)
    assert "msg=" in r.headers["location"]
    # Admin bleibt uneingeschränkt; Gruppen leeren = wieder alle Hosts
    assert web.post(f"/hosts/{other}/jobs", data={"type": "refresh"}, follow_redirects=False).status_code == 303
    web.post("/users/otto", data={"role": "operator", "groups_set": "1"})
    assert o.post(f"/hosts/{other}/jobs", data={"type": "refresh"}, follow_redirects=False).status_code == 303


def test_assign_host_to_group_directly(app, client, web):
    db = app.state.db
    h = host(app, client, "rp-01")
    web.post("/groups", data={"name": "Proxys", "hostnames": "rp-*"})
    web.post("/groups", data={"name": "Wartung Mo", "tags": "nix"})
    web.post(f"/hosts/{h}/groups", data={"groups": ["Wartung Mo"]})
    assert "rp-01" in groups.get_group(db, "Wartung Mo")["rules"]["hosts"]
    assert set(groups.groups_of_host(db, h)) == {"Proxys", "Wartung Mo"}
    web.post(f"/hosts/{h}/groups", data={})
    assert groups.groups_of_host(db, h) == ["Proxys"]                 # Regel-Mitgliedschaft bleibt
    assert "Direkt zuweisen" in web.get(f"/hosts/{h}").text
