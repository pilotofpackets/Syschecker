"""Freigabe neuer Hosts."""

from fastapi.testclient import TestClient

from conftest import make_report


def register(client, name, token="enroll-123", machine_id=None):
    r = client.post("/api/v1/agent/enroll", json={"enroll_token": token, "machine_id": machine_id or name + "-mid",
                                                  "hostname": name})
    assert r.status_code == 200, r.text
    return r.json()


def agent(app, creds):
    a = TestClient(app)
    a.headers["Authorization"] = f"Bearer {creds['agent_token']}"
    return a


def test_without_approval_hosts_join_directly(app, client):
    creds = register(client, "web01")
    assert "pending" not in creds and app.state.db.get_host(creds["host_id"])


def test_pending_host_is_invisible_until_approved(app, client, web, api):
    db = app.state.db
    web.post("/provisioning/approval", data={"enabled": "1"})
    creds = register(client, "neu01")
    assert creds["pending"] is True
    a = agent(app, creds)
    rep = make_report("neu01")
    r = a.post("/api/v1/agent/report", json=rep)
    assert r.status_code == 200 and r.json()["pending"] is True
    assert a.get("/api/v1/agent/jobs").json()["jobs"] == []
    # nirgends sichtbar außer in der Freigabeliste
    assert api.get("/api/v1/hosts").json() == []
    assert db.query("SELECT * FROM packages") == []
    page = web.get("/").text
    assert "warten auf Freigabe" in page and "neu01" in page and "10.0.0.5" in page and "Ubuntu 24.04" in page
    # Freigeben -> Host da, Refresh-Job wartet, Inventar wird gespeichert
    r = web.post(f"/pending/{creds['host_id']}/approve", follow_redirects=False)
    assert r.headers["location"].startswith(f"/hosts/{creds['host_id']}")
    assert [j["type"] for j in a.get("/api/v1/agent/jobs").json()["jobs"]] == ["refresh"]
    a.post("/api/v1/agent/report", json=rep)
    assert [h["hostname"] for h in api.get("/api/v1/hosts").json()] == ["neu01"]
    assert db.list_pending() == []


def test_reject_and_reenrollment_of_known_host(app, client, web, api):
    db = app.state.db
    known = register(client, "web01")                       # vor der Freigabe-Pflicht registriert
    agent(app, known).post("/api/v1/agent/report", json=make_report("web01"))
    web.post("/provisioning/approval", data={"enabled": "1"})
    # jemand registriert sich mit der Machine-ID des bekannten Hosts
    evil = register(client, "web01", machine_id="web01-mid")
    assert evil["pending"] and evil["host_id"] == known["host_id"]
    e = agent(app, evil)
    assert e.get("/api/v1/agent/jobs").json()["jobs"] == []
    # kann keine Jobs des echten Hosts abschließen und sein Token gilt weiter
    db.create_job(known["host_id"], "refresh", {}, created_by="t")
    job = agent(app, known).get("/api/v1/agent/jobs").json()["jobs"][0]
    assert e.post(f"/api/v1/agent/jobs/{job['id']}", json={"status": "success"}).status_code == 404
    assert "bekannter Host meldet sich neu an" in web.get("/").text
    web.post(f"/pending/{evil['host_id']}/reject")
    assert e.get("/api/v1/agent/jobs").status_code == 401
    assert agent(app, known).get("/api/v1/agent/jobs").status_code == 200
    # erneute Anmeldung nach Neuinstallation: Freigabe übernimmt neues Token für denselben Host
    again = register(client, "web01", machine_id="web01-mid")
    web.post(f"/pending/{again['host_id']}/approve")
    assert agent(app, again).get("/api/v1/agent/jobs").status_code == 200
    assert agent(app, known).get("/api/v1/agent/jobs").status_code == 401
    assert len(api.get("/api/v1/hosts").json()) == 1


def test_one_time_and_plan_tokens_skip_approval(app, client, web):
    db = app.state.db
    web.post("/provisioning/approval", data={"enabled": "1"})
    from syschecker_server import enrollment
    ot = enrollment.create(db, "test", None, 1, 1, "admin")
    creds = register(client, "ot01", token=ot)
    assert "pending" not in creds and db.get_host(creds["host_id"])


def test_only_admin_decides(app, client, web):
    from test_users import login, make_user
    web.post("/provisioning/approval", data={"enabled": "1"})
    creds = register(client, "neu01")
    make_user(web, "otto", "operator")
    o = login(app, "otto", "langes-passwort-1")
    assert "Freigabe durch Admin" in o.get("/").text
    assert o.post(f"/pending/{creds['host_id']}/approve").status_code == 403
    assert o.post("/provisioning/approval", data={}).status_code == 403
