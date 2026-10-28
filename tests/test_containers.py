from conftest import enroll, make_report
from fastapi.testclient import TestClient


def docker_section(frigate_state="running", health="healthy", update=False):
    return {
        "available": True, "engine": "docker", "version": "27.3.1", "api_version": "1.47", "images": 3,
        "containers": [
            {"id": "111", "name": "frigate", "image": "ghcr.io/blakeblackshear/frigate:stable",
             "image_id": "sha256:aa", "image_digest": "sha256:" + "1" * 64, "remote_digest": "sha256:" + "3" * 64,
             "update_available": update, "recreate_needed": False, "state": frigate_state,
             "status": "Up 3 days", "health": health, "exit_code": 0 if frigate_state == "running" else 137,
             "restart_count": 0, "restart_policy": "unless-stopped", "compose_project": "nvr",
             "compose_service": "frigate", "ports": ["0.0.0.0:5000->5000/tcp"]},
            {"id": "222", "name": "backup-once", "image": "alpine:3", "image_id": "sha256:bb", "image_digest": "",
             "state": "exited", "exit_code": 0, "restart_policy": "no"},
        ],
    }


def report_with(name, **kw):
    r = make_report(name)
    r["docker"] = docker_section(**kw)
    return r


def agent(app, token):
    c = TestClient(app)
    c.headers["Authorization"] = f"Bearer {token}"
    return c


def test_container_inventory_and_transitions(app, client, api):
    creds = enroll(client, "nvr01")
    a = agent(app, creds["agent_token"])
    a.post("/api/v1/agent/report", json=report_with("nvr01"))
    rows = api.get("/api/v1/containers").json()
    assert {r["name"] for r in rows} == {"frigate", "backup-once"}
    assert all(r["problem"] == "" for r in rows)   # Exit-Code 0 ist kein Problem

    resp = a.post("/api/v1/agent/report", json=report_with("nvr01", frigate_state="exited", health="",
                                                             update=True)).json()
    kinds = {e["kind"] for e in resp["changes"]["events"]}
    assert {"container_problem", "container_update"} <= kinds
    host = api.get("/api/v1/hosts").json()[0]
    assert host["container_problems"] == 1 and host["container_updates"] == 1
    assert api.get("/api/v1/containers?problems_only=true").json()[0]["problem"] == "beendet mit Exit-Code 137"

    resp = a.post("/api/v1/agent/report", json=report_with("nvr01")).json()
    assert "container_recovered" in {e["kind"] for e in resp["changes"]["events"]}


def test_required_container_drift(app, client, api):
    api.put("/api/v1/profiles/nvr", json={"os_id": "ubuntu", "required_containers": "frigate\nmosquitto\n"})
    creds = enroll(client, "nvr01", profile="nvr")
    a = agent(app, creds["agent_token"])
    a.post("/api/v1/agent/report", json=report_with("nvr01", frigate_state="exited"))
    issues = api.get(f"/api/v1/hosts/{creds['host_id']}").json()["issues"]
    msgs = [i["message"] for i in issues if i["kind"] == "container"]
    assert "Container mosquitto fehlt" in msgs
    assert any("frigate läuft nicht" in m for m in msgs)


def test_container_jobs_validation(app, client, api):
    creds = enroll(client, "nvr01")
    hid = creds["host_id"]
    assert api.post(f"/api/v1/hosts/{hid}/jobs", json={"type": "container_restart",
                                                      "params": {"container": "frigate"}}).status_code == 200
    assert api.post(f"/api/v1/hosts/{hid}/jobs", json={"type": "container_restart",
                                                      "params": {"container": "../x; rm"}}).status_code == 400
    assert api.post(f"/api/v1/hosts/{hid}/jobs", json={"type": "compose_update",
                                                      "params": {"project": "nvr"}}).status_code == 200
    jobs = agent(app, creds["agent_token"]).get("/api/v1/agent/jobs").json()["jobs"]
    assert jobs[0]["params"] == {"container": "frigate"} and jobs[1]["params"] == {"project": "nvr"}


def test_container_pages_and_metrics(app, client, api, web):
    creds = enroll(client, "nvr01")
    agent(app, creds["agent_token"]).post("/api/v1/agent/report", json=report_with("nvr01", update=True))
    assert "frigate" in web.get("/containers").text
    assert "Update verfügbar" in web.get("/containers?filter=updates").text
    page = web.get(f"/hosts/{creds['host_id']}?tab=containers").text
    assert "Docker 27.3.1" in page and "Projekt aktualisieren" in page
    assert "/containers?filter=updates" in web.get("/").text
    r = web.post(f"/hosts/{creds['host_id']}/jobs", data={"type": "container_restart", "container": "frigate",
                                                        "back": "containers"}, follow_redirects=False)
    assert "tab=containers" in r.headers["location"] and "msg=" in r.headers["location"]
    m = api.get("/api/v1/metrics").text
    assert 'syschecker_container_update_available{host="nvr01",container="frigate"' in m


def test_migration_adds_columns(tmp_path):
    import sqlite3
    from syschecker_server.db import Database
    path = tmp_path / "old.db"
    con = sqlite3.connect(path)
    con.executescript("CREATE TABLE hosts (id TEXT PRIMARY KEY, machine_id TEXT, hostname TEXT, token_hash TEXT,"
                      " first_seen INTEGER);"
                      "CREATE TABLE profiles (name TEXT PRIMARY KEY);")
    con.close()
    db = Database(str(path))
    cols = {r["name"] for r in db.query("PRAGMA table_info(hosts)")}
    assert "container_count" in cols
