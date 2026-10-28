"""Jobs: fehlgeschlagene oder abgebrochene Jobs per Knopf/API erneut ausführen."""

import pytest
from fastapi.testclient import TestClient

from conftest import enroll, make_report
from syschecker_server.api import retry_job


def host(app, client):
    creds = enroll(client, "retry01")
    a = TestClient(app)
    a.headers["Authorization"] = f"Bearer {creds['agent_token']}"
    a.post("/api/v1/agent/report", json=make_report("retry01"))
    return creds["host_id"]


def test_retry_failed_job_web_and_api(app, client, web, api):
    hid = host(app, client)
    db = app.state.db
    jid = db.create_job(hid, "install", {"packages": ["chrony"]}, created_by="bauplan", immediate=True)
    db.execute("UPDATE jobs SET status = 'failed', exit_code = 100 WHERE id = ?", (jid,))
    assert f'action="/jobs/{jid}/retry"' in web.get("/jobs").text           # Knopf in der Liste
    assert f'action="/jobs/{jid}/retry"' in web.get(f"/hosts/{hid}?tab=jobs").text
    assert "Erneut ausführen" in web.get(f"/jobs/{jid}").text
    r = web.post(f"/jobs/{jid}/retry", follow_redirects=False)
    new = int(r.headers["location"].split("/")[2].split("?")[0])
    job = db.get_job(new)
    assert new != jid and job["status"] == "pending" and job["params"] == {"packages": ["chrony"]}
    assert job["immediate"] == 1 and job["created_by"] == "admin"
    assert db.get_job(jid)["status"] == "failed"                               # alter Job bleibt im Verlauf
    # laufende/ausstehende Jobs nicht
    assert "err=" in web.post(f"/jobs/{new}/retry", follow_redirects=False).headers["location"]
    assert api.post(f"/api/v1/jobs/{new}/retry").status_code == 409
    db.execute("UPDATE jobs SET status = 'cancelled' WHERE id = ?", (new,))
    r = api.post(f"/api/v1/jobs/{new}/retry")
    assert r.status_code == 200 and r.json()["retry_of"] == new
    assert "job.retry" in {a["action"] for a in db.query("SELECT action FROM audit_log")}


def test_retry_respects_admin_only_types(app, client):
    hid = host(app, client)
    db = app.state.db
    jid = db.create_job(hid, "git_roots_set", {"roots": ["/srv"]}, created_by="admin", immediate=True)
    db.execute("UPDATE jobs SET status = 'failed' WHERE id = ?", (jid,))
    with pytest.raises(PermissionError):
        retry_job(db, db.get_job(jid), "op", "operator")
    assert retry_job(db, db.get_job(jid), "admin", "admin") > jid


def test_retry_updates_outdated_agent_first(app, client, web, monkeypatch):
    # Fehlerbehebungen stecken oft im Agent: ist er veraltet, kommt vor der Wiederholung das signierte Update
    from syschecker_server import signing
    hid = host(app, client)
    db = app.state.db
    jid = db.create_job(hid, "ssh_password", {"mode": "users", "users": ["ops"]}, created_by="bauplan", immediate=True)
    db.execute("UPDATE jobs SET status = 'failed' WHERE id = ?", (jid,))
    monkeypatch.setattr(signing, "update_state", lambda host, release: "outdated")
    web.post(f"/jobs/{jid}/retry")
    pending = [j["type"] for j in db.query("SELECT type FROM jobs WHERE status = 'pending' ORDER BY id")]
    assert pending == ["agent_update", "ssh_password"]
    assert [j["type"] for j in db.claim_jobs(hid)] == ["agent_update"]       # Wiederholung erst für die neue Version
    monkeypatch.setattr(signing, "update_state", lambda host, release: "ok")
    db.execute("UPDATE jobs SET status = 'failed' WHERE type = 'ssh_password'")
    web.post(f"/jobs/{jid}/retry")
    assert db.one("SELECT COUNT(*) AS n FROM jobs WHERE type = 'agent_update'")["n"] == 1
