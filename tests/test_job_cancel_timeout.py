"""Jobs abbrechen (auch laufende), Zeitlimits, verlorene Ergebnisse – Server und Linux-Agent."""

import time

import syschecker_agent as agent
from conftest import enroll
from fastapi.testclient import TestClient

from syschecker_server import cleanup


def _agent(app, client, hostname="lxintranet-api"):
    creds = enroll(client, hostname)
    a = TestClient(app)
    a.headers["Authorization"] = f"Bearer {creds['agent_token']}"
    return creds["host_id"], a


def test_cancel_running_job_agent_is_told(app, client, web, api):
    db = app.state.db
    hid, a = _agent(app, client)
    jid = db.create_job(hid, "git_pull", {"path": "/srv/app", "script_timeout": 600}, "admin", immediate=True)
    assert [j["id"] for j in a.get("/api/v1/agent/jobs").json()["jobs"]] == [jid]
    assert a.get(f"/api/v1/agent/ping?job={jid}").json() == {"ok": True, "cancel": False}
    assert db.get_job(jid)["heartbeat_at"]
    page = web.get(f"/jobs/{jid}").text
    assert f'action="/jobs/{jid}/cancel"' in page and "Zeitlimit: endet spätestens" in page
    r = web.post(f"/jobs/{jid}/cancel", follow_redirects=False)
    assert "msg=" in r.headers["location"] and db.get_job(jid)["status"] == "cancelled"
    assert "Abgebrochen von admin" in db.get_job(jid)["output"]
    assert a.get(f"/api/v1/agent/ping?job={jid}").json()["cancel"] is True
    # späteres Ergebnis wird verworfen
    assert a.post(f"/api/v1/agent/jobs/{jid}", json={"status": "success", "exit_code": 0}).status_code == 404
    assert db.get_job(jid)["status"] == "cancelled"
    # API: abgeschlossene Jobs lassen sich nicht abbrechen
    assert api.post(f"/api/v1/jobs/{jid}/cancel").status_code == 409


def test_lost_result_is_detected_on_next_poll(app, client):
    db = app.state.db
    hid, a = _agent(app, client)
    jid = db.create_job(hid, "refresh", {}, "admin", immediate=True)
    a.get("/api/v1/agent/jobs")                                  # abgeholt, Ergebnis kommt nie an
    a.get("/api/v1/agent/jobs")                                  # sofort wiederholte Abfrage: noch nicht verwaist
    assert db.get_job(jid)["status"] == "running"
    db.execute("UPDATE jobs SET started_at = started_at - 120 WHERE id = ?", (jid,))
    a.get("/api/v1/agent/jobs")                                  # Agent fragt später wieder: Job ist verwaist
    job = db.get_job(jid)
    assert job["status"] == "failed" and "Ergebnis nicht angekommen" in job["output"]
    # Windows führt Jobs im Hintergrund aus: dort nicht
    hw, w = _agent(app, client, "win01")
    db.execute("UPDATE hosts SET os_id = 'windows' WHERE id = ?", (hw,))
    jw = db.create_job(hw, "refresh", {}, "admin", immediate=True)
    w.get("/api/v1/agent/jobs")
    db.execute("UPDATE jobs SET started_at = started_at - 120 WHERE id = ?", (jw,))
    w.get("/api/v1/agent/jobs")
    assert db.get_job(jw)["status"] == "running"
    # Mac vor seinem ersten Inventar (os_id noch leer): die Machine-ID „mac-…“ zählt
    hm, mac = _agent(app, client, "mac01")
    db.execute("UPDATE hosts SET os_id = NULL, machine_id = 'mac-0000-test' WHERE id = ?", (hm,))
    jm = db.create_job(hm, "refresh", {}, "admin", immediate=True)
    mac.get("/api/v1/agent/jobs")
    db.execute("UPDATE jobs SET started_at = started_at - 120 WHERE id = ?", (jm,))
    mac.get("/api/v1/agent/jobs")
    assert db.get_job(jm)["status"] == "running"


def test_timeouts_per_type_and_heartbeat(app, client):
    db = app.state.db
    hid, a = _agent(app, client)
    j1 = db.create_job(hid, "git_pull", {"path": "/srv/a", "script_timeout": 600}, "admin", immediate=True)
    j2 = db.create_job(hid, "upgrade", {}, "admin", immediate=True)
    j3 = db.create_job(hid, "refresh", {}, "admin", immediate=True)
    a.get("/api/v1/agent/jobs")
    at = int(time.time())
    db.execute("UPDATE jobs SET started_at = ? WHERE id IN (?, ?)", (at - 1600, j1, j2))   # 26 min
    db.execute("UPDATE jobs SET heartbeat_at = ? WHERE id = ?", (at - 700, j3))
    assert cleanup.reap_stuck_jobs(db, at) == 2
    assert db.get_job(j1)["status"] == "failed" and "Zeitlimit überschritten (25 min)" in db.get_job(j1)["output"]
    assert db.get_job(j2)["status"] == "running"                 # Updates dürfen 3 h
    assert "kein Lebenszeichen" in db.get_job(j3)["output"]
    assert cleanup.job_limit({"type": "git_pull", "params": {"script_timeout": 3600}}) == 4500


def test_agent_keeps_and_resends_results(tmp_path, monkeypatch):
    cfg = {"state_file": str(tmp_path / "state.json")}
    state = {}

    class Down:
        def request(self, method, path, body=None):
            raise OSError("Netz weg")

    agent.deliver_result(cfg, state, Down(), 7, {"status": "success", "exit_code": 0, "output": "ok"})
    assert state["pending_results"][0]["id"] == 7
    assert agent.load_state(cfg["state_file"])["pending_results"]
    sent = []

    class Up:
        def request(self, method, path, body=None):
            sent.append((method, path, body))
            return {"ok": True}

    assert agent.send_pending_results(cfg, state, Up()) is True
    assert sent == [("POST", "/api/v1/agent/jobs/7", {"status": "success", "exit_code": 0, "output": "ok"})]
    assert state["pending_results"] == []

    class Gone:
        def request(self, method, path, body=None):
            raise agent.ApiError(404, "Job nicht gefunden")

    agent.deliver_result(cfg, state, Gone(), 8, {"status": "failed"})      # abgebrochen: nicht aufheben
    assert state["pending_results"] == []


def test_agent_heartbeat_cancels(monkeypatch):
    killed = []
    monkeypatch.setattr(agent, "kill_job_processes", lambda: killed.append(1) or 1)

    class C:
        def __init__(self, cfg, state):
            pass

        def request(self, method, path, body=None):
            assert path == "/api/v1/agent/ping?job=42"
            return {"ok": True, "cancel": True}

    monkeypatch.setattr(agent, "Client", C)
    hb = agent.JobHeartbeat({}, {}, 5, 42)
    hb.interval = 0.01
    with hb:
        deadline = time.time() + 2
        while not hb.cancelled and time.time() < deadline:
            time.sleep(0.01)
    assert hb.cancelled and killed


def test_descendants_found():
    import subprocess
    p = subprocess.Popen(["sleep", "5"])
    try:
        assert p.pid in agent._descendants(__import__("os").getpid())
    finally:
        p.kill()


def test_failed_job_resolved_by_successful_retry(app, client, web, api):
    db = app.state.db
    hid, a = _agent(app, client)
    jid = db.create_job(hid, "upgrade", {"security_only": True}, "admin", immediate=True)
    a.get("/api/v1/agent/jobs")
    a.post(f"/api/v1/agent/jobs/{jid}", json={"status": "failed", "exit_code": 100, "output": "dpkg gesperrt"})
    assert "fehlgeschlagen" in web.get("/jobs?status=failed").text and f"/jobs/{jid}" in web.get("/jobs?status=failed").text
    r = web.post(f"/jobs/{jid}/retry", follow_redirects=False)
    new = int(r.headers["location"].split("/jobs/")[1].split("?")[0])
    db.execute("UPDATE jobs SET started_at = started_at WHERE id = ?", (new,))
    a.get("/api/v1/agent/jobs")
    a.post(f"/api/v1/agent/jobs/{new}", json={"status": "success", "exit_code": 0, "output": "ok"})
    assert db.get_job(jid)["resolved_by"] == new
    page = web.get("/jobs?status=failed").text
    assert f'href="/jobs/{jid}"' not in page                                  # nicht mehr unter „fehlgeschlagen“
    assert "fehlgeschlagen · <a class=\"muted\" href=\"/jobs/" in web.get(f"/hosts/{hid}?tab=jobs").text
    assert f"Job #{new}" in web.get(f"/jobs/{jid}").text
    assert api.get(f"/api/v1/jobs/{jid}").json()["resolved_by"] == new
    from syschecker_server import export
    assert export.summary(db, 300)["jobs_failed_24h"] == 0
    # andere Parameter: kein Erledigen
    j2 = db.create_job(hid, "install", {"packages": ["htop"]}, "admin", immediate=True)
    a.get("/api/v1/agent/jobs")
    a.post(f"/api/v1/agent/jobs/{j2}", json={"status": "failed", "exit_code": 1})
    j3 = db.create_job(hid, "install", {"packages": ["curl"]}, "admin", immediate=True)
    a.get("/api/v1/agent/jobs")
    a.post(f"/api/v1/agent/jobs/{j3}", json={"status": "success", "exit_code": 0})
    assert db.get_job(j2)["resolved_by"] is None


def test_job_list_shows_duration(app, client, web):
    db = app.state.db
    hid, a = _agent(app, client, "web77")
    jid = db.create_job(hid, "refresh", {}, "admin", immediate=True)
    db.execute("UPDATE jobs SET status = 'success', started_at = 1000, finished_at = 1880 WHERE id = ?", (jid,))
    run = db.create_job(hid, "upgrade", {}, "admin", immediate=True)
    db.execute("UPDATE jobs SET status = 'running', started_at = ? WHERE id = ?", (int(time.time()) - 75, run))
    page = web.get("/jobs").text
    assert "14 min 40 s" in page and "läuft 1 min" in page
