"""Funktionsprüfung nach Updates/Neustarts: Agent-Job ``verify`` und Stopp des Rollouts bei Fehler."""

import http.server
import socket
import threading

import pytest
from fastapi.testclient import TestClient

import syschecker_agent as agent
from conftest import enroll, make_report
from syschecker_server import rollouts, verify
from syschecker_server.api import validate_job

SERVICES = [{"name": "nginx.service", "enabled": "enabled", "active": "active", "sub": "running"},
            {"name": "haproxy.service", "enabled": "enabled", "active": "active", "sub": "running"},
            {"name": "apt-daily.service", "enabled": "static", "active": "active", "sub": "running"},
            {"name": "backup.service", "enabled": "enabled", "active": "inactive", "sub": "dead"}]


# --------------------------------------------------------------------------
# Agent
# --------------------------------------------------------------------------

@pytest.fixture
def web_server():
    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200 if self.path == "/ok" else 503)
            self.end_headers()

        def log_message(self, *a):
            pass
    srv = http.server.HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv.server_address[1]
    srv.shutdown()


def test_agent_verify(monkeypatch, web_server):
    states = {"nginx.service": ["inactive", "activating", "active"], "haproxy.service": ["active"]}

    def fake_run(cmd, timeout=600, env=None, check=False):
        assert cmd[:2] == ["systemctl", "is-active"]
        seq = states.get(cmd[2], ["unknown"])
        return 0, (seq.pop(0) if len(seq) > 1 else seq[0]) + "\n", ""
    monkeypatch.setattr(agent, "run", fake_run)
    with socket.socket() as closed:
        closed.bind(("127.0.0.1", 0))
        closed_port = closed.getsockname()[1]
    clock = [0]
    sleeps = []

    def sleep(s):
        sleeps.append(s)
        clock[0] += s
    params = {"services": ["nginx.service", "haproxy.service", "x; rm -rf /"], "ports": [web_server],
              "urls": [f"http://127.0.0.1:{web_server}/ok"], "wait_seconds": 60}
    rc, out, _ = agent.verify(params, sleep=sleep, clock=lambda: clock[0])
    assert rc == 0 and "Alle 4 Prüfungen bestanden" in out and len(sleeps) == 2     # nginx kam nach 2 Runden
    assert "rm -rf" not in out                                                       # ungültiger Name ignoriert
    clock[0] = 0
    rc, out, _ = agent.verify({"ports": [closed_port], "urls": [f"http://127.0.0.1:{web_server}/kaputt"],
                               "wait_seconds": 25}, sleep=sleep, clock=lambda: clock[0])
    assert rc == 1 and "2 von 2 Prüfungen fehlgeschlagen" in out and "HTTP 503" in out
    assert clock[0] == 30                                                            # bis zur Wartezeit wiederholt
    # auch bei eingeschränkten allowed_jobs erlaubt (ändert nichts)
    status, rc, out, _ = agent.execute_job({"type": "verify", "params": {"ports": [web_server], "wait_seconds": 0}},
                                           None, {"allowed_jobs": "refresh"}, {})
    assert status == "success"


# --------------------------------------------------------------------------
# Server
# --------------------------------------------------------------------------

def test_parse_and_validate():
    c = verify.parse("service haproxy\n# Kommentar\nport 443\nurl https://localhost/health\n\nDienst nginx")
    assert c["services"] == ["haproxy", "nginx"] and c["ports"] == [443] and c["urls"] == ["https://localhost/health"]
    for bad in ("service a;b", "port 70000", "url ftp://x", "ping host"):
        with pytest.raises(ValueError):
            verify.parse(bad)
    assert validate_job("verify", {"ports": ["22"], "wait_seconds": 5000})["wait_seconds"] == 900
    with pytest.raises(ValueError):
        validate_job("verify", {})
    assert verify.from_form({"checks": ""}) is None
    assert verify.from_form({"verify_auto": "1"})["auto_services"] is True


def host(app, client, name, tags):
    creds = enroll(client, name)
    a = TestClient(app)
    a.headers["Authorization"] = f"Bearer {creds['agent_token']}"
    rep = make_report(name)
    rep["services"] = SERVICES
    a.post("/api/v1/agent/report", json=rep)
    app.state.db.update_host_meta(creds["host_id"], tags=tags)
    return creds["host_id"], a


def finish(a, status="success", output=""):
    jobs = a.get("/api/v1/agent/jobs").json()["jobs"]
    for j in jobs:
        a.post(f"/api/v1/agent/jobs/{j['id']}", json={"status": status, "exit_code": 0 if status == "success" else 1,
                                                      "output": output})
    return jobs


def states(db, rid):
    return {r["host_id"]: r["status"] for r in db.query("SELECT host_id, status FROM rollout_hosts WHERE rollout_id = ?",
                                                        (rid,))}


def test_rollout_verifies_each_host_and_stops(app, client, web):
    db = app.state.db
    p1, a1 = host(app, client, "rp-01", "proxy")
    p2, a2 = host(app, client, "rp-02", "proxy")
    p3, a3 = host(app, client, "rp-03", "proxy")
    web.post("/groups", data={"name": "Proxys", "tags": "proxy"})
    r = web.post("/rollouts", data={"job_type": "upgrade", "target": "all", "waves": "Proxys | 0 | 1",
                                    "verify_auto": "1", "checks": "port 443\nurl https://localhost/health",
                                    "verify_wait": "120"}, follow_redirects=False)
    rid = int(r.headers["location"].split("/")[2].split("?")[0])
    jobs = finish(a1)
    assert [j["type"] for j in jobs] == ["upgrade"]
    rollouts.advance(db, rid)
    assert states(db, rid)[p1] == "verifying" and states(db, rid)[p2] == "waiting"   # erst prüfen, dann weiter
    jobs = finish(a1)
    assert jobs[0]["type"] == "verify"
    params = jobs[0]["params"]
    # automatisch: vorher laufende, beim Boot startende Dienste – nicht static/inaktive
    assert params["services"] == ["haproxy.service", "nginx.service"] and params["ports"] == [443]
    assert params["urls"] == ["https://localhost/health"] and params["wait_seconds"] == 120
    rollouts.advance(db, rid)
    assert states(db, rid)[p1] == "success" and states(db, rid)[p2] == "running"
    finish(a2)
    rollouts.advance(db, rid)
    finish(a2, "failed", "1 von 4 Prüfungen fehlgeschlagen.\nFEHLER Dienst nginx.service: failed\nOK   Port 443: offen\n")
    rollouts.advance(db, rid)
    assert db.one("SELECT state FROM rollouts WHERE id = ?", (rid,))["state"] == "paused"
    assert states(db, rid)[p3] == "waiting"                                      # rp-03 bleibt unberührt
    page = web.get(f"/rollouts/{rid}").text
    assert "Funktionsprüfung fehlgeschlagen" in page and "nginx.service: failed" in page and ">Prüfung</a>" in page
    assert "vorher laufende Dienste" in page


def test_verify_timeout_and_cancel(app, client, web):
    db = app.state.db
    p1, a1 = host(app, client, "rp-01", "proxy")
    web.post("/groups", data={"name": "Proxys", "tags": "proxy"})
    r = web.post("/rollouts", data={"job_type": "upgrade", "target": "all", "waves": "Proxys | 0 | 1",
                                    "checks": "port 22"}, follow_redirects=False)
    rid = int(r.headers["location"].split("/")[2].split("?")[0])
    finish(a1)
    rollouts.advance(db, rid)
    vid = db.one("SELECT verify_job_id FROM rollout_hosts WHERE rollout_id = ?", (rid,))["verify_job_id"]
    db.execute("UPDATE jobs SET created_at = created_at - 3600 WHERE id = ?", (vid,))   # Agent holt nicht ab
    rollouts.advance(db, rid)
    assert db.one("SELECT state FROM rollouts WHERE id = ?", (rid,))["state"] == "paused"
    assert db.get_job(vid)["status"] == "cancelled"
    assert "kam nicht zurück" in db.one("SELECT note FROM rollout_hosts WHERE rollout_id = ?", (rid,))["note"]


def test_no_checks_unchanged_and_schedule(app, client, web):
    db = app.state.db
    p1, a1 = host(app, client, "rp-01", "proxy")
    web.post("/groups", data={"name": "Proxys", "tags": "proxy"})
    r = web.post("/rollouts", data={"job_type": "upgrade", "target": "all", "waves": "Proxys | 0 | 1"},
                 follow_redirects=False)
    rid = int(r.headers["location"].split("/")[2].split("?")[0])
    finish(a1)
    rollouts.advance(db, rid)
    assert states(db, rid)[p1] == "success"
    # Zeitplan mit Wellen nimmt die Prüfung mit
    r = web.post("/schedules", data={"name": "Proxys nachts", "job_type": "upgrade", "target": "all",
                                     "days": ["0"], "time": "03:00", "waves": "Proxys | 0 | 1", "verify_auto": "1",
                                     "checks": "port 443"})
    assert "angelegt" in r.text and "mit Funktionsprüfung" in r.text
    s = db.one("SELECT * FROM schedules WHERE name = 'Proxys nachts'")
    from syschecker_server import scheduling
    scheduling.run_schedule(db, s, app.state.settings)
    rr = db.one("SELECT * FROM rollouts ORDER BY id DESC LIMIT 1")
    assert '"auto_services": true' in rr["checks_json"] and "443" in rr["checks_json"]
    r = web.post("/schedules", data={"name": "x", "job_type": "upgrade", "target": "all", "days": ["0"],
                                     "time": "03:00", "waves": "Proxys | 0 | 1", "checks": "port abc"})
    assert "Port 1–65535" in r.text and not db.one("SELECT 1 FROM schedules WHERE name = 'x'")


def test_manual_verify_from_host_page(app, client, web):
    db = app.state.db
    p1, a1 = host(app, client, "rp-01", "proxy")
    web.post(f"/hosts/{p1}/jobs", data={"type": "verify", "checks": ""})
    job = db.query("SELECT * FROM jobs WHERE host_id = ? AND type = 'verify'", (p1,))[0]
    assert '"nginx.service"' in job["params_json"]
    r = web.post(f"/hosts/{p1}/jobs", data={"type": "verify", "checks": "port nein"})
    assert "Port" in r.text
