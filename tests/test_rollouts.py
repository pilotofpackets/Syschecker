"""Rollouts: Jobs in Wellen, einer nach dem anderen, Stopp bei Fehler, Neustart mit Warten auf den Host."""

import time

from fastapi.testclient import TestClient

from conftest import enroll, make_report
from syschecker_server import rollouts


def host(app, client, name, tags):
    creds = enroll(client, name)
    a = TestClient(app)
    a.headers["Authorization"] = f"Bearer {creds['agent_token']}"
    a.post("/api/v1/agent/report", json=make_report(name))
    app.state.db.update_host_meta(creds["host_id"], tags=tags)
    return creds["host_id"], a


def finish(a, status="success"):
    jobs = a.get("/api/v1/agent/jobs").json()["jobs"]
    for j in jobs:
        a.post(f"/api/v1/agent/jobs/{j['id']}", json={"status": status, "exit_code": 0 if status == "success" else 1,
                                                      "output": ""})
    return jobs


def states(db, rid):
    return {r["host_id"]: r["status"] for r in db.query("SELECT host_id, status FROM rollout_hosts WHERE rollout_id = ?",
                                                        (rid,))}


def test_waves_one_by_one_and_stop_on_failure(app, client, web):
    db = app.state.db
    t1, a1 = host(app, client, "test01", "test")
    p1, ap1 = host(app, client, "rp-01", "proxy")
    p2, ap2 = host(app, client, "rp-02", "proxy")
    r1, ar1 = host(app, client, "app01", "")
    web.post("/groups", data={"name": "Test", "tags": "test"})
    web.post("/groups", data={"name": "Proxys", "tags": "proxy"})
    r = web.post("/rollouts", data={"name": "Oktober", "job_type": "upgrade", "target": "all",
                                    "waves": "Test | 0 | alle\nProxys | 24 | 1\n* | 24 | alle"}, follow_redirects=False)
    rid = int(r.headers["location"].split("/")[2].split("?")[0])
    assert states(db, rid) == {t1: "running", p1: "waiting", p2: "waiting", r1: "waiting"}
    assert finish(a1)
    rollouts.advance(db, rid)
    assert db.one("SELECT state, current_wave FROM rollouts WHERE id = ?", (rid,)) == {"state": "waiting",
                                                                                     "current_wave": 1}
    rollouts.advance(db, rid)                                          # 24 h noch nicht um
    assert states(db, rid)[p1] == "waiting"
    db.execute("UPDATE rollouts SET wave_done_at = ? WHERE id = ?", (int(time.time()) - 25 * 3600, rid))
    rollouts.advance(db, rid)
    assert states(db, rid)[p1] == "running" and states(db, rid)[p2] == "waiting"    # einer nach dem anderen
    finish(ap1)
    rollouts.advance(db, rid)
    assert states(db, rid)[p1] == "success" and states(db, rid)[p2] == "running"
    finish(ap2, "failed")
    rollouts.advance(db, rid)
    assert db.one("SELECT state FROM rollouts WHERE id = ?", (rid,))["state"] == "paused"
    assert states(db, rid)[r1] == "waiting"                          # Rest läuft nicht weiter
    page = web.get(f"/rollouts/{rid}").text
    assert "angehalten" in page and "rp-02" in page
    web.post(f"/rollouts/{rid}/resume")
    assert states(db, rid)[p2] == "skipped"
    db.execute("UPDATE rollouts SET wave_done_at = ? WHERE id = ?", (int(time.time()) - 25 * 3600, rid))
    rollouts.advance(db, rid)
    assert states(db, rid)[r1] == "running"
    finish(ar1)
    rollouts.advance(db, rid)
    assert db.one("SELECT state FROM rollouts WHERE id = ?", (rid,))["state"] == "done"


def test_reboot_waits_until_host_is_back(app, client, web):
    db = app.state.db
    h, a = host(app, client, "rp-01", "proxy")
    web.post("/groups", data={"name": "Proxys", "tags": "proxy"})
    r = web.post("/rollouts", data={"job_type": "reboot", "target": "all", "waves": "Proxys | 0 | 1",
                                    "delay_minutes": "0"}, follow_redirects=False)
    rid = int(r.headers["location"].split("/")[2].split("?")[0])
    finish(a)
    rollouts.advance(db, rid)
    assert states(db, rid)[h] == "running"                            # Job fertig, Host aber noch nicht neu gestartet
    rep = make_report("rp-01")
    rep["boot_time"] = int(time.time()) + 5
    time.sleep(0.01)
    a.post("/api/v1/agent/report", json=rep)
    db.execute("UPDATE hosts SET last_seen = ? WHERE id = ?", (int(time.time()) + 10, h))
    rollouts.advance(db, rid)
    assert states(db, rid)[h] == "success"


def test_schedule_with_waves_starts_rollout(app, client, web):
    db = app.state.db
    host(app, client, "test01", "test")
    web.post("/groups", data={"name": "Test", "tags": "test"})
    r = web.post("/schedules", data={"name": "Nachts", "job_type": "upgrade", "target": "all", "time": "03:00",
                                     "days": ["0"], "waves": "Test | 0 | alle\n* | 12 | 3"}, follow_redirects=False)
    assert "msg=" in r.headers["location"], r.headers["location"]
    sid = db.one("SELECT id FROM schedules")["id"]
    web.post(f"/schedules/{sid}/run")
    assert "Rollout #" in db.one("SELECT last_result FROM schedules")["last_result"]
    assert db.one("SELECT COUNT(*) AS n FROM rollouts")["n"] == 1
    r = web.post("/schedules", data={"name": "x", "job_type": "upgrade", "target": "all", "time": "03:00",
                                     "days": ["0"], "waves": "Gibtsnicht | 0 | 1"}, follow_redirects=False)
    assert "err=" in r.headers["location"]
