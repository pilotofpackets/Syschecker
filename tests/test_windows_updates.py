"""Windows-Updates nach Plan wie bei Linux: Snapshot vorher, Zeitpläne/Rollouts nur mit passenden Jobs,
Funktionsprüfung, automatische Windows-Updates per Richtlinie ein/aus."""

from fastapi.testclient import TestClient

from conftest import enroll, make_report
from syschecker_server import rollouts, scheduling, vms
from test_safety import poll, snap_names
from test_vms import pve  # noqa: F401  (Fixture)
from test_windows_agent import win_report


def win_host(app, client, name="win-app01"):
    """Windows-Host, der per MAC der Proxmox-VM 100 zugeordnet wird."""
    creds = enroll(client, name)
    a = TestClient(app)
    a.headers["Authorization"] = f"Bearer {creds['agent_token']}"
    rep = win_report(name)
    rep["autoupdate"] = {"tool": "Windows Update", "enabled": True, "detail": "Standard von Windows"}
    a.post("/api/v1/agent/report", json=rep)
    return creds["host_id"], a


def linux_host(app, client, name="web01"):
    creds = enroll(client, name)
    a = TestClient(app)
    a.headers["Authorization"] = f"Bearer {creds['agent_token']}"
    a.post("/api/v1/agent/report", json=make_report(name))
    return creds["host_id"], a


def test_snapshot_before_windows_update(app, client, pve):  # noqa: F811
    db = app.state.db
    hid, a = win_host(app, client)
    vms.sync_all(db, details=True)
    assert vms.vm_for_host(db, hid)["vmid"] == 100                      # Zuordnung über die MAC
    jid = db.create_job(hid, "upgrade", {"security_only": True}, "Zeitplan: Patchday")
    assert a.get("/api/v1/agent/jobs").json()["jobs"] == []            # erst der Snapshot …
    jobs = poll(a)
    assert [j["id"] for j in jobs] == [jid]                            # … dann das Update
    snap = db.get_job(jid)["pre_snapshot"]
    assert snap.startswith("ok:sc-auto-") and snap[3:] in snap_names(pve)


def test_schedule_and_rollout_skip_unfitting_os(app, client):
    db = app.state.db
    win, _ = win_host(app, client)
    lin, _ = linux_host(app, client)
    db.execute("INSERT INTO schedules(name, job_type, params_json, target, time, days, enabled, created_at) "
               "VALUES('Aufräumen', 'autoremove', '{}', 'all', '02:00', '0,1,2,3,4,5,6', 1, 0)")
    sched = db.one("SELECT * FROM schedules WHERE name = 'Aufräumen'")
    assert scheduling.run_schedule(db, sched, app.state.settings, force=True) == 1
    assert "1 Host(s) mit anderem Betriebssystem ausgelassen" in \
        db.one("SELECT last_result FROM schedules WHERE id = ?", (sched["id"],))["last_result"]
    assert [j["host_id"] for j in db.query("SELECT host_id FROM jobs WHERE type = 'autoremove'")] == [lin]
    db.execute("UPDATE schedules SET job_type = 'upgrade' WHERE id = ?", (sched["id"],))
    sched = db.one("SELECT * FROM schedules WHERE id = ?", (sched["id"],))
    assert scheduling.run_schedule(db, sched, app.state.settings, force=True) == 2       # Updates: beide
    hosts = [db.get_host(win), db.get_host(lin)]
    rid = rollouts.start(db, "Aufräumen", "autoremove", {}, hosts, [{"group": "*", "delay_hours": 0, "batch": 0}],
                         "admin")
    assert [r["host_id"] for r in db.query("SELECT host_id FROM rollout_hosts WHERE rollout_id = ?", (rid,))] == [lin]
    assert "ausgelassen" in db.one("SELECT log FROM rollouts WHERE id = ?", (rid,))["log"]


def test_windows_accepts_verify_and_autoupdate_jobs(app, client, api):
    db = app.state.db
    win, a = win_host(app, client)
    lin, _ = linux_host(app, client)
    assert db.get_host(win)["autoupdate_enabled"] == 1
    r = api.post(f"/api/v1/hosts/{win}/jobs", json={"type": "verify", "params": {"services": ["W32Time"],
                                                                              "ports": [3389]}})
    assert r.status_code == 200, r.text
    changed = scheduling.set_os_autoupdate(db, "admin", False)
    assert {h["id"] for h in changed} >= {win}
    types = sorted(j["type"] for j in a.get("/api/v1/agent/jobs").json()["jobs"])
    assert types == ["autoupdate_set", "verify"]
