"""Sicherheitsnetz: Snapshot vor Updates, Backup vor dem Neu-Aufsetzen (gegen nachgebaute Proxmox-API)."""

import json
import time

from fastapi.testclient import TestClient

from conftest import enroll, make_report
from syschecker_server import safety, vms
from test_plans import plan_form
from test_vms import pve  # noqa: F401  (Fixture)


def vm_host(app, client, name="fremd01", mac="bc:24:11:aa:00:64"):
    creds = enroll(client, name)
    a = TestClient(app)
    a.headers["Authorization"] = f"Bearer {creds['agent_token']}"
    rep = make_report(name)
    rep["network"][0]["mac"] = mac
    a.post("/api/v1/agent/report", json=rep)
    vms.sync_all(app.state.db, details=True)
    return creds["host_id"], a


def poll(a, want=1, tries=100):
    for _ in range(tries):
        jobs = a.get("/api/v1/agent/jobs").json()["jobs"]
        if len(jobs) >= want:
            return jobs
        time.sleep(0.05)
    return []


def wait_job(db, job_id, cond, tries=100):
    for _ in range(tries):
        job = db.get_job(job_id)
        if cond(job):
            return job
        time.sleep(0.05)
    return db.get_job(job_id)


def snap_names(pve, vmid=100):
    return [s["name"] for s in pve.vms[vmid].get("snapshots", [])]


def test_snapshot_before_update_then_deliver(app, client, web, pve):
    db = app.state.db
    hid, a = vm_host(app, client)
    j1 = db.create_job(hid, "upgrade", {}, "admin")
    assert a.get("/api/v1/agent/jobs").json()["jobs"] == []           # erst Snapshot
    jobs = poll(a)
    assert [j["id"] for j in jobs] == [j1]
    job = db.get_job(j1)
    name = job["pre_snapshot"][3:]
    assert job["pre_snapshot"].startswith("ok:sc-auto-") and name in snap_names(pve)
    assert "vor-update" in snap_names(pve)                             # fremde Snapshots bleiben
    desc = next(s["description"] for s in pve.vms[100]["snapshots"] if s["name"] == name)
    assert f"Job #{j1}" in desc
    assert name in web.get(f"/jobs/{j1}").text
    # zweites Update kurz danach: gleicher Snapshot, sofort ausgeliefert
    j2 = db.create_job(hid, "install", {"packages": ["htop"]}, "admin")
    assert [j["id"] for j in a.get("/api/v1/agent/jobs").json()["jobs"]] == [j2]
    assert db.get_job(j2)["pre_snapshot"] == f"reused:{name}"
    assert len([n for n in snap_names(pve) if n.startswith("sc-auto-")]) == 1
    # andere Jobs brauchen keinen Snapshot
    j3 = db.create_job(hid, "refresh", {}, "admin")
    assert [j["id"] for j in a.get("/api/v1/agent/jobs").json()["jobs"]] == [j3]
    # VM-Seite kennzeichnet automatische Snapshots
    cid = vms.proxmox.list_clusters(db)[0]["id"]
    vms.sync_all(db, details=True)
    assert "automatisch vor Update" in web.get(f"/vms/{cid}/100").text


def test_snapshot_failure_blocks_update(app, client, web, pve):
    db = app.state.db
    hid, a = vm_host(app, client)
    pve.fail.add("snapshot")
    j1 = db.create_job(hid, "upgrade", {}, "admin")
    assert a.get("/api/v1/agent/jobs").json()["jobs"] == []
    job = wait_job(db, j1, lambda j: j["status"] != "pending")
    assert job["status"] == "failed" and "NICHT ausgeführt" in job["output"]
    assert "snapshot feature is not available" in job["output"]
    assert poll(a, tries=5) == []
    assert "Snapshot fehlgeschlagen" in web.get(f"/hosts/{hid}?tab=jobs").text
    # „trotzdem ausführen“
    web.post("/settings/proxmox/safety", data={"snapshot": "1", "keep": "3", "max_days": "14", "on_error": "continue",
                                              "backup_rebuild": "1"})
    j2 = db.create_job(hid, "upgrade", {}, "admin")
    assert [j["id"] for j in poll(a)] == [j2]
    assert db.get_job(j2)["pre_snapshot"].startswith("failed:")


def test_no_snapshot_for_plain_hosts_or_when_disabled(app, client, web, pve):
    db = app.state.db
    creds = enroll(client, "blech01")                                   # keine VM
    a = TestClient(app)
    a.headers["Authorization"] = f"Bearer {creds['agent_token']}"
    j = db.create_job(creds["host_id"], "upgrade", {}, "admin")
    assert [x["id"] for x in a.get("/api/v1/agent/jobs").json()["jobs"]] == [j]
    hid, b = vm_host(app, client)
    web.post("/settings/proxmox/safety", data={"keep": "3", "max_days": "14", "on_error": "block"})
    assert safety.config(db)["snapshot"] is False and safety.config(db)["backup_rebuild"] is False
    j = db.create_job(hid, "upgrade", {}, "admin")
    assert [x["id"] for x in b.get("/api/v1/agent/jobs").json()["jobs"]] == [j]
    assert not [n for n in snap_names(pve) if n.startswith("sc-auto-")]


def test_prune_keeps_count_and_age(app, client, web, pve):
    db = app.state.db
    old = time.time() - 30 * 86400
    pve.vms[100]["snapshots"] += [{"name": f"sc-auto-2026010{i}-030000", "snaptime": old + i} for i in range(1, 4)]
    hid, a = vm_host(app, client)
    web.post("/settings/proxmox/safety", data={"snapshot": "1", "keep": "2", "max_days": "0", "on_error": "block"})
    db.create_job(hid, "upgrade", {}, "admin")
    assert poll(a)
    for _ in range(50):
        if len([n for n in snap_names(pve) if n.startswith("sc-auto-")]) == 2:
            break
        time.sleep(0.05)
    auto = [n for n in snap_names(pve) if n.startswith("sc-auto-")]
    assert auto[0] == "sc-auto-20260103-030000" and len(auto) == 2 and "vor-update" in snap_names(pve)
    # Höchstalter: abgelaufene automatische Snapshots werden beim Abgleich gelöscht
    web.post("/settings/proxmox/safety", data={"snapshot": "1", "keep": "2", "max_days": "14", "on_error": "block"})
    vms.sync_all(db, details=True)
    assert safety.prune_expired(db) == 1
    assert [n for n in snap_names(pve) if n.startswith("sc-auto-")] == auto[1:]
    assert "vor-update" in snap_names(pve)


def _app01(db, web):
    r = web.post("/plans", data=plan_form(method="proxmox", hostname="app01", px_node="pve1", px_template="9000"),
                 follow_redirects=False)
    pid = int(r.headers["location"].split("/")[2].split("?")[0])
    for _ in range(100):
        if db.get_plan(pid)["status"] == "installiert":
            break
        time.sleep(0.1)
    vms.sync_all(db, details=True)
    return pid, vms.proxmox.list_clusters(db)[0]["id"]


def test_backup_before_rebuild(app, client, web, pve):
    db = app.state.db
    pid, cid = _app01(db, web)
    page = web.get(f"/vms/{cid}/123").text
    assert 'name="backup" value="1" checked' in page
    # Backup schlägt fehl -> VM bleibt
    pve.fail.add("vzdump")
    web.post(f"/vms/{cid}/123/rebuild", data={"confirm_name": "app01", "backup": "1"})
    for _ in range(100):
        if "NICHT gelöscht" in (db.get_plan(pid)["log"] or ""):
            break
        time.sleep(0.05)
    assert "NICHT gelöscht" in db.get_plan(pid)["log"] and 123 in pve.vms
    dump = [c for c in pve.calls if c[1] == "/nodes/pve1/vzdump"][-1][2]
    assert dump["vmid"] == "123" and dump["storage"] == "pbs" and dump["prune-backups"] == "keep-all=1"
    assert "compress" not in dump                                       # PBS komprimiert selbst
    # Backup klappt -> neu aufsetzen
    pve.fail.clear()
    web.post(f"/vms/{cid}/123/rebuild", data={"confirm_name": "app01", "backup": "1"})
    for _ in range(150):
        row = db.get_plan(pid)
        if row["plan"]["proxmox"].get("vmid") == 124 and row["status"] == "installiert":
            break
        time.sleep(0.1)
    assert 123 not in pve.vms and 124 in pve.vms, db.get_plan(pid)["log"]
    assert any(b["volid"].startswith("pbs:backup/vm/123/") for b in pve.backups)
    assert "Backup von VM 123 auf pbs fertig" in db.get_plan(pid)["log"]


def test_rebuild_api_without_backup(app, api, web, pve):
    db = app.state.db
    pid, cid = _app01(db, web)
    calls = len(pve.calls)
    r = api.post(f"/api/v1/vms/{pid}/rebuild", json={"backup": False})
    assert r.status_code == 200 and r.json()["backup"] is False
    for _ in range(150):
        if 124 in pve.vms:
            break
        time.sleep(0.1)
    assert 124 in pve.vms and not [c for c in pve.calls[calls:] if c[1] == "/nodes/pve1/vzdump"]
    assert json.loads(db.get_setting("pve_safety") or "{}") == {}       # nichts verstellt
