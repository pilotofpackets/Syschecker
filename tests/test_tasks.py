"""Server-Aufgaben: alles, was syschecker selbst ausführt, steht unter Jobs – mit Protokoll und Proxmox-Fehlern."""

import time

from syschecker_server import tasks, vmpolicy, vms
from test_vmpolicy import add_target, pve, wait_done  # noqa: F401  (Fixture)


def test_failed_plan_shows_up_under_jobs_with_proxmox_log(app, web, api, pve):
    db = app.state.db
    vms.sync_all(db, details=True)
    t1 = add_target(web, name="PBS", type="pve", storage="pbs")
    web.post("/vm-policies", data={"name": "test", "kind": "backup", "target": "all", "target1_id": t1,
                                   "time": "01:30", "days": ["1"], "enabled": "1"})
    pid = db.one("SELECT id FROM vm_policies")["id"]
    pve.fail.add("vzdump")
    web.post(f"/vm-policies/{pid}/run")
    assert "1 fehlgeschlagen" in wait_done(db, pid)
    for _ in range(50):
        t = db.one("SELECT * FROM tasks WHERE kind = 'vm_backup_plan'")
        if t and t["status"] != "running":
            break
        time.sleep(0.05)
    assert t["status"] == "failed" and t["created_by"] == "admin" and "1 fehlgeschlagen" in t["message"]
    assert "no space left on device" in t["output"]                 # Grund aus dem Proxmox-Protokoll
    assert "VM 100" in t["output"] and "FEHLER" in t["output"]
    jobs = web.get("/jobs").text
    assert f'href="/tasks/{t["id"]}"' in jobs and "VM-Sicherungsplan" in jobs
    assert f'href="/tasks/{t["id"]}"' in web.get("/jobs?status=failed").text
    assert f'href="/tasks/{t["id"]}"' not in web.get("/jobs?area=hosts").text
    page = web.get(f"/tasks/{t['id']}").text
    assert "no space left on device" in page and "Protokoll" in page
    assert f'/tasks/{t["id"]}' in web.get("/vm-policies").text                 # „Protokoll des Laufs“
    body = api.get(f"/api/v1/tasks/{t['id']}").json()
    assert body["kind_label"] == "VM-Sicherungsplan" and "no space" in body["output"]
    assert api.get("/api/v1/tasks", params={"status": "failed"}).json()[0]["id"] == t["id"]
    assert "output" not in api.get("/api/v1/tasks").json()[0]


def test_vm_actions_and_snapshots_are_tasks(app, web, pve):
    db = app.state.db
    vms.sync_all(db, details=True)
    cid = vms.proxmox.list_clusters(db)[0]["id"]
    web.post(f"/vms/{cid}/100/snapshot", data={"action": "create", "name": "vor-umbau", "description": "x"})
    web.post(f"/vms/{cid}/100/action", data={"action": "start"})
    rows = db.query("SELECT kind, title, status, created_by FROM tasks ORDER BY id")
    assert ("vm_snapshot", "success", "admin") in [(r["kind"], r["status"], r["created_by"]) for r in rows]
    assert any("Snapshot vor-umbau anlegen" in r["title"] for r in rows)


def test_track_records_errors_and_stale_runs(app):
    db = app.state.db
    try:
        with tasks.track(db, "vm_action", "kaputt", "anna"):
            raise ValueError("geht nicht\nzweite Zeile")
    except ValueError:
        pass
    t = tasks.recent(db)[0]
    assert t["status"] == "failed" and t["message"] == "geht nicht" and "zweite Zeile" in t["output"]
    tid = tasks.start(db, "server_backup", "alt")
    db.execute("UPDATE tasks SET started_at = 1 WHERE id = ?", (tid,))
    assert tasks.get(db, tid)["status"] == "running"          # sehr lang, aber mit Lebenszeichen: läuft noch
    from syschecker_server import runlock
    runlock.release(db, tasks.alive_lock(tid))                 # Prozess weg (Neustart): abgebrochen
    assert tasks.get(db, tid)["status"] == "cancelled"


def test_backup_once_is_a_task(app, web, pve):
    db = app.state.db
    vms.sync_all(db, details=True)
    t1 = add_target(web, name="PBS", type="pve", storage="pbs")
    vm = vms.get_vm(db, 1, 100) or db.one("SELECT * FROM proxmox_vms WHERE template = 0")
    vmpolicy.backup_once(db, vms.get_vm(db, vm["cluster_id"], vm["vmid"]), t1, None, "anna")
    for _ in range(100):
        t = db.one("SELECT * FROM tasks WHERE kind = 'vm_backup'")
        if t and t["status"] != "running":
            break
        time.sleep(0.05)
    assert t["status"] == "success" and t["created_by"] == "anna" and "gesichert auf pbs" in t["output"]


def test_jobs_show_exact_time_in_user_zone(app, web):
    """Jobs zeigen die genaue Uhrzeit (Zeitzone des Benutzers) statt „vor x min“."""
    import time as _t
    from datetime import datetime
    from zoneinfo import ZoneInfo
    from syschecker_server import tasks
    db = app.state.db
    tid = tasks.record(db, "vm_action", "VM 101 starten", True, "ok", by="admin")
    ts = db.one("SELECT started_at FROM tasks WHERE id = ?", (tid,))["started_at"]
    db.execute("UPDATE users SET timezone = 'Asia/Tokyo' WHERE username = 'admin'")
    page = web.get("/jobs?area=server").text
    want = datetime.fromtimestamp(ts, ZoneInfo("Asia/Tokyo"))
    today = datetime.fromtimestamp(_t.time(), ZoneInfo("Asia/Tokyo"))
    shown = want.strftime("%H:%M:%S") if want.date() == today.date() else want.strftime("%H:%M")
    assert shown in page and "gerade eben</div>" not in page


def test_task_api_lines_and_local_times(app, api):
    """GET /tasks/{id}: Protokoll mit Uhrzeiten (nicht „@<Unix-Zeit>“) und zeilenweise mit Stufe."""
    from syschecker_server import tasks
    db = app.state.db
    tid = tasks.start(db, "vm_backup", "VM 100 sichern", "admin")
    tasks.log_line(db, tid, "Ziel: Box")
    tasks.log_line(db, tid, "VM 100: FEHLER – kein Platz")
    tasks.log_line(db, tid, "WARNUNG – geholte Datei nicht gelöscht")
    tasks.finish(db, tid, False, "kein Platz")
    body = api.get(f"/api/v1/tasks/{tid}").json()
    assert "@" not in body["output"] and "Ziel: Box" in body["output"]
    assert [(x["text"], x["level"]) for x in body["lines"]] == [
        ("Ziel: Box", "info"), ("VM 100: FEHLER – kein Platz", "error"),
        ("WARNUNG – geholte Datei nicht gelöscht", "warning")]
    assert all(isinstance(x["ts"], int) for x in body["lines"]) and body["cancellable"] is False
