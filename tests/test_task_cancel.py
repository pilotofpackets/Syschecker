"""Sicherung abbrechen: laufende Proxmox-Sicherung wird gestoppt, übrige VMs kommen nicht mehr dran."""

import time

from syschecker_server import tasks, vms
from test_vmpolicy import add_target, pve, wait_done  # noqa: F401 – Fixture


def _wait(cond, what):
    for _ in range(300):
        if cond():
            return
        time.sleep(0.05)
    raise AssertionError(what)


def test_cancel_running_backup_plan(app, web, api, pve):  # noqa: F811
    db = app.state.db
    pve.vms[101] = {"name": "zweite", "template": 0, "status": "running", "config": {}}
    vms.sync_all(db, details=True)
    t1 = add_target(web, name="PBS", type="pve", storage="pbs")
    web.post("/vm-policies", data={"name": "Nachts", "kind": "backup", "target": "all", "target1_id": t1,
                                   "keep": "7", "time": "01:30", "days": list("1234567"), "enabled": "1"})
    pid = db.one("SELECT id FROM vm_policies")["id"]
    pve.hold = {"vzdump"}                                  # Sicherung läuft, bis sie gestoppt wird
    web.post(f"/vm-policies/{pid}/run")
    _wait(lambda: pve.running, "vzdump nicht gestartet")
    tid = db.one("SELECT last_task_id FROM vm_policies WHERE id = ?", (pid,))["last_task_id"]
    # sichtbar: Knopf auf der Aufgabe, in Jobs und auf der Seite der Pläne
    assert f'action="/tasks/{tid}/cancel"' in web.get(f"/tasks/{tid}").text
    assert f'action="/tasks/{tid}/cancel"' in web.get("/jobs?area=server").text
    assert f'action="/tasks/{tid}/cancel"' in web.get("/vm-policies").text
    r = web.post(f"/tasks/{tid}/cancel")
    assert "Abbruch angefordert" in r.text
    assert wait_done(db, pid)
    _wait(lambda: tasks.get(db, tid)["status"] != "running", "Aufgabe läuft weiter")
    t = tasks.get(db, tid)
    assert t["status"] == "cancelled" and t["message"].startswith("abgebrochen")
    assert len(pve.stopped) == 1 and "vzdump100" in pve.stopped[0]       # die laufende Sicherung gestoppt …
    dumps = [f for m, p, f in pve.calls if p == "/nodes/pve1/vzdump"]
    assert [d["vmid"] for d in dumps] == ["100"]                          # … und VM 101 gar nicht mehr begonnen
    assert "Abbruch angefordert von admin" in t["output"] and "nicht mehr bearbeitet: 101" in t["output"]
    assert not tasks.get(db, tid)["cancellable"]
    # fertige oder nicht abbrechbare Aufgaben: kein Abbruch
    assert api.post(f"/api/v1/tasks/{tid}/cancel").status_code == 409
    other = tasks.start(db, "vm_move", "VM verschieben", "admin")
    assert api.post(f"/api/v1/tasks/{other}/cancel").status_code == 409
    assert not tasks.get(db, other)["cancellable"]


def test_cancel_api_for_backup_now(app, web, api, pve):  # noqa: F811
    db = app.state.db
    vms.sync_all(db, details=True)
    t1 = add_target(web, name="PBS", type="pve", storage="pbs")
    pve.hold = {"vzdump"}
    vm = db.one("SELECT cluster_id, vmid FROM proxmox_vms WHERE vmid = 100")
    r = api.post(f"/api/v1/proxmox/vms/{vm['cluster_id']}/100/backup", json={"target1_id": t1})
    assert r.status_code in (200, 202), r.text
    _wait(lambda: pve.running, "vzdump nicht gestartet")
    tid = db.one("SELECT task_id FROM vm_backup_now ORDER BY id DESC")["task_id"]
    assert f'action="/tasks/{tid}/cancel"' in web.get("/vm-policies").text
    assert api.post(f"/api/v1/tasks/{tid}/cancel").json() == {"ok": True, "task_id": tid}
    _wait(lambda: tasks.get(db, tid)["status"] != "running", "Aufgabe läuft weiter")
    assert tasks.get(db, tid)["status"] == "cancelled" and pve.stopped
    assert db.one("SELECT state FROM vm_backup_now ORDER BY id DESC")["state"] == "failed"
