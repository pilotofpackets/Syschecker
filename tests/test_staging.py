"""Zwischenablage externer Ziele: Platz vorher prüfen, nach jeder Sicherung leeren, Reste finden, nichts Fremdes löschen."""

import time

import pytest

from syschecker_server import backuptargets, cleanup, proxmox, safety, staging, targetspace, vmpolicy, vms
from syschecker_server.proxmox import ProxmoxError
from test_vmpolicy import add_target, pve, wait_done  # noqa: F401 – Fixture

GIB = 1 << 30


def setup(app, web, pve):  # noqa: F811
    db = app.state.db
    vms.sync_all(db, details=True)
    pve.upload_hook.add("nas-b")
    tid = add_target(web, name="Box", type="restic", via_storage="nas-b", keep="7",
                     restic_repo="sftp://u1@nas.example.org//r", restic_sftp_pass="pw",
                     restic_known_host="ssh-ed25519 AAAAC3x", encrypt="on", encrypt_pass="r" * 16, encrypt_pass2="r" * 16)
    web.post("/vm-policies", data={"name": "Nachts", "kind": "backup", "target": "all", "target1_id": tid, "keep": "7",
                                   "time": "01:30", "days": list("1234567"), "enabled": "1"})
    pid = db.one("SELECT id FROM vm_policies")["id"]

    def run():
        db.execute("UPDATE vm_policies SET last_result = '', last_run = 0")
        web.post(f"/vm-policies/{pid}/run")
        res = wait_done(db, pid)
        log = db.one("SELECT output FROM tasks WHERE kind = 'vm_backup_plan' ORDER BY id DESC LIMIT 1")["output"]
        return res, log
    vmid = db.one("SELECT vmid FROM proxmox_vms WHERE template = 0")["vmid"]
    return db, tid, vmid, run


def dumps(pve):  # noqa: F811
    return [f for m, p, f in pve.calls if p == "/nodes/pve1/vzdump"]


def here(pve):  # noqa: F811
    return [b["volid"] for b in pve.backups if b["volid"].startswith("nas-b:")]


def test_emptied_after_success_and_failure(app, web, pve):  # noqa: F811
    db, tid, vmid, run = setup(app, web, pve)
    foreign = {"volid": f"nas-b:backup/vm/{vmid}/von-hand", "vmid": vmid, "ctime": 1750000000, "size": 5, "notes": ""}
    pve.backups.append(foreign)
    res, log = run()
    assert res.startswith("1 ok") and "Zwischenablage geleert" in log and here(pve) == [foreign["volid"]]
    pve.fail.add("upload")
    res, log = run()
    assert "1 fehlgeschlagen" in res and "Zwischenablage geleert" in log
    assert here(pve) == [foreign["volid"]]                    # der gescheiterte Upload lässt nichts liegen
    # Rest eines früheren Laufs (z. B. Stromausfall) geht vor der nächsten Sicherung weg
    pve.fail.clear()
    pve.backups.append({"volid": f"nas-b:backup/vm/{vmid}/alt", "vmid": vmid, "ctime": 1, "size": 7,
                        "notes": "syschecker-Plan Nachts"})
    run()
    assert here(pve) == [foreign["volid"]]


def test_no_backup_without_room(app, web, pve):  # noqa: F811
    db, tid, vmid, run = setup(app, web, pve)
    pve.staging_space = {"avail": 2 * GIB, "total": 100 * GIB}
    res, log = run()
    assert "1 fehlgeschlagen" in res and "zu wenig Platz" in log and "nicht gesichert" in log and not dumps(pve)
    pve.staging_space = {"avail": 60 * GIB, "total": 100 * GIB}
    assert run()[0].startswith("1 ok") and len(dumps(pve)) == 1
    # Größe der letzten Sicherung zählt mit: 55 GiB + 10 GiB Reserve passen nicht in 60 GiB
    backuptargets.save_inventory(db, tid, [{"vmid": vmid, "ts": 1, "size": 55 * GIB, "name": "x"}])
    res, log = run()
    assert "1 fehlgeschlagen" in res and len(dumps(pve)) == 1


def test_full_target_is_named_and_recorded(app, web, pve):  # noqa: F811
    db, tid, vmid, run = setup(app, web, pve)
    pve.fail.add("upload")
    pve.target_listing["nas-b"] = [f"syschecker-space: used={300 * GIB} total={320 * GIB} free={9 << 20} src=about"]
    res, log = run()
    assert "1 fehlgeschlagen" in res and "Ziel voll" in log
    st = targetspace.state(db, tid)
    assert st["free"] == 9 << 20 and st["level"] != "ok"           # auch ein gescheiterter Lauf meldet den Platz


def test_known_full_target_skips_remaining_vms(app, web, pve):  # noqa: F811
    db, tid, vmid, run = setup(app, web, pve)
    vm = dict(vms.get_vm(db, 1, vmid))
    client = vms._client_for(db, vm)
    p = {"name": "Nachts", "target1_id": tid, "target2_id": None, "keep": 7, "keep2": 7}
    with pytest.raises(ValueError, match="Ziel voll"):
        vmpolicy._backup(db, client, vm, p, free={tid: 5 << 20})
    assert not dumps(pve)


def test_sweep_and_manual_clear(app, web, api, pve):  # noqa: F811
    db, tid, vmid, run = setup(app, web, pve)
    own = {"volid": f"nas-b:backup/vm/{vmid}/rest", "vmid": vmid, "ctime": 1, "size": 3 * GIB, "notes": "syschecker-Plan Nachts"}
    only = dict(own, volid="nas-b:backup/vm/777/rest", vmid=777)              # am Ziel liegt davon nichts
    fetched = dict(own, volid=f"nas-b:backup/vm/{vmid}/geholt", notes="")
    net = dict(own, volid=f"nas-b:backup/vm/{vmid}/vorher", notes="syschecker: vor Neu-Aufsetzen von x")
    pve.backups += [own, only, fetched, net]
    backuptargets.save_inventory(db, tid, [{"vmid": vmid, "ts": 1, "size": 1, "name": "x"}])
    pve.active_tasks = [{"type": "vzdump"}]
    assert staging.sweep(db) == 0 and len(here(pve)) == 4                      # läuft etwas: nichts anfassen
    assert "danach noch einmal versuchen" in web.post(f"/vm-backup-targets/{tid}/staging/clear").text
    assert api.post(f"/api/v1/vm-backup-targets/{tid}/staging/clear").status_code == 409
    pve.active_tasks = []
    assert staging.sweep(db) == 1 and own["volid"] not in here(pve) and len(here(pve)) == 3
    assert staging.state(db, tid)["count"] == 3
    assert db.one("SELECT status FROM tasks WHERE kind = 'staging_clean'")["status"] == "success"
    page = web.get("/vm-policies").text
    assert "3 Sicherungen" in page and "Zwischenablage leeren" in page
    out = next(t for t in api.get("/api/v1/vm-backup-targets").json() if t["id"] == tid)
    assert out["staging"]["count"] == 3
    r = api.post(f"/api/v1/vm-backup-targets/{tid}/staging/clear").json()
    assert r["ok"] and r["staging"]["count"] == 0 and here(pve) == []
    page = web.get("/vm-policies").text
    assert 'leer <span class="muted">· Stand' in page and "Zwischenablage leeren" not in page


def test_storage_that_is_a_target_itself_is_never_emptied(app, web, pve):  # noqa: F811
    db, tid, vmid, run = setup(app, web, pve)
    add_target(web, name="NAS", type="pve", storage="nas-b")
    assert backuptargets.get(db, tid)["keep_local"] and "KEEPLOCAL=1" in backuptargets.install_script(backuptargets.get(db, tid))
    run()
    assert len(here(pve)) == 1
    assert staging.sweep(db) == 0 and len(here(pve)) == 1
    with pytest.raises(ValueError):
        staging.empty(db, backuptargets.get(db, tid), "admin")
    assert web.post(f"/vm-backup-targets/{tid}/staging/clear").status_code == 404


def test_safety_backup_prefers_real_storage_and_checks_room(app, web, pve, monkeypatch):  # noqa: F811
    db, tid, vmid, run = setup(app, web, pve)
    vm = vms.get_vm(db, 1, vmid)
    assert safety.backup_vm(db, dict(vm), "syschecker: vor Test") == "pbs"     # nicht die Zwischenablage
    cluster = proxmox.get_cluster(db, 1)
    monkeypatch.setattr(proxmox, "get_cluster", lambda *a: dict(cluster, backup_storage="nas-b"))
    pve.staging_space = {"avail": GIB, "total": 100 * GIB}
    with pytest.raises(ProxmoxError, match="zu wenig Platz"):
        safety.backup_vm(db, dict(vm), "syschecker: vor Test")


def test_old_rows_are_removed(app):
    db = app.state.db
    old = int(time.time()) - 800 * 86400
    db.execute("INSERT INTO vm_restores(cluster_id, vmid, name, volid, mode, status, message, log, started_at) "
               "VALUES(1, 1, 'x', 'v', 'new', 'ok', '', '', ?)", (old,))
    res = cleanup.cleanup(db)
    assert set(cleanup.RETENTION) <= set(res) and res["vm_restores"] == 1      # jede Tabelle wirklich bereinigt
