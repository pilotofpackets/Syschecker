"""Nach einem Neustart mitten in einer Aufgabe: Reste finden und aufräumen – Test-VMs, geholte Dateien –, nachprüfen,
nichts Fremdes anfassen und die Aufgabe als abgebrochen abschließen."""

from syschecker_server import recovery, restoretest, runlock, tasks, vmpolicy, vms
from test_restoretest_external import NAME, TNAME, mark_set_up, plan, setup
from test_vmpolicy import pve  # noqa: F401 – Fixture


def _dead(db, tid):
    """Aufgabe wie nach einem Neustart: Lebenszeichen weg, vor einer Weile begonnen."""
    runlock.release(db, tasks.alive_lock(tid))
    db.execute("UPDATE tasks SET started_at = started_at - 600 WHERE id = ?", (tid,))


def test_sweep_cleans_leftovers_of_interrupted_restore_test(app, web, client, pve):  # noqa: F811
    db, tid, hid, a = setup(app, web, client)
    cid = db.one("SELECT cluster_id FROM proxmox_vms WHERE vmid = 100")["cluster_id"]
    task = tasks.start(db, "vm_restore_test", "Plan „Test“", "admin", params={"policy_id": None})
    with tasks.bound(db, task):
        # markierte Test-VM, unmarkierte (Abbruch vor dem Markieren), fremde VM mit reservierter Nummer, Datei
        recovery.remember(db, "test_vm", cluster_id=cid, node="pve1", vmid=201, source_vmid=100, source_name="fremd01")
        recovery.remember(db, "test_vm", cluster_id=cid, node="pve1", vmid=202, source_vmid=100, source_name="fremd01")
        recovery.remember(db, "test_vm", cluster_id=cid, node="pve1", vmid=203, source_vmid=100, source_name="fremd01")
        recovery.remember(db, "test_vm", cluster_id=cid, node="pve1", vmid=204, source_vmid=100, source_name="fremd01")
        recovery.remember(db, "fetched_file", cluster_id=cid, node="pve1", storage="box-up",
                          volid=f"box-up:backup/{TNAME}")
        recovery.remember(db, "fetched_file", cluster_id=cid, node="pve1", storage="box-up",
                          volid=f"box-up:backup/{NAME}")                        # echte Sicherung (alter Agent)
    pve.vms[201] = {"name": "restoretest-100", "status": "running", "config": {"tags": restoretest.MARK}}
    pve.vms[202] = {"name": "fremd01", "status": "stopped", "config": {"name": "fremd01"}}
    pve.vms[203] = {"name": "jemand-anders", "status": "running", "config": {"name": "jemand-anders"}}
    pve.vms[204] = {"name": "fremd01", "status": "stopped", "config": {"name": "fremd01", "lock": "create"}}
    pve.volumes["box-up"] = [f"box-up:backup/{TNAME}", f"box-up:backup/{NAME}"]
    # Aufgabe lebt noch: nichts anfassen
    assert recovery.sweep(db) == 0 and 201 in pve.vms
    _dead(db, task)
    recovery.sweep(db)
    assert 201 not in pve.vms and 202 not in pve.vms                     # Test-VMs weg (nachgeprüft)
    assert 203 in pve.vms                                                # fremde VM: nie angefasst
    assert 204 in pve.vms                                                # wird noch zurückgespielt: warten
    assert pve.volumes["box-up"] == [f"box-up:backup/{NAME}"]            # nur die Test-Datei gelöscht
    t = tasks.get(db, task)
    assert t["status"] == "cancelled" and "Reste siehe Protokoll" in t["message"]
    out = t["output"]
    assert "syschecker wurde während der Aufgabe neu gestartet" in out
    assert "Test-VM 201 (Kopie von VM 100) gelöscht – nachgeprüft, weg" in out
    assert "Test-VM 203: trägt weder den Test-Tag noch den Namen der Original-VM – NICHT gelöscht" in out
    assert "Test-VM 204: Proxmox spielt sie noch zurück" in out
    assert f"box-up:backup/{NAME}: keine Test-Datei – nicht gelöscht" in out
    left = [(r["kind"], r["vmid"]) for r in recovery.pending(db)]
    assert left == [("test_vm", 204)]                                    # beim nächsten Lauf wieder dran
    pve.vms[204]["config"].pop("lock")
    recovery.sweep(db)
    assert 204 not in pve.vms and recovery.pending(db) == []


def test_sweep_marks_dead_backup_and_reports_proxmox_state(app, web, client, pve):  # noqa: F811
    db = app.state.db
    vms.sync_all(db, details=True)
    cid = db.one("SELECT cluster_id FROM proxmox_vms WHERE vmid = 100")["cluster_id"]
    task = tasks.start(db, "vm_backup_plan", "Plan „Nachts“", "Zeitplan")
    pve.running.add("UPID:pve1:vzdump100:pbs")
    tasks.add_param(db, task, "upids", {"cluster_id": cid, "node": "pve1", "upid": "UPID:pve1:vzdump100:pbs",
                                        "what": "Sicherung VM 100 → pbs"})
    _dead(db, task)
    recovery.sweep(db)
    t = tasks.get(db, task)
    assert t["status"] == "cancelled"
    assert "Sicherung VM 100 → pbs: läuft auf Proxmox weiter" in t["output"]


def test_restore_test_with_old_agent_never_deletes_local_backup(app, web, client, pve, monkeypatch):  # noqa: F811
    db, tid, hid, a = setup(app, web, client)
    mark_set_up(db, tid, hid)
    monkeypatch.setattr(restoretest, "_sleep", lambda s: None)

    def old_agent(db_, jid, timeout=0):
        a.get("/api/v1/agent/jobs")
        a.post(f"/api/v1/agent/jobs/{jid}", json={"status": "success", "exit_code": 0, "output":
                                                    f"syschecker-fetch: OK {NAME} 4096 (lag schon in der Zwischenablage)\n"})
        return db_.get_job(jid)
    monkeypatch.setattr(restoretest, "_wait_job", old_agent)
    assert vmpolicy.run(db, plan(db, tid)) == (0, 1)
    msg = db.one("SELECT message FROM vm_restore_tests ORDER BY id DESC")["message"]
    assert "nicht vom Ziel „Box“ geholt" in msg and "Agent auf dem Node aktualisieren" in msg
    assert not pve.deleted_volumes and not pve.restores                  # nichts gelöscht, nichts getestet
    assert recovery.pending(db) == []
