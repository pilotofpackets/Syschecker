"""Gesperrte VM (Backup läuft …): Update-Job wartet statt zu scheitern und läuft, sobald die Sperre weg ist."""

import time

from syschecker_server import safety, updateguard
from test_safety import poll, snap_names, vm_host, wait_job
from test_updateguard import container
from test_vms import pve  # noqa: F401,F811  (Fixture)


def settle(db, jid, tries=100):
    """Bis der Snapshot-Versuch im Hintergrund fertig ist (nicht mehr „pending“)."""
    return wait_job(db, jid, lambda j: (j.get("pre_snapshot") or "") != "pending", tries)


def test_lock_from_error_and_texts():
    assert safety.lock_from_error("Proxmox-Aufgabe fehlgeschlagen: VM is locked (backup)\nTASK ERROR: …") == "backup"
    assert safety.lock_from_error("CT is locked (snapshot-delete)") == "snapshot-delete"
    assert safety.lock_from_error("can't lock file '/var/lock/qemu-server/lock-100.conf' - got timeout") == "config"
    assert safety.lock_from_error("snapshot feature is not available") == ""
    assert safety.lock_text("backup") == "Backup läuft" and safety.lock_text("xyz") == "xyz"


def test_update_waits_for_backup_then_runs(app, client, web, pve):
    db = app.state.db
    hid, a = vm_host(app, client)
    pve.vms[100]["config"]["lock"] = "backup"                      # vzdump läuft gerade
    jid = db.create_job(hid, "upgrade", {"security_only": True}, "Zeitplan: Sicherheitsupdates")
    assert a.get("/api/v1/agent/jobs").json()["jobs"] == []
    job = settle(db, jid)
    assert job["status"] == "pending" and job["pre_snapshot"] == "waiting:backup" and job["lock_wait_since"]
    assert not [n for n in snap_names(pve) if n.startswith("sc-auto-")]          # nichts angefasst
    assert "VM gesperrt (Backup läuft)" in safety.job_note(job)
    assert "Update folgt automatisch" in web.get(f"/jobs/{jid}").text
    listed = next(j for j in web.get(f"/api/v1/jobs?host_id={hid}").json() if j["id"] == jid)   # für die App
    assert listed["pre_snapshot"] == "waiting:backup" and listed["lock_wait_since"] and \
        "seit" in listed["snapshot_note"]
    # gleich wieder gefragt: noch nicht neu versuchen (alle 2 min), auch wenn die Sperre schon weg ist
    del pve.vms[100]["config"]["lock"]
    assert a.get("/api/v1/agent/jobs").json()["jobs"] == []
    assert db.get_job(jid)["pre_snapshot"] == "waiting:backup"
    # zwei Minuten später: Snapshot, dann wird das Update ausgeliefert
    db.execute("UPDATE jobs SET pre_snapshot_at = pre_snapshot_at - ? WHERE id = ?", (safety.LOCK_RETRY + 5, jid))
    jobs = poll(a)
    assert [j["id"] for j in jobs] == [jid]
    job = db.get_job(jid)
    assert job["status"] == "running" and job["pre_snapshot"].startswith("ok:sc-auto-")


def test_still_locked_retries_and_gives_up_after_limit(app, client, web, pve):
    db = app.state.db
    hid, a = vm_host(app, client)
    pve.vms[100]["config"]["lock"] = "backup"
    jid = db.create_job(hid, "upgrade", {}, "admin")
    a.get("/api/v1/agent/jobs")
    since = settle(db, jid)["lock_wait_since"]
    # nächster Versuch: weiter gesperrt -> wartet weiter, Beginn des Wartens bleibt
    db.execute("UPDATE jobs SET pre_snapshot_at = pre_snapshot_at - ?, lock_wait_since = lock_wait_since - 10 "
               "WHERE id = ?", (safety.LOCK_RETRY + 5, jid))
    assert a.get("/api/v1/agent/jobs").json()["jobs"] == []
    job = settle(db, jid)
    assert job["pre_snapshot"] == "waiting:backup" and job["lock_wait_since"] == since - 10
    # nach der Höchstdauer: aufgeben, mit Erklärung
    db.execute("UPDATE jobs SET lock_wait_since = ?, pre_snapshot_at = ? WHERE id = ?",
               (int(time.time()) - safety.LOCK_WAIT - 60, int(time.time()) - safety.LOCK_RETRY - 5, jid))
    assert a.get("/api/v1/agent/jobs").json()["jobs"] == []
    job = db.get_job(jid)
    assert job["status"] == "failed" and "Stunden lang gesperrt (Backup läuft)" in job["output"]
    assert "NICHT" in job["output"]


def test_lock_reported_by_snapshot_task_waits_too(app, client, web, pve):
    """Sperre erst beim Snapshot (Backup startet genau dazwischen): auch dann warten statt scheitern."""
    db = app.state.db
    hid, a = vm_host(app, client)

    class Tasks(dict):                       # Proxmox meldet die Sperre erst in der Snapshot-Aufgabe
        def __setitem__(self, k, v):
            dict.__setitem__(self, k, "VM is locked (backup)" if v == "snapshot feature is not available" else v)
    pve.tasks = Tasks(pve.tasks)
    pve.fail.add("snapshot")
    jid = db.create_job(hid, "upgrade", {}, "admin")
    a.get("/api/v1/agent/jobs")
    job = settle(db, jid)
    assert job["status"] == "pending" and job["pre_snapshot"] == "waiting:backup", job


def test_checked_update_waits_for_lock(app, client, pve):
    db = app.state.db
    hid, a = vm_host(app, client)
    container(db, hid, "shop-web-1", "shop")
    pve.vms[100]["config"]["lock"] = "backup"
    jid = db.create_job(hid, "compose_update", {"project": "shop"}, "admin")
    assert a.get("/api/v1/agent/jobs").json()["jobs"] == []
    job = settle(db, jid)
    assert job["status"] == "pending" and job["pre_snapshot"] == "waiting:backup"
    assert updateguard.for_job(db, jid) is None                     # neuer Anlauf später
    del pve.vms[100]["config"]["lock"]
    db.execute("UPDATE jobs SET pre_snapshot_at = pre_snapshot_at - ? WHERE id = ?", (safety.LOCK_RETRY + 5, jid))
    assert [j["id"] for j in poll(a)] == [jid]
    assert db.get_job(jid)["pre_snapshot"].startswith("guard:sc-guard-")


def test_old_lock_failures_are_retried_once(app, client, web, pve):
    """Vor dem Warten gescheiterte Updates („VM is locked (backup)“) legt syschecker einmal neu an."""
    db = app.state.db
    hid, a = vm_host(app, client)
    msg = "Proxmox-Aufgabe fehlgeschlagen: VM is locked (backup)\nTASK ERROR: VM is locked (backup)"

    def failed_job(params, pre=None):
        jid = db.create_job(hid, "upgrade", params, "Zeitplan: Sicherheitsupdates jede Nacht")
        db.execute("UPDATE jobs SET status = 'failed', finished_at = ?, pre_snapshot = ?, output = ? WHERE id = ?",
                   (int(time.time()) - 3600, pre or f"failed:{msg}", "Snapshot vor dem Update fehlgeschlagen – "
                    f"das Update wurde NICHT ausgeführt.\n\n{msg}", jid))
        return jid
    old = failed_job({"security_only": True})
    other = failed_job({"packages": ["htop"]}, pre="failed:snapshot feature is not available")   # anderer Grund
    other_out = db.get_job(other)
    db.execute("UPDATE jobs SET output = 'snapshot feature is not available' WHERE id = ?", (other,))
    expired = failed_job({"security_only": False}, pre="failed:VM gesperrt (backup)")             # nach 8 h aufgegeben
    db.execute("UPDATE jobs SET output = 'Die VM war 8 Stunden lang gesperrt (Backup läuft)' WHERE id = ?", (expired,))
    assert other_out
    new = safety.retry_locked_failures(db)
    assert len(new) == 1
    job = db.get_job(new[0])
    assert job["status"] == "pending" and job["params"] == {"security_only": True} and f"#{old}" in job["created_by"]
    assert db.get_job(old)["auto_retry_id"] == new[0]
    assert "automatisch mit" in web.get(f"/jobs/{old}").text
    assert safety.retry_locked_failures(db) == []                             # nur einmal
    # läuft die Wiederholung durch, gilt der alte Fehlschlag als erledigt
    assert [j["id"] for j in poll(a)] == new
    a.post(f"/api/v1/agent/jobs/{new[0]}", json={"status": "success", "exit_code": 0, "output": "ok"})
    assert db.get_job(old)["resolved_by"] == new[0]
    # schon nachgeholt (z. B. Zeitplan der nächsten Nacht): kein weiterer Job
    old2 = failed_job({"security_only": True, "x": 1})
    later = db.create_job(hid, "upgrade", {"security_only": True, "x": 1}, "Zeitplan")
    assert safety.retry_locked_failures(db) == [] and db.get_job(old2)["auto_retry_id"] == later
