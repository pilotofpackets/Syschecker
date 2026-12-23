"""Sicherungs-Übersicht: jede VM nach der 3-2-1-Regel (Plan, aktuell, 2 Orte, außer Haus, geprüft, getestet)."""

import json
import shutil
import time

import pytest

from fake_pve import FakePve
from syschecker_server import backupcover, vms
from test_plans import configure_pve


@pytest.fixture
def pve(tmp_path, web):
    if not shutil.which("openssl"):
        pytest.skip("openssl fehlt")
    f = FakePve(tmp_path)
    configure_pve(web, f)
    yield f
    f.close()


def _vm(db):
    return db.one("SELECT * FROM proxmox_vms WHERE template = 0")


def _set_backups(db, vm, *storages_ages):
    now = time.time()
    b = [{"storage": st, "time": int(now - age * 86400), "size": 1 << 30, "volid": f"{st}:backup/x{i}"}
         for i, (st, age) in enumerate(storages_ages)]
    db.execute("UPDATE proxmox_vms SET backups_json = ? WHERE cluster_id = ? AND vmid = ?",
               (json.dumps(b), vm["cluster_id"], vm["vmid"]))


def test_rating_from_unprotected_to_complete(app, web, pve):
    db = app.state.db
    vms.sync_all(db, details=True)
    vm = _vm(db)
    _set_backups(db, vm, ("pbs", 30))
    row = backupcover.overview(db)["vms"][0]
    assert row["state"] == "crit" and any("in keinem Sicherungsplan" in g for g in row["gaps"])
    assert {c["key"]: c["state"] for c in row["checks"]}["fresh"] == "crit"
    # Plan mit zweitem Ort, frische Sicherungen an zwei Orten, erfolgreicher Lauf an den zweiten Ort
    for name, st in (("PBS", "pbs"), ("NAS B", "nas-b")):
        web.post("/vm-backup-targets", data={"name": name, "type": "pve", "storage": st})
    web.post("/vm-policies", data={"name": "Nachts", "kind": "backup", "target": "all", "target1_id": "1",
                                   "target2_id": "2", "keep": "7", "keep2": "7", "time": "01:00",
                                   "days": list("1234567"), "enabled": "1"})
    pid = db.one("SELECT id FROM vm_policies")["id"]
    _set_backups(db, vm, ("pbs", 0.5), ("nas-b", 0.5))
    row = backupcover.overview(db)["vms"][0]
    assert {c["key"]: c["state"] for c in row["checks"]}["offsite"] == "warn"      # noch kein Lauf an den 2. Ort
    db.execute("INSERT INTO vm_policy_runs(policy_id, ts, vm, ok, message) VALUES(?, ?, ?, 1, 'ok')",
               (pid, int(time.time()) - 3600, f"Standort A/{vm['vmid']} {vm['name']}"))
    data = backupcover.overview(db)
    row = data["vms"][0]
    states = {c["key"]: c["state"] for c in row["checks"]}
    assert row["state"] == "ok" and states["places"] == "ok" and states["offsite"] == "ok", row["gaps"]
    assert states["verified"] == "" and states["restored"] == ""                    # nur Hinweise
    assert data["counts"]["ok"] == 1 and data["counts"]["offsite"] == 1
    # fehlgeschlagener Wiederherstellungstest macht die VM kritisch
    db.execute("INSERT INTO vm_restore_tests(cluster_id, vmid, name, ts, ok, message, backup_time, volid, duration) "
               "VALUES(?, ?, ?, ?, 0, 'bootet nicht', 0, '', 10)", (vm["cluster_id"], vm["vmid"], vm["name"], int(time.time())))
    assert backupcover.overview(db)["vms"][0]["state"] == "crit"
    # bewusst ausgenommen
    db.execute("UPDATE proxmox_vms SET tags = 'no-backup'")
    assert backupcover.overview(db)["vms"][0]["state"] == "exempt"


def test_page_and_api(app, web, api, pve):
    vms.sync_all(app.state.db, details=True)
    page = web.get("/backups").text
    assert "Sicherungs-Übersicht" in page and "3-2-1" in page and 'class="cpills"' in page
    assert web.get("/backups?show=crit").status_code == 200
    data = api.get("/api/v1/backups/coverage").json()
    assert data["counts"]["all"] == 1 and data["vms"][0]["checks"][0]["key"] == "plan"
    assert 'href="/backups"' in web.get("/dashboard").text                       # im Menü


def test_external_target_only_counts(app, web, pve):
    """Restic als einziges Ziel: die Datei in der Zwischenablage ist nach dem Upload weg, Proxmox kennt keine
    Sicherung – trotzdem ist die VM gesichert und außer Haus (nicht „nie gesichert“)."""
    from syschecker_server import backuptargets, vmbackup
    db = app.state.db
    vms.sync_all(db, details=True)
    vm = _vm(db)
    _set_backups(db, vm)                                   # in Proxmox: nichts
    web.post("/vm-backup-targets", data={
        "name": "Storage Box", "type": "restic", "via_storage": "cloud-backup", "keep": "7",
        "restic_repo": "sftp://u1@u1.your-storagebox.de:23//home/restic", "restic_sftp_pass": "pw",
        "restic_known_host": "ssh-ed25519 AAAAC3box\nssh-rsa AAAAB3box", "encrypt": "on",
        "encrypt_pass": "r" * 16, "encrypt_pass2": "r" * 16})
    tid = backuptargets.by_name(db, "Storage Box")["id"]
    web.post("/vm-policies", data={"name": "test", "kind": "backup", "target": "all", "target1_id": str(tid),
                                   "keep": "7", "time": "01:30", "days": list("1234567"), "enabled": "1"})
    pid = db.one("SELECT id FROM vm_policies")["id"]
    row = backupcover.overview(db)["vms"][0]
    assert {c["key"]: c["state"] for c in row["checks"]}["fresh"] == "crit"         # noch kein Lauf
    db.execute("INSERT INTO vm_policy_runs(policy_id, ts, vm, ok, message) VALUES(?, ?, ?, 1, 'ok')",
               (pid, int(time.time()) - 18 * 3600, f"Standort A/{vm['vmid']} {vm['name']}"))
    row = backupcover.overview(db)["vms"][0]
    states = {c["key"]: c["state"] for c in row["checks"]}
    assert states["fresh"] == "ok" and states["offsite"] == "ok", row["gaps"]
    assert row["last_storage"] == "Storage Box" and "noch nie gesichert" not in " ".join(row["gaps"])
    # die lokale Kopie in der Zwischenablage (cloud-backup) ist kein zweiter Ort: Storage Box allein = 1 Ort
    _set_backups(db, vm, ("cloud-backup", 0.25))
    row = backupcover.overview(db)["vms"][0]
    places = next(c for c in row["checks"] if c["key"] == "places")
    assert places["state"] == "warn" and places["detail"] == "bisher nur an einem (Storage Box)"
    # … und nie „letzte Sicherung“: neuer als am Ziel heißt, der Upload ist gescheitert (oder läuft noch)
    assert row["last_storage"] == "Storage Box" and row["waiting"]["storage"] == "cloud-backup"
    fresh = next(c for c in row["checks"] if c["key"] == "fresh")
    assert fresh["state"] == "warn" and "nicht am Ziel angekommen" in fresh["detail"]
    assert "cloud-backup ·" not in web.get("/backups").text
    v = vms.get_vm(db, vm["cluster_id"], vm["vmid"])
    assert v["last_backup"]["external"] and v["last_backup"]["storage"] == "externes Ziel" and len(v["backups"]) == 1
    # nur in der Zwischenablage, nie am Ziel angekommen: nicht gesichert – mit Alarm
    db.execute("DELETE FROM vm_policy_runs")
    row = backupcover.overview(db)["vms"][0]
    fresh = next(c for c in row["checks"] if c["key"] == "fresh")
    assert fresh["state"] == "crit" and "am Ziel ist nichts angekommen" in fresh["detail"] and row["last"] is None
    cfg = dict(vmbackup.health.config(db), vm_backup_days=2)
    assert any(v["vmid"] == vm["vmid"] for v in vmbackup.evaluate(db, cfg))
    assert "noch nie gesichert" in web.get("/backups").text
    # ist der Storage zugleich selbst ein Ziel, zählt er als Ort
    web.post("/vm-backup-targets", data={"name": "Lokal", "type": "pve", "storage": "cloud-backup"})
    row = backupcover.overview(db)["vms"][0]
    assert row["last_storage"] == "cloud-backup" and row["storages"] == ["cloud-backup"]
    db.execute("DELETE FROM vm_backup_targets WHERE name = 'Lokal'")
    db.execute("INSERT INTO vm_policy_runs(policy_id, ts, vm, ok, message) VALUES(?, ?, ?, 1, 'ok')",
               (pid, int(time.time()) - 18 * 3600, f"Standort A/{vm['vmid']} {vm['name']}"))
    assert not any(v["vmid"] == vm["vmid"] for v in vmbackup.evaluate(db, dict(vmbackup.health.config(db),
                                                                               vm_backup_days=2)))
