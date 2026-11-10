"""VM-Sicherungspläne: Backups (auch an einen zweiten Ort) und rollierende Snapshots per Zeitplan."""

import shutil
import time
from datetime import datetime

import pytest

from fake_pve import FakePve
from syschecker_server import vmpolicy, vms
from test_plans import configure_pve


@pytest.fixture
def pve(tmp_path, web):
    if not shutil.which("openssl"):
        pytest.skip("openssl fehlt")
    f = FakePve(tmp_path)
    configure_pve(web, f)
    yield f
    f.close()


def wait_done(db, pid):
    for _ in range(100):
        row = db.one("SELECT last_result FROM vm_policies WHERE id = ?", (pid,))
        if row["last_result"] and row["last_result"] != "läuft …":
            return row["last_result"]
        time.sleep(0.05)
    raise AssertionError("Plan nicht fertig")


def add_target(web, **data):
    r = web.post("/vm-backup-targets", data=data)
    assert "gespeichert" in r.text, r.text[:3000]
    from syschecker_server import backuptargets
    return backuptargets.by_name(web.app.state.db, data["name"])["id"]


def test_backup_policy_to_two_locations(app, web, pve):
    db = app.state.db
    vms.sync_all(db, details=True)
    assert "VM-Sicherung" in web.get("/vm-policies").text
    t1 = add_target(web, name="PBS", type="pve", storage="pbs")
    t2 = add_target(web, name="NAS B", type="pve", storage="nas-b")
    page = web.get("/vm-policies?edit=new").text
    assert f'<option value="{t1}"' in page and "Proxmox-Storage pbs" in page
    r = web.post("/vm-policies", data={"name": "Nachts", "kind": "backup", "target": "all", "target1_id": t1,
                                       "keep": "7", "target2_id": t2, "keep2": "30", "time": "01:30",
                                       "days": ["1", "2", "3", "4", "5", "6", "7"], "enabled": "1"})
    assert "gespeichert" in r.text
    pid = db.one("SELECT id FROM vm_policies")["id"]
    web.post(f"/vm-policies/{pid}/run")
    assert wait_done(db, pid).startswith("1 ok")
    dumps = [f for m, p, f in pve.calls if p == "/nodes/pve1/vzdump"]
    assert [(d["storage"], d["prune-backups"]) for d in dumps] == [("pbs", "keep-last=7"), ("nas-b", "keep-last=30")]
    page = web.get("/vm-policies").text
    assert "gesichert auf pbs (letzte 7) und nas-b (letzte 30)" in page and "alle VMs" in page
    assert "Nachts" in page.split('id="ziele"')[1].split("</section>")[0]                # „Verwendet in“
    assert "noch verwendet" in web.post(f"/vm-backup-targets/{t1}/delete").text


def test_remote_target_s3_with_upload_hook(app, web, pve):
    db = app.state.db
    vms.sync_all(db, details=True)
    t1 = add_target(web, name="PBS", type="pve", storage="pbs")
    r = web.post("/vm-backup-targets", data={"name": "Wasabi", "type": "s3", "via_storage": "nas-b", "keep": "14",
                                             "s3_endpoint": "https://s3.wasabisys.com", "s3_region": "eu-central-1",
                                             "s3_bucket": "firma-backup", "s3_prefix": "pve/", "s3_access_key": "AK",
                                             "s3_secret_key": "geheim/+key", "encrypt_pass": "eine-lange-passphrase"})
    assert "Einrichtung" in r.text or "einrichten" in r.text
    from syschecker_server import backuptargets
    t = backuptargets.by_name(db, "Wasabi")
    script = backuptargets.install_script(t)
    assert "secret_access_key=geheim/+key " in script and "syschecker" + str(t["id"]) + ":firma-backup/pve" in script
    assert "script: /usr/local/lib/syschecker/vzdump-upload.sh" in script and "nas-b.pass" in script
    form = web.get(f"/vm-policies?target={t['id']}").text
    assert "geheim" not in form and 'id="dlg-target"' in form                      # Geheimnisse nicht im Formular
    setup = web.get(f"/vm-backup-targets/{t['id']}/setup").text
    assert "jedem Proxmox-Node" in setup.replace("JEDEM", "jedem") and "openssl enc -d" in setup
    web.post("/vm-policies", data={"name": "Extern", "kind": "backup", "target": "all", "target1_id": t1, "keep": "3",
                                   "target2_id": t["id"], "time": "01:30", "days": ["1"], "enabled": "1"})
    p = db.one("SELECT * FROM vm_policies")
    assert vmpolicy.run(db, p) == (0, 1)                                      # Hook nicht eingerichtet -> Fehler
    assert "Hook-Skript" in db.one("SELECT message FROM vm_policy_runs")["message"]
    pve.upload_hook.add("nas-b")
    assert vmpolicy.run(db, p) == (1, 0)
    dumps = [f for m, path, f in pve.calls if path == "/nodes/pve1/vzdump"]
    assert [(d["storage"], d["prune-backups"]) for d in dumps[-2:]] == [("pbs", "keep-last=3"), ("nas-b", "keep-last=1")]
    assert "Wasabi (letzte 14)" in db.one("SELECT message FROM vm_policy_runs ORDER BY id DESC")["message"]


def test_target_validation_and_legacy_migration(app, web, pve):
    db = app.state.db
    assert "S3-Endpunkt" in web.post("/vm-backup-targets", data={
        "name": "x", "type": "s3", "via_storage": "nas-b", "s3_endpoint": "http://x", "s3_bucket": "b",
        "s3_access_key": "a", "s3_secret_key": "s"}).text
    assert "Server-Schlüssel" in web.post("/vm-backup-targets", data={
        "name": "x", "type": "sftp", "via_storage": "nas-b", "sftp_host": "h", "sftp_user": "u",
        "sftp_key": "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----"}).text
    add_target(web, name="FTP", type="ftp", via_storage="nas-b", ftp_host="ftp.lan", ftp_user="u", ftp_pass="p",
               ftp_tls="1")
    assert "schon Zwischenablage" in web.post("/vm-backup-targets", data={
        "name": "FTP2", "type": "ftp", "via_storage": "nas-b", "ftp_host": "ftp.lan", "ftp_user": "u",
        "ftp_pass": "p"}).text
    from syschecker_server import backuptargets
    ftp = backuptargets.by_name(db, "FTP")
    assert "explicit_tls=true" in backuptargets.install_script(ftp) and "--obscure" in backuptargets.install_script(ftp)
    # alter Plan mit frei eingetragenen Storages -> Ziele werden angelegt und verknüpft
    db.execute("INSERT INTO vm_policies(name, kind, target, storage, keep, storage2, keep2, created_at) "
               "VALUES('Alt', 'backup', 'all', 'pbs', 5, 'nas-b', 9, 0)")
    p = vmpolicy.policies(db)[0]
    assert backuptargets.get(db, p["target1_id"])["cfg"]["storage"] == "pbs"
    assert backuptargets.get(db, p["target2_id"])["cfg"]["storage"] == "nas-b" and p["storage"] == ""


def test_snapshot_policy_rotates(app, web, pve):
    db = app.state.db
    vms.sync_all(db, details=True)
    web.post("/vm-policies", data={"name": "Snaps", "kind": "snapshot", "target": "all", "keep": "2",
                                   "time": "02:00", "days": ["1"], "enabled": "1"})
    p = db.one("SELECT * FROM vm_policies")
    for _ in range(3):
        vmpolicy.run(db, p)
    names = [s["name"] for s in pve.vms[100]["snapshots"]]
    own = [n for n in names if n.startswith(f"auto{p['id']}_")]
    assert len(own) == 2 and "vor-update" in names                # fremde Snapshots bleiben


def test_failure_and_validation(app, web, pve):
    db = app.state.db
    vms.sync_all(db, details=True)
    assert "Backup-Ziel wählen" in web.post("/vm-policies", data={"name": "x", "kind": "backup", "days": ["1"]}).text
    t1 = add_target(web, name="PBS", type="pve", storage="pbs")
    assert "anderes Ziel" in web.post("/vm-policies", data={"name": "x", "kind": "backup", "target1_id": t1,
                                                            "target2_id": t1, "days": ["1"]}).text
    bad = add_target(web, name="Weg", type="pve", storage="gibtsnicht")
    web.post("/vm-policies", data={"name": "Fehlt", "kind": "backup", "target1_id": bad, "days": ["1"],
                                   "enabled": "1"})
    p = db.one("SELECT * FROM vm_policies")
    assert vmpolicy.run(db, p) == (0, 1)
    run = db.one("SELECT * FROM vm_policy_runs")
    assert not run["ok"] and "gibtsnicht" in run["message"]


def test_due(app):
    from syschecker_server.scheduling import timezone
    db = app.state.db
    tz = timezone(db)
    monday_3 = datetime(2026, 10, 12, 3, 0, tzinfo=tz).timestamp()     # Montag
    p = {"enabled": 1, "days": "1", "time": "02:00", "last_run": 0}
    assert vmpolicy.due(db, p, monday_3)
    assert not vmpolicy.due(db, dict(p, last_run=monday_3 - 60), monday_3)       # schon gelaufen
    assert not vmpolicy.due(db, dict(p, days="2"), monday_3)                     # anderer Tag
    assert not vmpolicy.due(db, dict(p, enabled=0), monday_3)


def test_target_encryption_switch(app, web, pve):
    """Verschlüsselung als eigener Schritt: an = Passphrase nötig (und gleich wiederholt), aus = Passphrase entfernt."""
    from syschecker_server import backuptargets
    db = app.state.db
    base = {"name": "Wasabi", "type": "s3", "via_storage": "offsite", "keep": "7", "s3_bucket": "firma-backup",
            "s3_prefix": "pve/", "s3_access_key": "AK", "s3_secret_key": "geheim", "s3_region": "eu-central-1"}
    assert "Passphrase angeben" in web.post("/vm-backup-targets", data=dict(base, encrypt="on")).text
    assert "stimmen nicht" in web.post("/vm-backup-targets", data=dict(base, encrypt="on", encrypt_pass="a" * 16,
                                                                          encrypt_pass2="b" * 16)).text
    web.post("/vm-backup-targets", data=dict(base, encrypt="on", encrypt_pass="a" * 16, encrypt_pass2="a" * 16))
    t = backuptargets.by_name(db, "Wasabi")
    assert t["cfg"]["encrypt_pass"] == "a" * 16
    page = web.get("/vm-policies").text
    assert "🔒 verschlüsselt" in page and "Zwischenablage" in page
    form = web.get(f"/vm-policies?target={t['id']}").text
    assert "Wo wird zwischengespeichert?" in form and 'name="encrypt" value="on" checked' in form
    web.post("/vm-backup-targets", data=dict(base, id=str(t["id"]), s3_secret_key="", encrypt="off"))
    assert backuptargets.get(db, t["id"])["cfg"]["encrypt_pass"] == ""
    assert "unverschlüsselt" in web.get("/vm-policies").text
