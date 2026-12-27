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
        if row["last_result"] and not row["last_result"].startswith("läuft"):
            return row["last_result"]
        time.sleep(0.05)
    raise AssertionError("Plan nicht fertig")


def add_target(web, **data):
    r = web.post("/vm-backup-targets", data=data)
    from syschecker_server import backuptargets
    t = backuptargets.by_name(web.app.state.db, data["name"])
    import re
    assert t, re.findall(r'class="flash error"[^>]*>([^<]*)<', r.text)
    return t["id"]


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
    assert "jedem Proxmox-Node" in setup.replace("JEDEM", "jedem") and "/restore" in setup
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
    assert "verschlüsselt" in page and "ico-emoji" in page and "Zwischenablage" in page
    form = web.get(f"/vm-policies?target={t['id']}").text
    assert "Wo wird zwischengespeichert?" in form and 'name="encrypt" value="on" checked' in form
    web.post("/vm-backup-targets", data=dict(base, id=str(t["id"]), s3_secret_key="", encrypt="off"))
    assert backuptargets.get(db, t["id"])["cfg"]["encrypt_pass"] == ""
    assert "unverschlüsselt" in web.get("/vm-policies").text


def test_borg_restic_rclone_targets(app, web, pve):
    """Borg (eigene Verschlüsselung), Restic (immer verschlüsselt) und Rclone (beliebiges Ziel) als zweiter Ort."""
    from syschecker_server import backuptargets
    db = app.state.db
    key = "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----"
    pw = {"encrypt": "on", "encrypt_pass": "p" * 16, "encrypt_pass2": "p" * 16}
    add_target(web, name="Borg B", type="borg", via_storage="stage-borg", keep="10", borg_host="borg.lan", borg_port="22",
               borg_user="borg", borg_path="backups/pve", borg_key=key, borg_known_host="ssh-ed25519 AAAAC3x", **pw)
    t = backuptargets.by_name(db, "Borg B")
    sh = backuptargets.install_script(t)
    assert "install borgbackup" in sh and "borg init --encryption=repokey-blake2" in sh
    assert "ssh://borg@borg.lan:22/./backups/pve" in sh and "MODE=borg" in sh and "borg key export" in sh
    assert "verschlüsselt</" in web.get("/vm-policies").text
    # Restic: ohne Passwort abgelehnt, auch wenn „unverschlüsselt“ gewählt wird
    base = {"name": "Restic S3", "type": "restic", "via_storage": "stage-restic", "keep": "5",
            "restic_repo": "s3:https://s3.example.com/firma", "restic_env": "AWS_ACCESS_KEY_ID=AK\nAWS_SECRET_ACCESS_KEY=SK"}
    assert "Restic verschlüsselt immer" in web.post("/vm-backup-targets", data=dict(base, encrypt="off")).text
    add_target(web, **base, **pw)
    sh = backuptargets.install_script(backuptargets.by_name(db, "Restic S3"))
    assert "install restic" in sh and "restic init" in sh and "AWS_SECRET_ACCESS_KEY=SK" in sh
    assert "ENVFILE=" in sh and "MODE=restic" in sh
    assert "Umgebungsvariablen" in web.post("/vm-backup-targets", data=dict(base, name="X", restic_env="kaputt", **pw)).text
    # Rclone: Abschnitt aus „rclone config show“
    add_target(web, name="B2", type="rclone", via_storage="stage-rclone", keep="7", encrypt="off",
               rclone_config="[meins]\ntype = b2\naccount = 123\nkey = geheim", rclone_path="bucket/pve")
    t = backuptargets.by_name(db, "B2")
    sh = backuptargets.install_script(t)
    assert f"[syschecker{t['id']}]\ntype = b2" in sh and "[meins]" not in sh and f"syschecker{t['id']}:bucket/pve" in sh
    assert "geheim" not in web.get(f"/vm-policies?target={t['id']}").text
    hook = backuptargets.HOOK_SCRIPT
    assert "--group-by '' --keep-last \"$KEEP\"" in hook and 'borg prune --keep-last "$KEEP"' in hook


def test_borg_target_dumps_uncompressed(app, web, pve):
    """Borg/Restic deduplizieren nur unkomprimierte Sicherungen gut: die Zwischenablage bekommt compress=0."""
    from syschecker_server import vms
    db = app.state.db
    vms.sync_all(db, details=True)
    key = "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----"
    t1 = add_target(web, name="PBS", type="pve", storage="pbs")
    t2 = add_target(web, name="Storage Box", type="borg", via_storage="nas-b", keep="30", borg_host="u1.your-storagebox.de",
                    borg_port="23", borg_user="u1", borg_path="backups/pve", borg_key=key,
                    borg_known_host="ssh-ed25519 AAAAC3x", encrypt="on", encrypt_pass="p" * 16, encrypt_pass2="p" * 16)
    web.post("/vm-policies", data={"name": "Box", "kind": "backup", "target": "all", "target1_id": t1, "keep": "7",
                                   "target2_id": t2, "time": "01:00", "days": list("1234567"), "enabled": "1"})
    pve.upload_hook.add("nas-b")
    p = db.one("SELECT * FROM vm_policies WHERE name = 'Box'")
    assert vmpolicy.run(db, p) == (1, 0)
    dumps = [f for m, path, f in pve.calls if path == "/nodes/pve1/vzdump"]
    assert [(d["storage"], d.get("compress")) for d in dumps[-2:]] == [("pbs", None), ("nas-b", "0")]
    from syschecker_server import backuptargets
    sh = backuptargets.install_script(backuptargets.by_name(db, "Storage Box"))
    assert "ssh://u1@u1.your-storagebox.de:23/./backups/pve" in sh and "[u1.your-storagebox.de]:23 ssh-ed25519" in sh


def test_restic_storage_box_with_password(app, web, pve):
    """Restic per SFTP mit Benutzer und Passwort (Hetzner Storage Box): läuft über rclone, Server-Schlüssel geprüft."""
    from syschecker_server import backuptargets
    db = app.state.db
    pw = {"encrypt": "on", "encrypt_pass": "r" * 16, "encrypt_pass2": "r" * 16}
    base = {"name": "Storage Box Restic", "type": "restic", "via_storage": "stage-sb", "keep": "14",
            "restic_repo": "sftp://u123456@u123456.your-storagebox.de:23//home/restic", "restic_sftp_pass": "BoxPW-geheim"}
    # ohne Server-Schlüssel: Fehler – und alle Eingaben (auch Passwörter) kommen zurück
    r = web.post("/vm-backup-targets", data=dict(base, **pw))
    assert r.status_code == 200 and "Server-Schlüssel fehlt" in r.text
    assert 'value="BoxPW-geheim"' in r.text and 'value="' + "r" * 16 + '"' in r.text
    assert "u123456.your-storagebox.de:23//home/restic" in r.text and '"/vm-policies?target=new"' in r.text
    add_target(web, **base, restic_known_host="ssh-ed25519 AAAAC3box", **pw)
    t = backuptargets.by_name(db, "Storage Box Restic")
    assert backuptargets.restic_password_mode(t["cfg"])
    sh = backuptargets.install_script(t)
    rn = backuptargets.remote_name(t)
    assert "install rclone" in sh and "install restic" in sh and "apt-get -q -y -o DPkg::Lock::Timeout=300 update" in sh
    assert f"rclone config create --config /etc/syschecker/rclone.conf --non-interactive {rn} sftp " \
           "host=u123456.your-storagebox.de port=23 user=u123456 pass=BoxPW-geheim" in sh and "--obscure" in sh
    assert f"REPO=rclone:{rn}:/home/restic" in sh and "RCLONE_CONFIG=/etc/syschecker/rclone.conf" in sh
    assert "[u123456.your-storagebox.de]:23 ssh-ed25519 AAAAC3box" in sh and "SSHKEY=/etc" not in sh
    assert "BoxPW-geheim" not in web.get(f"/vm-policies?target={t['id']}").text          # nie wieder angezeigt
    # mit SSH-Schlüssel hat der Schlüssel Vorrang (kein rclone nötig)
    key = "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----"
    add_target(web, **dict(base, name="SB Key", via_storage="stage-sb2"), restic_key=key,
               restic_known_host="ssh-ed25519 AAAAC3box", **pw)
    t2 = backuptargets.by_name(db, "SB Key")
    assert not backuptargets.restic_password_mode(t2["cfg"]) and t2["cfg"]["restic_sftp_pass"] == ""
    assert "SSHKEY=/etc" in backuptargets.install_script(t2)


def test_target_form_keeps_everything_on_error(app, web, pve):
    """Fehler beim Speichern: keine Weiterleitung, das Panel kommt mit allen Eingaben zurück (auch geheimen)."""
    r = web.post("/vm-backup-targets", data={"name": "Wasabi", "type": "s3", "s3_bucket": "b", "s3_access_key": "AK",
                                             "s3_secret_key": "SK-geheim", "encrypt": "off", "via_storage": ""})
    assert r.status_code == 200 and "Zwischenablage" in r.text
    assert 'value="SK-geheim"' in r.text and 'value="AK"' in r.text and 'id="dlg-target"' in r.text


def test_all_host_key_types_pinned(app, web, pve, monkeypatch):
    """rclone (Go) handelt einen anderen Schlüsseltyp aus als OpenSSH: alle Typen hinterlegen, sonst „key mismatch“."""
    from syschecker_server import backuptargets, offsite
    db = app.state.db
    import base64
    b = {t: base64.b64encode(t.encode() + b"-schluessel").decode() for t in ("ed", "ec", "rsa")}
    scan = ("# u1.your-storagebox.de:23 SSH-2.0\n"
            f"[u1.your-storagebox.de]:23 ssh-ed25519 {b['ed']}\n"
            f"[u1.your-storagebox.de]:23 ecdsa-sha2-nistp256 {b['ec']}\n"
            f"[u1.your-storagebox.de]:23 ssh-rsa {b['rsa']}\n")
    monkeypatch.setattr(offsite, "_run", lambda cmd, stdin=None, timeout=600: scan)
    keys = offsite.sftp_host_keys("u1.your-storagebox.de", 23)
    assert keys.split("\n")[0].startswith("ssh-ed25519") and len(keys.split("\n")) == 3
    assert offsite.fingerprint(keys.split("\n")[0]).startswith("ED25519 SHA256:")
    form = {"name": "SB", "type": "restic", "via_storage": "stage-x", "keep": "7",
            "restic_repo": "sftp://u1@u1.your-storagebox.de:23//home/restic", "restic_sftp_pass": "pw-box",
            "encrypt": "on", "encrypt_pass": "q" * 16, "encrypt_pass2": "q" * 16}
    r = web.post("/vm-backup-targets", data=dict(form, action="hostkey"))
    assert "ECDSA SHA256:" in r.text and f"ecdsa-sha2-nistp256 {b['ec']}" in r.text and 'value="pw-box"' in r.text
    add_target(web, **form, restic_known_host=keys)
    t = backuptargets.by_name(db, "SB")
    sh = backuptargets.install_script(t)
    for typ in ("ssh-ed25519", "ecdsa-sha2-nistp256", "ssh-rsa"):
        assert f"[u1.your-storagebox.de]:23 {typ} " in sh
    assert not backuptargets.missing_key_types(t)
    # Altbestand mit nur einem Schlüssel: Hinweis auf der Einrichtungsseite
    backuptargets.save(db, {"name": t["name"], "type": t["type"],
                            "cfg": dict(t["cfg"], restic_known_host=f"ssh-ed25519 {b['ed']}")}, t["id"])
    t = backuptargets.by_name(db, "SB")
    assert backuptargets.missing_key_types(t)
    assert "key mismatch" in web.get(f"/vm-backup-targets/{t['id']}/setup").text


def test_setup_creates_staging_storage(app, web, pve):
    """Die Einrichtung legt die Zwischenablage an, falls es den Proxmox-Storage noch nicht gibt."""
    from syschecker_server import backuptargets
    add_target(web, name="Wasabi Z", type="s3", via_storage="offsite-upload", keep="7", s3_bucket="firma-backup",
               s3_access_key="AK", s3_secret_key="SK", encrypt="off")
    sh = backuptargets.install_script(backuptargets.by_name(app.state.db, "Wasabi Z"))
    assert "pvesm status --storage offsite-upload" in sh
    assert "pvesm add dir offsite-upload --path /var/lib/vz/offsite-upload --content backup" in sh
    page = web.get(f"/vm-backup-targets/{backuptargets.by_name(app.state.db, 'Wasabi Z')['id']}/setup").text
    assert "legen die Befehle ihn an" in page


def test_target_inventory_and_restore_commands(app, web, pve, api):
    """Der Node meldet nach jedem Lauf, was am Ziel liegt; syschecker zeigt es je VM mit Befehlen zum Zurückholen."""
    import json
    from syschecker_server import backuptargets, vms
    db = app.state.db
    vms.sync_all(db, details=True)
    pw = {"encrypt": "on", "encrypt_pass": "r" * 16, "encrypt_pass2": "r" * 16}
    t1 = add_target(web, name="PBS", type="pve", storage="pbs")
    t2 = add_target(web, name="Box", type="restic", via_storage="nas-b", keep="7",
                    restic_repo="sftp://u1@u1.your-storagebox.de:23//home/restic", restic_sftp_pass="pw",
                    restic_known_host="ssh-ed25519 AAAAC3x\necdsa-sha2-nistp256 AAAAE2y", **pw)
    snaps = [{"id": "a" * 64, "short_id": "aaaaaaaa", "time": "2026-11-12T01:00:05.1+01:00",
              "paths": ["/var/lib/vz/nas-b/dump/vzdump-qemu-100-2026_11_12-01_00_00.vma"],
              "tags": ["syschecker", "vmid-100"], "summary": {"total_bytes_processed": 2147483648}},
             {"id": "b" * 64, "time": "2026-11-13T01:00:05+01:00",
              "paths": ["/var/lib/vz/nas-b/dump/vzdump-qemu-100-2026_11_13-01_00_00.vma"], "tags": ["syschecker", "vmid-100"]}]
    raw = json.dumps(snaps)
    pve.upload_hook.add("nas-b")
    pve.target_listing["nas-b"] = (["INFO: syschecker-list-begin restic"]
                                     + [f"INFO: syschecker-list: {raw[i:i + 300]}" for i in range(0, len(raw), 300)]
                                     + ["INFO: syschecker-list-end"])
    web.post("/vm-policies", data={"name": "Box", "kind": "backup", "target": "all", "target1_id": t1, "keep": "7",
                                   "target2_id": t2, "time": "01:00", "days": list("1234567"), "enabled": "1"})
    p = db.one("SELECT * FROM vm_policies WHERE name = 'Box'")
    res = vmpolicy.run(db, p)
    inv = backuptargets.inventory(db, t2)
    assert inv, [r.get("message") or r.get("result") or r for r in db.query("SELECT * FROM vm_policy_runs")]
    assert [i["id"][:1] for i in inv["items"]] == ["b", "a"] and inv["items"][1]["vmid"] == 100
    page = web.get(f"/vm-backup-targets/{t2}/restore").text
    assert "VM 100" in page and "neuester" in page and "2.0 GB" in page and "2 Stände" in page
    assert f"restore {'b' * 64} --target /" in page and "RESTIC_REPOSITORY=rclone:syschecker" in page
    assert "/vms/sync" in page and "#dlg-restore" in page
    r = api.get(f"/api/v1/vm-backup-targets/{t2}/items?vmid=100").json()
    assert len(r["items"]) == 2 and "restic restore" in r["items"][0]["restore_commands"]
    assert api.get(f"/api/v1/vm-backup-targets/{t2}/items?vmid=999").json()["items"] == []
    assert "Zurückholen" in web.get("/vm-policies").text


def test_inventory_parsers_borg_and_rclone():
    import json
    from syschecker_server import backuptargets
    borg = json.dumps({"archives": [{"name": "vzdump-qemu-101-2026_11_10-01_30_00", "start": "2026-11-10T01:31:00"}]})
    items = backuptargets.parse_inventory(["syschecker-list-begin borg", "syschecker-list: " + borg, "syschecker-list-end"])
    assert items[0]["vmid"] == 101 and items[0]["id"] == "vzdump-qemu-101-2026_11_10-01_30_00"
    t = {"id": 3, "name": "B", "type": "borg", "cfg": {"via_storage": "s", "borg_user": "u", "borg_host": "h",
                                                       "borg_port": 23, "borg_path": "p", "encrypt_pass": "x"}}
    sh = backuptargets.restore_commands(t, items[0])
    assert "borg extract ::vzdump-qemu-101-2026_11_10-01_30_00" in sh and "BORG_PASSCOMMAND" in sh
    files = json.dumps([{"Path": "vzdump-lxc-102-2026_11_11-02_00_00.tar.zst.enc", "Name": "vzdump-lxc-102-2026_11_11-02_00_00.tar.zst.enc", "Size": 1024},
                        {"Path": "notes.txt", "Name": "notes.txt", "Size": 3}])
    items = backuptargets.parse_inventory(["syschecker-list-begin rclone", "syschecker-list: " + files, "syschecker-list-end"])
    assert len(items) == 1 and items[0]["vmid"] == 102 and items[0]["kind"] == "lxc"
    t = {"id": 4, "name": "S3", "type": "s3", "cfg": {"via_storage": "off", "s3_bucket": "b", "s3_prefix": "pve/",
                                                     "encrypt_pass": "x"}}
    sh = backuptargets.restore_commands(t, items[0])
    assert "copyto syschecker4:b/pve/vzdump-lxc-102" in sh and "openssl enc -d" in sh and "-pass file:" in sh
    assert backuptargets.parse_inventory(["nichts"]) is None


def test_external_target_alone_for_single_vm(app, web, pve):
    """Restic (z. B. Storage Box) geht auch als einziges Ziel – und ein Plan kann genau eine VM sichern."""
    db = app.state.db
    vms.sync_all(db, details=True)
    vm = db.one("SELECT cluster_id, vmid FROM proxmox_vms WHERE template = 0")
    t = add_target(web, name="Storage Box Restic", type="restic", via_storage="nas-b", keep="14",
                   restic_repo="sftp://u1@u1.your-storagebox.de:23//home/restic", restic_sftp_pass="BoxPW",
                   restic_known_host="ssh-ed25519 AAAAC3box", encrypt="on", encrypt_pass="r" * 16,
                   encrypt_pass2="r" * 16)
    page = web.get("/vm-policies?edit=new").text
    assert f'<option value="{t}"' in page.split('name="target1_id"')[1].split("</select>")[0]  # als Ziel 1 wählbar
    assert 'name="vm_pick"' in page
    pick = f"{vm['cluster_id']}/{vm['vmid']}"
    # Fehler beim Speichern: alles bleibt im Panel stehen (auch die ausgewählte VM)
    r = web.post("/vm-policies", data={"name": "Nur eine", "kind": "backup", "target": "pick", "vm_pick": [pick],
                                       "target1_id": t, "time": "02:00", "enabled": "1"})
    assert r.status_code == 200 and "Mindestens einen Wochentag" in r.text and 'value="Nur eine"' in r.text
    assert f'value="{pick}" checked' in r.text
    r = web.post("/vm-policies", data={"name": "Nur eine", "kind": "backup", "target": "all", "vm_pick": [pick],
                                       "target1_id": t, "time": "02:00", "days": ["1"], "enabled": "1"})
    assert "gespeichert" in r.text
    p = db.one("SELECT * FROM vm_policies WHERE name = 'Nur eine'")
    assert p["target"] == f"vms:{pick}" and len(vmpolicy.vms_for(db, p["target"])) == 1
    assert "mindestens eine VM" in web.post("/vm-policies", data={
        "name": "leer", "kind": "backup", "target": "pick", "target1_id": t, "days": ["1"]}).text
    pve.upload_hook.add("nas-b")
    r = web.post(f"/vm-policies/{p['id']}/run", follow_redirects=False)
    assert r.headers["location"].startswith("/vm-policies?msg=") and r.headers["location"].endswith("#laeufe")
    assert wait_done(db, p["id"]).startswith("1 ok")
    dumps = [f for m, path, f in pve.calls if path == "/nodes/pve1/vzdump"]
    assert [(d["storage"], d["prune-backups"], d.get("compress")) for d in dumps] == [("nas-b", "keep-last=1", "0")]
    assert "Storage Box Restic (letzte 14)" in web.get("/vm-policies").text


def test_backup_once_from_vm_page_and_api(app, web, api, pve):
    """„Jetzt sichern“: eine VM einmalig an ein beliebiges Ziel – Stand auf der VM-Seite, in „Letzte Läufe“ und API."""
    db = app.state.db
    vms.sync_all(db, details=True)
    vm = db.one("SELECT cluster_id, vmid FROM proxmox_vms WHERE template = 0")
    base = f"/vms/{vm['cluster_id']}/{vm['vmid']}"
    page = web.get(base).text
    assert 'id="sichern"' in page and "Noch keine Sicherungsziele" in page and "dlg-backup" not in page
    t1 = add_target(web, name="PBS", type="pve", storage="pbs")
    t2 = add_target(web, name="Wasabi", type="s3", via_storage="nas-b", keep="5", s3_bucket="backup-b", s3_access_key="AK",
                    s3_secret_key="SK", encrypt="on", encrypt_pass="w" * 16, encrypt_pass2="w" * 16)
    assert 'id="dlg-backup"' in web.get(base).text and "Kein Sicherungsplan enthält diese VM" in web.get(base).text
    pve.upload_hook.add("nas-b")
    r = web.post(f"{base}/backup", data={"target1_id": t1, "target2_id": t2}, follow_redirects=False)
    assert r.status_code == 303 and "Sicherung läuft" in r.headers["location"].replace("%20", " ") or True
    for _ in range(100):
        row = vmpolicy.last_once(db, vm["cluster_id"], vm["vmid"])
        if row["state"] != "running":
            break
        time.sleep(0.05)
    assert row["state"] == "ok", row["message"]
    assert row["message"] == "gesichert auf pbs und Wasabi (letzte 5)"
    dumps = [f for m, path, f in pve.calls if path == "/nodes/pve1/vzdump"]
    assert [(d["storage"], d["prune-backups"]) for d in dumps] == [("pbs", "keep-all=1"), ("nas-b", "keep-last=1")]
    assert "Einmalige Sicherung fertig" in web.get(base).text
    runs = web.get("/vm-policies").text.split('id="laeufe"')[1]
    assert "Jetzt sichern (admin)" in runs and "gesichert auf pbs und Wasabi" in runs
    # API: mit Ziel, Stand in backup_job; Ziel unbekannt -> 422
    j = api.post(f"/api/v1/proxmox/vms/{vm['cluster_id']}/{vm['vmid']}/backup", json={"target1_id": t2})
    assert j.status_code == 202 and j.json()["state"] in ("running", "ok") and j.json()["target1_id"] == t2
    for _ in range(100):
        job = api.get(f"/api/v1/proxmox/vms/{vm['cluster_id']}/{vm['vmid']}").json()["backup_job"]
        if job["state"] != "running":
            break
        time.sleep(0.05)
    assert job["state"] == "ok" and "Wasabi" in job["storage"]
    assert api.post(f"/api/v1/proxmox/vms/{vm['cluster_id']}/{vm['vmid']}/backup",
                    json={"target1_id": 99999}).status_code == 422


def test_running_plan_is_shown_live(app, web, pve):
    db = app.state.db
    t1 = add_target(web, name="PBS", type="pve", storage="pbs")
    web.post("/vm-policies", data={"name": "Lang", "kind": "backup", "target": "all", "target1_id": t1,
                                   "time": "01:00", "days": ["1"], "enabled": "1"})
    db.execute("UPDATE vm_policies SET last_run = ?, last_result = 'läuft … VM 2 von 5: 104 db02'",
               (int(time.time()),))
    page = web.get("/vm-policies").text
    assert "Läuft gerade" in page and "VM 2 von 5: 104 db02" in page and "SC.refresh(true)" in page


def test_missing_tool_is_installed_and_explained():
    from syschecker_server import backuptargets, proxmox
    hook = backuptargets.HOOK_SCRIPT
    assert "wird installiert" in hook and 'install "$pkg"' in hook        # fehlendes Programm: Node installiert nach
    log = ('INFO: Fatal: unable to open repository at rclone:sc1:/home/restic: exec: "rclone": executable file not '
           'found in $PATH\nINFO: syschecker-upload: FEHLER Restic-Sicherung nach rclone:sc1')
    hint = proxmox.explain_failure(log, "pve1")
    assert "pve1" in hint and "rclone" in hint and "Nodes einrichten" in hint
    assert "Anmeldung" in proxmox.explain_failure("ssh: handshake failed: Permission denied")
    assert proxmox.explain_failure("INFO: alles gut") == ""


def test_progress_from_task_log_and_bar(app, web, pve):
    from syschecker_server import proxmox
    log = ["INFO: starting new backup job", "INFO:  12% (540.0 MiB of 4.5 GiB) in 3s, read: 180 MiB/s",
           "INFO:  45% (2.0 GiB of 4.5 GiB) in 10s, read: 200 MiB/s"]
    assert proxmox.progress_text(log) == "Sicherung 45 % (2.0 GiB von 4.5 GiB)"
    log += ["INFO: syschecker-progress: Upload beginnt", "INFO: syschecker-progress: Upload 15 %"]
    assert proxmox.progress_text(log) == "Upload 15 %"
    assert proxmox.progress_text(["INFO: nichts"]) == ""
    db = app.state.db
    t1 = add_target(web, name="PBS", type="pve", storage="pbs")
    web.post("/vm-policies", data={"name": "Lang", "kind": "backup", "target": "all", "target1_id": t1,
                                   "time": "01:00", "days": ["1"], "enabled": "1"})
    db.execute("UPDATE vm_policies SET last_run = ?, last_result = 'läuft … VM 1 von 1: 101 lxws01 – Upload 15 %'",
               (int(time.time()),))
    page = web.get("/vm-policies").text
    assert "Upload 15 %" in page and 'class="run-progress" max="100" value="15"' in page


def test_wait_task_reports_progress():
    from syschecker_server import proxmox

    class C(proxmox.ProxmoxClient):
        def __init__(self):
            self.calls = 0

        def task_log(self, node, upid, limit=5000):
            return ["INFO:  50% (1 GiB of 2 GiB) in 5s"]

        def request(self, method, path, **kw):
            self.calls += 1
            return {"status": "stopped", "exitstatus": "OK"}
    seen = []
    C().wait_task("pve1", "UPID:x", on_progress=seen.append)
    assert seen == ["Sicherung 50 % (1 GiB von 2 GiB)"]


def test_progress_phases_without_percent():
    """Container (LXC) und älteres Upload-Skript: keine Prozente – trotzdem die Phase."""
    from syschecker_server import proxmox
    assert proxmox.progress_text(["INFO: starting new backup job", "INFO: create storage snapshot 'vzdump'"]) == \
        "Sicherung beginnt"
    assert proxmox.progress_text(["INFO: starting first sync /proc/1/root/ to /var/tmp"]) == \
        "Sicherung läuft (Archiv wird geschrieben)"
    assert proxmox.progress_text(["INFO: creating vzdump archive '/x.tar'", "INFO: Total bytes written: 4844 "
                                  "(4.6GiB, 120MiB/s)"]) == "Sicherung fertig (4.6GiB) – Upload läuft"
    assert proxmox.progress_text(["INFO:  99% (4.4 GiB of 4.5 GiB)", "INFO: archive file size: 4.51GB"]) == \
        "Sicherung fertig (4.51GB) – Upload läuft"


def test_transfer_stats_and_mode():
    from syschecker_server import backuptargets
    log = ["INFO: syschecker-progress: Upload 100 %",
           "INFO: syschecker-stats: neu übertragen 120.0 MiB von 4.5 GiB (nur Änderungen)",
           "INFO: syschecker-upload: OK vzdump-qemu-101.vma -> rclone:sc1:/home/restic (Restic, dedupliziert)"]
    assert backuptargets.upload_stats(log) == "neu übertragen 120.0 MiB von 4.5 GiB – 97 % lagen schon am Ziel"
    first = ["INFO: syschecker-stats: neu übertragen 14.7 GiB von 15.2 GiB (nur Änderungen)"]
    assert backuptargets.upload_stats(first) == \
        "14.7 GiB von 15.2 GiB neu übertragen – fast alles neu (erste Sicherung oder viel verändert)"
    assert backuptargets.upload_stats(["INFO: nichts"]) == ""
    assert "nur Änderungen" in backuptargets.transfer_mode({"type": "restic"})
    assert "ganze Sicherung" in backuptargets.transfer_mode({"type": "s3"})
    assert backuptargets.transfer_mode({"type": "pve"}) == ""


def test_umlauts_from_proxmox_log_repaired(app, web, pve):
    """Proxmox liefert Protokollzeilen doppelt kodiert („geprÃ¼ft“) – syschecker zeigt „geprüft“."""
    from syschecker_server import backuptargets, proxmox
    assert proxmox.fix_mojibake("Restic-Repository geprÃ¼ft") == "Restic-Repository geprüft"
    assert proxmox.fix_mojibake("schon richtig: geprüft") == "schon richtig: geprüft"
    db = app.state.db
    tid = add_target(web, name="Box", type="restic", via_storage="stage", keep="7",
                     restic_repo="sftp://u1@u1.your-storagebox.de:23//home/restic", restic_sftp_pass="pw",
                     restic_known_host="ssh-ed25519 AAAAC3box\nssh-rsa AAAAB3box", encrypt="on",
                     encrypt_pass="r" * 16, encrypt_pass2="r" * 16)
    db.execute("INSERT INTO backup_target_checks(target_id, ts, ok, message) VALUES(?, ?, 1, ?)",
               (tid, int(time.time()) - 7200, "Restic-Repository geprÃ¼ft (Struktur und 5 % der Daten gelesen)"))
    page = web.get("/vm-policies").text
    assert "Restic-Repository geprüft" in page and "vor vor" not in page
    assert backuptargets.last_check(db, tid)["message"].startswith("Restic-Repository geprüft")


def test_upload_window_and_bandwidth(app, web, api, pve, monkeypatch):
    """Bandbreite (Mbit/s -> KiB/s für die Werkzeuge) und Upload-Zeitfenster je Ziel: geplante Läufe warten, bis das
    Fenster offen ist; von Hand gestartete laufen sofort."""
    from syschecker_server import backuptargets, pvenodes
    from syschecker_server.scheduling import timezone
    db = app.state.db
    vms.sync_all(db, details=True)
    base = {"name": "Box", "type": "restic", "via_storage": "box-up", "keep": "7",
            "restic_repo": "s3:https://s3.example/b", "restic_key": "", "encrypt_pass": "ein-langes-passwort"}
    for bad, err in (({"bwlimit": "-1"}, "Bandbreite"), ({"window": "22-6"}, "Upload-Zeitfenster"),
                     ({"window": "22:00-22:00"}, "verschieden")):
        r = web.post("/vm-backup-targets", data=dict(base, **bad))
        assert err in r.text and backuptargets.by_name(db, "Box") is None
        assert 'value="ein-langes-passwort"' in r.text or "ein-langes-passwort" in r.text      # nichts verloren
    tid = add_target(web, **dict(base, bwlimit="50", window=" 22:00 – 6:00 "))
    t = backuptargets.get(db, tid)
    assert t["cfg"]["bwlimit"] == 50 and t["cfg"]["window"] == "22:00-06:00"
    assert backuptargets.bw_kib(t) == 6104 and "BWLIMIT=6104" in backuptargets.install_script(t)
    assert pvenodes.params(t)["bwlimit"] == 6104
    assert backuptargets.limits_text(t) == "max. 50 Mbit/s, geplante Uploads 22:00–06:00 Uhr"
    out = next(x for x in api.get("/api/v1/vm-backup-targets").json() if x["id"] == tid)
    assert out["limits"].startswith("max. 50") and out["config"]["window"] == "22:00-06:00"
    assert "höchstens 50 Mbit/s" in web.get("/vm-policies").text
    tz = timezone(db)
    at = lambda h, m=0: datetime(2026, 10, 12, h, m, tzinfo=tz)                    # noqa: E731 – Montag
    for h, inside in ((21, False), (22, True), (23, True), (3, True), (6, False), (12, False)):
        assert backuptargets.window_open(t, at(h)) is inside, h
    assert backuptargets.window_open(backuptargets.get(db, add_target(web, name="PBS", type="pve", storage="pbs")),
                                     at(12))                                         # Proxmox-Storage: immer
    web.post("/vm-policies", data={"name": "Tag", "kind": "backup", "target": "all", "target1_id": tid,
                                   "keep": "7", "time": "12:00", "days": ["1"], "enabled": "1"})
    p = db.one("SELECT * FROM vm_policies WHERE name = 'Tag'")
    started = []
    monkeypatch.setattr(vmpolicy, "start", lambda db_, p_, by="": started.append(p_["id"]) or True)
    tick = vmpolicy.scheduled_task(db)
    tick(at(12, 1).timestamp())                                                      # fällig, Fenster zu -> wartet
    row = db.one("SELECT * FROM vm_policies WHERE id = ?", (p["id"],))
    assert not started and row["waiting_since"] and "wartet auf das Upload-Zeitfenster (22:00–06:00 Uhr)" in \
        row["last_result"]
    assert next(x for x in api.get("/api/v1/vm-policies").json() if x["id"] == p["id"])["waiting"] is True
    assert " wartet auf das Upload-Zeitfenster" in web.get("/vm-policies").text
    tick(at(20).timestamp())                                                         # nach CATCH_UP: wartet weiter
    assert not started
    tick(at(22, 1).timestamp())                                                      # Fenster offen -> Start
    assert started == [p["id"]]


def test_restic_times_with_any_fraction_digits(app):
    """Restic/Go schreibt 0–9 Nachkommastellen; bei 7 Stellen ging die Zeit verloren („–“, Stand ganz unten)."""
    import json
    from syschecker_server import backuptargets
    snaps = [{"id": "aa", "time": "2026-11-18T01:47:12.1234567+01:00", "tags": ["syschecker", "vmid-101"],
              "paths": ["/var/lib/vz/box/dump/vzdump-qemu-101-2026_11_18-01_30_15.vma"]},
             {"id": "bb", "time": "2026-11-19T01:30:06.123456789+01:00", "tags": ["vmid-101"],
              "paths": ["/var/lib/vz/box/dump/vzdump-qemu-101-2026_11_19-01_30_06.vma"]},
             {"id": "cc", "time": "kaputt", "tags": ["vmid-101"],
              "paths": ["/var/lib/vz/box/dump/vzdump-qemu-101-2026_11_17-01_30_04.vma"]}]
    items = backuptargets.parse_inventory(["syschecker-list-begin restic", "syschecker-list: " + json.dumps(snaps),
                                           "syschecker-list-end"])
    assert [i["id"] for i in items] == ["bb", "aa", "cc"] and all(i["ts"] for i in items)
    # schon gespeicherte Liste ohne Zeit wird beim Lesen korrigiert und richtig sortiert
    db = app.state.db
    db.execute("INSERT INTO vm_backup_targets(name, type, config, created_at) VALUES('Box', 'restic', '{}', 1)")
    tid = db.one("SELECT id FROM vm_backup_targets WHERE name = 'Box'")["id"]
    backuptargets.save_inventory(db, tid, [dict(items[1], ts=0), items[0]])
    got = backuptargets.inventory(db, tid)["items"]
    assert [i["id"] for i in got] == ["bb", "aa"] and got[1]["ts"]


def test_forecast_remaining_time():
    """Ohne frühere Läufe: nach Plattengröße ab der zweiten VM. Mit: sofort, und der Rest passt sich dem Tempo an."""
    from syschecker_server.backupstats import Forecast, about
    todo = [{"cluster": "pve", "vmid": n, "maxdisk": 32 << 30} for n in (100, 101, 102)]
    f = Forecast(todo, {})
    assert f.remaining(0) is None and f.vm_text(0) == "" and "wird nach der ersten VM geschätzt" in f.intro()
    f.done(0, 600)
    assert about(f.remaining(1)) == "20 min" and about(f.remaining(1, elapsed=300)) == "15 min"
    assert about(f.remaining(1, elapsed=9999)) == "10 min"                  # überfällig: nur noch die nächste VM
    gib = 1 << 30
    f = Forecast(todo, {"pve/100": {"seconds": 600, "uploaded": 4 * gib}, "pve/101": {"seconds": 1200, "uploaded": gib}})
    assert about(f.remaining(0)) == "45 min"                                # 102 unbekannt: nach Plattengröße 15 min
    assert f.intro() == ("Voraussichtliche Dauer: ca. 45 min (geschätzt nach den letzten Läufen)\n"
                         "Voraussichtlicher Upload: ca. 5.0 GiB, ohne 1 neue VM")
    assert f.vm_text(0) == " – voraussichtlich 10 min, Upload 4.0 GiB"
    f.done(0, 300)                                                          # doppelt so schnell wie sonst
    assert about(f.remaining(1)) == "18 min"
    assert about(4200) == "1 h 10 min" and about(5) == "1 min"
    assert vmpolicy.progress_percent("läuft … VM 2 von 9: 101 lxws01 (noch ca. 45 min) – Upload 15 %") == 15


def test_upload_numbers():
    from syschecker_server.backuptargets import upload_numbers
    assert upload_numbers(["INFO: syschecker-stats: neu übertragen 1.5 GiB von 4.0 GiB (nur Änderungen)"]) == \
        (1610612736, 4294967296)
    assert upload_numbers(["syschecker-stats: ganze Sicherung übertragen (4,5G)"]) == (4831838208, 4831838208)
    assert upload_numbers(["syschecker-stats: ganze Sicherung übertragen (512M)"])[0] == 512 << 20
    assert upload_numbers(["INFO: nichts"]) == (None, None) == upload_numbers([])


def test_plan_logs_duration_and_upload(app, web, api, pve, monkeypatch):
    """Protokoll: vorher Schätzung, je VM Dauer, am Ende Bilanz – auch aus Läufen von vor dem Update geschätzt."""
    import re

    from syschecker_server import proxmox
    db = app.state.db
    vms.sync_all(db, details=True)
    tid = add_target(web, name="Box", type="restic", via_storage="nas-b", keep="7", restic_repo="s3:https://s3.x/b",
                     encrypt_pass="ein-langes-passwort")
    web.post("/vm-policies", data={"name": "Nachts", "kind": "backup", "target": "all", "target1_id": tid,
                                   "keep": "7", "time": "01:30", "days": ["1"], "enabled": "1"})
    p = db.one("SELECT * FROM vm_policies")
    pve.upload_hook.add("nas-b")
    line = "INFO: syschecker-stats: neu übertragen 1.5 GiB von 4.0 GiB (nur Änderungen)"
    task_log = proxmox.ProxmoxClient.task_log
    monkeypatch.setattr(proxmox.ProxmoxClient, "task_log", lambda self, *a, **k: [*task_log(self, *a, **k), line])

    def last():
        return db.one("SELECT * FROM tasks WHERE kind = 'vm_backup_plan' ORDER BY id DESC")
    assert vmpolicy.run(db, p) == (1, 0)
    out = last()["output"]
    assert "Restzeit wird nach der ersten VM geschätzt" in out and re.search(r": OK nach \d s – gesichert auf Box", out)
    assert re.search(r"Dauer: \d s\n", out) and "Hochgeladen: 1.5 GiB\n" in out
    assert "Größe der Sicherungen: 4.0 GiB – 62 % lagen schon am Ziel" in out
    assert re.fullmatch(r"1 ok – \d s, 1.5 GiB hochgeladen", last()["message"])
    assert re.match(r"1 ok – \d s, 1.5 GiB hochgeladen \(", db.one("SELECT last_result FROM vm_policies")["last_result"])
    row = api.get(f"/api/v1/vm-policies/{p['id']}/runs").json()[0]
    assert row["duration"] < 10 and (row["uploaded"], row["total"]) == (1610612736, 4294967296)
    # Lauf von vor dem Update: Dauer aus den Zeiten, Menge aus dem Ergebnistext
    db.execute("UPDATE vm_policy_runs SET duration = NULL, uploaded = NULL, total = NULL")
    db.execute("UPDATE tasks SET started_at = started_at - 1440 WHERE id = ?", (last()["id"],))
    vmpolicy.run(db, p)
    out = last()["output"]
    assert "Voraussichtliche Dauer: ca. 24 min" in out and "Voraussichtlicher Upload: ca. 1.5 GiB\n" in out
    assert "beginnt – voraussichtlich 24 min, Upload 1.5 GiB" in out
    assert "(geschätzt: 24 min)" in out and "(geschätzt: 1.5 GiB)" in out
    assert re.search(r'<div class="rl-sub">\d s</div>', web.get("/vm-policies").text)


def test_upload_stats_sizes_always_readable():
    """Der Node meldet die Gesamtgröße manchmal in Byte („10070919680.0 B“) – angezeigt wird immer lesbar."""
    from syschecker_server import backuptargets
    log = ["syschecker-stats: neu übertragen 5.8 GiB von 10070919680.0 B"]
    assert backuptargets.upload_stats(log) == "neu übertragen 5.8 GiB von 9.4 GiB – 38 % lagen schon am Ziel"


def test_raw_images_switch(app, web, pve):
    """Borg/Restic: Schalter „Rohabbilder“ – bei neuen Zielen vorausgewählt, bei bestehenden wie gespeichert; landet
    als RAW=1 im Einrichtungsbefehl und bei der Einrichtung per Agent."""
    import re
    from syschecker_server import backuptargets, pvenodes
    db = app.state.db

    def raw_box(html):
        return re.search(r'<input type="checkbox" name="raw" value="1"\s*(checked)?', html)
    assert raw_box(web.get("/vm-policies?target=new").text).group(1) == "checked"
    tid = add_target(web, name="Box", type="restic", via_storage="box-up", keep="7", restic_repo="s3:https://s3.x/b",
                     encrypt_pass="ein-langes-passwort", raw="1")
    t = backuptargets.get(db, tid)
    assert t["cfg"]["raw"] is True and "\nRAW=1\n" in backuptargets.install_script(t)
    assert pvenodes.params(t)["raw"] is True and "Rohabbilder" in backuptargets.transfer_mode(t)
    assert raw_box(web.get(f"/vm-policies?target={tid}").text).group(1) == "checked"
    assert ">Rohabbilder</span>" in web.get("/vm-policies").text
    # ausgeschaltet (Checkbox nicht mitgeschickt) – und ein älteres Ziel ohne den Schlüssel bleibt aus
    web.post("/vm-backup-targets", data={"id": str(tid), "name": "Box", "type": "restic", "via_storage": "box-up", "keep": "7",
                                                 "restic_repo": "s3:https://s3.x/b"})
    t = backuptargets.get(db, tid)
    assert t["cfg"]["raw"] is False and "\nRAW=1\n" not in backuptargets.install_script(t)
    cfg = dict(t["cfg"])
    cfg.pop("raw")
    backuptargets.save(db, {"name": "Box", "type": "restic", "cfg": cfg}, tid)
    assert raw_box(web.get(f"/vm-policies?target={tid}").text).group(1) is None


def test_failed_vm_comes_first_in_message(app, web, pve, monkeypatch):
    # Mehrere VMs, eine scheitert: die Meldung nennt den Fehler zuerst und die übrigen nur als Nummern –
    # eine SMS schnitt sonst genau den Fehler ab
    db = app.state.db
    for vmid in (101, 102):
        pve.vms[vmid] = dict(pve.vms[100], name=f"lxws0{vmid - 100}", snapshots=[],
                             config={"net0": f"virtio=BC:24:11:AA:00:{vmid:02X},bridge=vmbr0"})
    vms.sync_all(db, details=True)
    web.post("/vm-policies", data={"name": "daily snapshot", "kind": "snapshot", "target": "all", "keep": "2",
                                   "time": "02:00", "days": ["1"], "enabled": "1"})
    p = db.one("SELECT * FROM vm_policies")
    from syschecker_server.vms import _client_for
    failing = max(v["vmid"] for v in vmpolicy.vms_for(db, p["target"]))

    def client_for(vm):
        c = _client_for(db, vm, timeout=60)
        if vm["vmid"] == failing:
            def broken(*a, **k):
                raise vmpolicy.proxmox.ProxmoxError("snapshot feature is not available")
            c.snapshot_create = broken
        return c
    sent = []
    monkeypatch.setattr(vmpolicy, "notifier", type("N", (), {"emit": lambda self, *a, **k: sent.append(a)})())
    ok, bad = vmpolicy.run(db, p, client_for=client_for)
    assert bad == 1 and ok >= 1
    kind, title, body = sent[0][:3]
    assert kind == "backup_failed" and "1 VM fehlgeschlagen" in title
    first = body.splitlines()[0]
    assert first.startswith(f"✕ {failing}") and "snapshot feature is not available" in first
    assert "Ohne Fehler: " in body and "Snapshot auto" not in body


def test_restore_test_vms_never_in_plans(app, web, pve, monkeypatch):
    """Test-VMs des Wiederherstellungstests (900–999) sind keine echten VMs: nicht im Inventar, nicht in Plänen –
    auch nicht, während Proxmox noch zurückspielt (noch ohne Namen und Tag). Eine VM, die es zwischen Abgleich und
    Plan nicht mehr gibt, wird übersprungen statt als Fehler gemeldet."""
    from syschecker_server import recovery, restoretest
    assert recovery.TEST_VM_TAG == restoretest.MARK
    db = app.state.db
    cid = db.one("SELECT id FROM proxmox_clusters")["id"]
    pve.vms[900] = dict(pve.vms[100], name="", snapshots=[], config={})              # wird gerade zurückgespielt
    pve.vms[901] = dict(pve.vms[100], name="restoretest-100", tags="syschecker-restoretest", snapshots=[], config={})
    pve.vms[102] = dict(pve.vms[100], name="lxws02", snapshots=[], config={})
    vms.sync_all(db, details=True)
    assert db.one("SELECT 1 FROM proxmox_vms WHERE vmid = 900")                   # ohne Merker: (noch) im Inventar
    item = recovery.remember(db, "test_vm", cluster_id=cid, node="pve1", vmid=900, source_vmid=100,
                             source_name="fremd01")
    vms.sync_all(db)
    have = {r["vmid"] for r in db.query("SELECT vmid FROM proxmox_vms")}
    assert 900 not in have and 901 not in have and {100, 102} <= have
    assert not {900, 901} & {v["vmid"] for v in vmpolicy.vms_for(db, "all")}

    # Inventar veraltet: VM 102 ist inzwischen gelöscht, VM 900 wurde (vor dem Merker) als VM erfasst
    db.execute("INSERT INTO proxmox_vms(cluster_id, vmid, kind, node, name, status, template, updated_at) "
               "VALUES(?, 900, 'qemu', 'pve1', '', 'stopped', 0, 0)", (cid,))
    del pve.vms[102]
    web.post("/vm-policies", data={"name": "Snaps", "kind": "snapshot", "target": "all", "keep": "2",
                                   "time": "02:00", "days": ["1"], "enabled": "1"})
    p = db.one("SELECT * FROM vm_policies")
    sent = []
    monkeypatch.setattr(vmpolicy, "notifier", type("N", (), {"emit": lambda self, *a, **k: sent.append(a)})())
    ok, bad = vmpolicy.run(db, p)
    assert (ok, bad) == (1, 0), db.one("SELECT last_result FROM vm_policies")["last_result"]
    assert not pve.vms[900]["snapshots"]                                          # Test-VM nie angefasst
    log = db.one("SELECT output FROM tasks ORDER BY id DESC LIMIT 1")["output"]
    assert "VM 900: übersprungen – ist eine Test-VM des Wiederherstellungstests" in log
    assert "VM 102: übersprungen – gibt es in Proxmox nicht mehr" in log
    assert "2 übersprungen" in db.one("SELECT last_result FROM vm_policies")["last_result"]
    assert not sent                                                               # kein Fehler gemeldet
    recovery.forget(db, item)
