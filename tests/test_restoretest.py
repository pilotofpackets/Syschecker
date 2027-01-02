"""Wiederherstellungstest für VM-Backups (Plan-Art „restore_test“) gegen FakePve."""

import shutil

import pytest

from fake_pve import FakePve
from syschecker_server import proxmox, restoretest, vmpolicy, vms
from test_plans import configure_pve


@pytest.fixture
def pve(tmp_path, web, monkeypatch):
    if not shutil.which("openssl"):
        pytest.skip("openssl fehlt")
    f = FakePve(tmp_path)
    configure_pve(web, f)
    f.vms[100]["config"].update(agent="1", smbios1="uuid=6f1c0f6e-8a7b-4c3d-9e2f-0a1b2c3d4e5f",
                                net1="virtio=BC:24:11:AA:00:65,bridge=vmbr1")
    monkeypatch.setattr(restoretest, "_sleep", lambda s: None)
    yield f
    f.close()


class Recorder:
    def __init__(self):
        self.sent = []

    def emit(self, kind, title, body="", host=None, **kw):
        self.sent.append((kind, title, body))


def make_plan(app, **kw):
    db = app.state.db
    vms.sync_all(db, details=True)
    data = vmpolicy.clean({"name": "Restore-Test", "kind": "restore_test", "target": "all", "days": "1234567",
                           "time": "05:00", "enabled": "1", "restore_storage": "local-lvm", "restore_count": "1",
                           "restore_timeout": "60", **kw}, db)
    pid = vmpolicy.save(db, data)
    return db.one("SELECT * FROM vm_policies WHERE id = ?", (pid,))


def test_restore_test_success_and_cleanup(app, pve, monkeypatch):
    rec = Recorder()
    monkeypatch.setattr(restoretest, "notifier", rec)
    pve.guest[900] = {"get-osinfo": {"pretty-name": "Debian 12"}}
    p = make_plan(app)
    assert vmpolicy.run(app.state.db, p) == (1, 0)
    form = pve.restores[0]
    assert form["archive"] == "pbs:backup/vm/100/2026-10-08T02:00:00Z" and form["storage"] == "local-lvm"
    assert form["vmid"] == "900" and form["unique"] == "1"
    cfg_post = next(f for m, path, f in pve.calls if m == "POST" and path == "/nodes/pve1/qemu/900/config")
    assert cfg_post["net0"].endswith(",link_down=1") and cfg_post["net1"].endswith(",link_down=1")
    assert cfg_post["tags"] == restoretest.MARK and cfg_post["onboot"] == "0"
    assert "6f1c0f6e" not in cfg_post["smbios1"] and cfg_post["smbios1"].startswith("uuid=")
    assert 900 not in pve.vms and 100 in pve.vms                       # Test-VM gelöscht, Original unberührt
    assert pve.vms[100]["status"] == "running"
    assert not [c for c in pve.calls if c[1].startswith("/nodes/pve1/qemu/100/") and c[0] != "GET"]
    t = app.state.db.one("SELECT * FROM vm_restore_tests")
    assert t["ok"] == 1 and t["vmid"] == 100 and "Gastsystem antwortet" in t["message"]
    # Meldung sagt klar, was lief: Kopie mit eigener Nummer ohne Netz, Original unberührt
    assert t["message"].startswith("Test-VM 900 (Kopie ohne Netz, Original 100 unberührt, danach gelöscht): ")
    assert t["backup_time"] == 1759888800
    assert rec.sent == [("restore_test_ok", "Wiederherstellungstest ok: fremd01 (Standort A)", t["message"])]
    assert "1 ok" in app.state.db.one("SELECT last_result FROM vm_policies")["last_result"]
    vm = vms.get_vm(app.state.db, proxmox.list_clusters(app.state.db)[0]["id"], 100)
    assert vm["restore_test"]["ok"] == 1


def test_restore_test_guest_agent_silent_fails(app, pve, monkeypatch):
    rec = Recorder()
    monkeypatch.setattr(restoretest, "notifier", rec)
    clock = [1_800_000_000.0]
    monkeypatch.setattr(restoretest.time, "time", lambda: clock[0])
    monkeypatch.setattr(restoretest, "_sleep", lambda s: clock.__setitem__(0, clock[0] + s))
    p = make_plan(app)
    assert vmpolicy.run(app.state.db, p) == (0, 1)
    t = app.state.db.one("SELECT * FROM vm_restore_tests")
    assert t["ok"] == 0 and "antwortet nicht innerhalb von 60 s" in t["message"]
    assert 900 not in pve.vms                                           # trotzdem aufgeräumt
    assert rec.sent[0][0] == "restore_test_failed" and "fremd01" in rec.sent[0][2]


def test_restore_test_without_agent_checks_start_only(app, pve, monkeypatch):
    pve.vms[100]["config"].pop("agent")
    clock = [1_800_000_000.0]
    monkeypatch.setattr(restoretest.time, "time", lambda: clock[0])
    monkeypatch.setattr(restoretest, "_sleep", lambda s: clock.__setitem__(0, clock[0] + s))
    p = make_plan(app)
    assert vmpolicy.run(app.state.db, p) == (1, 0)
    assert "nur der Start geprüft" in app.state.db.one("SELECT message FROM vm_restore_tests")["message"]


def test_restore_fails_or_crashes(app, pve):
    pve.fail.add("restore")
    p = make_plan(app)
    assert vmpolicy.run(app.state.db, p) == (0, 1)
    assert "no space left" in app.state.db.one("SELECT message FROM vm_restore_tests")["message"]
    pve.fail = {"crash"}
    assert vmpolicy.run(app.state.db, p) == (0, 1)
    msg = app.state.db.one("SELECT message FROM vm_restore_tests ORDER BY id DESC LIMIT 1")["message"]
    assert "abgestürzt" in msg


def test_cleanup_refuses_foreign_vm(app, pve):
    """Gelöscht wird nur eine VM mit dem Test-Tag – nie eine andere."""
    client = proxmox.ProxmoxClient(proxmox.list_clusters(app.state.db)[0], timeout=10)
    err = restoretest._cleanup(client, "pve1", 100)
    assert "nicht gelöscht" in err and 100 in pve.vms


def test_no_backup_and_rotation(app, pve):
    db = app.state.db
    pve.vms[101] = {"name": "ohne-backup", "template": 0, "status": "running", "config": {"agent": "1"}}
    pve.guest[900] = {}
    p = make_plan(app)
    skipped = []
    assert [v["vmid"] for v in restoretest.pick(db, p, skipped)] == [100]
    assert [v["vmid"] for v in skipped] == [101]                        # ohne Backup: gar nicht erst getestet
    vmpolicy.run(db, p)
    assert [v["vmid"] for v in restoretest.pick(db, p)] == [100]        # 101 bleibt draußen, auch beim nächsten Mal
    log = db.one("SELECT output FROM tasks ORDER BY id DESC LIMIT 1")["output"]
    assert "1 VM ohne Sicherung an der Quelle übersprungen: 101 ohne-backup" in log
    assert db.one("SELECT COUNT(*) AS n FROM vm_restore_tests WHERE vmid = 101")["n"] == 0
    # rollierend: bekommt 101 ein Backup, ist sie als Nächstes dran (am längsten nicht getestet)
    pve.backups.append({"volid": "pbs:backup/vm/101/2026-10-08T03:00:00Z", "vmid": 101, "ctime": 1759892400,
                        "size": 1024 ** 3})
    vms.sync_all(db, details=True)
    assert [v["vmid"] for v in restoretest.pick(db, p)] == [101]
    assert [v["vmid"] for v in restoretest.pick(db, dict(p, restore_count=0))] == [101, 100]   # „alle je Lauf“
    # ohne Backup (direkt aufgerufen): klare Meldung
    client = proxmox.ProxmoxClient(proxmox.list_clusters(db)[0], timeout=10)
    assert restoretest.test_vm(client, {"node": "pve1", "vmid": 999}, p)["message"] == "kein Backup gefunden"


def test_plan_validation_page_and_api(app, pve, web, api):
    db = app.state.db
    vms.sync_all(db, details=True)
    r = api.post("/api/v1/vm-policies", json={"name": "RT", "kind": "restore_test", "restore_storage": "bad name",
                                             "time": "05:00"})
    assert r.status_code == 400 and "Test-Storage" in r.text
    r = api.post("/api/v1/vm-policies", json={"name": "RT", "kind": "restore_test", "restore_count": 50})
    assert r.status_code == 400
    r = api.post("/api/v1/vm-policies", json={"name": "RT", "kind": "restore_test", "restore_storage": "local-lvm",
                                             "restore_count": 2, "restore_timeout": 600})
    assert r.status_code == 200, r.text
    assert r.json()["kind"] == "restore_test" and r.json()["restore_count"] == 2
    pve.guest[900] = {}
    p = db.one("SELECT * FROM vm_policies WHERE name = 'RT'")
    vmpolicy.run(db, p)
    tests = api.get("/api/v1/vm-restore-tests?vmid=100").json()
    assert tests and tests[0]["ok"] == 1
    page = web.get("/vm-policies").text
    assert "Wiederherstellungstest" in page and "2 VMs je Lauf" in page and "fremd01" in page
    assert "Wiederherstellung" in web.get(f"/vms/{proxmox.list_clusters(db)[0]['id']}/100").text


def test_test_vm_number_far_from_real_vms(app, pve):
    """Test-VMs bekommen die erste freie Nummer ab 900 (weit weg von den echten VMs); belegte werden übersprungen,
    ist der ganze Bereich belegt, die nächste freie."""
    from syschecker_server import proxmox as px
    client = px.ProxmoxClient(px.list_clusters(app.state.db)[0], timeout=10)
    pve.vms[900] = dict(pve.vms[100], vmid=900, name="belegt")
    assert px.allocate_vmid(client, 1, ("t", 1), prefer=(900, 999)) == 901
    assert px.allocate_vmid(client, 1, ("t", 2), prefer=(900, 999)) == 902          # 901 ist reserviert
    assert px.allocate_vmid(client, 1, ("t", 3), prefer=(900, 900)) not in (900, 901, 902)   # Bereich voll
    for n in (1, 2, 3):
        px.release_vmids(("t", n))                     # sonst bleiben die Nummern für spätere Tests reserviert
    assert not [k for k in px._vmid_reserved if k[0] == 1]
