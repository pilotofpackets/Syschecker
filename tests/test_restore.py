"""Wiederherstellen aus syschecker: als neue VM (Netz getrennt) oder die bestehende ersetzen (Admin, Bestätigung,
vorher Sicherheits-Backup)."""

import shutil
import time

import pytest

from fake_pve import FakePve
from syschecker_server import restore, vms
from test_plans import configure_pve


@pytest.fixture
def pve(tmp_path, web):
    if not shutil.which("openssl"):
        pytest.skip("openssl fehlt")
    f = FakePve(tmp_path)
    configure_pve(web, f)
    yield f
    f.close()


def _wait(db, rid):
    for _ in range(200):
        r = restore.get(db, rid)
        if r["status"] != "running":
            return r
        time.sleep(0.05)
    raise AssertionError("Wiederherstellung läuft noch")


def test_restore_as_new_vm(app, web, pve):
    db = app.state.db
    vms.sync_all(db, details=True)
    vm = vms.get_vm(db, 1, 100)
    volid = vm["backups"][-1]["volid"]
    with pytest.raises(ValueError, match="Backup nicht gefunden"):
        restore.validate(vm, {"mode": "new", "volid": "pbs:backup/vm/100/gibtsnicht"})
    opts = restore.validate(vm, {"mode": "new", "volid": volid})
    assert opts["name"] == f"{vm['name']}-restore" and not opts["network"] and not opts["start"]
    rid = restore.start(db, vm, opts, "admin", background=False)
    r = restore.get(db, rid)
    assert r["status"] == "ok", r["log"]
    new = r["new_vmid"]
    form = pve.restores[-1]
    assert form["archive"] == volid and form["unique"] == "1" and "force" not in form
    changes = [f for m, p, f in pve.calls if m == "POST" and p == f"/nodes/pve1/qemu/{new}/config"][-1]
    assert changes["name"] == opts["name"] and changes["onboot"] == "0"
    assert all("link_down=1" in v for k, v in changes.items() if k.startswith("net"))       # Netz getrennt
    assert "Netzwerkkarten getrennt" in r["log"]
    assert not [1 for m, p, f in pve.calls if p == f"/nodes/pve1/qemu/{new}/status/start"]  # nicht gestartet


def test_replace_needs_confirmation_and_admin(app, web, pve, client):
    db = app.state.db
    vms.sync_all(db, details=True)
    vm = vms.get_vm(db, 1, 100)
    volid = vm["backups"][-1]["volid"]
    with pytest.raises(ValueError, match="Namen der VM"):
        restore.validate(vm, {"mode": "replace", "volid": volid, "confirm_name": "falsch"})
    opts = restore.validate(vm, {"mode": "replace", "volid": volid, "confirm_name": vm["name"]})
    assert opts["backup_first"]
    rid = restore.start(db, vm, opts, "admin", background=False)
    r = restore.get(db, rid)
    assert r["status"] == "ok", r["log"]
    dumps = [f for m, p, f in pve.calls if p == "/nodes/pve1/vzdump"]
    assert dumps and dumps[-1]["vmid"] == "100"                                        # vorher gesichert
    form = pve.restores[-1]
    assert form["vmid"] == "100" and form["force"] == "1" and form["archive"] == volid
    assert "Sichere den aktuellen Stand" in r["log"] and "Starte die VM" in r["log"]
    # Weboberfläche: Abschnitt und Panel; Operator darf nur „als neue VM“
    page = web.get("/vms/1/100").text
    assert 'id="wiederherstellen"' in page and 'id="dlg-restore"' in page and "Bestehende VM ersetzen" in page
    r = web.post("/vms/1/100/restore", data={"mode": "new", "volid": volid}, follow_redirects=False)
    assert r.status_code == 303 and "gestartet" in r.headers["location"]
    rows = restore.history(db, 1, 100)
    _wait(db, rows[0]["id"])
    assert "Als neue VM" in web.get("/vms/1/100").text


def test_api_restore(app, api, pve):
    db = app.state.db
    vms.sync_all(db, details=True)
    vm = vms.get_vm(db, 1, 100)
    r = api.post("/api/v1/proxmox/vms/1/100/restore", json={"volid": vm["backups"][-1]["volid"], "mode": "new",
                                                           "name": "fremd01-alt", "start": True})
    assert r.status_code == 202 and r.json()["status"] == "running"
    done = _wait(db, r.json()["id"])
    assert done["status"] == "ok" and "fremd01-alt" in done["message"]
    assert api.get(f"/api/v1/proxmox/restores/{done['id']}").json()["status"] == "ok"
    assert api.get("/api/v1/proxmox/vms/1/100/restores").json()[0]["id"] == done["id"]
    assert api.post("/api/v1/proxmox/vms/1/100/restore", json={"volid": "x", "mode": "new"}).status_code == 400
