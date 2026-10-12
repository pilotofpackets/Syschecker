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


def test_backup_policy_to_two_locations(app, web, pve):
    db = app.state.db
    vms.sync_all(db, details=True)
    assert "VM-Sicherung" in web.get("/vm-policies").text
    r = web.post("/vm-policies", data={"name": "Nachts", "kind": "backup", "target": "all", "storage": "pbs",
                                       "keep": "7", "storage2": "nas-b", "keep2": "30", "time": "01:30",
                                       "days": ["1", "2", "3", "4", "5", "6", "7"], "enabled": "1"})
    assert "gespeichert" in r.text
    pid = db.one("SELECT id FROM vm_policies")["id"]
    web.post(f"/vm-policies/{pid}/run")
    assert wait_done(db, pid).startswith("1 ok")
    dumps = [f for m, p, f in pve.calls if p == "/nodes/pve1/vzdump"]
    assert [(d["storage"], d["prune-backups"]) for d in dumps] == [("pbs", "keep-last=7"), ("nas-b", "keep-last=30")]
    page = web.get("/vm-policies").text
    assert "gesichert auf pbs (letzte 7) und nas-b (letzte 30)" in page and "alle VMs" in page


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
    assert "Backup-Ziel" in web.post("/vm-policies", data={"name": "x", "kind": "backup", "days": ["1"]}).text
    assert "anderer Storage" in web.post("/vm-policies", data={"name": "x", "kind": "backup", "storage": "pbs",
                                                               "storage2": "pbs", "days": ["1"]}).text
    web.post("/vm-policies", data={"name": "Fehlt", "kind": "backup", "storage": "gibtsnicht", "days": ["1"],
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
