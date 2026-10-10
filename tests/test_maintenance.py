"""Wartungsmodus pro Host und Warnung „VM ohne aktuelles Backup“."""

import json
import time

import pytest
from fastapi.testclient import TestClient

from conftest import enroll, make_report
from syschecker_server import maintenance, notify, vmbackup

DAY = 86400
GiB = 1 << 30


@pytest.fixture
def sent(app):
    db = app.state.db
    cfg = notify.load_config(db)
    cfg["slack"].update(enabled=True, webhook_url="https://example.invalid/hook")
    cfg["events"]["health_recovered"] = True
    notify.save_config(db, cfg)
    return lambda *kinds: [r["title"] for r in db.query("SELECT kind, title FROM notifications ORDER BY id")
                           if not kinds or r["kind"] in kinds]


def agent(app, client, name):
    creds = enroll(client, name)
    a = TestClient(app)
    a.headers["Authorization"] = f"Bearer {creds['agent_token']}"
    return creds["host_id"], a


def report(name, used):
    rep = make_report(name)
    rep["disks"] = [{"device": "/dev/sda1", "mount": "/", "fstype": "ext4", "total": 100 * GiB,
                     "used": used * GiB, "free": (100 - used) * GiB}]
    return rep


# --------------------------------------------------------------------------
# Wartungsmodus
# --------------------------------------------------------------------------

def test_maintenance_mutes_and_reports_afterwards(app, client, web, sent):
    db = app.state.db
    hid, a = agent(app, client, "web01")
    a.post("/api/v1/agent/report", json=report("web01", 10))
    r = web.post(f"/hosts/{hid}/maintenance", data={"action": "start", "duration": "2h", "reason": "Plattentausch"})
    assert "Wartungsmodus bis" in r.text and "Plattentausch" in r.text
    a.post("/api/v1/agent/report", json=report("web01", 97))                  # Platte voll während der Wartung
    assert not sent("disk_full")
    assert db.one("SELECT notified FROM host_health WHERE host_id = ?", (hid,))["notified"] == 0
    # andere Ereignisse (z. B. fehlgeschlagener Job) ebenfalls stumm
    assert app.state.notifier.emit("job_failed", "x", "", {"id": hid, "hostname": "web01"}) is False
    # offline während der Wartung: nicht melden, nicht merken
    db.execute("UPDATE hosts SET last_seen = ? WHERE id = ?", (int(time.time()) - 7200, hid))
    app.state.notifier.check_offline()
    assert not sent("offline") and db.get_host(hid)["offline_notified"] == 0
    dash = web.get("/").text
    assert "in Wartung" in dash and "Wartung</span>" in dash
    # Ende: was noch besteht, wird jetzt gemeldet
    web.post(f"/hosts/{hid}/maintenance", data={"action": "stop"})
    a.post("/api/v1/agent/report", json=report("web01", 97))
    assert any("97 %" in t for t in sent("disk_full"))
    db.execute("UPDATE hosts SET last_seen = ? WHERE id = ?", (int(time.time()) - 7200, hid))
    app.state.notifier.check_offline()
    assert sent("offline")
    assert db.one("SELECT COUNT(*) AS n FROM audit_log WHERE action LIKE 'host.maintenance%'")["n"] == 2


def test_maintenance_expires_api_and_group(app, client, web, api):
    db = app.state.db
    h1, _ = agent(app, client, "rp-01")
    h2, _ = agent(app, client, "rp-02")
    r = api.post(f"/api/v1/hosts/{h1}/maintenance", json={"duration": "90", "reason": "Skript"})
    assert r.status_code == 200 and r.json()["maintenance_until"] > time.time() + 80 * 60
    assert maintenance.active_id(db, h1) and not maintenance.active_id(db, h2)
    assert not maintenance.active_id(db, h1, at=time.time() + 91 * 60)          # endet von selbst
    assert api.post(f"/api/v1/hosts/{h1}/maintenance", json={"duration": "30d"}).status_code == 400
    assert api.post(f"/api/v1/hosts/{h1}/maintenance", json={"duration": "bald"}).status_code == 400
    assert api.delete(f"/api/v1/hosts/{h1}/maintenance").json() == {"ok": True}
    assert not maintenance.active_id(db, h1)
    web.post("/groups", data={"name": "Proxys", "hostnames": "rp-*"})
    gid = db.one("SELECT id FROM host_groups WHERE name = 'Proxys'")["id"]
    r = web.post(f"/groups/{gid}/maintenance", data={"action": "start", "duration": "4h", "reason": "Umzug"})
    assert "2 Host(s)" in r.text and maintenance.active_id(db, h1) and maintenance.active_id(db, h2)
    web.post(f"/groups/{gid}/maintenance", data={"action": "stop"})
    assert not maintenance.active_id(db, h2)
    assert maintenance.parse_duration("1,5h") == 90 and maintenance.parse_duration("2d") == 2880


# --------------------------------------------------------------------------
# VM-Backups
# --------------------------------------------------------------------------

def add_vm(db, vmid, name, backups=(), tags="", template=0, status="running", host_id=None, details=True):
    db.execute("INSERT OR IGNORE INTO proxmox_clusters(id, name, config_json, created_at) VALUES(1, 'RZ1', '{}', 0)")
    db.execute("INSERT INTO proxmox_vms(cluster_id, vmid, name, node, status, template, tags, backups_json, host_id, "
               "details_at, updated_at) VALUES(1, ?, ?, 'pve1', ?, ?, ?, ?, ?, ?, 0)",
               (vmid, name, status, template, tags, json.dumps([{"time": t} for t in backups]), host_id,
                1 if details else None))


def test_vm_backup_ages(app, client, web, sent):
    db = app.state.db
    now = time.time()
    hid, _ = agent(app, client, "db01")
    add_vm(db, 100, "fresh", [now - DAY / 2])
    add_vm(db, 101, "old", [now - 10 * DAY, now - 3 * DAY])
    add_vm(db, 102, "never")
    add_vm(db, 103, "skip-tag", tags="no-backup;prod")
    add_vm(db, 104, "tpl", template=1)
    add_vm(db, 105, "test-01")
    add_vm(db, 106, "unknown", details=False)
    add_vm(db, 107, "db01", [now - 8 * DAY], host_id=hid)
    web.post("/settings/health", data={"vm_backup_days": "2", "vm_backup_crit": "7", "vm_backup_ignore": "test-*",
                                       "disk_warn": 85, "disk_crit": 95, "inode_warn": 85, "inode_crit": 95,
                                       "cert_warn": 21, "cert_crit": 7})
    issues = {i["vmid"]: i for i in vmbackup.update(db)}
    assert set(issues) == {101, 102, 107}
    assert issues[101]["severity"] == "warning" and "vor 3 Tag(en)" in issues[101]["message"]
    assert issues[102]["severity"] == "critical" and "noch nie" in issues[102]["message"]
    assert issues[107]["severity"] == "critical"
    assert len(sent("vm_backup")) == 3
    vmbackup.update(db)                                                       # unverändert: nichts Neues
    assert len(sent("vm_backup")) == 3
    # verschlimmert sich -> erneut; Backup da -> „wieder aktuell“
    vmbackup.update(db, at=now + 5 * DAY)                    # 101 jetzt 8 Tage -> kritisch, „fresh“ jetzt zu alt
    assert sent("vm_backup")[3:] == ["old (RZ1): letztes Backup vor 8 Tag(en)",
                                     "fresh (RZ1): letztes Backup vor 6 Tag(en)"]
    db.execute("UPDATE proxmox_vms SET backups_json = ? WHERE vmid = 101", (json.dumps([{"time": now}]),))
    vmbackup.update(db)
    assert any("Backup wieder aktuell: old" in t for t in sent("health_recovered"))
    page = web.get("/health?kind=vmbackup").text
    assert "VMs ohne aktuelles Backup" in page and "never" in page and "noch nie" in page
    assert "VMs ohne aktuelles Backup" in web.get("/").text
    # Host der VM in Wartung: keine Meldung
    db.execute("DELETE FROM vm_backup_alerts")
    db.execute("DELETE FROM notifications")
    maintenance.start(db, hid, 60, "", "t")
    vmbackup.update(db)
    assert not any("db01" in t for t in sent("vm_backup")) and any("never" in t for t in sent("vm_backup"))
    # abschaltbar
    assert vmbackup.evaluate(db, dict(vmbackup.health.config(db), vm_backup_days=0)) == []
    assert vmbackup.evaluate(db, dict(vmbackup.health.config(db), vm_backup_running_only=True))
