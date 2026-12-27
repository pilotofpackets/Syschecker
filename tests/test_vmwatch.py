"""VMs, die plötzlich aus sind: Meldung, Einordnung, Entwarnung – und genug Arbeitsspeicher für Test-VMs."""

import shutil
import time

import pytest

from fake_pve import FakePve
from syschecker_server import notify, oncall, proxmox, restoretest, tasks, vmpolicy, vms, vmwatch
from test_plans import configure_pve
from test_restoretest import Recorder, make_plan


@pytest.fixture
def pve(tmp_path, web, monkeypatch):
    if not shutil.which("openssl"):
        pytest.skip("openssl fehlt")
    f = FakePve(tmp_path)
    configure_pve(web, f)
    monkeypatch.setattr(restoretest, "_sleep", lambda s: None)
    yield f
    f.close()


@pytest.fixture
def rec(monkeypatch):
    r = Recorder()
    monkeypatch.setattr(vmwatch, "notifier", r)
    return r


def row(db):
    return db.one("SELECT * FROM proxmox_vms WHERE vmid = 100")


def test_unexpected_stop_is_reported_once_and_recovers(app, web, api, pve, rec):
    db = app.state.db
    vms.sync_all(db)
    tid = tasks.start(db, "vm_snapshot_plan", "Plan „nachts“", "Zeitplan", "alle", "/vm-policies")
    pve.vms[100]["status"] = "stopped"
    vms.sync_all(db)
    assert not rec.sent and row(db)["down_since"]                       # erst abwarten: könnte ein Neustart sein
    vms.sync_all(db)
    vms.sync_all(db)
    assert [k for k, *_ in rec.sent] == ["vm_stopped"]
    kind, title, body = rec.sent[0]
    assert title == "VM 100 fremd01 läuft unerwartet nicht mehr" and f"Plan „nachts“ (Aufgabe #{tid})" in body
    cid = proxmox.list_clusters(db)[0]["id"]
    page = web.get(f"/vms/{cid}/100").text
    assert "unerwartet" in page and "Plan „nachts“" in page
    assert api.get(f"/api/v1/proxmox/vms/{cid}/100").json()["down_alert"] is True
    pve.vms[100]["status"] = "running"
    vms.sync_all(db)
    assert rec.sent[-1][:2] == ("vm_running", "VM 100 fremd01 läuft wieder") and not row(db)["down_since"]


def test_deliberate_stops_and_reboots_stay_quiet(app, pve, rec):
    db = app.state.db
    vms.sync_all(db)
    # Neustart: beim nächsten Abgleich läuft sie wieder
    pve.vms[100]["status"] = "stopped"
    vms.sync_all(db)
    pve.vms[100]["status"] = "running"
    vms.sync_all(db)
    assert not rec.sent and not row(db)["down_since"]
    # in Proxmox heruntergefahren (die ältere Start-Aufgabe zählt nicht)
    at = int(time.time())
    pve.task_list = [{"id": "100", "type": "qmstart", "user": "root@pam", "starttime": at - 500},
                     {"id": "100", "type": "vncproxy", "user": "root@pam", "starttime": at},
                     {"id": "100", "type": "qmshutdown", "user": "root@pam", "starttime": at - 5}]
    pve.vms[100]["status"] = "stopped"
    vms.sync_all(db)
    vms.sync_all(db)
    assert not rec.sent and row(db)["down_note"] == "in Proxmox ausgeschaltet von root@pam"
    # über syschecker ausgeschaltet
    pve.vms[100]["status"], pve.task_list = "running", []
    vms.sync_all(db)
    cid = proxmox.list_clusters(db)[0]["id"]
    t = tasks.start(db, "vm_action", "VM 100 fremd01: herunterfahren", "admin", "", f"/vms/{cid}/100")
    tasks.finish(db, t, True, "")
    db.execute("UPDATE tasks SET finished_at = ? WHERE id = ?", (at - 2000, t))
    pve.vms[100]["status"] = "stopped"
    vms.sync_all(db)
    vms.sync_all(db)
    assert not rec.sent and row(db)["down_note"].startswith("von syschecker ausgeschaltet")
    # zuletzt gestartet und dann weg: das ist ein Absturz
    db.execute("DELETE FROM tasks")
    pve.vms[100]["status"] = "running"
    vms.sync_all(db)
    pve.task_list = [{"id": "100", "type": "qmshutdown", "user": "root@pam", "starttime": at - 900},
                     {"id": "100", "type": "qmstart", "user": "root@pam", "starttime": at - 800}]
    pve.vms[100]["status"] = "stopped"
    vms.sync_all(db)
    vms.sync_all(db)
    assert [k for k, *_ in rec.sent] == ["vm_stopped"]


def test_restore_test_needs_free_memory(app, pve):
    db = app.state.db
    p = make_plan(app)
    pve.node_status["mem"] = pve.node_status["maxmem"] - (3 << 30)      # 3 GB frei, 2 GB nötig + 2 GB Reserve
    assert vmpolicy.run(db, p) == (0, 1)
    t = db.one("SELECT * FROM vm_restore_tests")
    assert "nicht gestartet" in t["message"] and "Reserve" in t["message"]
    assert not pve.restores and 900 not in pve.vms                      # gar nicht erst zurückgespielt
    assert not [c for c in pve.calls if c[1].endswith("/status/start")]
    pve.node_status["mem"] = 8 << 30
    pve.vms[101] = dict(pve.vms[100], name="gross", status="running", maxmem=31 << 30)     # viel frei, aber überbucht
    assert vmpolicy.run(db, p) == (0, 1) and not pve.restores
    t = db.one("SELECT * FROM vm_restore_tests ORDER BY id DESC LIMIT 1")
    assert "dürfen zusammen schon" in t["message"] and not [c for c in pve.calls if c[1].endswith("/status/start")]
    pve.vms[101]["status"] = "stopped"                                  # ausgeschaltete zählen nicht
    assert vmpolicy.run(db, p) == (1, 0) and pve.restores


def test_snapshot_plan_warns_when_vm_is_gone_afterwards(app, pve, monkeypatch):
    db = app.state.db
    vms.sync_all(db, details=True)
    p = db.one("SELECT * FROM vm_policies WHERE id = ?", (vmpolicy.save(db, vmpolicy.clean(
        {"name": "Snap", "kind": "snapshot", "target": "all", "days": "1234567", "time": "01:30", "keep": "3",
         "enabled": "1"}, db)),))
    real = proxmox.ProxmoxClient.snapshot_create

    def crash(self, node, vmid, *a, **k):
        pve.vms[vmid]["status"] = "stopped"
        return real(self, node, vmid, *a, **k)
    monkeypatch.setattr(proxmox.ProxmoxClient, "snapshot_create", crash)
    vmpolicy.run(db, p)
    log = db.one("SELECT * FROM tasks ORDER BY id DESC LIMIT 1")
    assert "WARNUNG – lief vorher und ist jetzt aus" in log["output"]


def test_servers_has_its_own_address(web):
    r = web.get("/?q=web", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/servers?q=web"
    page = web.get("/").text
    assert 'href="/servers" class="active"' in page and web.get("/servers").status_code == 200


def test_new_events_reach_channels_with_a_saved_selection():
    """Auswahl aus einer Version, die „vm_stopped“ noch nicht kannte: Voreinstellung statt stumm; Abgewähltes bleibt aus."""
    cfg = {"events": {}, "email": {"events": {"offline": False}}, "sms": {"events": {"offline": True}}}
    email, sms = notify.channel_events(cfg, "email"), notify.channel_events(cfg, "sms")
    assert email["vm_stopped"] and not email["offline"]
    assert sms["vm_stopped"] and sms["offline"] and not sms["vm_running"]


def test_machines_without_agent_in_the_server_list(app, web, api, pve):
    db = app.state.db
    vms.sync_all(db)
    cid = proxmox.list_clusters(db)[0]["id"]
    page = web.get("/servers").text
    assert 'id="dlg-agentless"' in page and 'id="agentless"' not in page
    assert web.post("/servers/agentless", data={"vm": [f"{cid}/100"]}).status_code == 200
    page = web.get("/servers").text
    assert 'id="agentless"' in page and "fremd01" in page.split('id="agentless"')[1]
    vms.sync_all(db)                                                    # der Abgleich lässt die Auswahl stehen
    assert api.get(f"/api/v1/proxmox/vms/{cid}/100").json()["adopted"] is True
    assert "wird ohne Agent geführt" in web.get(f"/vms/{cid}/100").text
    web.post(f"/vms/{cid}/100/adopt", data={"on": "0"})
    assert not row(db)["adopted"]
    assert api.put(f"/api/v1/proxmox/vms/{cid}/100/adopted", json={"adopted": True}).json() == {"adopted": True}
    assert api.put(f"/api/v1/proxmox/vms/{cid}/98765/adopted", json={"adopted": True}).status_code == 404
    web.post("/servers/agentless", data={})
    assert not row(db)["adopted"]


def test_oncall_alarm_per_vm_closes_when_it_runs_again(app):
    db = app.state.db
    db.set_setting("oncall", '{"enabled": true}')
    for n in ("VM 100 web01", "VM 101 web02"):                          # zwei VMs, zwei Alarme
        oncall.on_event(db, "vm_stopped", "critical", f"{n} läuft unerwartet nicht mehr", "", None)
    oncall.on_event(db, "vm_running", "ok", "VM 100 web01 läuft wieder", "", None)
    assert [(a["title"][:12], a["status"] == "resolved") for a in db.query("SELECT * FROM alerts ORDER BY id")] == \
        [("VM 100 web01", True), ("VM 101 web02", False)]


def test_capacity_at_the_bottom_of_the_vm_page(app, web, api, pve):
    """RAM: genutzt, vergeben, vorhanden – über alle laufenden VMs, unabhängig von der Suche."""
    from syschecker_server import pvemon
    db = app.state.db
    pve.vms[100].update(status="running", mem=6 << 30, maxmem=40 << 30, maxcpu=4)
    vms.sync_all(db)
    page = web.get("/vms").text
    assert 'id="auslastung"' in page and "nach der nächsten Prüfung" in page       # Größe des Nodes noch unbekannt
    pvemon.check_cluster(db, proxmox.list_clusters(db)[0])
    page = web.get("/vms?q=gibtsnicht").text.split('id="auslastung"')[1]
    assert "6.0 GB von 32.0 GB" in page and "40.0 GB von 32.0 GB" in page and "125 %" in page and "überbucht" in page
    t = api.get("/api/v1/proxmox/capacity").json()["total"]
    assert (t["mem_used"], t["mem_assigned"], t["mem_total"]) == (6 << 30, 40 << 30, 32 << 30) and t["running"] == 1
