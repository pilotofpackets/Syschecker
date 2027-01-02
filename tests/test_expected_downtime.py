"""Keine Ausfall-Meldungen für das, was syschecker selbst auslöst: Neustart von syschecker, geplante Neustarts und
andere Jobs, Server-Aufgaben an VMs. Bleibt eine Maschine länger weg als erwartet, kommt die Meldung wie sonst."""

import shutil
import time

import pytest

from fastapi.testclient import TestClient

from conftest import enroll, make_report
from fake_pve import FakePve
from syschecker_server import expected, notify, pinger, vms
from test_plans import configure_pve


@pytest.fixture
def pve(tmp_path, web):
    if not shutil.which("openssl"):
        pytest.skip("openssl fehlt")
    f = FakePve(tmp_path)
    configure_pve(web, f)
    yield f
    f.close()


def setup_host(app, client, name="web01"):
    creds = enroll(client, name)
    a = TestClient(app)
    a.headers["Authorization"] = f"Bearer {creds['agent_token']}"
    a.post("/api/v1/agent/report", json=make_report(name))
    return creds["host_id"]


def capture(app, monkeypatch):
    events = []
    monkeypatch.setattr(app.state.notifier, "emit",
                        lambda kind, title, body="", host=None: events.append((kind, title)) or True)
    return events


def test_restart_of_syschecker_is_not_an_outage(app, client, monkeypatch):
    db, n = app.state.db, app.state.notifier
    hid = setup_host(app, client)
    events = capture(app, monkeypatch)
    t = time.time()
    db.execute("UPDATE hosts SET last_seen = ? WHERE id = ?", (int(t) - 120, hid))   # Server war 2 min weg
    n.active_since = t - 10                                                         # gerade neu gestartet
    n.check_offline()
    assert events == [] and db.get_host(hid)["offline_notified"] == 0
    # Agent meldet sich (nach seiner Wartezeit) wieder: alles gut, keine Meldung
    db.execute("UPDATE hosts SET last_seen = ? WHERE id = ?", (int(t), hid))
    n.check_offline()
    assert events == []
    # Ping: Antwort von vor dem Neustart zählt nicht als „seit Langem keine Antwort“
    db.execute("UPDATE hosts SET ping_ok_at = ?, ping_checked_at = ? WHERE id = ?", (int(t) - 300, int(t), hid))
    n.check_offline()
    assert events == []
    # meldet er sich nach der Schonfrist immer noch nicht, ist er wirklich weg
    db.execute("UPDATE hosts SET last_seen = ?, ping_ok_at = NULL WHERE id = ?", (int(t) - 900, hid))
    n.active_since = t - notify.STARTUP_GRACE - 60
    n.check_offline()
    assert [k for k, _ in events] == ["offline"]


def test_restart_does_not_report_back_online_too_early(app, client, monkeypatch):
    """War der Host schon vor dem Neustart als offline gemeldet, gibt es während der Schonfrist kein „wieder da“."""
    db, n = app.state.db, app.state.notifier
    hid = setup_host(app, client)
    events = capture(app, monkeypatch)
    db.execute("UPDATE hosts SET last_seen = ?, offline_notified = 1 WHERE id = ?", (int(time.time()) - 7200, hid))
    n.active_since = time.time() - 5
    n.check_offline()
    assert events == [] and db.get_host(hid)["offline_notified"] == 1


def test_planned_reboot_is_not_an_outage(app, client, monkeypatch):
    db, n = app.state.db, app.state.notifier
    hid = setup_host(app, client)
    events = capture(app, monkeypatch)
    jid = db.create_job(hid, "reboot", {"delay_minutes": 2}, created_by="Zeitplan", immediate=True)
    db.execute("UPDATE jobs SET status = 'running' WHERE id = ?", (jid,))
    db.execute("UPDATE hosts SET last_seen = ? WHERE id = ?", (int(time.time()) - 7200, hid))
    n.check_offline()                                          # Job läuft
    assert events == [] and "läuft" in expected.host_reason(db, hid)
    db.finish_job(hid, jid, "success", 0, "Reboot in 2 Minute(n) geplant.\n")
    n.check_offline()                                          # Neustart steht an bzw. läuft
    assert events == [] and "Neustart" in expected.host_reason(db, hid)
    # kommt nicht wieder: nach Verzögerung + Fenster ist es ein echter Ausfall
    db.execute("UPDATE jobs SET finished_at = ? WHERE id = ?",
               (int(time.time()) - 120 - expected.REBOOT_WINDOW - 5, jid))
    assert expected.host_reason(db, hid) == ""
    n.check_offline()
    assert [k for k, _ in events] == ["offline"]


def test_reboot_not_needed_and_other_jobs(app, client):
    db = app.state.db
    hid = setup_host(app, client)
    jid = db.create_job(hid, "reboot", {"delay_minutes": 30, "only_if_required": True}, immediate=True)
    db.execute("UPDATE jobs SET status = 'running' WHERE id = ?", (jid,))
    db.finish_job(hid, jid, "success", 0, "Kein Neustart nötig – nichts zu tun.\n")
    db.execute("UPDATE jobs SET finished_at = ? WHERE id = ?", (int(time.time()) - expected.AFTER_JOB - 5, jid))
    assert expected.host_reason(db, hid) == ""                  # kein Neustart, also kein langes Fenster
    jid = db.create_job(hid, "upgrade", {}, immediate=True)    # Updates starten Dienste/Netz neu
    db.execute("UPDATE jobs SET status = 'running' WHERE id = ?", (jid,))
    db.finish_job(hid, jid, "failed", 1, "")
    assert "Job #%d" % jid in expected.host_reason(db, hid)


def test_container_restart_during_job_is_quiet_but_lasting_problem_is_reported(app, client, monkeypatch):
    db, n = app.state.db, app.state.notifier
    hid = setup_host(app, client)
    events = capture(app, monkeypatch)
    host = {"id": hid, "hostname": "web01"}
    jid = db.create_job(hid, "git_pull", {"path": "/srv/app"}, immediate=True)
    db.execute("UPDATE jobs SET status = 'running' WHERE id = ?", (jid,))
    n.report_events(host, [{"kind": "container_problem", "container": "app", "problem": "gestoppt", "image": "a"}])
    n.report_events(host, [{"kind": "container_recovered", "container": "app"}])
    assert events == []                                       # nur der Neustart durch den Job
    n.report_events(host, [{"kind": "container_problem", "container": "db", "problem": "gestoppt", "image": "d"}])
    db.execute("INSERT INTO containers(host_id, name, image, problem) VALUES(?, 'db', 'd', 'gestoppt')", (hid,))
    n.check_deferred()
    assert events == []                                       # Job läuft noch
    db.finish_job(hid, jid, "success", 0, "")
    db.execute("UPDATE jobs SET finished_at = ? WHERE id = ?", (int(time.time()) - expected.AFTER_JOB - 5, jid))
    n.check_deferred()
    assert events == [("container_problem", "web01: Container db – gestoppt")]
    n.check_deferred()
    assert len(events) == 1


def test_vm_actions_by_syschecker_are_expected(app, web, pve, monkeypatch):
    db = app.state.db
    vms.sync_all(db, details=True)
    cid = vms.proxmox.list_clusters(db)[0]["id"]
    web.post(f"/vms/{cid}/100/ip", data={"ip": "10.0.0.50"})
    events = []

    class N:
        def emit(self, kind, title, body="", host=None, **kw):
            events.append(kind)
    p = pinger.Pinger(db)
    p.method, p.notifier = "socket", N()
    monkeypatch.setattr(pinger, "ping", lambda ip, method, timeout=1.0: None)
    t = int(time.time())
    db.execute("UPDATE proxmox_vms SET ping_ok_at = ? WHERE cluster_id = ? AND vmid = 100", (t - 600, cid))
    vms.action(db, cid, 100, "reboot", by="admin")             # „VM neu starten“ aus syschecker
    assert "neu starten" in expected.vm_reason(db, cid, 100)
    p.run_vms(now=t)
    assert events == [] and vms.get_vm(db, cid, 100)["ping_alert"] == 0
    db.execute("UPDATE tasks SET finished_at = ? WHERE target_url = ?", (t - expected.AFTER_TASK - 5, f"/vms/{cid}/100"))
    p.run_vms(now=t)
    assert events == ["vm_unreachable"]
    # von syschecker heruntergefahren: erwartet, solange sie laut Proxmox nicht läuft
    vms.action(db, cid, 100, "shutdown", by="admin")
    db.execute("UPDATE tasks SET finished_at = ? WHERE target_url = ?", (t - expected.AFTER_TASK - 5, f"/vms/{cid}/100"))
    db.execute("UPDATE proxmox_vms SET status = 'stopped' WHERE cluster_id = ? AND vmid = 100", (cid,))
    assert "ausgeschaltet" in expected.vm_reason(db, cid, 100)
    db.execute("UPDATE proxmox_vms SET status = 'running' WHERE cluster_id = ? AND vmid = 100", (cid,))
    assert expected.vm_reason(db, cid, 100) == ""
    p.pool.shutdown(wait=False)
