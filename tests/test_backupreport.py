"""Monatlicher Sicherungsbericht: Inhalt, PDF/JSON, Versand per Zeitplan (einmal im Monat)."""

import json
import shutil
import time

import pytest

from fake_pve import FakePve
from syschecker_server import backupreport, notify, scheduling, vms
from test_plans import configure_pve


@pytest.fixture
def pve(tmp_path, web):
    if not shutil.which("openssl"):
        pytest.skip("openssl fehlt")
    f = FakePve(tmp_path)
    configure_pve(web, f)
    yield f
    f.close()


def test_report_pdf_json_and_mail(app, web, api, pve):
    db = app.state.db
    vms.sync_all(db, details=True)
    vm = db.one("SELECT * FROM proxmox_vms WHERE template = 0")
    month = time.strftime("%Y-%m")
    db.execute("INSERT INTO vm_policies(name, kind, target, time, days, keep, enabled, created_at) "
               "VALUES('Nachts', 'backup', 'all', '01:00', '1234567', 7, 1, ?)", (int(time.time()),))
    pid = db.one("SELECT id FROM vm_policies")["id"]
    for ok in (1, 1, 0):
        db.execute("INSERT INTO vm_policy_runs(policy_id, ts, vm, ok, message) VALUES(?, ?, ?, ?, '')",
                   (pid, int(time.time()) - 60, f"Standort A/{vm['vmid']} {vm['name']}", ok))
    db.execute("INSERT INTO vm_restore_tests(cluster_id, vmid, name, ts, ok, message, backup_time, volid, duration) "
               "VALUES(?, ?, ?, ?, 0, 'bootet nicht', 0, '', 5)", (vm["cluster_id"], vm["vmid"], vm["name"], int(time.time())))
    rep = backupreport.report(db, month, scheduling.timezone(db))
    s = rep["summary"]
    assert s["vms"] == 1 and (s["runs_ok"], s["runs_failed"]) == (2, 1) and s["tests_failed"] == 1
    assert rep["rows"][0]["runs_failed"] == 1 and rep["failed_tests"][0]["message"] == "bootet nicht"
    r = web.get(f"/reports/backup?month={month}&format=pdf")
    assert r.status_code == 200 and r.content.startswith(b"%PDF") and "sicherungsbericht" in r.headers["content-disposition"]
    assert api.get(f"/api/v1/reports/backup?month={month}").json()["summary"]["runs_ok"] == 2
    assert api.get("/api/v1/reports/backup?month=kaputt").status_code == 400
    assert "Sicherungsbericht" in web.get("/reports").text
    # Versand über die Zeitplan-Aktion
    cfg = notify.load_config(db)
    cfg["email"].update(enabled=True, host="smtp.invalid", recipients=["ops@example.org"])
    notify.save_config(db, cfg)
    sent = []
    app.state.notifier.email_transport = lambda c, rcpts, subject, body, attachments=None: sent.append(
        (subject, body, attachments))
    web.post("/schedules", data={"action": "backup_report", "target": "all", "time": "07:00", "days": ["0", "1", "2", "3", "4"]})
    sched = db.one("SELECT * FROM schedules WHERE job_type = 'backup_report'")
    assert sched and sched["name"].startswith("Monatlicher Sicherungsbericht")
    now = time.time()
    scheduling.run_schedule(db, sched, app.state.settings, now, app.state.notifier)
    scheduling.run_schedule(db, sched, app.state.settings, now + 60, app.state.notifier)     # nur einmal im Monat
    assert len(sent) == 1 and "Sicherungsbericht" in sent[0][0] and sent[0][2][0][1].startswith(b"%PDF")
    assert "bereits versendet" in db.one("SELECT last_result FROM schedules")["last_result"]
    state = json.loads(db.get_setting(f"backup_report_sent:{sched['id']}"))
    assert state["complete"]
