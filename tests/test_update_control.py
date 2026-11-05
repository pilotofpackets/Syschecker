"""Update-Bericht, Update-Sperre (global und je Host), automatische OS-Updates."""

import json

from fastapi.testclient import TestClient

import syschecker_agent as agent
from conftest import enroll, make_report
from syschecker_server import notify, scheduling


def add_host(app, client, name, **kw):
    creds = enroll(client, name)
    a = TestClient(app)
    a.headers["Authorization"] = f"Bearer {creds['agent_token']}"
    rep = make_report(name, **kw)
    rep["autoupdate"] = {"tool": "unattended-upgrades", "enabled": True, "detail": "APT::Periodic::Unattended-Upgrade = 1"}
    a.post("/api/v1/agent/report", json=rep)
    return creds["host_id"], a


def enable_slack(db):
    cfg = notify.load_config(db)
    cfg["slack"].update(enabled=True, webhook="https://hooks.slack.test/x")
    notify.save_config(db, cfg)


def schedule(db, jtype, params=None, target="all"):
    db.execute("INSERT INTO schedules(name, job_type, params_json, target, profile, days, time, created_at) "
               "VALUES(?, ?, ?, ?, '', '0,1,2,3,4,5,6', '03:00', 0)", (jtype, jtype, json.dumps(params or {}), target))
    return db.one("SELECT * FROM schedules ORDER BY id DESC LIMIT 1")


def test_update_report(app, client):
    db = app.state.db
    add_host(app, client, "web01")                                            # 1 Sicherheitsupdate (openssl)
    add_host(app, client, "web02", updates=[])
    s = schedule(db, "update_report")
    scheduling.run_schedule(db, s, app.state.settings, notifier=app.state.notifier)
    assert "nicht versendet" in db.one("SELECT last_result FROM schedules")["last_result"]
    enable_slack(db)
    scheduling.run_schedule(db, s, app.state.settings, notifier=app.state.notifier)
    note = db.one("SELECT * FROM notifications WHERE kind = 'update_report'")
    assert "1 von 2 Host(s) mit Updates" in note["title"] and "web01: 1 Update(s), davon 1 Sicherheit (openssl)" in note["body"]
    # nichts zu berichten
    db.execute("DELETE FROM updates")
    db.execute("UPDATE hosts SET update_count = 0, security_count = 0")
    scheduling.run_schedule(db, s, app.state.settings, notifier=app.state.notifier)
    assert "nichts zu berichten" in db.one("SELECT last_result FROM schedules")["last_result"]
    s2 = schedule(db, "update_report", {"always": True})
    scheduling.run_schedule(db, s2, app.state.settings, notifier=app.state.notifier)
    assert db.one("SELECT COUNT(*) AS n FROM notifications WHERE title LIKE '%alle 2 Host(s) aktuell%'")["n"] == 1


def test_global_lock_skips_scheduled_updates(app, client, web):
    db = app.state.db
    hid, _ = add_host(app, client, "web01")
    s = schedule(db, "upgrade", {"security_only": True}, target="security")
    web.post("/updates/lock", data={"lock": "1"})
    scheduling.run_schedule(db, s, app.state.settings)
    assert db.list_jobs(hid) == [] and "global gesperrt" in db.one("SELECT last_result FROM schedules")["last_result"]
    assert "global gesperrt" in web.get("/schedules").text
    # Bericht und Paketquellen-Aktualisierung laufen weiter
    scheduling.run_schedule(db, schedule(db, "update_cache"), app.state.settings)
    assert [j["type"] for j in db.list_jobs(hid)] == ["update_cache"]
    web.post("/updates/lock", data={})
    scheduling.run_schedule(db, s, app.state.settings)
    assert "upgrade" in [j["type"] for j in db.list_jobs(hid)]


def test_host_lock_blocks_everything(app, client, web, api):
    db = app.state.db
    hid, a = add_host(app, client, "web01")
    other, _ = add_host(app, client, "web02")
    db.create_job(hid, "upgrade", {}, created_by="vorher")                   # vor der Sperre angelegt
    web.post(f"/hosts/{hid}/update-lock", data={"lock": "1", "reason": "Produktiv – nur nach Freigabe"})
    page = web.get(f"/hosts/{hid}?tab=updates").text
    assert "Updates gesperrt" in page and "Produktiv – nur nach Freigabe" in page
    r = web.post(f"/hosts/{hid}/jobs", data={"type": "install", "packages": "htop"}, follow_redirects=False)
    assert "err=" in r.headers["location"]
    assert api.post(f"/api/v1/hosts/{hid}/jobs", json={"type": "upgrade", "immediate": True}).status_code == 409
    r = api.post("/api/v1/jobs/bulk", json={"type": "upgrade", "target": "all"}).json()
    assert r["skipped_locked"] == ["web01"] and r["hosts"] == ["web02"]
    # der alte Job wird nicht ausgeliefert, andere Jobs schon
    db.create_job(hid, "refresh", {}, created_by="t")
    assert [j["type"] for j in a.get("/api/v1/agent/jobs").json()["jobs"]] == ["refresh"]
    assert "Host gesperrt" in web.get(f"/hosts/{hid}?tab=jobs").text
    s = schedule(db, "upgrade")
    scheduling.run_schedule(db, s, app.state.settings)
    assert "1 gesperrte(r) Host(s) übersprungen" in db.one("SELECT last_result FROM schedules")["last_result"]
    web.post(f"/hosts/{hid}/update-lock", data={})
    assert [j["type"] for j in a.get("/api/v1/agent/jobs").json()["jobs"]] == ["upgrade"]   # der von vorher


def test_os_autoupdate_display_and_jobs(app, client, web):
    db = app.state.db
    hid, _ = add_host(app, client, "web01")
    assert db.get_host(hid)["autoupdate_enabled"] == 1
    assert "unattended-upgrades" in web.get(f"/hosts/{hid}?tab=updates").text
    web.post(f"/hosts/{hid}/jobs", data={"type": "autoupdate_set", "back": "updates"})
    assert db.list_jobs(hid)[0]["params"] == {"enabled": False}
    web.post("/updates/os-autoupdate", data={})
    assert len(db.list_jobs(hid)) == 2
    page = web.get("/schedules").text
    assert '<div class="n">1</div><div class="l">an</div>' in page


def test_agent_autoupdate_unsupported_backend():
    status, _, out, _ = agent.execute_job({"type": "autoupdate_set", "params": {"enabled": False}},
                                          agent.PacmanBackend(), {}, {})
    assert status == "failed" and "nicht unterstützt" in out
