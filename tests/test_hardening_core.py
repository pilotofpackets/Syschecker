"""Härtung Server-Kern (Review): kaputte Reports, leere Paketliste, Aufräumen, Benachrichtigungskanäle."""

import time

from fastapi.testclient import TestClient

from conftest import enroll, make_report
from syschecker_server import cleanup, notify


def agent(app, client, name="web01"):
    creds = enroll(client, name)
    a = TestClient(app)
    a.headers["Authorization"] = f"Bearer {creds['agent_token']}"
    return creds["host_id"], a


def test_malformed_health_facts_are_dropped(app, client, web):
    hid, a = agent(app, client)
    for bad in ({"disks": 5}, {"disks": [{"used": "9"}]}, {"disks": [{"used": 1, "free": 1}]},
                {"certs": [{"not_after": "2027-01-01"}]}, {"certs": [{"not_after": 1e300}]}, {"certs": 5},
                {"resources": [1, 2]}, {"resources": {"mem_total_kb": "x"}}, {"failed_units": "nginx"}):
        rep = make_report("web01")
        rep.update(bad)
        assert a.post("/api/v1/agent/report", json=rep).status_code == 200, bad
        for page in (f"/hosts/{hid}", f"/hosts/{hid}?tab=health", "/certs", "/health"):
            assert web.get(page).status_code == 200, (bad, page)
    assert app.state.db.query("SELECT key FROM host_health WHERE host_id = ?", (hid,)) == []


def test_broken_report_gives_422_not_500(app, client):
    hid, a = agent(app, client)
    rep = make_report("web01")
    rep["packages"] = ["kein-dict"]
    assert a.post("/api/v1/agent/report", json=rep).status_code == 422


def test_empty_package_list_keeps_inventory(app, client):
    db = app.state.db
    hid, a = agent(app, client)
    a.post("/api/v1/agent/report", json=make_report("web01"))
    before = db.get_host(hid)["package_count"]
    events = db.one("SELECT COUNT(*) AS n FROM package_events")["n"]
    rep = make_report("web01")
    rep["packages"], rep["updates"] = [], []
    a.post("/api/v1/agent/report", json=rep)
    assert db.get_host(hid)["package_count"] == before > 0
    assert db.one("SELECT COUNT(*) AS n FROM package_events")["n"] == events


def test_cleanup_and_stuck_jobs(app, client):
    db = app.state.db
    hid, a = agent(app, client)
    jid = db.create_job(hid, "refresh", {}, "admin")
    assert a.get("/api/v1/agent/jobs").json()["jobs"]
    db.execute("UPDATE jobs SET started_at = ? WHERE id = ?", (int(time.time()) - 7 * 3600, jid))
    old = db.create_job(hid, "refresh", {}, "admin")
    db.execute("UPDATE jobs SET status = 'success', created_at = 1, finished_at = 1 WHERE id = ?", (old,))
    result = cleanup.cleanup(db)
    assert result["stuck_jobs"] == 1 and db.get_job(jid)["status"] == "failed"
    assert db.get_job(old) is None


def test_failed_channel_is_retried_alone(app):
    db = app.state.db
    cfg = notify.load_config(db)
    cfg["email"].update(enabled=True, host="mail.test")
    cfg["slack"].update(enabled=True, webhook_url="https://example.invalid/hook")
    notify.save_config(db, cfg)
    mails, slacks = [], []
    n = app.state.notifier

    def bad_mail(*a, **kw):
        raise OSError("Mailserver weg")
    n.email_transport = bad_mail
    n.slack_transport = lambda url, text: slacks.append(text)
    n.emit("job_failed", "Test", "x")
    n.deliver_pending()
    assert len(slacks) == 1 and db.one("SELECT status FROM notifications")["status"] == "pending"
    n.email_transport = lambda *a, **kw: mails.append(a)
    n.deliver_pending()
    assert len(mails) == 1 and len(slacks) == 1                     # Slack nicht doppelt
    assert db.one("SELECT status FROM notifications")["status"] == "sent"


def test_database_file_is_private(tmp_path):
    import os
    from syschecker_server.db import Database
    path = tmp_path / "x.db"
    path.touch(mode=0o644)
    os.chmod(path, 0o644)                                 # Stand älterer Versionen
    db = Database(str(path))
    db.set_setting("a", "b")
    for p in tmp_path.iterdir():
        assert p.stat().st_mode & 0o077 == 0, p.name
    db.conn.close()
    fresh = Database(str(tmp_path / "neu.db"))
    assert (tmp_path / "neu.db").stat().st_mode & 0o777 == 0o600
    fresh.conn.close()
