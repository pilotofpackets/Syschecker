"""Zeitpläne und Wartungsfenster."""

import json
from datetime import datetime
from zoneinfo import ZoneInfo

from fastapi.testclient import TestClient

from conftest import enroll, make_report
from syschecker_server import scheduling

BERLIN = ZoneInfo("Europe/Berlin")


def ts(*args) -> float:
    return datetime(*args, tzinfo=BERLIN).timestamp()


def add_host(app, client, name, **report_kw):
    creds = enroll(client, name)
    a = TestClient(app)
    a.headers["Authorization"] = f"Bearer {creds['agent_token']}"
    a.post("/api/v1/agent/report", json=make_report(name, **report_kw))
    return creds["host_id"], a


def window(db, **kw):
    w = dict(name="So früh", profile="", days="6", start="04:00", duration=120, job_types="reboot")
    w.update(kw)
    db.execute("INSERT INTO maintenance_windows(name, profile, days, start, duration, job_types, created_at) "
               "VALUES(:name, :profile, :days, :start, :duration, :job_types, 0)", w)


def test_window_math():
    w = {"days": "6", "start": "04:00", "duration": 120}                      # So 04:00–06:00
    assert scheduling.window_open(w, datetime(2026, 10, 11, 4, 30, tzinfo=BERLIN))     # Sonntag
    assert not scheduling.window_open(w, datetime(2026, 10, 11, 6, 0, tzinfo=BERLIN))
    assert not scheduling.window_open(w, datetime(2026, 10, 14, 4, 30, tzinfo=BERLIN))  # Mittwoch
    assert scheduling.window_next(w, datetime(2026, 10, 14, 12, 0, tzinfo=BERLIN)) == \
        datetime(2026, 10, 18, 4, 0, tzinfo=BERLIN)
    # über Mitternacht: Sa 23:00 für 3 h
    night = {"days": "5", "start": "23:00", "duration": 180}
    assert scheduling.window_open(night, datetime(2026, 10, 11, 1, 30, tzinfo=BERLIN))  # So 01:30
    assert not scheduling.window_open(night, datetime(2026, 10, 11, 2, 0, tzinfo=BERLIN))


def test_reboot_waits_for_window(app, client, web):
    db = app.state.db
    hid, agent = add_host(app, client, "web01", reboot=True)
    window(db)
    host = db.get_host(hid)
    db.create_job(hid, "reboot", {"delay_minutes": 1}, created_by="t")
    db.create_job(hid, "refresh", {}, created_by="t")                  # nicht betroffen
    wednesday = ts(2026, 10, 14, 12, 0)
    got = db.claim_jobs(hid, scheduling.deliver_filter(db, host, now=wednesday))
    assert [j["type"] for j in got] == ["refresh"]
    assert scheduling.hold(db, host, "reboot", wednesday) == datetime(2026, 10, 18, 4, 0, tzinfo=BERLIN)
    # Anzeige: wartet auf Wartungsfenster – die Seite rechnet mit der echten Uhrzeit, also ein Fenster in drei
    # Tagen (sonst wäre das Fenster offen, wenn der Test zufällig sonntags zwischen 4 und 6 Uhr läuft)
    db.execute("UPDATE maintenance_windows SET days = :d", {"d": str((datetime.now(BERLIN).weekday() + 3) % 7)})
    assert "wartet auf Wartungsfenster" in web.get(f"/hosts/{hid}?tab=jobs").text
    db.execute("UPDATE maintenance_windows SET days = '6'")
    # „sofort“ ignoriert das Fenster
    db.create_job(hid, "reboot", {"delay_minutes": 1}, created_by="t", immediate=True)
    got = db.claim_jobs(hid, scheduling.deliver_filter(db, host, now=wednesday))
    assert [j["type"] for j in got] == ["reboot"]
    # im Fenster kommt der zurückgehaltene Job
    got = db.claim_jobs(hid, scheduling.deliver_filter(db, host, now=ts(2026, 10, 18, 4, 15)))
    assert [j["type"] for j in got] == ["reboot"]


def test_window_scoped_to_profile(app, client):
    db = app.state.db
    hid, _ = add_host(app, client, "web01")
    window(db, profile="anderes-profil")
    db.create_job(hid, "reboot", {}, created_by="t")
    assert db.claim_jobs(hid, scheduling.deliver_filter(db, db.get_host(hid), now=ts(2026, 10, 14, 12, 0)))


def test_web_job_form_immediate_and_agent_endpoint(app, client, web):
    db = app.state.db
    hid, agent = add_host(app, client, "web01")
    # Fenster, das gerade sicher geschlossen ist: gestern, 15 min
    yesterday = (datetime.now(BERLIN).weekday() - 1) % 7
    window(db, days=str(yesterday), start="00:00", duration=15, job_types="reboot,upgrade")
    web.post(f"/hosts/{hid}/jobs", data={"type": "upgrade"})
    assert agent.get("/api/v1/agent/jobs").json()["jobs"] == []
    web.post(f"/hosts/{hid}/jobs", data={"type": "upgrade", "immediate": "1"})
    assert [j["type"] for j in agent.get("/api/v1/agent/jobs").json()["jobs"]] == ["upgrade"]
    # API: immediate
    api = TestClient(app)
    api.headers["Authorization"] = "Bearer api-456"
    api.post(f"/api/v1/hosts/{hid}/jobs", json={"type": "reboot", "immediate": True})
    assert [j["type"] for j in agent.get("/api/v1/agent/jobs").json()["jobs"]] == ["reboot"]
    # Fenster deaktivieren -> zurückgehaltener Job läuft
    wid = db.one("SELECT id FROM maintenance_windows")["id"]
    web.post(f"/windows/{wid}/toggle")
    assert [j["type"] for j in agent.get("/api/v1/agent/jobs").json()["jobs"]] == ["upgrade"]


def test_schedule_runs_once_and_catches_up(app, client):
    db = app.state.db
    sec, _ = add_host(app, client, "sec01")                                     # hat Sicherheitsupdate
    add_host(app, client, "clean01", updates=[])
    db.execute("INSERT INTO schedules(name, job_type, params_json, target, profile, days, time, created_at) "
               "VALUES('Nachts', 'upgrade', ?, 'security', '', '0,1,2,3,4,5,6', '03:00', ?)",
               (json.dumps({"security_only": True}), int(ts(2026, 10, 1, 0, 0))))
    settings = app.state.settings
    assert scheduling.tick(db, settings, ts(2026, 10, 12, 2, 59)) == 0
    assert scheduling.tick(db, settings, ts(2026, 10, 12, 3, 0, 20)) == 1
    assert scheduling.tick(db, settings, ts(2026, 10, 12, 3, 1)) == 0            # nicht doppelt
    jobs = db.list_jobs(sec)
    assert [j["type"] for j in jobs] == ["upgrade"] and jobs[0]["params"] == {"security_only": True}
    assert jobs[0]["created_by"] == "Zeitplan: Nachts"
    # Server war aus: 5 h später wird nachgeholt, 7 h später nicht mehr
    assert scheduling.tick(db, settings, ts(2026, 10, 13, 8, 0)) == 1
    assert scheduling.tick(db, settings, ts(2026, 10, 14, 10, 0)) == 0
    row = db.one("SELECT * FROM schedules")
    assert row["last_result"] == "1 Job angelegt"


def test_schedule_ui(app, client, web):
    db = app.state.db
    add_host(app, client, "web01", reboot=True)
    r = web.post("/schedules", data={"name": "Neustart Sonntag", "job_type": "reboot", "target": "reboot",
                                     "time": "04:30", "days": ["6"], "delay_minutes": "5"}, follow_redirects=False)
    assert "msg=" in r.headers["location"]
    r = web.post("/windows", data={"name": "Wochenende", "start": "22:00", "duration_hours": "6",
                                   "days": ["5", "6"], "job_types": ["reboot", "upgrade"]}, follow_redirects=False)
    assert "msg=" in r.headers["location"]
    page = web.get("/schedules").text
    assert "Neustart Sonntag" in page and "Jeden Sonntag um 04:30 Uhr" in page
    assert "Am Wochenende von 22:00 bis 04:00 Uhr" in page
    sid = db.one("SELECT id FROM schedules")["id"]
    web.post(f"/schedules/{sid}/run")
    assert db.list_jobs()[0]["type"] == "reboot" and db.list_jobs()[0]["params"] == {"delay_minutes": 5}
    # Fehler werden angezeigt
    for bad in ({"name": "x", "job_type": "install", "target": "all", "time": "03:00", "days": ["1"]},
                {"name": "x", "job_type": "upgrade", "target": "all", "time": "25:00", "days": ["1"]},
                {"name": "x", "job_type": "upgrade", "target": "all", "time": "03:00"}):
        assert "err=" in web.post("/schedules", data=bad, follow_redirects=False).headers["location"]
    assert "err=" in web.post("/windows", data={"name": "x", "start": "04:00", "duration_hours": "2", "days": ["1"]},
                              follow_redirects=False).headers["location"]
    assert "err=" in web.post("/schedules-timezone", data={"timezone": "Mars/Base"},
                              follow_redirects=False).headers["location"]


def test_viewer_sees_but_cannot_change_schedules(app, web):
    from test_users import login, make_user
    make_user(web, "vera", "viewer")
    v = login(app, "vera", "langes-passwort-1")
    assert v.get("/schedules").status_code == 200
    assert v.post("/schedules", data={"name": "x"}).status_code == 403
    assert v.post("/windows", data={"name": "x"}).status_code == 403
