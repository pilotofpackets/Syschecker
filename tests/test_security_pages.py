"""Bereich Sicherheit und Zeitpläne: Unternavigation, Erklärungen in Alltagssprache, Filter, geführtes Anlegen."""

import json
import re

from fastapi.testclient import TestClient

from conftest import enroll, make_report
from syschecker_server import baseline, filewatch


def _host(app, client, name="web01"):
    creds = enroll(client, name)
    a = TestClient(app)
    a.headers["Authorization"] = f"Bearer {creds['agent_token']}"
    rep = make_report(name)
    rep["users"] = [{"name": "ops", "uid": 1000, "shell": "/bin/bash", "password": "set", "login": True, "admin": True}]
    a.post("/api/v1/agent/report", json=rep)
    return creds["host_id"]


def test_every_check_has_plain_language():
    for cid in baseline.ALL_CHECKS:
        topic, title, why = baseline.plain(cid)
        assert topic in baseline.TOPICS and title and why and cid in baseline.PROBLEM
    assert baseline.systems("firewall") == ["Linux", "Windows", "macOS"] and baseline.systems("win_smb1") == ["Windows"]
    assert filewatch.describe("/etc/ssh/sshd_config.d/10.conf") == "Einstellungen der Fernanmeldung (SSH)"
    assert filewatch.describe("/etc/sudoers.d/ops") == "Wer Admin-Rechte bekommt (sudo)" and filewatch.describe("/x") == ""


def test_security_pages_render_with_navigation(app, client, web):
    _host(app, client)
    for url, marker in (("/baseline", "Wie gut"), ("/vulns", "Kurz erklärt"), ("/seclog", "Kurz erklärt"),
                        ("/accounts", "Personen-Konten"), ("/certs", "noch lange gültig"),
                        ("/files", "überwachte Dateien"), ("/min-versions", "Neue Vorgabe")):
        page = web.get(url).text
        assert 'class="secnav"' in page and 'aria-current="page"' in page, url
        if marker != "Wie gut":
            assert marker in page, url
    page = web.get("/baseline").text
    assert 'class="ring' in page and "Prüfungen" in page and "Zugang &amp; Anmeldung" in page
    assert "Angreifer probieren im Internet" in page                      # Begründung in Alltagssprache
    assert "Firewall eingeschaltet" in page and 'id="einstellungen"' in page
    assert "Sicherheitsupdates offen" in page                              # offener Punkt als Problem formuliert
    acc = web.get("/accounts?filter=admin").text
    assert '<div class="rl-title">ops' in acc and 'href="/accounts?filter=risky"' in acc
    vul = web.get("/vulns?show=waiting").text
    tag = vul.split('href="/vulns?show=waiting"')[1].split(">", 1)[0]          # gewählter Filter ist markiert
    assert re.search(r'class="[^"]*\bon\b', tag)


def test_seclog_plain_hints(app, client, web):
    hid = _host(app, client)
    db = app.state.db
    db.execute("INSERT INTO host_seclog(host_id, ts, received, kind, severity, user, source, message) VALUES(?, "
               "strftime('%s','now'), strftime('%s','now'), 'admin_added', 'critical', 'eve', '', "
               "'eve zur Gruppe sudo hinzugefügt')", (hid,))
    page = web.get("/seclog").text
    assert "ico-emoji" in page and "⭐" not in page and "1 wichtige" in page and "Admin-Rechte vergeben" in page
    page = web.get("/seclog?kind=admin_added").text
    assert "sollte immer bekannt und gewollt sein" in page


def test_guided_schedule_and_window(app, web):
    db = app.state.db
    page = web.get("/schedules").text
    assert "Die Woche im Überblick" in page and "Vorschläge zum Start" in page and 'name="action"' in page
    # Vorschlag mit einem Klick
    r = web.post("/schedules", data={"name": "Sicherheitsupdates jede Nacht", "action": "sec_updates", "target": "security",
                                     "time": "03:00", "days": [str(d) for d in range(7)]}, follow_redirects=False)
    assert r.status_code in (302, 303)
    s = db.one("SELECT * FROM schedules WHERE name = 'Sicherheitsupdates jede Nacht'")
    assert s["job_type"] == "upgrade" and json.loads(s["params_json"])["security_only"] is True
    # ohne Namen: wird automatisch benannt; Aktion „Neu starten“ für Maschinen mit Neustart, nur am Wochenende
    web.post("/schedules", data={"action": "reboot", "target": "reboot", "time": "04:00", "days": ["5", "6"]})
    s = db.one("SELECT * FROM schedules WHERE job_type = 'reboot'")
    assert s["name"].startswith("Neu starten") and s["days"] == "5,6"
    # andere Aktion über „Erweitert“
    web.post("/schedules", data={"action": "other", "job_type": "full_upgrade", "target": "all", "time": "05:00",
                                 "days": ["0"]})
    assert db.one("SELECT name FROM schedules WHERE job_type = 'full_upgrade'")
    web.post("/windows", data={"start": "22:00", "duration_hours": "4", "days": ["6"], "job_types": ["reboot"]})
    w = db.one("SELECT * FROM maintenance_windows")
    assert w["name"].startswith("Wartung") and w["duration"] == 240
    page = web.get("/schedules").text
    assert "Jeden Tag um 03:00 Uhr" in page and "Am Wochenende um 04:00 Uhr" in page
    assert "Jeden Sonntag von 22:00 bis 02:00 Uhr" in page                 # über Mitternacht
    assert page.count('<span class="wk-win') == 2                                 # So 22–24 Uhr und Mo 0–2 Uhr
    assert "Sicherheitsupdates jede Nacht" not in page.split("Weitere Vorschläge")[-1].split("</section>")[0]


def test_edit_schedule_and_window(app, web):
    """Zeitpläne und Wartungsfenster lassen sich im selben Panel bearbeiten (vorausgefüllt)."""
    db = app.state.db
    web.post("/schedules", data={"name": "Nachts", "action": "sec_updates", "target": "security", "time": "03:00",
                                 "days": [str(d) for d in range(7)]})
    sid = db.one("SELECT id FROM schedules")["id"]
    page = web.get(f"/schedules?edit={sid}").text
    assert 'id="dlg-sched-edit"' in page and f'name="id" value="{sid}"' in page and 'value="Nachts"' in page
    assert 'href="/schedules?edit=%d"' % sid in page
    r = web.post("/schedules", data={"id": str(sid), "name": "Nachts", "action": "all_updates", "target": "updates",
                                     "time": "02:30", "days": ["5", "6"]}, follow_redirects=False)
    assert r.status_code == 303 and "gespeichert" in r.headers["location"]
    s = db.one("SELECT * FROM schedules")
    assert (s["time"], s["days"], s["target"], s["job_type"]) == ("02:30", "5,6", "updates", "upgrade")
    assert db.one("SELECT COUNT(*) AS n FROM schedules")["n"] == 1 and not json.loads(s["params_json"]).get("security_only")
    r = web.post("/schedules", data={"id": str(sid), "name": "Nachts", "action": "all_updates", "target": "group",
                                     "time": "02:30", "days": ["5"]}, follow_redirects=False)
    assert r.headers["location"].startswith(f"/schedules?edit={sid}&err=")          # Fehler: Panel wieder offen
    web.post("/windows", data={"name": "So", "start": "04:00", "duration_hours": "2", "days": ["6"],
                               "job_types": ["reboot"]})
    wid = db.one("SELECT id FROM maintenance_windows")["id"]
    page = web.get(f"/schedules?window={wid}").text
    assert 'id="dlg-win-edit"' in page and 'value="So"' in page
    web.post("/windows", data={"id": str(wid), "name": "Samstag", "start": "22:00", "duration_hours": "3",
                               "days": ["5"], "job_types": ["reboot", "upgrade"]})
    w = db.one("SELECT * FROM maintenance_windows")
    assert (w["name"], w["start"], w["duration"], w["days"], w["job_types"]) == ("Samstag", "22:00", 180, "5", "reboot,upgrade")
