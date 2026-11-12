"""Neue Maschine wird eingerichtet: Firewall aus, Neustart nötig usw. sind Zwischenstände – keine Auffälligkeiten,
keine Meldungen, bis die Einrichtung (plus kurze Nachlaufzeit) vorbei ist."""

import time

from conftest import enroll, make_report
from fastapi.testclient import TestClient
from syschecker_server import drift


def test_setup_phase_hides_issues_and_notifications(app, client, web, api):
    db = app.state.db
    creds = enroll(client, "neu01")
    hid = creds["host_id"]
    a = TestClient(app)
    a.headers["Authorization"] = f"Bearer {creds['agent_token']}"
    rep = make_report("neu01", reboot=True)
    a.post("/api/v1/agent/report", json=rep)
    assert any(i["message"] == "Neustart erforderlich" for i in api.get(f"/api/v1/hosts/{hid}").json()["issues"])
    # Einrichtung läuft (Jobs aus dem Bauplan offen)
    jid = db.create_job(hid, "full_upgrade", {}, created_by="bauplan", immediate=True)
    assert drift.setup_phase(db, hid) == {"open": 1, "until": None}
    assert api.get(f"/api/v1/hosts/{hid}").json()["issues"] == []
    page = web.get(f"/hosts/{hid}").text
    assert "Wird eingerichtet" in page and "<td>Neustart erforderlich</td>" not in page
    n = db.one("SELECT COUNT(*) AS n FROM notifications")["n"]
    assert app.state.notifier.emit("reboot", "neu01: Neustart erforderlich", host=db.get_host(hid)) is False
    assert db.one("SELECT COUNT(*) AS n FROM notifications")["n"] == n
    # fertig: noch kurz Nachlaufzeit (Neustart, erste Meldung), danach wieder alles
    db.execute("UPDATE jobs SET status = 'success', finished_at = ? WHERE id = ?", (int(time.time()), jid))
    assert drift.setup_phase(db, hid)["open"] == 0 and api.get(f"/api/v1/hosts/{hid}").json()["issues"] == []
    db.execute("UPDATE jobs SET finished_at = ? WHERE id = ?", (int(time.time()) - drift.SETUP_GRACE - 1, jid))
    assert drift.setup_phase(db, hid) is None
    assert any(i["message"] == "Neustart erforderlich" for i in api.get(f"/api/v1/hosts/{hid}").json()["issues"])
    # hängt die Einrichtung ewig (z. B. Update-Sperre), gelten nach SETUP_MAX wieder alle Prüfungen
    old = db.create_job(hid, "reboot", {}, created_by="bauplan")
    db.execute("UPDATE jobs SET created_at = ? WHERE host_id = ?", (int(time.time()) - drift.SETUP_MAX - 1, hid))
    assert drift.setup_phase(db, hid) is None and db.get_job(old)["status"] == "pending"
