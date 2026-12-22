"""„Inventar aktualisieren“: bleibt auf der Seite, zeigt Stand und Ergebnis am Knopf – kein Sprung in den Reiter Jobs."""

from fastapi.testclient import TestClient

from conftest import enroll


def agent(app, client, name="web01"):
    creds = enroll(client, name)
    a = TestClient(app)
    a.headers["Authorization"] = f"Bearer {creds['agent_token']}"
    return creds["host_id"], a


def test_refresh_stays_on_page_and_shows_result(app, client, web):
    db = app.state.db
    hid, a = agent(app, client)
    page = web.get(f"/hosts/{hid}?tab=packages").text
    assert 'name="back" value="packages"' in page and "Inventar aktualisieren</button>" in page
    # Klick auf dem Reiter „Pakete“: zurück auf denselben Reiter, nicht in „Jobs“
    r = web.post(f"/hosts/{hid}/jobs", data={"type": "refresh", "back": "packages"}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == f"/hosts/{hid}?tab=packages"
    page = web.get(f"/hosts/{hid}?tab=packages").text
    assert "Wartet auf den Agent …" in page and 'name="sc-refresh" content="5"' in page
    assert "Inventar aktualisieren</button>" not in page
    # zweiter Klick, solange er läuft: kein zweiter Job
    web.post(f"/hosts/{hid}/jobs", data={"type": "refresh", "back": "packages"})
    jobs = db.query("SELECT id FROM jobs WHERE host_id = ? AND type = 'refresh'", (hid,))
    assert len(jobs) == 1
    jid = jobs[0]["id"]
    got = a.get("/api/v1/agent/jobs").json()["jobs"]
    assert [j["id"] for j in got] == [jid]
    assert "Inventar wird aktualisiert …" in web.get(f"/hosts/{hid}").text
    assert a.post(f"/api/v1/agent/jobs/{jid}", json={"status": "success", "exit_code": 0,
                                                    "output": "Bericht gesendet"}).status_code == 200
    page = web.get(f"/hosts/{hid}").text
    assert f'class="badge ok" href="/jobs/{jid}"' in page and "Inventar aktualisiert" in page
    assert 'name="sc-refresh" content="5"' not in page
    assert "Inventar aktualisieren</button>" in page
    # steht weiterhin unter Jobs
    assert f"/jobs/{jid}" in web.get("/jobs").text
    # nach 10 Minuten verschwindet das Ergebnis am Knopf
    db.execute("UPDATE jobs SET finished_at = finished_at - 700 WHERE id = ?", (jid,))
    assert 'class="badge ok" href="/jobs/' not in web.get(f"/hosts/{hid}").text
    # Fehler: rot mit Link aufs Protokoll
    web.post(f"/hosts/{hid}/jobs", data={"type": "refresh", "back": "overview"})
    jid2 = a.get("/api/v1/agent/jobs").json()["jobs"][0]["id"]
    a.post(f"/api/v1/agent/jobs/{jid2}", json={"status": "failed", "exit_code": 1, "output": "kaputt"})
    assert "Aktualisieren fehlgeschlagen – Protokoll" in web.get(f"/hosts/{hid}").text
    # unbrauchbarer Reiter: Übersicht
    r = web.post(f"/hosts/{hid}/jobs", data={"type": "refresh", "back": "../x"}, follow_redirects=False)
    assert r.headers["location"] == f"/hosts/{hid}?tab=overview"


def test_jobs_tab_shows_results_and_menu(app, client, web):
    """Reiter „Jobs“: oben nur die Liste, neue Jobs und „Log abrufen“ über Menü und Fenster."""
    hid, a = agent(app, client)
    page = web.get(f"/hosts/{hid}?tab=jobs").text
    assert "＋ Neuer Job ▾" in page and 'data-open="dlg-job" data-pick="upgrade"' in page
    assert 'data-open="dlg-diag"' in page and '<dialog class="drawer" id="dlg-job"' in page
    assert '<dialog class="drawer" id="dlg-diag"' in page and 'data-for="unit"' in page
    assert "<h2 style=\"margin-top:0\">Neuer Job</h2>" not in page             # kein Formular mehr über der Liste
    assert 'data-pick="container_start"' not in page and 'name="container"' not in page                                         # ohne Container keine Container-Jobs
    # Fenster „Neuer Job“: landet wieder im Reiter Jobs, mit der Liste
    r = web.post(f"/hosts/{hid}/jobs", data={"type": "reboot", "delay_minutes": "5", "back": "jobs"},
                 follow_redirects=False)
    assert r.headers["location"].startswith(f"/hosts/{hid}?tab=jobs&msg=")
    assert app.state.db.query("SELECT params_json FROM jobs WHERE host_id = ? AND type = 'reboot'", (hid,))


def test_upgrade_button_shows_wait_reason_and_stays(app, client, web):
    """„Updates installieren“ im Seitenkopf: bleibt auf dem Reiter, zeigt, worauf der Job wartet (hier ein
    Wartungsfenster), legt beim zweiten Klick keinen zweiten Job an; Wartungsmodus und Export im Menü „Mehr“."""
    from datetime import datetime
    from zoneinfo import ZoneInfo
    db = app.state.db
    hid, a = agent(app, client)
    day = str((datetime.now(ZoneInfo("Europe/Berlin")).weekday() + 3) % 7)
    db.execute("INSERT INTO maintenance_windows(name, profile, days, start, duration, job_types, created_at) "
               "VALUES('Nachts', '', ?, '04:00', 120, 'upgrade', 0)", (day,))
    page = web.get(f"/hosts/{hid}?tab=software").text
    assert 'name="stay" value="1"' in page and "Updates installieren</button>" in page
    assert "Wartungsmodus einschalten …" in page and 'id="dlg-maint"' in page and "Alles als JSON" in page
    r = web.post(f"/hosts/{hid}/jobs", data={"type": "upgrade", "back": "software", "stay": "1"},
                 follow_redirects=False)
    assert r.headers["location"] == f"/hosts/{hid}?tab=software"                  # kein Sprung, keine Meldung
    page = web.get(f"/hosts/{hid}?tab=software").text
    assert "wartet auf Wartungsfenster" in page and 'name="sc-refresh" content="30"' in page
    assert "Updates installieren</button>" not in page
    web.post(f"/hosts/{hid}/jobs", data={"type": "upgrade", "back": "software", "stay": "1"})
    assert len(db.query("SELECT id FROM jobs WHERE host_id = ? AND type = 'upgrade'", (hid,))) == 1
    # ohne „stay“ (Fenster „Neuer Job“ im Reiter Jobs) wie bisher: Job anlegen und Meldung
    r = web.post(f"/hosts/{hid}/jobs", data={"type": "upgrade", "back": "jobs"}, follow_redirects=False)
    assert "msg=" in r.headers["location"]
