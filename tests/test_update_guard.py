"""syschecker nicht neu starten, solange Sicherungen, Wiederherstellungen oder Umzüge laufen – sie brächen sonst ab.
Gilt für „Aktualisieren“ des Git-Projekts von syschecker selbst und für den Updater."""

import re

from fastapi.testclient import TestClient

from syschecker_server import gitprojects, tasks
from test_git_projects import host
from test_selfupdate import newer


def test_git_pull_of_syschecker_waits_for_running_backup(api, app, web):
    db = app.state.db
    hid, ag = host(app)
    own = api.post(f"/api/v1/hosts/{hid}/git-projects", json={"path": "/home/administrator/System-Checker"}).json()["id"]
    other = api.post(f"/api/v1/hosts/{hid}/git-projects", json={"path": "/srv/shop"}).json()["id"]
    assert gitprojects.is_self(gitprojects.get(db, own)) and not gitprojects.is_self(gitprojects.get(db, other))
    db.execute("DELETE FROM jobs")                     # erster Abgleich beim Anlegen – sonst „läuft schon ein Git-Job“
    tid = tasks.start(db, "vm_backup_plan", "Plan „Nachts“", "Zeitplan")
    # eingereiht: Job steht unter Jobs als geplant, geht aber erst nach der Sicherung an den Agent
    r = api.post(f"/api/v1/git-projects/{own}/pull", json={})
    assert r.status_code == 200 and r.json()["queued"] is True and "Plan „Nachts“" in r.json()["waiting_for"]
    jid = r.json()["job_id"]
    assert [j for j in ag.get("/api/v1/agent/jobs").json()["jobs"] if j["id"] == jid] == []      # noch nicht
    assert db.get_job(jid)["status"] == "pending"
    jobs = web.get("/jobs").text
    assert "geplant, startet danach automatisch" in jobs and "Plan „Nachts“" in jobs
    assert "geplant, startet danach automatisch" in web.get(f"/jobs/{jid}").text
    assert "geplant" in api.get(f"/api/v1/jobs/{jid}").json()["held_until"]
    db.execute("DELETE FROM jobs")
    page = web.post(f"/git/{own}/pull", data={}, follow_redirects=True).text
    assert "eingereiht" in page and "Plan „Nachts“" in page
    db.execute("DELETE FROM jobs")
    r = api.post(f"/api/v1/git-projects/{other}/pull", json={})                         # andere Projekte: normal
    assert r.status_code == 200 and r.json()["queued"] is False
    db.execute("DELETE FROM jobs")
    r = api.post(f"/api/v1/git-projects/{own}/pull", json={"force": True})               # ausdrücklich: sofort
    assert r.json()["queued"] is False
    db.execute("DELETE FROM jobs")
    jid = api.post(f"/api/v1/git-projects/{own}/pull", json={}).json()["job_id"]
    tasks.finish(db, tid, True, "fertig")                                                # danach geht er raus
    assert [j["id"] for j in ag.get("/api/v1/agent/jobs").json()["jobs"]] == [jid]


def test_updater_waits_for_running_restore_test(app, web, api):
    db = app.state.db
    token = re.search(r"--token (upd_[\w-]+)", web.post("/settings/update/token").text).group(1)
    u = TestClient(app)
    u.headers["Authorization"] = f"Bearer {token}"
    v = newer()
    u.post("/api/v1/updater/status", json={"mode": "compose", "available": [{"version": v, "notes": "x"}]})
    tid = tasks.start(db, "vm_restore_test", "Plan „Test“", "Zeitplan")
    api.post("/api/v1/system/update", json={"version": v})
    poll = u.get("/api/v1/updater/poll").json()
    assert poll["update"] is None and "Plan „Test“" in poll["waiting"]                  # wartet
    st = api.get("/api/v1/system/update").json()
    assert st["state"] == "requested" and "Plan „Test“" in st["waiting_for"]
    assert "Wartet, bis das fertig ist" in web.get("/settings/update").text
    tasks.finish(db, tid, True, "fertig")
    assert u.get("/api/v1/updater/poll").json()["update"] == v                          # danach sofort
    # ausdrücklich „trotzdem“: startet auch während eines Laufs
    db.set_setting("updater_request", "{}")
    tasks.start(db, "vm_backup", "VM 100 sichern", "admin")
    api.post("/api/v1/system/update", json={"version": v, "force": True})
    assert u.get("/api/v1/updater/poll").json()["update"] == v
