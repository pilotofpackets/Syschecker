"""Server/Client-Trennung überall: Massen-Jobs, Zeitpläne, Rollouts, Änderungen und Patch-Bericht nach Rolle;
Desktop-Hinweis vor Neustarts (Linux)."""

import time

import pytest
from fastapi.testclient import TestClient

import syschecker_agent
from conftest import enroll, make_report
from syschecker_server import api as api_mod
from syschecker_server import export, scheduling
from test_clients import win11


def setup_hosts(app, client):
    """web01 (Server, Sicherheitsupdate) und pc-0815 (Windows-11-Client, Sicherheitsupdate)."""
    ids = {}
    for name, rep in (("web01", make_report("web01")), ("pc-0815", win11("pc-0815"))):
        creds = enroll(client, name)
        a = TestClient(app)
        a.headers["Authorization"] = f"Bearer {creds['agent_token']}"
        if name == "pc-0815":
            rep["updates"] = [{"name": "2026-10 Kumulatives Update (KB5066782)", "arch": "", "current_version": "",
                               "new_version": "KB5066782", "source": "Windows Update", "security": True}]
        a.post("/api/v1/agent/report", json=rep)
        ids[name] = creds["host_id"]
    db = app.state.db
    assert db.get_host(ids["pc-0815"])["role"] == "client" and db.get_host(ids["web01"])["role"] == "server"
    assert db.get_host(ids["web01"])["security_count"] and db.get_host(ids["pc-0815"])["security_count"]
    return ids


def test_select_hosts_and_bulk(app, client, api, web):
    db = app.state.db
    ids = setup_hosts(app, client)
    names = lambda hs: sorted(h["hostname"] for h in hs)                        # noqa: E731
    assert names(api_mod.select_hosts(db, "security")) == ["pc-0815", "web01"]
    assert names(api_mod.select_hosts(db, "security", role="server")) == ["web01"]
    assert names(api_mod.select_hosts(db, "all", role="client")) == ["pc-0815"]
    with pytest.raises(ValueError):
        api_mod.select_hosts(db, "all", role="drucker")
    r = api.post("/api/v1/jobs/bulk", json={"type": "upgrade", "target": "security", "role": "client",
                                             "params": {"security_only": True}})
    assert r.status_code == 200, r.text
    assert [j["host_id"] for j in db.query("SELECT host_id FROM jobs")] == [ids["pc-0815"]]
    db.execute("DELETE FROM jobs")
    # Jobs → Massenaktion: standardmäßig nur Server; von der Clients-Seite aus vorgewählt nur Clients
    assert 'name="role" value="server" checked' in web.get("/jobs").text
    page = web.get("/").text
    assert 'id="dlg-bulk"' not in page and 'href="/jobs?role=server#dlg-bulk"' in page and "Server aufnehmen" in page
    assert 'href="/provisioning#existing"' in page and 'href="/settings/windows/agent"' in page
    web.post("/bulk", data={"target": "security", "type": "upgrade", "role": "server"})
    assert [j["host_id"] for j in db.query("SELECT host_id FROM jobs")] == [ids["web01"]]
    db.execute("DELETE FROM jobs")
    assert "/jobs?role=client#dlg-bulk" in web.get("/clients").text
    assert 'name="role" value="client" checked' in web.get("/jobs?role=client").text
    r = web.post("/bulk", data={"target": "security", "type": "upgrade", "role": "client", "back": "/jobs"},
                 follow_redirects=False)
    assert r.headers["location"].startswith("/jobs")
    assert [j["host_id"] for j in db.query("SELECT host_id FROM jobs")] == [ids["pc-0815"]]


def test_schedule_with_role(app, client, api, web):
    db = app.state.db
    ids = setup_hosts(app, client)
    r = api.post("/api/v1/schedules", json={"name": "Clients nachts", "job_type": "upgrade", "target": "security",
                                             "role": "client", "security_only": True, "days": [0, 1, 2, 3, 4, 5, 6],
                                             "time": "03:00"})
    assert r.status_code == 200, r.text
    assert r.json()["role"] == "client"
    assert api.post("/api/v1/schedules", json={"name": "x", "job_type": "upgrade", "target": "all",
                                               "role": "drucker", "days": [0], "time": "03:00"}).status_code == 400
    s = db.one("SELECT * FROM schedules")
    scheduling.run_schedule(db, s, app.state.settings, time.time(), force=True)
    assert [j["host_id"] for j in db.query("SELECT host_id FROM jobs")] == [ids["pc-0815"]]
    assert "nur Clients" in web.get("/schedules").text
    # Grundschutz: der Zeitplan „Updates installieren“ deckt nur Clients ab
    from syschecker_server import baseline
    assert baseline._update_plan(db, db.get_host(ids["pc-0815"])) is True
    assert baseline._update_plan(db, db.get_host(ids["web01"])) is False


def test_rollout_with_role(app, client, api):
    db = app.state.db
    ids = setup_hosts(app, client)
    r = api.post("/api/v1/rollouts", json={"job_type": "upgrade", "target": "security", "role": "server",
                                            "security_only": True, "waves": "* | 0 | 10"})
    assert r.status_code == 200, r.text
    assert {j["host_id"] for j in db.query("SELECT host_id FROM jobs")} == {ids["web01"]}


def test_patch_report_by_role(app, client, api, web):
    ids = setup_hosts(app, client)
    tz = scheduling.timezone(app.state.db)
    month = time.strftime("%Y-%m")
    rep = export.patch_report(app.state.db, month, tz)
    assert set(rep["by_role"]) == {"server", "client"} and rep["by_role"]["client"]["hosts"] == 1
    assert [r["role"] for r in rep["rows"]] == ["server", "client"]                # Server zuerst
    only = api.get(f"/api/v1/reports/patch?month={month}&role=client").json()
    assert [r["hostname"] for r in only["rows"]] == ["pc-0815"] and only["by_role"] == {}
    assert api.get(f"/api/v1/reports/patch?month={month}&role=x").status_code == 400
    csv = api.get(f"/api/v1/reports/patch?month={month}&format=csv").content.decode("utf-8-sig")
    assert csv.splitlines()[0].startswith("Host;Rolle") or csv.splitlines()[0].startswith("Host,Rolle")
    assert "Client" in csv and "Server" in csv
    pdf = api.get(f"/api/v1/reports/patch?month={month}&format=pdf").content
    assert pdf.startswith(b"%PDF")
    page = web.get(f"/reports/patch?month={month}").text
    assert "Clients:" in page and "Server:" in page
    assert "nur Clients" in web.get(f"/reports/patch?month={month}&role=client").text
    assert ids


def test_desktop_notify(monkeypatch):
    calls = []
    outputs = {("loginctl", "list-sessions"): "2 1000 anna seat0 tty2\n7 1001 bob\n",
               ("loginctl", "show-session", "2"): "Type=wayland\nName=anna\nUser=1000\nRemote=no\n",
               ("loginctl", "show-session", "7"): "Type=tty\nName=bob\nUser=1001\nRemote=yes\n"}

    def fake_run(cmd, timeout=600, env=None, check=False):
        calls.append(cmd)
        key = tuple(cmd[:3]) if cmd[1] == "show-session" else tuple(cmd[:2])
        return 0, outputs.get(key, ""), ""
    monkeypatch.setattr(syschecker_agent, "run", fake_run)
    monkeypatch.setattr(syschecker_agent.shutil, "which", lambda name: "/usr/bin/" + name)
    assert syschecker_agent.desktop_notify("Neustart in 10 Minute(n)", "Bitte speichern") == 1
    send = [c for c in calls if c[0] == "runuser"]
    assert send == [["runuser", "-u", "anna", "--", "env", "DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus",
                     "notify-send", "-u", "critical", "-a", "syschecker", "Neustart in 10 Minute(n)", "Bitte speichern"]]
    monkeypatch.setattr(syschecker_agent.shutil, "which", lambda name: None)
    assert syschecker_agent.desktop_notify("x", "y") == 0


def test_bulk_preview_and_guided_actions(app, client, web):
    """Massenaktion: Vorschau der betroffenen Maschinen, „nur Sicherheitsupdates“ als eigene Aktion, ohne Treffer kein Job."""
    db = app.state.db
    enroll(client, "web01")
    p = web.get("/bulk/preview", params={"target": "all", "type": "refresh", "role": ""}).json()
    assert p["count"] == 1 and "web01" in p["text"] and p["button"] == "1 Job(s) anlegen"
    assert web.get("/bulk/preview", params={"target": "profile", "type": "refresh"}).json()["text"] == \
        "Bitte ein Profil wählen"
    en = web.get("/bulk/preview", params={"target": "all", "type": "refresh", "lang": "en"}).json()
    assert en["text"].startswith("Affects 1 machine(s)") and en["button"] == "Create 1 job(s)"
    web.post("/bulk", data={"target": "all", "type": "sec_upgrade", "role": ""})
    job = db.one("SELECT type, params_json FROM jobs")
    assert job["type"] == "upgrade" and '"security_only": true' in job["params_json"]
    r = web.post("/bulk", data={"target": "reboot", "type": "reboot", "role": "", "back": "/jobs"},
                 follow_redirects=False)
    assert r.headers["location"].startswith("/jobs?err=") and r.headers["location"].endswith("#dlg-bulk")


def test_retried_jobs_not_listed_as_open(app, client, web):
    """„retry“ = kurzer Fehlschlag eines automatischen Abrufs, der neue Versuch ist ein eigener Job – nicht „wartend“."""
    db = app.state.db
    hid = enroll(client, "web01")["host_id"]
    jid = db.create_job(hid, "refresh", {})
    db.execute("UPDATE jobs SET status = 'retry' WHERE id = ?", (jid,))
    db.create_job(hid, "refresh", {})
    page = web.get("/jobs?status=open").text
    assert page.count('<div class="rl-row">') == 1 and f'href="/jobs/{jid}"' not in page
    assert f'href="/jobs/{jid}"' in web.get("/jobs").text                      # unter „alle“ weiter sichtbar


def test_bulk_kernel_cleanup_and_docker_only(app, client, web, monkeypatch):
    """„Alte Kernel entfernen“ als Massenaktion; Docker-Aktionen nur auf Maschinen mit Docker."""
    import syschecker_agent as agent
    db = app.state.db
    h1 = enroll(client, "web01")["host_id"]
    h2 = enroll(client, "dock01")["host_id"]
    db.execute("UPDATE hosts SET container_count = 3 WHERE id = ?", (h2,))
    assert "Alte Kernel entfernen" in web.get("/jobs").text
    p = web.get("/bulk/preview", params={"target": "all", "type": "kernel_cleanup", "role": ""}).json()
    assert p["count"] == 2
    web.post("/bulk", data={"target": "all", "type": "kernel_cleanup", "role": "", "immediate": "1"})
    jobs = db.query("SELECT host_id, type, params_json FROM jobs ORDER BY id")
    assert {j["type"] for j in jobs} == {"autoremove"} and all('"old_kernels": true' in j["params_json"] for j in jobs)
    p = web.get("/bulk/preview", params={"target": "all", "type": "image_prune", "role": ""}).json()
    assert p["count"] == 1 and "dock01" in p["text"] and "ohne Docker" in " ".join(p["notes"])
    db.execute("DELETE FROM jobs")
    web.post("/bulk", data={"target": "all", "type": "image_prune", "role": ""})
    assert [j["host_id"] for j in db.query("SELECT host_id FROM jobs")] == [h2]
    assert h1 != h2
    # Agent ohne Docker: „nichts zu entfernen“ statt Fehler
    monkeypatch.setattr(agent, "find_docker_socket", lambda config: None)
    assert agent.docker_job("image_prune", {}, {})[0] == 0


def test_api_bulk_docker_only_and_job_now(app, client, api):
    db = app.state.db
    h1 = enroll(client, "web01")["host_id"]
    h2 = enroll(client, "dock01")["host_id"]
    db.execute("UPDATE hosts SET container_count = 1 WHERE id = ?", (h2,))
    r = api.post("/api/v1/jobs/bulk", json={"type": "image_prune", "target": "all"}).json()
    assert r["hosts"] == ["dock01"] and r["skipped_other_os"] == ["web01"]
    r = api.post("/api/v1/jobs/bulk", json={"type": "autoremove", "target": "all", "params": {"old_kernels": True}})
    assert all('"old_kernels": true' in j["params_json"] for j in db.query("SELECT params_json FROM jobs "
                                                                            "WHERE type = 'autoremove'"))
    jid = r.json()["job_ids"][0]
    assert api.post(f"/api/v1/jobs/{jid}/now").json() == {"ok": True} and db.get_job(jid)["immediate"]
    db.execute("UPDATE jobs SET status = 'success' WHERE id = ?", (jid,))
    assert api.post(f"/api/v1/jobs/{jid}/now").status_code == 409
    assert h1 != h2
