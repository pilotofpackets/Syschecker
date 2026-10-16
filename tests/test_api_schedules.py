"""REST-API: Zeitpläne, Wartungsfenster, Update-Sperre, Rollouts, Hostgruppen und Teams."""

import time

from fastapi.testclient import TestClient

from conftest import enroll, make_report
from syschecker_server.security import hash_password

V1 = "/api/v1"


def add_host(app, client, name, tags=""):
    creds = enroll(client, name)
    a = TestClient(app)
    a.headers["Authorization"] = f"Bearer {creds['agent_token']}"
    assert a.post(f"{V1}/agent/report", json=make_report(name)).status_code == 200
    if tags:
        app.state.db.update_host_meta(creds["host_id"], tags=tags)
    return creds["host_id"], a


def token_client(app, username, role, host_groups=""):
    db = app.state.db
    db.create_user(username, hash_password("langes-passwort-1"), role)
    if host_groups:
        db.execute("UPDATE users SET host_groups = ? WHERE username = ?", (host_groups, username))
    c = TestClient(app)
    c.headers["Authorization"] = "Bearer " + db.create_api_token(username, "test", role, int(time.time()) + 3600)
    return c


def audited(db, action):
    return [r["detail"] for r in db.query("SELECT detail FROM audit_log WHERE action = ?", (action,))]


def finish(agent, status="success"):
    jobs = agent.get(f"{V1}/agent/jobs").json()["jobs"]
    for j in jobs:
        agent.post(f"{V1}/agent/jobs/{j['id']}", json={"status": status, "exit_code": 0 if status == "success" else 1,
                                                        "output": ""})
    return jobs


# --------------------------------------------------------------------------
# Zeitzone, Update-Sperre, OS-Auto-Updates
# --------------------------------------------------------------------------

def test_timezone_and_update_lock(app, api):
    db = app.state.db
    assert api.get(f"{V1}/schedules/timezone").json()["timezone"] == "Europe/Berlin"
    r = api.put(f"{V1}/schedules/timezone", json={"timezone": "America/New_York"})
    assert r.status_code == 200 and r.json()["timezone"] == "America/New_York"
    assert db.get_setting("timezone") == "America/New_York"
    r = api.put(f"{V1}/schedules/timezone", json={"timezone": "Mars/Olympus"})
    assert r.status_code == 400 and "Unbekannte Zeitzone" in r.json()["detail"]

    assert api.get(f"{V1}/updates/lock").json() == {"locked": False, "host_locks": []}
    assert api.put(f"{V1}/updates/lock", json={"locked": True}).json()["locked"] is True
    assert db.get_setting("updates_locked") == "1"
    assert api.put(f"{V1}/updates/lock", json={"locked": False}).json()["locked"] is False
    assert audited(db, "updates.lock") == ["global"] and audited(db, "updates.unlock") == ["global"]


def test_os_autoupdate(app, client, api):
    db = app.state.db
    hid, _ = add_host(app, client, "web01")
    assert api.get(f"{V1}/updates/os-autoupdate").json()["unknown"] == [{"id": hid, "hostname": "web01"}]
    r = api.post(f"{V1}/updates/os-autoupdate", json={"enabled": True})
    assert r.status_code == 200 and r.json()["hosts"] == [{"id": hid, "hostname": "web01"}]
    jobs = db.list_jobs()
    assert [(j["type"], j["host_id"]) for j in jobs] == [("autoupdate_set", hid)]
    assert audited(db, "updates.os_autoupdate") == ["an auf 1 Host(s)"]


def test_viewer_reads_but_cannot_write(app, client):
    v = token_client(app, "vera", "viewer")
    assert v.get(f"{V1}/schedules").status_code == 200
    assert v.get(f"{V1}/teams").status_code == 200
    assert v.put(f"{V1}/updates/lock", json={"locked": True}).status_code == 403
    assert v.post(f"{V1}/schedules", json={"name": "x", "job_type": "refresh", "days": [0],
                                            "time": "03:00"}).status_code == 403
    o = token_client(app, "otto", "operator")
    assert o.put(f"{V1}/schedules/timezone", json={"timezone": "UTC"}).status_code == 403   # admin
    assert o.post(f"{V1}/groups", json={"name": "G", "rules": {"tags": ["x"]}}).status_code == 403


# --------------------------------------------------------------------------
# Zeitpläne
# --------------------------------------------------------------------------

def test_schedule_crud_run_enable(app, client, api):
    db = app.state.db
    hid, _ = add_host(app, client, "web01")
    body = {"name": "Nachts", "job_type": "upgrade", "target": "security", "security_only": True,
            "days": [0, 1, 2, 3, 4], "time": "3:05"}
    r = api.post(f"{V1}/schedules", json=body)
    assert r.status_code == 200, r.text
    s = r.json()
    sid = s["id"]
    assert s["time"] == "03:05" and s["days"] == [0, 1, 2, 3, 4] and s["when"] == "Mo–Fr 03:05"
    assert s["params"] == {"security_only": True} and s["enabled"] and s["next_run"]
    assert [x["id"] for x in api.get(f"{V1}/schedules").json()] == [sid]
    assert audited(db, "schedule.create") == ["Nachts: upgrade 0,1,2,3,4 03:05"]

    # Validierung
    for bad, msg in (({"time": "25:00"}, "HH:MM"), ({"job_type": "nix"}, "Unbekannte Aktion"),
                     ({"days": []}, "Wochentag"), ({"target": "group", "group_name": "fehlt"}, "Gruppe wählen"),
                     ({"name": ""}, "Name fehlt")):
        r = api.post(f"{V1}/schedules", json={**body, **bad})
        assert r.status_code == 400 and msg in r.json()["detail"], (bad, r.text)

    r = api.put(f"{V1}/schedules/{sid}", json={**body, "name": "Sonntags", "days": "6", "time": "04:00"})
    assert r.status_code == 200 and r.json()["name"] == "Sonntags" and r.json()["days"] == [6]
    assert api.get(f"{V1}/schedules/{sid}").json()["time"] == "04:00"

    assert api.post(f"{V1}/schedules/{sid}/disable").json()["enabled"] is False
    assert api.get(f"{V1}/schedules/{sid}").json()["next_run"] is None
    assert api.post(f"{V1}/schedules/{sid}/enable").json()["enabled"] is True

    r = api.post(f"{V1}/schedules/{sid}/run")
    assert r.status_code == 200 and r.json()["jobs"] == 1 and "1 Job(s) angelegt" in r.json()["result"]
    assert [(j["type"], j["host_id"]) for j in db.list_jobs()] == [("upgrade", hid)]

    assert api.delete(f"{V1}/schedules/{sid}").status_code == 200
    assert api.get(f"{V1}/schedules/{sid}").status_code == 404
    assert api.post(f"{V1}/schedules/{sid}/run").status_code == 404
    assert api.put(f"{V1}/schedules/{sid}", json=body).status_code == 404
    assert audited(db, "schedule.delete") == ["Sonntags"]


def test_schedule_with_waves_and_server_action(app, client, api):
    add_host(app, client, "web01", "test")
    api.post(f"{V1}/groups", json={"name": "Test", "rules": {"tags": ["test"]}})
    r = api.post(f"{V1}/schedules", json={"name": "Wellen", "job_type": "upgrade", "target": "all", "days": [6],
                                          "time": "02:00", "waves": [{"group": "Test", "delay_hours": 0},
                                                                     {"group": "*", "delay_hours": 24, "batch": 2}],
                                          "checks": ["port 443"], "verify_auto": True})
    assert r.status_code == 200, r.text
    s = r.json()
    assert s["waves"] == [{"group": "Test", "delay_hours": 0.0, "batch": 0},
                          {"group": "*", "delay_hours": 24.0, "batch": 2}]
    assert s["checks"]["ports"] == [443] and s["checks"]["auto_services"] is True
    run = api.post(f"{V1}/schedules/{s['id']}/run").json()
    assert "Rollout #" in run["result"]
    assert len(api.get(f"{V1}/rollouts").json()) == 1

    r = api.post(f"{V1}/schedules", json={"name": "Bericht", "job_type": "update_report", "target": "all",
                                          "days": [0], "time": "08:00", "always": True})
    assert r.status_code == 200 and r.json()["params"] == {"always": True}
    r = api.post(f"{V1}/schedules", json={"name": "x", "job_type": "update_report", "target": "all", "days": [0],
                                          "time": "08:00", "waves": "Test | 0 | alle"})
    assert r.status_code == 400 and "Wellen" in r.json()["detail"]
    r = api.post(f"{V1}/schedules", json={"name": "x", "job_type": "upgrade", "target": "all", "days": [0],
                                          "time": "08:00", "waves": "Gibtsnicht | 0 | alle"})
    assert r.status_code == 400 and "Gibtsnicht" in r.json()["detail"]


def test_restricted_operator_schedules_and_owner(app, client, api):
    mine, _ = add_host(app, client, "web01", "team-a")
    other, _ = add_host(app, client, "db01", "team-b")
    api.post(f"{V1}/groups", json={"name": "Team A", "rules": {"tags": ["team-a"]}})
    o = token_client(app, "otto", "operator", "Team A")
    r = o.post(f"{V1}/schedules", json={"name": "x", "job_type": "upgrade", "target": "all", "days": [0],
                                        "time": "03:00"})
    assert r.status_code == 400 and "deine Gruppen" in r.json()["detail"]
    r = o.post(f"{V1}/schedules", json={"name": "x", "job_type": "upgrade", "target": "group",
                                        "group_name": "Team A", "days": [0], "time": "03:00"})
    assert r.status_code == 200
    assert o.put(f"{V1}/hosts/{other}/owner", json={"contact": "x"}).status_code == 403
    assert o.put(f"{V1}/hosts/{mine}/owner", json={"contact": "x"}).status_code == 200
    # Gruppen-Wartung nur für die eigenen Hosts
    api.post(f"{V1}/groups", json={"name": "Alle", "rules": {"hostnames": ["*"]}})
    r = o.post(f"{V1}/groups/Alle/maintenance", json={"duration": "1h"})
    assert r.json()["hosts"] == [{"id": mine, "hostname": "web01"}]
    # Rollout nur über eigene Hosts
    r = o.post(f"{V1}/rollouts", json={"job_type": "update_cache", "waves": "* | 0 | alle"})
    assert r.status_code == 200 and [h["host_id"] for h in r.json()["hosts"]] == [mine]


# --------------------------------------------------------------------------
# Wartungsfenster
# --------------------------------------------------------------------------

def test_maintenance_windows(app, api):
    db = app.state.db
    body = {"name": "Sonntag früh", "days": [6], "start": "04:00", "duration_hours": 2,
            "job_types": ["reboot", "upgrade", "refresh"]}
    r = api.post(f"{V1}/maintenance-windows", json=body)
    assert r.status_code == 200, r.text
    w = r.json()
    assert w["job_types"] == ["reboot", "upgrade"] and w["duration_minutes"] == 120 and w["enabled"]
    assert w["when"] == "So 04:00 für 2 h" and w["next_start"]
    wid = w["id"]
    for bad, msg in (({"duration_hours": 0.1}, "Dauer"), ({"job_types": ["refresh"]}, "Jobart"),
                     ({"start": "x"}, "HH:MM"), ({"days": [9]}, "Wochentag")):
        r = api.post(f"{V1}/maintenance-windows", json={**body, **bad})
        assert r.status_code == 400 and msg in r.json()["detail"], bad
    r = api.put(f"{V1}/maintenance-windows/{wid}", json={**body, "duration_hours": 0.5, "profile": "ubuntu-24.04"})
    assert r.json()["duration_minutes"] == 30 and r.json()["profile"] == "ubuntu-24.04"
    assert api.post(f"{V1}/maintenance-windows/{wid}/disable").json()["enabled"] is False
    assert api.post(f"{V1}/maintenance-windows/{wid}/enable").json()["enabled"] is True
    assert [x["id"] for x in api.get(f"{V1}/maintenance-windows").json()] == [wid]
    assert api.delete(f"{V1}/maintenance-windows/{wid}").status_code == 200
    assert api.get(f"{V1}/maintenance-windows/{wid}").status_code == 404
    assert api.delete(f"{V1}/maintenance-windows/{wid}").status_code == 404
    assert audited(db, "window.disable") == ["Sonntag früh"]


# --------------------------------------------------------------------------
# Rollouts
# --------------------------------------------------------------------------

def test_rollout_create_pause_resume_cancel(app, client, api):
    db = app.state.db
    t1, a1 = add_host(app, client, "test01", "test")
    p1, ap1 = add_host(app, client, "rp-01", "proxy")
    api.post(f"{V1}/groups", json={"name": "Test", "rules": {"tags": ["test"]}})
    r = api.post(f"{V1}/rollouts", json={"name": "Oktober", "job_type": "upgrade",
                                         "waves": [{"group": "Test"}, {"group": "*", "delay_hours": 24, "batch": 1}]})
    assert r.status_code == 200, r.text
    ro = r.json()
    rid = ro["id"]
    assert ro["state"] == "running" and ro["state_label"] == "läuft" and len(ro["waves"]) == 2
    assert {h["host_id"]: (h["wave"], h["status"]) for h in ro["hosts"]} == {t1: (0, "running"),
                                                                             p1: (1, "waiting")}
    assert "gestartet von api" in ro["log"]
    assert api.get(f"{V1}/rollouts").json()[0]["total"] == 2
    assert audited(db, "rollout.start") == ["#%d Oktober: 2 Host(s), 2 Welle(n)" % rid]

    assert api.post(f"{V1}/rollouts/{rid}/resume").status_code == 409        # läuft, nicht angehalten
    finish(a1, "failed")
    from syschecker_server import rollouts
    rollouts.advance(db, rid)
    assert api.get(f"{V1}/rollouts/{rid}").json()["state"] == "paused"
    r = api.post(f"{V1}/rollouts/{rid}/resume")
    assert r.status_code == 200
    assert {h["host_id"]: h["status"] for h in r.json()["hosts"]}[t1] == "skipped"
    r = api.post(f"{V1}/rollouts/{rid}/cancel")
    assert r.json()["state"] == "cancelled"
    assert api.post(f"{V1}/rollouts/{rid}/cancel").status_code == 409
    assert api.get(f"{V1}/rollouts/999").status_code == 404
    assert api.post(f"{V1}/rollouts/999/cancel").status_code == 404


def test_rollout_validation(app, client, api):
    add_host(app, client, "web01")
    for body, msg in (({"job_type": "refresh", "waves": "* | 0 | alle"}, "nicht als Rollout"),
                      ({"job_type": "upgrade"}, "Mindestens eine Welle"),
                      ({"job_type": "upgrade", "waves": "Nix | 0 | 1"}, "Nix"),
                      ({"job_type": "upgrade", "target": "reboot", "waves": "* | 0 | 1"}, "Keine Hosts"),
                      ({"job_type": "install", "waves": "* | 0 | 1"}, "Pakete"),
                      ({"job_type": "upgrade", "waves": "* | 0 | 1", "checks": "port 99999"}, "Port")):
        r = api.post(f"{V1}/rollouts", json=body)
        assert r.status_code == 400 and msg in r.json()["detail"], (body, r.text)
    r = api.post(f"{V1}/rollouts", json={"job_type": "install", "packages": ["curl"], "waves": "* | 0 | 1",
                                         "checks": "service nginx\nport 443"})
    assert r.status_code == 200 and r.json()["params"] == {"packages": ["curl"]}
    assert r.json()["checks"]["services"] == ["nginx"] and r.json()["checks"]["ports"] == [443]
    from syschecker_server.db import JOB_TYPES
    assert r.json()["name"] == JOB_TYPES["install"]                    # ohne Namen: Name der Aktion


# --------------------------------------------------------------------------
# Hostgruppen
# --------------------------------------------------------------------------

def test_groups_crud_assign_maintenance(app, client, api):
    db = app.state.db
    h1, _ = add_host(app, client, "rp-01")
    h2, _ = add_host(app, client, "app01")
    r = api.post(f"{V1}/groups", json={"name": "Proxys", "description": "RP", "rules": {"hostnames": "rp-*"}})
    assert r.status_code == 200, r.text
    g = r.json()
    assert g["hosts"] == [{"id": h1, "hostname": "rp-01"}] and g["rules"]["hostnames"] == ["rp-*"]
    assert api.post(f"{V1}/groups", json={"name": "Proxys", "rules": {"tags": ["x"]}}).status_code == 409
    assert api.post(f"{V1}/groups", json={"name": "Leer", "rules": {}}).status_code == 400
    assert api.post(f"{V1}/groups", json={"name": "!bad", "rules": {"tags": ["x"]}}).status_code == 400
    r = api.post(f"{V1}/groups", json={"name": "X", "rules": {"farbe": ["rot"]}})
    assert r.status_code == 400 and "farbe" in r.json()["detail"]
    assert api.get(f"{V1}/groups/Proxys").json()["id"] == g["id"]
    assert api.get(f"{V1}/groups/{g['id']}").json()["name"] == "Proxys"
    assert api.get(f"{V1}/groups/nix").status_code == 404

    # Umbenennen zieht Zeitpläne mit
    api.post(f"{V1}/schedules", json={"name": "S", "job_type": "refresh", "target": "group", "group_name": "Proxys",
                                      "days": [0], "time": "01:00"})
    r = api.put(f"{V1}/groups/{g['id']}", json={"name": "Reverse-Proxys", "rules": {"hostnames": ["rp-*", "app*"]}})
    assert r.status_code == 200 and len(r.json()["hosts"]) == 2
    assert db.one("SELECT group_name FROM schedules")["group_name"] == "Reverse-Proxys"
    api.post(f"{V1}/groups", json={"name": "Andere", "rules": {"tags": ["x"]}})
    assert api.put(f"{V1}/groups/Andere", json={"name": "Reverse-Proxys", "rules": {"tags": ["x"]}}).status_code == 409
    r = api.delete(f"{V1}/groups/Reverse-Proxys")
    assert r.status_code == 409 and "„S“" in r.json()["detail"]

    # direkte Zuweisung
    r = api.put(f"{V1}/hosts/{h2}/groups", json={"groups": ["Andere"]})
    assert r.status_code == 200 and r.json()["changed"] == ["Andere"]
    assert set(r.json()["groups"]) == {"Andere", "Reverse-Proxys"} and r.json()["direct"] == ["Andere"]
    assert api.put(f"{V1}/hosts/{h2}/groups", json={"groups": ["Gibtsnicht"]}).status_code == 400
    assert api.put(f"{V1}/hosts/nope/groups", json={"groups": []}).status_code == 404
    r = api.put(f"{V1}/hosts/{h2}/groups", json={"groups": []})
    assert r.json()["direct"] == [] and r.json()["groups"] == ["Reverse-Proxys"]

    # Wartungsmodus für die Gruppe
    r = api.post(f"{V1}/groups/Reverse-Proxys/maintenance", json={"duration": "2h", "reason": "Kernel"})
    assert r.status_code == 200 and len(r.json()["hosts"]) == 2
    assert all((db.get_host(h)["maintenance_until"] or 0) > time.time() for h in (h1, h2))
    assert api.post(f"{V1}/groups/Reverse-Proxys/maintenance", json={"duration": "bald"}).status_code == 400
    assert api.delete(f"{V1}/groups/Reverse-Proxys/maintenance").status_code == 200
    assert not db.get_host(h1)["maintenance_until"]

    assert api.delete(f"{V1}/groups/Andere").status_code == 200
    assert api.delete(f"{V1}/groups/Andere").status_code == 404
    assert audited(db, "group.delete") == ["Andere"]


# --------------------------------------------------------------------------
# Teams
# --------------------------------------------------------------------------

def test_teams_and_owner(app, client, api):
    db = app.state.db
    h1, _ = add_host(app, client, "rp-01")
    h2, _ = add_host(app, client, "app01")
    body = {"name": "Netzwerk", "emails": ["net@example.org", "noc@example.org"],
            "slack_webhook": "https://hooks.slack.com/x", "description": "NOC"}
    r = api.post(f"{V1}/teams", json=body)
    assert r.status_code == 200, r.text
    t = r.json()
    assert t["emails"] == ["net@example.org", "noc@example.org"] and t["slack_webhook"].startswith("https://")
    assert api.post(f"{V1}/teams", json=body).status_code == 409
    assert api.post(f"{V1}/teams", json={**body, "name": "B", "emails": "kaputt"}).status_code == 400
    assert api.post(f"{V1}/teams", json={**body, "name": "B", "slack_webhook": "http://x"}).status_code == 400
    r = api.put(f"{V1}/teams/Netzwerk", json={**body, "emails": "a@example.org"})
    assert r.json()["emails"] == ["a@example.org"]

    # Team über Gruppe und direkt
    api.post(f"{V1}/groups", json={"name": "Proxys", "rules": {"hostnames": ["rp-*"]}})
    r = api.put(f"{V1}/groups/Proxys/team", json={"team": "Netzwerk"})
    assert r.status_code == 200 and r.json()["team"]["name"] == "Netzwerk"
    assert api.put(f"{V1}/groups/Proxys/team", json={"team": "Gibtsnicht"}).status_code == 400
    r = api.put(f"{V1}/hosts/{h2}/owner", json={"team": t["id"], "contact": "Max", "location": "RZ1",
                                                "notes": "wichtig"})
    assert r.status_code == 200
    assert r.json()["effective_team"] == {"id": t["id"], "name": "Netzwerk", "via": "direkt"}
    assert r.json()["location"] == "RZ1"
    assert api.get(f"{V1}/hosts/{h1}/owner").json()["effective_team"]["via"] == "Gruppe Proxys"
    assert api.put(f"{V1}/hosts/{h2}/owner", json={"team": "nix"}).status_code == 400
    assert api.put(f"{V1}/hosts/nope/owner", json={}).status_code == 404

    lst = api.get(f"{V1}/teams").json()
    assert {h["hostname"] for h in lst["teams"][0]["hosts"]} == {"rp-01", "app01"}
    assert lst["hosts_without_team"] == [] and lst["group_teams"] == [{"group": "Proxys", "team_id": t["id"]}]
    assert api.get(f"{V1}/teams/{t['id']}").json()["name"] == "Netzwerk"
    # Viewer sieht den Webhook nicht
    v = token_client(app, "vera", "viewer")
    assert v.get(f"{V1}/teams/Netzwerk").json()["slack_webhook"] == "***"

    assert api.delete(f"{V1}/teams/Netzwerk").status_code == 200
    assert api.get(f"{V1}/teams/Netzwerk").status_code == 404
    assert api.get(f"{V1}/hosts/{h2}/owner").json()["team_id"] is None
    assert api.get(f"{V1}/groups/Proxys").json()["team"] is None
    assert audited(db, "team.delete") == ["Netzwerk"]
    assert audited(db, "host.owner")[0].startswith("app01: Team Netzwerk")


def test_web_schedule_package_picker_keeps_names(app, web):
    """Regression: Paketauswahl im Zeitplan-Formular wurde in einzelne Buchstaben zerlegt."""
    import json
    r = web.post("/schedules", data={"name": "Install", "job_type": "install", "target": "all", "days": ["0"],
                                     "time": "03:00", "pkg_pick": ["curl", "openssl"]}, follow_redirects=False)
    assert "msg=" in r.headers["location"]
    row = app.state.db.one("SELECT params_json FROM schedules WHERE name = 'Install'")
    assert json.loads(row["params_json"])["packages"] == ["curl", "openssl"]
