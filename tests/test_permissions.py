"""Rechte pro Hostgruppe und direkte Gruppenzuweisung."""

import json

import pytest
from fastapi.testclient import TestClient

from conftest import enroll, make_report
from syschecker_server import groups
from test_users import login, make_user


def host(app, client, name, tags=""):
    creds = enroll(client, name)
    a = TestClient(app)
    a.headers["Authorization"] = f"Bearer {creds['agent_token']}"
    a.post("/api/v1/agent/report", json=make_report(name))
    if tags:
        app.state.db.update_host_meta(creds["host_id"], tags=tags)
    return creds["host_id"]


def test_operator_limited_to_groups(app, client, web):
    db = app.state.db
    mine = host(app, client, "web01", "team-a")
    other = host(app, client, "db01", "team-b")
    web.post("/groups", data={"name": "Team A", "tags": "team-a"})
    make_user(web, "otto", "operator")
    web.post("/users/otto", data={"role": "operator", "groups_set": "1", "host_groups": ["Team A"]})
    assert db.get_user("otto")["host_groups"] == "Team A"
    o = login(app, "otto", "langes-passwort-1")
    assert o.post(f"/hosts/{mine}/jobs", data={"type": "refresh"}, follow_redirects=False).status_code == 303
    assert o.post(f"/hosts/{other}/jobs", data={"type": "refresh"}).status_code == 403
    page = o.get(f"/hosts/{other}").text
    assert "keiner deiner Gruppen" in page and "Updates installieren</button>" not in page
    assert "Updates installieren</button>" in o.get(f"/hosts/{mine}").text
    o.post("/bulk", data={"target": "all", "type": "refresh"})
    assert {j["host_id"] for j in db.list_jobs()} == {mine}
    r = o.post("/schedules", data={"name": "x", "job_type": "upgrade", "target": "all", "time": "03:00",
                                   "days": ["0"]}, follow_redirects=False)
    assert "err=" in r.headers["location"]
    r = o.post("/schedules", data={"name": "x", "job_type": "upgrade", "target": "group", "group_name": "Team A",
                                   "time": "03:00", "days": ["0"]}, follow_redirects=False)
    assert "msg=" in r.headers["location"]
    # Admin bleibt uneingeschränkt; Gruppen leeren = wieder alle Hosts
    assert web.post(f"/hosts/{other}/jobs", data={"type": "refresh"}, follow_redirects=False).status_code == 303
    web.post("/users/otto", data={"role": "operator", "groups_set": "1"})
    assert o.post(f"/hosts/{other}/jobs", data={"type": "refresh"}, follow_redirects=False).status_code == 303


def test_assign_host_to_group_directly(app, client, web):
    db = app.state.db
    h = host(app, client, "rp-01")
    web.post("/groups", data={"name": "Proxys", "hostnames": "rp-*"})
    web.post("/groups", data={"name": "Wartung Mo", "tags": "nix"})
    web.post(f"/hosts/{h}/groups", data={"groups": ["Wartung Mo"]})
    assert "rp-01" in groups.get_group(db, "Wartung Mo")["rules"]["hosts"]
    assert set(groups.groups_of_host(db, h)) == {"Proxys", "Wartung Mo"}
    web.post(f"/hosts/{h}/groups", data={})
    assert groups.groups_of_host(db, h) == ["Proxys"]                 # Regel-Mitgliedschaft bleibt
    assert "Feste Gruppen" in web.get(f"/hosts/{h}").text


# --------------------------------------------------------------------------
# Bestehende Zeitpläne, Rollouts, Baupläne und PXE-Einträge (Web und API)
# --------------------------------------------------------------------------

@pytest.fixture
def team_a(app, client, web):
    """Operator „otto“ nur für Gruppe „Team A“ – angemeldet im Web und mit persönlichem Token."""
    from test_api_schedules import token_client
    mine, other = host(app, client, "web01", "team-a"), host(app, client, "db01", "team-b")
    web.post("/groups", data={"name": "Team A", "tags": "team-a"})
    token = token_client(app, "otto", "operator", "Team A")
    return {"mine": mine, "other": other, "web": login(app, "otto", "langes-passwort-1"), "api": token}


def test_group_operator_cannot_touch_fleet_schedules(app, web, api, team_a):
    db, o, t = app.state.db, team_a["web"], team_a["api"]
    web.post("/schedules", data={"name": "alle", "job_type": "reboot", "target": "all", "time": "03:00", "days": ["0"]})
    web.post("/schedules", data={"name": "eigene", "job_type": "refresh", "target": "group", "group_name": "Team A",
                                 "time": "03:00", "days": ["0"]})
    fleet, own = (db.one("SELECT id FROM schedules WHERE name = ?", (n,))["id"] for n in ("alle", "eigene"))
    takeover = {"name": "x", "job_type": "refresh", "target": "group", "group_name": "Team A", "time": "04:00",
                "days": [0]}
    for action in ("run", "toggle", "delete"):
        assert o.post(f"/schedules/{fleet}/{action}", follow_redirects=False).status_code == 403
    assert o.post("/schedules", data={**takeover, "id": fleet}, follow_redirects=False).status_code == 403
    for action in ("run", "enable", "disable"):
        assert t.post(f"/api/v1/schedules/{fleet}/{action}").status_code == 403
    assert t.put(f"/api/v1/schedules/{fleet}", json=takeover).status_code == 403
    assert t.delete(f"/api/v1/schedules/{fleet}").status_code == 403
    assert db.list_jobs() == [] and db.one("SELECT name, enabled FROM schedules WHERE id = ?", (fleet,)) == {
        "name": "alle", "enabled": 1}
    # eigener Zeitplan: wie bisher; Admin darf alles
    assert t.post(f"/api/v1/schedules/{own}/run").status_code == 200
    assert {j["host_id"] for j in db.list_jobs()} == {team_a["mine"]}
    assert o.post(f"/schedules/{own}/delete", follow_redirects=False).status_code == 303
    assert api.post(f"/api/v1/schedules/{fleet}/disable").status_code == 200


def test_group_operator_cannot_control_foreign_rollout(app, web, team_a):
    db, o, t = app.state.db, team_a["web"], team_a["api"]
    web.post("/rollouts", data={"job_type": "upgrade", "target": "all", "waves": "* | 0 | alle", "name": "alle"})
    rid = db.one("SELECT id FROM rollouts")["id"]
    assert o.post(f"/rollouts/{rid}/cancel", follow_redirects=False).status_code == 403
    assert t.post(f"/api/v1/rollouts/{rid}/cancel").status_code == 403
    db.execute("UPDATE rollouts SET state = 'paused' WHERE id = ?", (rid,))
    assert t.post(f"/api/v1/rollouts/{rid}/resume").status_code == 403
    db.execute("DELETE FROM rollout_hosts WHERE host_id = ?", (team_a["other"],))     # nur noch eigene Hosts
    assert t.post(f"/api/v1/rollouts/{rid}/cancel").status_code == 200


def test_group_operator_cannot_reinstall_foreign_machines(app, web, team_a):
    """PXE-Neuinstallation löscht die Maschine beim nächsten Netzwerkstart."""
    db, o, t = app.state.db, team_a["web"], team_a["api"]
    mac = "02:00:00:00:00:77"
    plan = {"hostname": "db01", "method": "pxe", "mac": mac, "profile": "", "users": []}
    pid = db.save_plan(plan, "admin", None, host_id=team_a["other"])
    db.save_machine(mac, "db01", None)
    assert o.post(f"/plans/{pid}/reinstall", follow_redirects=False).status_code == 403
    assert t.post(f"/api/v1/plans/{pid}/reinstall").status_code == 403
    assert t.delete(f"/api/v1/plans/{pid}").status_code == 403
    assert o.post(f"/plans/{pid}/delete", follow_redirects=False).status_code == 403
    assert o.post(f"/provisioning/machines/{mac}/reinstall", follow_redirects=False).status_code == 403
    assert t.post(f"/api/v1/provisioning/machines/{mac.replace(':', '-')}/reinstall").status_code == 403
    assert o.post("/provisioning/machines", data={"mac": mac, "hostname": "x"}, follow_redirects=False).status_code == 403
    assert not db.get_machine(mac)["reinstall"] and db.get_plan(pid)["host_id"] == team_a["other"]
    # neue, noch unbekannte Maschinen bleiben erlaubt
    new = "02:00:00:00:00:78"
    assert o.post("/provisioning/machines", data={"mac": new, "hostname": "neu"}, follow_redirects=False).status_code == 303
    assert t.post(f"/api/v1/provisioning/machines/{new}/reinstall").status_code == 200
    db.execute("UPDATE host_plans SET host_id = ?, plan_json = ? WHERE id = ?", (team_a["mine"], json.dumps(plan), pid))
    assert t.delete(f"/api/v1/plans/{pid}").status_code == 200


def test_group_operator_cannot_run_policy_with_foreign_vms(app, web, team_a, monkeypatch):
    from syschecker_server import vmpolicy
    db, o, t, started = app.state.db, team_a["web"], team_a["api"], []
    monkeypatch.setattr(vmpolicy, "start", lambda db, p, by="": started.append(by) or True)
    db.execute("INSERT INTO proxmox_clusters(id, name, config_json, created_at) VALUES (1, 'pve', '{}', 0)")
    for vmid, host_id in ((101, team_a["mine"]), (102, team_a["other"]), (103, None)):
        db.execute("INSERT INTO proxmox_vms(cluster_id, vmid, kind, node, name, status, template, host_id, updated_at) "
                   "VALUES (1, ?, 'qemu', 'pve1', 'vm', 'running', 0, ?, 0)", (vmid, host_id))

    def policy(target):
        return db.execute("INSERT INTO vm_policies(name, kind, target, keep, created_at) VALUES (?, 'snapshot', ?, 3, 0)",
                          (target, target)).lastrowid
    for target in ("all", "vms:1/101,1/102", "vms:1/103"):         # fremde VM bzw. VM ohne bekannten Host
        pid = policy(target)
        assert o.post(f"/vm-policies/{pid}/run", follow_redirects=False).status_code == 403
        assert t.post(f"/api/v1/vm-policies/{pid}/run").status_code == 403
    assert started == []
    own = policy("vms:1/101")
    assert o.post(f"/vm-policies/{own}/run", follow_redirects=False).status_code == 303
    assert t.post(f"/api/v1/vm-policies/{own}/run").status_code == 200
    web.post(f"/vm-policies/{policy('all')}/run")                     # Admin: wie bisher
    assert len(started) == 3
