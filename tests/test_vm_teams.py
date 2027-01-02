"""Team für VMs ohne Agent, eigene Auswahl für Clients (Bereitschaft, App) und nächster Git-Abgleich."""

import time

import pytest
from conftest import enroll
from test_app_api import app_login, bearer
from test_teams import setup_notify

from syschecker_server import gitprojects, oncall, teams, vms


@pytest.fixture
def vm(app):
    db = app.state.db
    db.execute("INSERT INTO proxmox_clusters(name, config_json, created_at) VALUES('A', '{}', 0)")
    cid = db.one("SELECT id FROM proxmox_clusters")["id"]
    for vmid, name in ((101, "fw01"), (102, "nas01")):
        db.execute("INSERT INTO proxmox_vms(cluster_id, vmid, node, name, status, macs, updated_at) "
                   "VALUES(?, ?, 'pve', ?, 'running', ?, 0)", (cid, vmid, name, f"02:00:00:00:00:{vmid - 100:02d}"))
    return cid


def _team(db, name="Netz", users="", mail="netz@firma.lan"):
    return teams.get_team(db, teams.save(db, teams.clean({"name": name, "emails": [mail], "member_users": users})))


def test_vm_notifications_go_to_its_team(app, web, api, vm):
    db = app.state.db
    mails, _, _ = setup_notify(app, mode="team", slack=False)
    t = _team(db)
    page = web.get(f"/vms/{vm}/101").text
    assert 'id="dlg-vmteam"' in page
    assert "Gespeichert" in web.post(f"/vms/{vm}/101/team", data={"team": str(t["id"])}).text
    n = app.state.notifier
    n.emit("vm_stopped", "VM 101 fw01 läuft unerwartet nicht mehr", "", vm=(vm, 101))
    n.emit("vm_stopped", "VM 102 nas01 läuft unerwartet nicht mehr", "", vm=(vm, 102))
    n.deliver_pending()
    to = {rcpts: subject for rcpts, subject in mails}
    assert "fw01" in to[("netz@firma.lan",)] and "nas01" not in to[("netz@firma.lan",)]
    assert "nas01" in to[("ops@firma.lan",)] and "fw01" not in to[("ops@firma.lan",)]
    out = api.get("/api/v1/teams").json()["teams"][0]
    assert out["vms"] == [{"cluster_id": vm, "vmid": 101, "name": "fw01"}]
    assert f'href="/vms/{vm}/101"' in web.get("/teams").text
    teams.delete(db, t["id"])
    assert vms.get_vm(db, vm, 101)["team_id"] is None


def test_assign_all_vms_at_once_and_api(app, web, api, client, vm):
    db = app.state.db
    assert "dlg-vmteams" not in web.get("/teams").text                            # ohne Teams gibt es nichts zuzuordnen
    a, b = _team(db), _team(db, "Speicher", mail="sp@firma.lan")
    assert "VMs zuordnen" in web.get("/teams").text
    r = web.post("/teams/vms", data={f"vm_{vm}_101": str(a["id"]), f"vm_{vm}_102": "999"})
    assert "Gespeichert: 1 geändert" in r.text
    assert [vms.get_vm(db, vm, i)["team_id"] for i in (101, 102)] == [a["id"], None]
    url = f"/api/v1/proxmox/vms/{vm}/102/team"
    assert api.put(url, json={"team": "Speicher"}).json() == {"team_id": b["id"], "team": "Speicher"}
    assert api.put(url, json={"team": "gibtsnicht"}).status_code == 400
    assert api.put(url, json={"team": None}).json()["team_id"] is None
    hid = enroll(client, "nas01")["host_id"]
    db.execute("UPDATE proxmox_vms SET host_id = ? WHERE vmid = 102", (hid,))
    assert api.put(url, json={"team": "Speicher"}).status_code == 409              # mit Agent: Team der Maschine
    assert "nas01" not in web.get("/teams").text.split('id="dlg-vmteams"')[1].split("</dialog>")[0]


def test_machine_takes_over_the_team_when_an_agent_registers(app, client, vm):
    db = app.state.db
    t, other = _team(db), _team(db, "Anderes")
    for vmid in (101, 102):
        teams.set_vm_team(db, vm, vmid, t)
    hosts = {}
    for n, name in ((1, "fw01"), (2, "nas01")):
        hosts[name] = enroll(client, name)["host_id"]
        db.execute("UPDATE hosts SET facts_json = ? WHERE id = ?",
                   ('{"network": [{"mac": "02:00:00:00:00:0%d"}]}' % n, hosts[name]))
    db.execute("UPDATE hosts SET team_id = ? WHERE id = ?", (other["id"], hosts["nas01"]))
    vms.link(db)
    assert vms.get_vm(db, vm, 101)["host_id"] == hosts["fw01"] and vms.get_vm(db, vm, 101)["team_id"] is None
    assert db.get_host(hosts["fw01"])["team_id"] == t["id"]
    assert db.get_host(hosts["nas01"])["team_id"] == other["id"]                    # eigenes Team bleibt


def test_oncall_pages_the_vm_team(app, vm):
    db = app.state.db
    db.execute("INSERT INTO users(username, password_hash, role, email, created_at) VALUES('anna', 'x', 'operator', '', 0)")
    teams.set_vm_team(db, vm, 101, _team(db, users="anna"))
    oncall.save_config(db, {"enabled": True, "steps": [{"after": 0, "to": "team"}]}, "admin")
    app.state.notifier.emit("vm_stopped", "VM 101 fw01 läuft unerwartet nicht mehr", "", vm=(vm, 101))
    alert = db.one("SELECT * FROM alerts")
    assert oncall.targets(db, oncall.config(db), "team", alert) == ["anna"]


def test_oncall_separate_selection_for_clients(app, web, api, client):
    db = app.state.db
    srv, cl = enroll(client, "web01"), enroll(client, "nb-01")
    db.execute("UPDATE hosts SET role = 'client' WHERE id = ?", (cl["host_id"],))
    emit = lambda h, kind="disk_full", sev="": app.state.notifier.emit(                     # noqa: E731
        kind, f"{h}: {kind}", "", {"id": (srv if h == "web01" else cl)["host_id"], "hostname": h}, severity=sev)
    open_ = lambda: sorted(a["hostname"] for a in db.query("SELECT hostname FROM alerts"))  # noqa: E731
    oncall.save_config(db, {"enabled": True}, "admin")
    emit("nb-01")
    assert open_() == ["nb-01"]                                                    # ohne eigene Auswahl: wie Server
    db.execute("DELETE FROM alerts")
    form = {"enabled": "1", "handover_time": "09:00", "step_after": "0", "step_to": "oncall", "kinds": ["disk_full"]}
    web.post("/oncall/settings", data={**form, "client_mode": "own"})
    assert oncall.config(db)["client_kinds"] == []
    emit("nb-01")
    emit("web01")
    assert open_() == ["web01"]
    web.post("/oncall/settings", data={**form, "client_mode": "own", "client_kinds": ["vulnerability"]})
    emit("nb-01", "vulnerability")
    emit("web01", "vulnerability")
    assert open_() == ["nb-01", "web01"] and db.one("SELECT kind FROM alerts WHERE hostname = 'web01'")["kind"] == "disk_full"
    assert 'value="own" selected' in web.get("/oncall?edit=settings").text
    web.post("/oncall/settings", data={**form, "client_mode": "", "client_kinds": ["vulnerability"]})
    assert oncall.config(db)["client_kinds"] is None
    assert api.put("/api/v1/oncall", json={"client_kinds": []}).json()["client_kinds"] == []
    assert api.put("/api/v1/oncall", json={"repeat": 10}).json()["client_kinds"] == []        # nicht genannt: bleibt
    assert api.put("/api/v1/oncall", json={"client_kinds": None}).json()["client_kinds"] is None
    assert api.put("/api/v1/oncall", json={"client_kinds": ["backup_failed"]}).status_code == 422


def test_app_push_without_clients(app, web, client):
    from syschecker_server import appdevices
    db = app.state.db
    cl = enroll(client, "nb-01")
    db.execute("UPDATE hosts SET role = 'client' WHERE id = ?", (cl["host_id"],))
    dev = bearer(app, app_login(app).json()["token"])
    assert dev.get("/api/v1/app/device").json()["push"]["clients"] is True
    app.state.notifier.emit("disk_full", "nb-01: Platte voll", "", {"id": cl["host_id"], "hostname": "nb-01"})
    app.state.notifier.emit("disk_full", "web01: Platte voll", "", {"id": "h1", "hostname": "web01"})
    events = db.query("SELECT * FROM app_events WHERE kind = 'disk_full' ORDER BY id")
    want = lambda: [appdevices.wanted(db.one("SELECT * FROM devices"), e) for e in events]  # noqa: E731
    assert want() == [True, True]
    assert dev.patch("/api/v1/app/device", json={"push_clients": False}).json()["push"]["clients"] is False
    assert want() == [False, True]
    assert [e["client"] for e in dev.get("/api/v1/app/feed").json()["events"] if e["kind"] == "disk_full"] == [True, False]
    assert "ohne Clients" in web.get("/account").text


def test_git_overview_shows_last_and_next_check(app, web, api, client):
    db = app.state.db
    hid = enroll(client, "web01")["host_id"]
    db.execute("INSERT INTO git_projects(host_id, name, path, interval_min, action, created_at, checked_at, status_json) "
               "VALUES(?, 'shop', '/srv/shop', 60, 'notify', 0, ?, '{\"head\": {\"sha\": \"abcdef1234\", \"subject\": \"x\"}}')",
               (hid, int(time.time()) - 600))
    p = gitprojects.list_projects(db)[0]
    assert p["next_check_at"] == p["checked_at"] + 3600
    page = web.get("/git").text
    assert "geprüft vor 10 min" in page and "nächster Abgleich" in page and "in Kürze" not in page
    db.execute("UPDATE git_projects SET retry_at = ?", (p["checked_at"] + 650,))              # Wiederholung kommt früher
    assert gitprojects.list_projects(db)[0]["next_check_at"] == p["checked_at"] + 650
    assert "nächster Abgleich in Kürze" in web.get("/git").text
    db.execute("UPDATE git_projects SET interval_min = 0, retry_at = 0")
    assert gitprojects.list_projects(db)[0]["next_check_at"] is None and "nächster Abgleich" not in web.get("/git").text
