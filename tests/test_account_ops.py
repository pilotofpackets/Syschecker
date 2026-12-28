"""Konten sperren, entsperren, löschen: kurzer Dialog, richtiger Knopf, keine Nebenwirkungen auf andere Benutzer."""

import json
import time

import pytest

from conftest import enroll
import syschecker_agent as agent
from syschecker_server import accountops

DAY = 86400


def _setup(app, client, disabled=None):
    db = app.state.db
    ids = {n: enroll(client, n)["host_id"] for n in ("srv01", "srv02", "srv03", "pve1")}
    db.execute("UPDATE hosts SET pve_node = 1 WHERE id = ?", (ids["pve1"],))
    db.execute("UPDATE hosts SET last_report = ?", (int(time.time()) - 60,))
    for h in ids.values():
        for name, uid in (("anna", 1001), ("administrator", 1000)):
            db.execute("INSERT INTO host_users(host_id, name, uid, home, login, password, disabled) "
                       "VALUES(?, ?, ?, ?, 1, 'set', ?)", (h, name, uid, f"/home/{name}", disabled))
    return db, ids


def _jobs(db, hid):
    return [(j["type"], json.loads(j["params_json"])) for j in db.query(
        "SELECT type, params_json FROM jobs WHERE host_id = ? AND type IN ('user_remove', 'user_edit', 'ssh_password') "
        "ORDER BY id", (hid,))]


def _finish(db, hid, status="success"):
    db.execute("UPDATE jobs SET status = ?, finished_at = ? WHERE host_id = ? AND status = 'pending'",
               (status, int(time.time()), hid))


def test_lock_and_unlock_from_the_host_page(app, client, web):
    db, ids = _setup(app, client)
    # administrator und anna dürfen sich per SSH mit Passwort anmelden
    db.create_job(ids["srv01"], "ssh_password", {"mode": "users", "users": ["anna", "administrator"]})
    _finish(db, ids["srv01"])
    page = web.get(f"/hosts/{ids['srv01']}?tab=accounts").text
    assert "anna sperren" in page and "anna entsperren" not in page
    assert ids["srv02"] in page and ids["pve1"] not in page.split("anna sperren")[1]          # nie der Proxmox-Node
    r = web.post(f"/hosts/{ids['srv01']}/account", data={"name": "anna", "op": "lock",
                                                       "host_ids": [ids["srv02"], ids["pve1"]]})
    assert "anna wird gesperrt: srv01, srv02" in r.text and "wird gesperrt</span>" in r.text
    # nur das Sperren – kein Auftrag zu anderen Benutzern
    assert _jobs(db, ids["srv01"])[1:] == [("user_remove", {"name": "anna", "mode": "lock"})]
    assert _jobs(db, ids["srv03"]) == [] and _jobs(db, ids["pve1"]) == []
    _finish(db, ids["srv01"])
    page = web.get(f"/hosts/{ids['srv01']}?tab=accounts").text
    assert "Konto gesperrt" in page and "anna entsperren" in page and "anna sperren" not in page
    web.post(f"/hosts/{ids['srv01']}/account", data={"name": "anna", "op": "unlock"})
    jtype, params = _jobs(db, ids["srv01"])[-1]
    assert jtype == "user_edit" and params["name"] == "anna" and params["password_mode"] == "keep"
    assert params["sudo"] is None and not params["groups"] and params["groups_mode"] == "add"
    _finish(db, ids["srv01"])
    assert "anna sperren" in web.get(f"/hosts/{ids['srv01']}?tab=accounts").text


@pytest.mark.parametrize("disabled, locked", [(None, False), (0, False), (1, True)])
def test_state_comes_from_the_agent(app, client, disabled, locked):
    db, ids = _setup(app, client, disabled)
    rows = db.query("SELECT * FROM host_users WHERE host_id = ? AND name = 'anna'", (ids["srv01"],))
    assert accountops.annotate(db, rows)[0]["locked"] is locked
    # ein alter Job zählt nicht mehr, wenn der Agent danach etwas anderes gemeldet hat
    db.create_job(ids["srv01"], "user_remove", {"name": "anna", "mode": "lock"})
    db.execute("UPDATE jobs SET status = 'success', finished_at = ?", (int(time.time()) - 600,))
    assert accountops.annotate(db, rows)[0]["locked"] is (True if disabled is None else locked)


def test_delete_names_the_remaining_ssh_users(app, client, web):
    db, ids = _setup(app, client)
    db.create_job(ids["srv01"], "ssh_password", {"mode": "users", "users": ["anna", "administrator"]})
    _finish(db, ids["srv01"])
    web.post(f"/hosts/{ids['srv01']}/account", data={"name": "anna", "op": "delete", "remove_home": "1"})
    assert _jobs(db, ids["srv01"])[1:] == [
        ("user_remove", {"name": "anna", "mode": "delete", "remove_home": True}),
        ("ssh_password", {"mode": "users", "users": ["administrator"]})]
    note = db.query("SELECT note FROM change_items ORDER BY id")[-1]["note"]
    assert note == "SSH mit Passwort: Freigabe für anna entfernt, erlaubt für administrator"


def test_refuses_unknown_and_protected(app, client, web):
    db, ids = _setup(app, client)
    for hid, data in ((ids["pve1"], {"name": "anna", "op": "lock"}), (ids["srv01"], {"name": "niemand", "op": "lock"}),
                      (ids["srv01"], {"name": "anna", "op": "x"})):
        web.post(f"/hosts/{hid}/account", data=data)
        assert _jobs(db, hid) == []


def test_unlock_via_api_change(app, client, api):
    db, ids = _setup(app, client)
    r = api.post("/api/v1/changes", json={"host_ids": [ids["srv01"]], "users": [{"name": "anna", "action": "unlock"}]})
    assert r.status_code == 200, r.text
    assert [t for t, _ in _jobs(db, ids["srv01"])] == ["user_edit"]


def test_agent_reports_and_lifts_the_lock(tmp_path):
    etc = tmp_path / "etc"
    etc.mkdir()
    today = int(time.time()) // DAY
    (etc / "passwd").write_text("".join(f"{n}:x:{u}:{u}::/home/{n}:/bin/bash\n" for u, n in
                                        enumerate(("anna", "bernd", "carla", "dora"), 1001)))
    (etc / "group").write_text("sudo:x:27:dora\n")
    (etc / "shadow").write_text(f"anna:!$6$x:1:0:99999:7::1:\nbernd:$6$x:1:0:99999:7:::\n"
                                f"carla:$6$x:1:0:99999:7::{today - 3}:\ndora:!:1:0:99999:7::{today + 30}:\n")
    assert {u["name"]: u["disabled"] for u in agent.get_users(str(tmp_path))} == \
        {"anna": True, "bernd": False, "carla": True, "dora": False}
    calls = []

    def run(cmd, *a, **k):
        calls.append(cmd)
        return 0, "", ""
    for name in ("anna", "carla"):
        assert "Sperre aufgehoben" in agent.edit_user({"name": name}, str(tmp_path), run)[1]
        assert ["usermod", "-e", "", name] in calls and ["usermod", "-U", name] in calls
    calls.clear()
    agent.edit_user({"name": "carla", "groups": ["sudo"]}, str(tmp_path), run)      # selbst gesetztes Ablaufdatum bleibt
    assert ["usermod", "-e", "", "carla"] not in calls


def _old_lock(db, hid, name, before, after):
    """So liefen Sperren bis 0.17.2: die Freigabe „SSH mit Passwort“ ging im selben Vorgang verloren."""
    db.create_job(hid, "ssh_password", {"mode": "users", "users": before})
    _finish(db, hid)
    cid = db.execute("INSERT INTO changes(title, created_at, created_by, actions_json) VALUES('Sperren', ?, 'admin', ?)",
                     (int(time.time()), json.dumps({"users": [{"name": name, "action": "lock"}]}))).lastrowid
    lock = db.create_job(hid, "user_remove", {"name": name, "mode": "lock"})
    ssh = db.create_job(hid, "ssh_password", {"mode": "users", "users": after} if after else {"mode": "off"})
    for job in (lock, ssh):
        db.execute("INSERT INTO change_items(change_id, host_id, hostname, action, job_id) VALUES(?, ?, 'srv01', "
                   "'users', ?)", (cid, hid, job))
    _finish(db, hid)


def test_unlock_gives_back_ssh_with_password(app, client, web):
    db, ids = _setup(app, client)
    hid = ids["srv01"]
    _old_lock(db, hid, "anna", ["anna", "administrator"], ["administrator"])
    assert accountops.lost_ssh(db, hid) == ["anna"]
    web.post(f"/hosts/{hid}/account", data={"name": "anna", "op": "unlock"})
    assert _jobs(db, hid)[-2][0] == "user_edit"
    assert _jobs(db, hid)[-1] == ("ssh_password", {"mode": "users", "users": ["administrator", "anna"]})
    assert accountops.lost_ssh(db, hid) == []


def test_lost_ssh_can_be_restored_after_the_unlock(app, client, web):
    db, ids = _setup(app, client)
    hid = ids["srv01"]
    _old_lock(db, hid, "anna", ["anna"], [])
    page = web.get(f"/hosts/{hid}?tab=accounts").text
    assert "Freigabe wiederherstellen" in page and "Freigabe von anna entfernt" in page
    web.post(f"/hosts/{hid}/ssh-password", data={"mode": "users", "users": ["anna"]})
    assert _jobs(db, hid)[-1] == ("ssh_password", {"mode": "users", "users": ["anna"]})
    assert "Freigabe wiederherstellen" not in web.get(f"/hosts/{hid}?tab=accounts").text


def test_a_later_choice_by_hand_wins(app, client):
    db, ids = _setup(app, client)
    hid = ids["srv01"]
    _old_lock(db, hid, "anna", ["anna", "administrator"], ["administrator"])
    db.create_job(hid, "ssh_password", {"mode": "users", "users": ["administrator"]})
    assert accountops.lost_ssh(db, hid) == []


def test_edit_form_names_the_current_state(app, client, web):
    db, ids = _setup(app, client)
    hid = ids["srv01"]
    db.execute("UPDATE host_users SET admin = 1 WHERE host_id = ? AND name = 'anna'", (hid,))
    db.create_job(hid, "ssh_password", {"mode": "users", "users": ["anna"]})
    page = web.get(f"/changes/new?host_id={hid}&user_name=anna&op=edit").text
    assert "unverändert (jetzt: ja)" in page and "unverändert (jetzt: erlaubt)" in page
    page = web.get(f"/changes/new?host_id={hid}&user_name=administrator&op=edit").text
    assert "unverändert (jetzt: nein)" in page and "unverändert (jetzt: erlaubt)" not in page
