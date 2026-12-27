"""Benutzer anlegen, bearbeiten, sperren, löschen (Agent-Jobs user_edit/user_remove und Änderungen)."""

import json

import pytest
from fastapi.testclient import TestClient

import syschecker_agent as agent
from conftest import enroll, make_report

K1 = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl alt"
K2 = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBUpT1G0f5rBqwfH0Dk1xWlm2V7ZQ1b8yS0lqHkD2bQb neu"


def fake_root(tmp_path, admins="anna"):
    (tmp_path / "etc/sudoers.d").mkdir(parents=True)
    (tmp_path / "home/anna/.ssh").mkdir(parents=True)
    (tmp_path / "etc/passwd").write_text("root:x:0:0::/root:/bin/bash\nanna:x:1000:1000::/home/anna:/bin/bash\n"
                                         "bob:x:1001:1001::/home/bob:/bin/bash\n")
    (tmp_path / "etc/group").write_text(f"sudo:x:27:{admins}\ndocker:x:999:anna\nadm:x:4:\n")
    (tmp_path / "etc/shadow").write_text("anna:$6$x$y:1::::::\nbob:!:1::::::\n")
    (tmp_path / "etc/shells").write_text("/bin/bash\n/bin/sh\n")
    (tmp_path / "home/anna/.ssh/authorized_keys").write_text(K1 + "\n")
    return str(tmp_path)


def runner():
    calls = []

    def run(cmd, timeout=600, env=None, check=False):
        calls.append(cmd)
        return 0, "", ""
    return run, calls


def test_edit_groups_exact_keeps_admin_and_unlocks(tmp_path):
    root = fake_root(tmp_path)
    run, calls = runner()
    rc, out, _ = agent.edit_user({"name": "anna", "groups": ["adm"], "groups_mode": "exact"}, root, run)
    assert rc == 0 and ["usermod", "-G", "adm,sudo", "anna"] in calls        # sudo unverändert -> bleibt
    assert "+adm" in out and "-docker" in out
    # gesperrter Benutzer (Ablaufdatum 1) wird beim Bearbeiten wieder freigegeben
    (tmp_path / "etc/shadow").write_text("anna:!$6$x$y:1:::::1:\n")
    run, calls = runner()
    agent.edit_user({"name": "anna"}, root, run)
    assert ["usermod", "-e", "", "anna"] in calls and ["usermod", "-U", "anna"] in calls


def test_keys_add_exclusive_and_remove(tmp_path):
    root = fake_root(tmp_path)
    run, _ = runner()
    ak = tmp_path / "home/anna/.ssh/authorized_keys"
    agent.edit_user({"name": "anna", "ssh_keys": [K2]}, root, run)
    assert K1 in ak.read_text() and K2 in ak.read_text()
    fp1 = agent.parse_authorized_keys(K1)[0]["fingerprint"]
    rc, out, _ = agent.edit_user({"name": "anna", "keys_remove": [fp1]}, root, run)
    assert K1 not in ak.read_text() and K2 in ak.read_text() and "1 per Fingerprint entfernt" in out
    ak.write_text(K1 + "\n")
    agent.edit_user({"name": "anna", "ssh_keys": [K2], "keys_mode": "exclusive"}, root, run)
    assert K1 not in ak.read_text() and K2 in ak.read_text()


def test_new_user_needs_access_and_protected_accounts(tmp_path):
    root = fake_root(tmp_path)
    run, calls = runner()
    assert agent.edit_user({"name": "carl"}, root, run)[0] == 2
    rc, _, _ = agent.edit_user({"name": "carl", "ssh_keys": [K2], "sudo": True}, root, run)
    assert rc == 0 and calls[0][:4] == ["useradd", "-m", "-s", "/bin/bash"] and "sudo" in calls[0][5]
    assert "NOPASSWD" in (tmp_path / "etc/sudoers.d/90-syschecker-carl").read_text()
    assert agent.edit_user({"name": "root", "password_mode": "lock"}, root, run)[0] == 2
    assert agent.remove_user({"name": "root", "mode": "delete"}, root, run)[0] == 2


def test_remove_lock_delete_and_last_admin(tmp_path):
    root = fake_root(tmp_path)
    run, calls = runner()
    rc, _, err = agent.remove_user({"name": "anna", "mode": "delete"}, root, run)
    assert rc == 2 and "letzte Admin" in err and not calls
    assert agent.edit_user({"name": "anna", "sudo": False}, root, run)[0] == 2
    rc, out, _ = agent.remove_user({"name": "bob", "mode": "lock"}, root, run)
    assert rc == 0 and ["usermod", "-L", "-e", "1", "bob"] in calls
    rc, out, _ = agent.remove_user({"name": "bob", "mode": "delete", "remove_home": True}, root, run)
    assert rc == 0 and ["userdel", "-r", "bob"] in calls and "mit Home" in out
    assert "nichts zu tun" in agent.remove_user({"name": "zoe", "mode": "delete"}, root, run)[1]
    root2 = fake_root(tmp_path / "zwei", admins="anna,bob")
    run, calls = runner()
    assert agent.remove_user({"name": "anna", "mode": "delete"}, root2, run)[0] == 0   # bob bleibt Admin


def test_server_edit_lock_delete_via_changes(app, client, web):
    db = app.state.db
    creds = enroll(client, "app01")
    hid = creds["host_id"]
    a = TestClient(app)
    a.headers["Authorization"] = f"Bearer {creds['agent_token']}"
    rep = make_report("app01")
    rep["users"] = [{"name": "anna", "uid": 1000, "shell": "/bin/bash", "password": "set", "login": True,
                     "groups": ["anna", "docker", "sudo"], "admin": True,
                     "ssh_keys": [{"type": "ssh-ed25519", "fingerprint": agent.parse_authorized_keys(K1)[0]
                                   ["fingerprint"], "comment": "alt"}]},
                    {"name": "bob", "uid": 1001, "shell": "/bin/bash", "password": "set", "login": True}]
    assert a.post("/api/v1/agent/report", json=rep).status_code == 200
    web.post("/plans", data={"hostname": "app01", "profile": "ubuntu-24.04", "method": "agent", "host_id": hid,
                             "net_mode": "direct", "ipv4_mode": "dhcp", "ipv6_mode": "auto",
                             "u0_name": "bob", "u0_password": "geheim123"})

    acc = web.get(f"/hosts/{hid}?tab=accounts").text
    assert f"/changes/new?host_id={hid}&user_name=anna&op=edit" in acc and "anna löschen" in acc and "anna sperren" in acc
    form = web.get(f"/changes/new?host_id={hid}&user_name=anna&op=edit").text
    assert 'value="docker, sudo"' in form and "alt</span>" in form and 'name="e0_keys_remove"' in form

    fp1 = agent.parse_authorized_keys(K1)[0]["fingerprint"]
    r = web.post("/changes", data={"target": "hosts", "host_ids": [hid], "do_users": "1", "save_desired": "1",
                                   "e0_name": "anna", "e0_action": "edit", "e0_groups": "docker",
                                   "e0_groups_mode": "exact", "e0_keys": K2, "e0_keys_mode": "add",
                                   "e0_keys_remove": [fp1], "e0_shell": "/bin/sh",
                                   "e1_name": "bob", "e1_action": "delete_home"}, follow_redirects=False)
    assert r.status_code == 303, r.text
    jobs = db.query("SELECT type, params_json FROM jobs WHERE host_id = ? ORDER BY id", (hid,))
    edit = json.loads(jobs[0]["params_json"])
    assert jobs[0]["type"] == "user_edit" and edit["groups"] == ["docker"] and edit["groups_mode"] == "exact"
    assert edit["password_mode"] == "keep" and edit["keys_remove"] == [fp1] and edit["sudo"] is None
    assert edit["shell"] == "/bin/sh" and edit["ssh_keys"] == [K2]
    assert jobs[1]["type"] == "user_remove" and json.loads(jobs[1]["params_json"]) == {
        "name": "bob", "mode": "delete", "remove_home": True}
    plan_users = {u["name"]: u for u in db.plan_for_host(hid)["plan"]["users"]}
    assert "bob" not in plan_users and plan_users["anna"]["groups"] == ["docker"]
    page = web.get(r.headers["location"]).text
    assert "Benutzer bob: löschen inkl. Home-Verzeichnis" in page
    assert "Gruppen genau diese (andere entfernen): docker" in page and "1 Key entfernen" in page

    # Sperren; ungültige Angaben werden abgelehnt
    r = web.post("/changes", data={"target": "hosts", "host_ids": [hid], "do_users": "1", "e0_name": "anna",
                                   "e0_action": "lock"}, follow_redirects=False)
    assert r.status_code == 303
    last = db.query("SELECT type, params_json FROM jobs WHERE host_id = ? ORDER BY id DESC LIMIT 1", (hid,))[0]
    assert last["type"] == "user_remove" and '"mode": "lock"' in last["params_json"]
    bad = web.post("/changes", data={"target": "hosts", "host_ids": [hid], "do_users": "1", "e0_name": "root",
                                     "e0_action": "delete"}).text
    assert "Systemkonto" in bad
    bad = web.post("/changes", data={"target": "hosts", "host_ids": [hid], "do_users": "1", "e0_name": "anna",
                                     "e0_keys_remove": "kein-key"}).text
    assert "nicht erkannt" in bad


@pytest.mark.parametrize("params,ok", [
    ({"name": "anna", "password_mode": "keep", "groups": ["docker"], "groups_mode": "remove"}, True),
    ({"name": "anna", "keys_mode": "exclusive", "ssh_keys": []}, True),
    ({"name": "anna", "groups_mode": "alles"}, False),
    ({"name": "root"}, False),
])
def test_validate_job_user_edit(params, ok):
    from syschecker_server.api import validate_job
    if ok:
        assert validate_job("user_edit", params)["name"] == "anna"
    else:
        with pytest.raises(ValueError):
            validate_job("user_edit", params)


def test_people_filter_without_root(app, client, web):
    creds = enroll(client, "web09")
    a = TestClient(app)
    a.headers["Authorization"] = f"Bearer {creds['agent_token']}"
    rep = make_report("web09")
    rep["users"] = [{"name": "root", "uid": 0, "shell": "/bin/bash", "password": "locked", "login": True},
                    {"name": "anna", "uid": 1000, "shell": "/bin/bash", "password": "set", "login": True}]
    a.post("/api/v1/agent/report", json=rep)
    page = web.get("/accounts?filter=human").text
    assert '<div class="rl-title">anna' in page and '<div class="rl-title">root' not in page
    assert '<div class="rl-title">root' in web.get("/accounts?filter=login").text
