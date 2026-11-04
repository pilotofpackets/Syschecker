"""root-Konto: Standard gesperrt ohne SSH, im Profil/Bauplan/am Host einstellbar; SSH-Passwort für Hauptbenutzer."""

import json

from fastapi.testclient import TestClient

import syschecker_agent as agent
from conftest import enroll, make_report
from syschecker_server import hostplan
from syschecker_server.api import queue_initial_plan_jobs

KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl ops"
HASH = "$6$saltsalt$TVLlQcbpFVof5W3Yz4DTP6gRstiNuHwwTt6GLc1E5n0U0aDehy0S5knV8wiOQSpT0Y77vwPZN.Pq.H91p5hVO1"


def fake_root(tmp_path, main="Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin yes\n"):
    (tmp_path / "etc/ssh/sshd_config.d").mkdir(parents=True)
    (tmp_path / "etc/ssh/sshd_config").write_text(main)
    return tmp_path


def runner(fail=False):
    calls = []

    def run(cmd, timeout=600, env=None, check=False):
        calls.append(cmd)
        return (1, "", "Bad option") if fail and "-t" in cmd else (0, "", "")
    return run, calls


def test_agent_root_defaults_and_modes(tmp_path):
    root = fake_root(tmp_path)
    run, calls = runner()
    rc, out, _ = agent.root_set({"password_mode": "lock", "ssh": "no"}, str(root), run)
    dropin = root / "etc/ssh/sshd_config.d/00-syschecker-root.conf"
    assert rc == 0 and "PermitRootLogin no" in dropin.read_text() and ["usermod", "-L", "root"] in calls
    rc, out, _ = agent.root_set({"password_mode": "set", "password_hash": HASH, "ssh": "password"}, str(root), run)
    main = (root / "etc/ssh/sshd_config").read_text()
    assert "PermitRootLogin yes" in dropin.read_text() and "Match User root\n    PasswordAuthentication yes" in main
    agent.root_set({"ssh": "keys", "ssh_keys": [KEY]}, str(root), run)
    assert "prohibit-password" in dropin.read_text() and "Match User root" not in (root / "etc/ssh/sshd_config").read_text()
    assert KEY in (root / "root/.ssh/authorized_keys").read_text()
    # ohne Include: Einstellung ganz oben; ungültige Konfiguration -> alter Stand
    root2 = fake_root(tmp_path / "b", main="PermitRootLogin yes\n")
    agent.root_set({"ssh": "no"}, str(root2), runner()[0])
    assert (root2 / "etc/ssh/sshd_config").read_text().splitlines()[1] == "PermitRootLogin no"
    before = (root2 / "etc/ssh/sshd_config").read_text()
    rc, _, err = agent.root_set({"ssh": "keys", "ssh_keys": [KEY]}, str(root2), runner(fail=True)[0])
    assert rc == 1 and "wiederhergestellt" in err and (root2 / "etc/ssh/sshd_config").read_text() == before


def test_profile_root_and_main_user_ssh_password(app, client, web):
    db = app.state.db
    base = {"description": "", "os_id": "ubuntu", "os_version": "24.04", "username": "administrator",
            "password": "geheim12345", "timezone": "Europe/Berlin"}
    assert "braucht ein root-Passwort" in web.post("/profiles/ubuntu-24.04",
                                                   data=dict(base, root_ssh="password")).text
    page = web.post("/profiles/ubuntu-24.04", data=dict(base, main_ssh_password="1")).text
    assert "Profil gespeichert" in page and "SSH-Anmeldung als root" in page
    inst = db.get_profile("ubuntu-24.04")["install"]
    assert inst["ssh_password"] and inst["root"] == {"ssh": "no", "password_hash": "", "ssh_keys": []}
    prof = db.get_profile("ubuntu-24.04")
    assert hostplan.ssh_password_users(prof, {}) == ["administrator"]       # Hauptbenutzer mit SSH-Passwort
    # root kommt aus dem Profil (Vorrang) – eine Angabe im Bauplan ändert daran nichts; danach root_set + ssh_password
    r = web.post("/plans", data={"hostname": "app05", "profile": "ubuntu-24.04", "method": "iso",
                                 "net_mode": "direct", "ipv4_mode": "dhcp", "ipv6_mode": "auto",
                                 "root_ssh": "keys", "root_keys": KEY}, follow_redirects=False)
    assert r.status_code == 303, r.text
    pid = int(r.headers["location"].split("/")[2].split("?")[0])
    assert db.get_plan(pid)["plan"]["root"]["ssh"] == "keys"
    hid = enroll(client, "app05")["host_id"]
    queue_initial_plan_jobs(db, pid, hid)
    jobs = {j["type"]: json.loads(j["params_json"]) for j in db.query("SELECT * FROM jobs WHERE host_id = ?", (hid,))}
    assert jobs["root_set"] == {"password_mode": "lock", "password_hash": "", "ssh": "no", "ssh_keys": []}
    assert hostplan.desired_root(None, {"root": {"ssh": "keys", "ssh_keys": [KEY]}})["ssh"] == "keys"   # ohne Profil
    assert jobs["ssh_password"] == {"mode": "users", "users": ["administrator"]}


def test_host_root_panel(app, client, web):
    db = app.state.db
    creds = enroll(client, "web07")
    hid = creds["host_id"]
    a = TestClient(app)
    a.headers["Authorization"] = f"Bearer {creds['agent_token']}"
    rep = make_report("web07")
    rep["users"] = [{"name": "root", "uid": 0, "shell": "/bin/bash", "password": "locked", "login": True}]
    rep["hardening"] = {"sshd": {"permitrootlogin": "prohibit-password"}}
    a.post("/api/v1/agent/report", json=rep)
    page = web.get(f"/hosts/{hid}?tab=accounts").text
    assert "root-Konto" in page and "nur Schlüssel" in page
    assert "kein Passwort" in web.post(f"/hosts/{hid}/root", data={"ssh": "password"}).text
    r = web.post(f"/hosts/{hid}/root", data={"ssh": "no", "lock": "1"}, follow_redirects=False)
    assert r.status_code == 303
    job = db.query("SELECT params_json FROM jobs WHERE host_id = ? AND type = 'root_set'", (hid,))[0]
    assert json.loads(job["params_json"])["ssh"] == "no"


def test_sshd_check_creates_privsep_dir(monkeypatch):
    # Ubuntu 24.04 (ssh.socket): /run/sshd fehlt, bis sich jemand per SSH verbindet – sshd -t scheiterte daran
    made = []
    monkeypatch.setattr(agent.os, "geteuid", lambda: 0)
    monkeypatch.setattr(agent.os.path, "isdir", lambda p: p == "/run")
    monkeypatch.setattr(agent.os, "makedirs", lambda p, mode=0o777: made.append((p, mode)))
    agent.ensure_sshd_privsep_dir()
    assert made == [("/run/sshd", 0o755)]
    monkeypatch.setattr(agent.os.path, "isdir", lambda p: True)          # schon da: nichts tun
    agent.ensure_sshd_privsep_dir()
    assert len(made) == 1
