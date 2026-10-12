"""SSH-Anmeldung mit Passwort (Agent-Job), SSH-Zugriffslink und Netzwerkzeilen auf der Host-Übersicht."""

from fastapi.testclient import TestClient

import syschecker_agent as agent
from conftest import enroll, make_report

MAIN = "Include /etc/ssh/sshd_config.d/*.conf\nPort 22\nPasswordAuthentication no\n"


def fake_root(tmp_path, main=MAIN):
    (tmp_path / "etc/ssh/sshd_config.d").mkdir(parents=True)
    (tmp_path / "etc/ssh/sshd_config").write_text(main)
    (tmp_path / "etc/ssh/sshd_config.d/60-cloudimg-settings.conf").write_text("PasswordAuthentication no\n")
    return tmp_path


def runner(fail_check=False):
    calls = []

    def run(cmd, timeout=600, env=None, check=False):
        calls.append(cmd)
        if "-t" in cmd:
            return (1, "", "line 9: Bad configuration option") if fail_check else (0, "", "")
        return 0, "", ""
    return run, calls


def test_agent_users_all_off(tmp_path):
    root = fake_root(tmp_path)
    run, calls = runner()
    rc, out, _ = agent.ssh_password({"mode": "users", "users": ["anna", "x;rm"]}, str(root), run)
    main = (root / "etc/ssh/sshd_config").read_text()
    assert rc == 0 and "Match User anna\n    PasswordAuthentication yes" in main and "x;rm" not in main
    assert main.startswith(MAIN.rstrip("\n"))                          # Rest unverändert, Block am Ende
    assert ["systemctl", "reload", "ssh"] in calls
    rc, out, _ = agent.ssh_password({"mode": "all"}, str(root), run)
    assert "Match User" not in (root / "etc/ssh/sshd_config").read_text()        # alter Block entfernt
    dropin = root / "etc/ssh/sshd_config.d/00-syschecker-password.conf"
    assert "PasswordAuthentication yes" in dropin.read_text()           # 00- wird vor 60-cloudimg gelesen
    rc, out, _ = agent.ssh_password({"mode": "off"}, str(root), run)
    assert not dropin.exists() and (root / "etc/ssh/sshd_config").read_text() == MAIN


def test_agent_without_include_and_rollback(tmp_path):
    root = fake_root(tmp_path, main="Port 22\nPasswordAuthentication no\n")
    run, _ = runner()
    agent.ssh_password({"mode": "all"}, str(root), run)
    assert (root / "etc/ssh/sshd_config").read_text().splitlines()[1] == "PasswordAuthentication yes"   # ganz oben
    before = (root / "etc/ssh/sshd_config").read_text()
    run, calls = runner(fail_check=True)
    rc, out, err = agent.ssh_password({"mode": "users", "users": ["anna"]}, str(root), run)
    assert rc == 1 and "wiederhergestellt" in err and (root / "etc/ssh/sshd_config").read_text() == before
    assert not any(c[:2] == ["systemctl", "reload"] for c in calls)     # nicht neu geladen


def test_server_job_plan_and_page(app, client, web):
    db = app.state.db
    creds = enroll(client, "web01")
    hid = creds["host_id"]
    a = TestClient(app)
    a.headers["Authorization"] = f"Bearer {creds['agent_token']}"
    rep = make_report("web01")
    rep["users"] = [{"name": "anna", "uid": 1000, "shell": "/bin/bash", "password": "set", "login": True},
                    {"name": "root", "uid": 0, "shell": "/bin/bash", "password": "locked", "login": True,
                     "system": True}]
    rep["net"] = {"interfaces": [
        {"name": "eth0", "mac": "02:8f:48:19:1e:27", "physical": True, "addresses": [
            {"family": "inet", "address": "10.10.10.118", "prefix": 24, "scope": "global"},
            {"family": "inet6", "address": "2001:db8::118", "prefix": 64, "scope": "global"},
            {"family": "inet6", "address": "fe80::1", "prefix": 64, "scope": "link"}]},
        {"name": "lo", "mac": "", "addresses": [{"family": "inet", "address": "127.0.0.1", "prefix": 8}]},
        {"name": "docker0", "mac": "02:42:00:00:00:01", "addresses": [{"family": "inet", "address": "172.17.0.1"}]}],
        "routes": [], "listening": []}
    rep["hardening"] = {"sshd": {"port": "2222"}}
    a.post("/api/v1/agent/report", json=rep)
    page = web.get(f"/hosts/{hid}").text
    assert 'data-copy="10.10.10.118"' in page and 'data-copy="2001:db8::118"' in page
    assert 'data-copy="02:8f:48:19:1e:27"' in page and "172.17.0.1" not in page and "127.0.0.1" not in page
    assert "ssh -p 2222 anna@" in page and "ssh://anna@" in page and ":2222" in page
    # Konten-Tab: nur für bestimmte Benutzer erlauben
    assert "SSH-Anmeldung mit Passwort" in web.get(f"/hosts/{hid}?tab=accounts").text
    r = web.post(f"/hosts/{hid}/ssh-password", data={"mode": "users", "users": ["anna"]})
    assert "Wird übernommen" in r.text
    job = db.query("SELECT * FROM jobs WHERE host_id = ? AND type = 'ssh_password'", (hid,))[0]
    assert '"mode": "users"' in job["params_json"] and '"anna"' in job["params_json"]
    assert "mindestens einen Benutzer" in web.post(f"/hosts/{hid}/ssh-password", data={"mode": "users"}).text
    assert "Passwort für anna" in web.get(f"/hosts/{hid}?tab=accounts").text


def test_plan_checkbox_creates_job(app, client, web):
    from syschecker_server import hostplan
    u = hostplan.normalize_user({"name": "anna", "password": "geheim123", "ssh_password": True})
    assert u["ssh_password"] is True
    assert hostplan.normalize_user({"name": "bob", "ssh_keys": ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl x"],
                                    "ssh_password": True})["ssh_password"] is False   # ohne Passwort sinnlos
    assert hostplan.ssh_password_users(None, {"users": [u]}) == ["anna"]


def test_real_sshd_accepts_config(tmp_path):
    """Die erzeugte Konfiguration besteht die Prüfung des echten sshd (inkl. Match-Block am Ende)."""
    import shutil
    import subprocess
    import pytest
    sshd = shutil.which("sshd") or "/usr/sbin/sshd"
    if not shutil.which("ssh-keygen") or not __import__("os").path.exists(sshd):
        pytest.skip("OpenSSH-Server fehlt")
    root = fake_root(tmp_path, main=f"Include {tmp_path}/etc/ssh/sshd_config.d/*.conf\n"
                                    f"HostKey {tmp_path}/hostkey\nPort 2222\nPasswordAuthentication no\n")
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(tmp_path / "hostkey")], check=True)
    reloads = []

    def run(cmd, timeout=600, env=None, check=False):
        if cmd[:2] == ["systemctl", "reload"]:
            reloads.append(cmd)
            return 0, "", ""
        return agent.run(cmd, timeout=timeout)
    for mode in ({"mode": "users", "users": ["anna", "bob"]}, {"mode": "all"}, {"mode": "off"}):
        rc, out, err = agent.ssh_password(mode, str(root), run)
        assert rc == 0, err
    # absichtlich kaputt -> echter sshd lehnt ab, alter Stand bleibt
    (root / "etc/ssh/sshd_config").write_text((root / "etc/ssh/sshd_config").read_text() + "Unsinn ja\n")
    before = (root / "etc/ssh/sshd_config").read_text()
    rc, out, err = agent.ssh_password({"mode": "all"}, str(root), run)
    assert rc == 1 and (root / "etc/ssh/sshd_config").read_text() == before and len(reloads) == 3


def test_socket_activated_sshd_counts_as_reloaded(tmp_path):
    root = fake_root(tmp_path)
    calls = []

    def run(cmd, timeout=600, env=None, check=False):
        calls.append(cmd)
        if cmd[:2] == ["systemctl", "reload"]:
            return 1, "", "ssh.service is not active, cannot reload."
        if cmd == ["systemctl", "is-active", "ssh.socket"]:
            return 0, "active\n", ""
        return 0, "", ""
    rc, out, err = agent.ssh_password({"mode": "users", "users": ["administrator"]}, str(root), run)
    assert rc == 0 and "administrator" in out and not err                # Ubuntu 24.04: ssh.socket
