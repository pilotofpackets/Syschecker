"""Socket-Aktivierung (SSH ab Ubuntu 22.10/24.04): ssh.service ist absichtlich „disabled“, ssh.socket startet ihn bei
der ersten Verbindung – das ist kein „startet nicht automatisch“."""

import syschecker_agent as agent
from conftest import enroll
from test_inventory import agent as agent_client, inv_report

SSH_DISABLED_RUNNING = {"name": "ssh", "enabled": "disabled", "preset": "enabled", "active": "active", "sub": "running"}


def _msgs(app, client, api, services, os_version="24.04", name="web01"):
    api.put("/api/v1/profiles/web", json={"os_id": "ubuntu", "required_services": "ssh\n"})
    creds = enroll(client, name, profile="web")
    rep = inv_report(name, services=services)
    rep["os"]["version"] = os_version
    rep["os"]["version_id"] = os_version
    agent_client(app, creds["agent_token"]).post("/api/v1/agent/report", json=rep)
    return {i["message"] for i in api.get(f"/api/v1/hosts/{creds['host_id']}").json()["issues"]}


def test_ssh_socket_not_reported(app, client, api):
    msgs = _msgs(app, client, api, [SSH_DISABLED_RUNNING])                       # alter Agent, Ubuntu 24.04
    assert not any("ssh" in m for m in msgs), msgs
    msgs = _msgs(app, client, api, [dict(SSH_DISABLED_RUNNING, enabled="socket")], name="web02")   # neuer Agent
    assert not any("ssh" in m for m in msgs), msgs


def test_ssh_disabled_on_old_ubuntu_still_warns(app, client, api):
    msgs = _msgs(app, client, api, [SSH_DISABLED_RUNNING], os_version="20.04")
    assert "Dienst ssh startet nicht automatisch (disabled)" in msgs


def test_agent_reports_socket_activation(monkeypatch):
    out = {
        ("list-units", "--type=service"): "ssh.service loaded active running OpenBSD Secure Shell server\n"
                                          "cron.service loaded active running Cron\n",
        ("list-unit-files", "--type=service"): "ssh.service disabled enabled\ncron.service enabled enabled\n",
        ("list-units", "--type=socket"): "ssh.socket loaded active listening OpenBSD Secure Shell server socket\n",
        ("list-unit-files", "--type=socket"): "ssh.socket enabled enabled\ndbus.socket static -\n",
    }

    def fake_run(cmd, timeout=60):
        return 0, out.get((cmd[1], cmd[2]), ""), ""
    monkeypatch.setattr(agent, "run", fake_run)
    svc = {s["name"]: s for s in agent.get_services()}
    assert svc["ssh"]["enabled"] == "socket" and svc["cron"]["enabled"] == "enabled"
