import copy

import syschecker_agent as agent_mod
from fastapi.testclient import TestClient

from conftest import enroll
from syschecker_server import firewall
from test_agent import UFW_VERBOSE
from test_inventory import inv_report

FW = agent_mod.parse_ufw_status(UFW_VERBOSE, lambda n: [([[22, 22]], "tcp")] if n == "OpenSSH" else [])


def test_evaluate_ports():
    ev = lambda port, proto="tcp", addr="0.0.0.0": firewall.evaluate_port(FW, port, proto, addr)[0]
    assert ev(22) == firewall.OPEN
    assert ev(443) == firewall.OPEN
    assert ev(8080) == firewall.LIMITED          # nur von 10.0.0.0/8 auf eth0
    assert ev(9100) == firewall.LIMITED          # nur von 192.168.1.0/24
    assert ev(23) == firewall.BLOCKED            # explizit deny
    assert ev(5432) == firewall.BLOCKED          # Standard deny
    assert ev(60500, "udp") == firewall.OPEN     # Portbereich
    assert ev(60500, "tcp") == firewall.BLOCKED  # Bereich nur für udp
    assert ev(3000) == firewall.OPEN             # App-Profil MyApp
    assert ev(5432, addr="127.0.0.1") == firewall.LOCAL
    assert ev(22, addr="fd00::5") == firewall.OPEN     # (v6)-Regel
    inactive = dict(FW, active=False)
    assert firewall.evaluate_port(inactive, 5432, "tcp", "0.0.0.0")[0] == firewall.NO_FIREWALL
    allow_all = dict(FW, default_incoming="allow")
    assert firewall.evaluate_port(allow_all, 5432, "tcp", "0.0.0.0")[0] == firewall.OPEN


def test_docker_bypass_detection():
    listening = [{"proto": "tcp", "address": "0.0.0.0", "port": 5000, "process": "docker-proxy"},
                 {"proto": "tcp", "address": "0.0.0.0", "port": 22, "process": "sshd"}]
    containers = [{"name": "frigate", "ports": ["0.0.0.0:5000->5000/tcp", "127.0.0.1:1984->1984/tcp"]}]
    res = {r["port"]: r for r in firewall.analyze(FW, listening, containers)}
    assert res[5000]["exposure"] == firewall.DOCKER and res[5000]["container"] == "frigate"
    assert res[22]["exposure"] == firewall.OPEN
    msgs = [i["message"] for i in firewall.issues(FW, list(res.values()))]
    assert any("frigate" in m for m in msgs)


def test_profile_firewall_checks():
    exposure = firewall.analyze(FW, [{"proto": "tcp", "address": "0.0.0.0", "port": 22, "process": "sshd"},
                                     {"proto": "tcp", "address": "0.0.0.0", "port": 443, "process": "nginx"}], [])
    out = firewall.profile_issues({"firewall_required": "1", "allowed_ports": "22/tcp\n"}, FW, exposure)
    assert [i["message"] for i in out] == ["Port 443/tcp (nginx) ist von außen erreichbar, aber im Profil nicht freigegeben"]
    out = firewall.profile_issues({"firewall_required": "1"}, dict(FW, active=False), [])
    assert out[0]["severity"] == "critical"


def agent(app, token):
    c = TestClient(app)
    c.headers["Authorization"] = f"Bearer {token}"
    return c


def report_with_fw(fw, **kw):
    r = inv_report(**kw)
    r["net"]["firewall"] = fw
    r["net"]["listening"].append({"proto": "tcp", "address": "0.0.0.0", "port": 8443, "process": "java",
                                  "loopback": False})
    return r


def test_firewall_integration_events_and_ui(app, client, api, web):
    api.put("/api/v1/profiles/web", json={"os_id": "ubuntu", "firewall_required": "1", "allowed_ports": "22/tcp"})
    creds = enroll(client, "web01", profile="web")
    a = agent(app, creds["agent_token"])
    a.post("/api/v1/agent/report", json=report_with_fw(FW))
    rows = {r["port"]: r for r in app.state.db.query("SELECT * FROM listening_ports")}
    assert rows[22]["exposure"] == firewall.OPEN and rows[8443]["exposure"] == firewall.BLOCKED
    assert rows[5432]["exposure"] == firewall.LOCAL

    fw2 = copy.deepcopy(FW)
    fw2["rules"].append({"action": "allow", "direction": "in", "raw": "8443/tcp", "ports": [[8443, 8443]],
                         "proto": "tcp", "source": "Anywhere", "v6": False, "iface": "", "comment": "", "app": "",
                         "dest": ""})
    resp = a.post("/api/v1/agent/report", json=report_with_fw(fw2)).json()
    kinds = {e["kind"] for e in resp["changes"]["events"]}
    assert "firewall_rules" in kinds
    msgs = {i["message"] for i in api.get(f"/api/v1/hosts/{creds['host_id']}").json()["issues"]}
    assert "Port 8443/tcp (java) ist von außen erreichbar, aber im Profil nicht freigegeben" in msgs

    resp = a.post("/api/v1/agent/report", json=report_with_fw(dict(fw2, active=False))).json()
    st = [e for e in resp["changes"]["events"] if e["kind"] == "firewall_status"]
    assert st and st[0]["disabled"]
    msgs = {i["message"] for i in api.get(f"/api/v1/hosts/{creds['host_id']}").json()["issues"]}
    assert "Firewall ufw ist inaktiv (vom Profil gefordert)" in msgs

    page = web.get(f"/hosts/{creds['host_id']}?tab=network").text
    assert "Standard eingehend" in page and "SSH" in page and "offen (keine Firewall)" in page
    net = web.get("/network").text
    assert "Firewalls" in net and "inaktiv" in net
    changes = web.get(f"/hosts/{creds['host_id']}?tab=changes").text
    assert "ALLOW IN 8443/tcp from Anywhere" in changes


def test_real_ufw_in_this_environment():
    """Nutzt die echte ufw-Installation, falls vorhanden (CI ohne ufw überspringt)."""
    import shutil
    import subprocess
    if not shutil.which("ufw") or subprocess.run(["ufw", "status"], capture_output=True).returncode != 0:
        return
    fw = agent_mod.get_firewall()
    assert fw["type"] == "ufw"
    for r in fw["rules"]:
        assert r["action"] in ("allow", "deny", "reject", "limit") and r["direction"] in ("in", "out", "fwd")
