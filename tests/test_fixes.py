"""Fix-Knöpfe: passender Job als Entwurf, ausgeführt erst nach „Ausführen“."""


from fastapi.testclient import TestClient

import syschecker_agent as agent
from conftest import enroll, make_report


def host_with_open_ports(app, client):
    creds = enroll(client, "fw01")
    a = TestClient(app)
    a.headers["Authorization"] = f"Bearer {creds['agent_token']}"
    rep = make_report("fw01")
    rep["net"] = {"interfaces": [], "routes": [], "listening": [
        {"proto": "tcp", "address": "0.0.0.0", "port": 22, "process": "sshd"},
        {"proto": "tcp", "address": "0.0.0.0", "port": 443, "process": "nginx"},
        {"proto": "tcp", "address": "127.0.0.1", "port": 5432, "process": "postgres", "loopback": True}],
        "firewall": {"type": "ufw", "active": False}}
    a.post("/api/v1/agent/report", json=rep)
    return creds["host_id"], a


def test_firewall_fix_is_draft_until_run(app, client, web):
    db = app.state.db
    hid, a = host_with_open_ports(app, client)
    page = web.get(f"/hosts/{hid}").text
    assert "ist inaktiv" in page and 'name="key" value="firewall_on"' in page
    r = web.post(f"/hosts/{hid}/fix", data={"key": "firewall_on"}, follow_redirects=False)
    url = r.headers["location"]
    job = db.get_job(int(url.rsplit("/", 1)[1]))
    assert job["status"] == "draft" and job["type"] == "firewall_enable"
    assert job["params"]["ports"] == [{"port": 22, "proto": "tcp"}, {"port": 443, "proto": "tcp"}]
    page = web.get(url).text
    assert "Entwurf – noch nicht ausgeführt" in page and "22/tcp, 443/tcp" in page and "Ausführen" in page
    assert a.get("/api/v1/agent/jobs").json()["jobs"] == []                 # Entwurf geht nicht an den Agent
    web.post(f"{url}/run")
    assert db.get_job(job["id"])["status"] == "pending"
    assert [j["type"] for j in a.get("/api/v1/agent/jobs").json()["jobs"]] == ["firewall_enable"]


def test_discard_draft_and_unknown_fix(app, client, web):
    db = app.state.db
    hid, _ = host_with_open_ports(app, client)
    r = web.post(f"/hosts/{hid}/fix", data={"key": "security_updates"}, follow_redirects=False)
    jid = int(r.headers["location"].rsplit("/", 1)[1])
    web.post(f"/jobs/{jid}/cancel")
    assert db.get_job(jid)["status"] == "cancelled"
    assert "Kein Entwurf" in web.post(f"/jobs/{jid}/run").text
    assert "keinen automatischen Fix" in web.post(f"/hosts/{hid}/fix", data={"key": "rm -rf"}).text


def test_agent_firewall_enable_keeps_ssh_open():
    calls = []

    def run(cmd, timeout=600, env=None, check=False):
        calls.append(cmd)
        if cmd[-1] == "-T":
            return 0, "port 2222\npermitrootlogin no\n", ""
        return 0, "", ""
    rc, out, _ = agent.firewall_enable({"ports": [{"port": 443, "proto": "tcp"}]}, run, which=lambda n: n == "ufw")
    allows = [c for c in calls if c[:2] == ["ufw", "allow"]]
    assert rc == 0 and allows == [["ufw", "allow", "2222/tcp"], ["ufw", "allow", "443/tcp"]]
    assert calls[-1] == ["ufw", "--force", "enable"]                     # erst freigeben, dann einschalten
    rc, _, err = agent.firewall_enable({}, run, which=lambda n: False)
    assert rc == 1 and "Keine Firewall" in err


def test_baseline_exception_silences_firewall_warning(app, client, web):
    # Ausnahme „Firewall aktiv“ im Grundschutz: auch die Warnung oben auf der Host-Seite entfällt
    hid, a = host_with_open_ports(app, client)
    assert "Firewall (ufw) ist inaktiv" in web.get(f"/hosts/{hid}").text
    web.post(f"/hosts/{hid}/baseline/exception", data={"check_id": "firewall", "reason": "Firewall davor (pfSense)"})
    page = web.get(f"/hosts/{hid}").text
    assert "Firewall (ufw) ist inaktiv" not in page
    web.post(f"/hosts/{hid}/baseline/exception", data={"check_id": "firewall", "remove": "1"})
    assert "Firewall (ufw) ist inaktiv" in web.get(f"/hosts/{hid}").text


def test_firewall_exception_counts_nowhere(app, client, web, api):
    # Ausnahme gilt auch für Dashboard, Kennzahlen, Metriken und die Firewall-Liste unter Netzwerk
    hid, a = host_with_open_ports(app, client)
    assert api.get("/api/v1/summary").json()["firewall_inactive"] == 1
    web.post(f"/hosts/{hid}/baseline/exception", data={"check_id": "firewall", "reason": "Firewall davor"})
    assert api.get("/api/v1/summary").json()["firewall_inactive"] == 0
    assert "ufw inaktiv (Ausnahme)" in web.get("/dashboard").text
    assert "inaktiv · Ausnahme" in web.get("/network").text


def test_firewall_enable_never_locks_out_the_agent():
    # erreicht der Agent syschecker nach dem Einschalten nicht mehr, wird die Firewall wieder ausgeschaltet
    calls = []

    def run(cmd, timeout=600, env=None, check=False):
        calls.append(cmd)
        if cmd[:2] == ["ufw", "status"]:
            return 0, "Status: inactive\n", ""
        return 0, "", ""
    rc, out, err = agent.firewall_enable({}, run, which=lambda n: n == "ufw", confirm=lambda: False)
    assert rc == 1 and "erreichte der Agent syschecker nicht mehr" in err
    assert calls[-1] == ["ufw", "--force", "disable"]
    calls.clear()
    rc, _, _ = agent.firewall_enable({}, run, which=lambda n: n == "ufw", confirm=lambda: True)
    assert rc == 0 and ["ufw", "--force", "disable"] not in calls
    # war schon an: nicht ausschalten, nur melden
    calls.clear()
    rc, _, err = agent.firewall_enable({}, lambda cmd, **kw: (calls.append(cmd), (0, "Status: active\n", ""))[1],
                                       which=lambda n: n == "ufw", confirm=lambda: False)
    assert rc == 1 and ["ufw", "--force", "disable"] not in calls and "wie vorher" in err
