"""Server-Adresse/Umzug, DNS-Rückfall des Agents auf die letzte IP, IP-Wechsel von Hosts."""

import socket
import urllib.error

from fastapi.testclient import TestClient

import syschecker_agent as agent
from conftest import enroll, make_report


def cfg(url="https://syschecker.firma.lan"):
    return {"server_url": url, "verify_tls": "true", "ca_file": "", "allow_http": "false", "state_file": ""}


def test_agent_falls_back_to_last_ip_on_dns_failure(monkeypatch):
    c = agent.Client(cfg(), {"server_ips": {"syschecker.firma.lan": "10.0.0.9"}})

    def dns_down(*a, **kw):
        raise urllib.error.URLError(socket.gaierror(-2, "Name or service not known"))
    pinned = []
    monkeypatch.setattr(c, "_send", dns_down)
    monkeypatch.setattr(c, "_send_pinned", lambda m, url, d, h, ip: pinned.append((url, ip)) or b'{"ok": true}')
    assert c.request("GET", "/api/v1/agent/jobs") == {"ok": True}
    assert pinned == [("https://syschecker.firma.lan/api/v1/agent/jobs", "10.0.0.9")]

    def refused(*a, **kw):                      # kein DNS-Problem -> kein Rückfall auf die IP
        raise urllib.error.URLError(ConnectionRefusedError(111, "refused"))
    monkeypatch.setattr(c, "_send", refused)
    pinned.clear()
    try:
        c.request("GET", "/x")
        raise AssertionError("Fehler erwartet")
    except urllib.error.URLError:
        pass
    assert not pinned


def test_agent_adopts_new_url_only_after_test(monkeypatch):
    state = {}
    c = agent.Client(cfg("https://10.0.0.9"), state)
    monkeypatch.setattr(c, "_send", lambda *a, **kw: (_ for _ in ()).throw(urllib.error.URLError("timeout")))
    assert "noch nicht erreichbar" in c.adopt_server_url("https://syschecker.firma.lan")
    assert "server_url" not in state
    monkeypatch.setattr(c, "_send", lambda *a, **kw: b"ok")
    assert "umgestellt" in c.adopt_server_url("https://syschecker.firma.lan/")
    assert state["server_url"] == "https://syschecker.firma.lan" and state["server_url_previous"] == "https://10.0.0.9"
    assert c.urls() == ["https://syschecker.firma.lan", "https://10.0.0.9"]      # alte Adresse = Rückfall
    assert c.adopt_server_url("http://unsicher.lan").startswith("neue Server-Adresse")   # ohne allow_http
    assert c.adopt_server_url("https://x.lan/; rm -rf /") == ""


def test_server_move_page_and_report_response(app, client, web, monkeypatch):
    from syschecker_server import web_server
    db = app.state.db
    creds = enroll(client, "app01")
    a = TestClient(app)
    a.headers["Authorization"] = f"Bearer {creds['agent_token']}"
    rep = make_report("app01")
    rep["agent_server_url"] = "http://checker.test"
    r = a.post("/api/v1/agent/report", json=rep).json()
    assert "server_url" not in r                                   # kein Umzug eingestellt
    assert db.get_host(creds["host_id"])["agent_server_url"] == "http://checker.test"

    page = web.get("/settings/server").text
    assert "Server-Adresse &amp; Umzug" in page and "1 von 1" in page
    assert "Adresse wie https://" in web.post("/settings/server", data={"url": "syschecker"}).text
    monkeypatch.setattr(web_server, "probe", lambda url: "Name or service not known")
    assert "nicht erreichbar" in web.post("/settings/server", data={"url": "https://neu.firma.lan"}).text
    assert not db.get_setting("public_url")
    r = web.post("/settings/server", data={"url": "https://neu.firma.lan", "action": "force"})
    assert "gilt ab sofort" in r.text and app.state.settings.public_url == "https://neu.firma.lan"
    assert "neu.firma.lan" in client.get("/install.sh?token=enroll-123").text   # Installationen sofort neu
    r = a.post("/api/v1/agent/report", json=rep).json()
    assert r["server_url"] == "https://neu.firma.lan"
    assert "app01" in web.get("/settings/server").text            # noch nicht umgestellt
    web.post("/settings/server", data={"action": "reset"})
    assert not db.get_setting("public_url") and "server_url" not in a.post("/api/v1/agent/report", json=rep).json()


def test_ip_literal_warning(app, web, monkeypatch):
    from syschecker_server import web_server
    monkeypatch.setattr(web_server, "probe", lambda url: "")
    web.post("/settings/server", data={"url": "https://10.10.10.5"})
    assert "feste IP" in web.get("/settings/server").text


def test_client_ip_change_uses_default_route_and_notifies(app, client):
    db = app.state.db
    creds = enroll(client, "web01")
    a = TestClient(app)
    a.headers["Authorization"] = f"Bearer {creds['agent_token']}"

    def rep(ip):
        r = make_report("web01")
        r["network"] = [{"iface": "docker0", "address": "172.17.0.1", "family": "inet"},
                        {"iface": "eth0", "address": ip, "family": "inet"}]
        r["net"] = {"interfaces": [
            {"name": "docker0", "addresses": [{"family": "inet", "address": "172.17.0.1", "prefix": 16,
                                               "scope": "global"}]},
            {"name": "eth0", "addresses": [{"family": "inet", "address": ip, "prefix": 24, "scope": "global"}]}],
            "routes": [{"dst": "default", "gateway": "10.0.0.1", "dev": "eth0", "family": "inet"}], "listening": []}
        return r
    a.post("/api/v1/agent/report", json=rep("10.0.0.5"))
    assert db.get_host(creds["host_id"])["primary_ip"] == "10.0.0.5"          # nicht die Docker-Brücke
    resp = a.post("/api/v1/agent/report", json=rep("10.0.0.77")).json()
    assert db.get_host(creds["host_id"])["primary_ip"] == "10.0.0.77"
    assert {"kind": "ip_changed", "old": "10.0.0.5", "new": "10.0.0.77"} in resp["changes"]["events"]
