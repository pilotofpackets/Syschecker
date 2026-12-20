"""Geräte finden: AD (lesend), Kea, OPNsense, Windows-DHCP über den Agent – zusammenführen, verknüpfen, melden."""

import json
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from fastapi.testclient import TestClient

from conftest import enroll, make_report
from syschecker_server import discovery
from test_windows_agent import win_report

AD = [{"cn": ["PC-0815"], "dNSHostName": ["pc-0815.firma.lan"], "operatingSystem": ["Windows 11 Pro"],
       "operatingSystemVersion": ["10.0 (26100)"], "userAccountControl": ["4096"],
       "lastLogonTimestamp": ["134050000000000000"], "distinguishedName": ["CN=PC-0815,OU=Clients,DC=firma,DC=lan"]},
      {"cn": ["PC-ALT"], "operatingSystem": ["Windows 10 Pro"], "userAccountControl": ["4098"],
       "distinguishedName": ["CN=PC-ALT,OU=Clients,DC=firma,DC=lan"]}]


@pytest.fixture
def dhcp():
    """Kea Control Agent und OPNsense-API in einem."""
    state = {"kea": [{"ip-address": "10.20.0.15", "hw-address": "aa:bb:cc:00:00:15", "hostname": "pc-0815.firma.lan",
                      "cltt": 1760000000, "valid-lft": 3600, "state": 0},
                     {"ip-address": "10.20.0.99", "hw-address": "aa:bb:cc:00:00:99", "hostname": "", "state": 2},
                     {"ip-address": "192.168.9.9", "hw-address": "aa:bb:cc:00:09:09", "hostname": "drucker", "state": 0}],
             "opn": [{"address": "10.20.0.30", "hwaddr": "AA-BB-CC-00-00-30", "hostname": "nb-anna",
                      "expire": 1760003600}],
             "auth": [], "calls": []}

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}")
            state["calls"].append(self.path)
            state["auth"].append(self.headers.get("Authorization"))
            if self.path == "/":
                out = [{"result": 0, "arguments": {"leases": state["kea"]}}]
                assert body["command"] == "lease4-get-all"
            elif self.path == "/api/kea/leases4/search":
                out, code = {"errorMessage": "Endpoint not found"}, 404
                return self._send(out, code)
            elif self.path == "/api/dnsmasq/leases/search":
                out = {"rows": state["opn"], "total": 1}
            else:
                return self._send({}, 404)
            self._send(out, 200)

        def _send(self, out, code):
            data = json.dumps(out).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    state["url"] = f"http://127.0.0.1:{srv.server_address[1]}"
    yield state
    srv.shutdown()


def setup_sources(api, url, **extra):
    r = api.put("/api/v1/settings/clients", json={"networks": "10.20.0.0/16"})
    assert r.status_code == 200
    body = {"kea": [{"name": "dhcp1", "url": url, "username": "kea", "password": "keapw"}],
            "opnsense": [{"name": "fw", "url": url, "api_key": "key", "api_secret": "geheim"}], **extra}
    r = api.put("/api/v1/settings/discovery", json=body)
    assert r.status_code == 200, r.text
    return r.json()


def test_ad_parse():
    out = discovery.ad_parse(AD)
    assert out[0] == {"hostname": "pc-0815", "fqdn": "pc-0815.firma.lan", "os": "Windows 11 Pro 10.0 (26100)",
                      "dn": "CN=PC-0815,OU=Clients,DC=firma,DC=lan", "enabled": True,
                      "last_logon": int(134050000000000000 / 10_000_000 - 11644473600)}
    assert out[1]["enabled"] is False and out[1]["last_logon"] is None
    assert discovery._filetime(datetime(2026, 1, 1, tzinfo=timezone.utc)) == 1767225600


def test_settings_validation_and_masking(app, api, web):
    assert api.put("/api/v1/settings/discovery", json={"kea": {"enabled": True}}).status_code == 400
    assert api.put("/api/v1/settings/discovery", json={"opnsense": {"url": "fw.lan"}}).status_code == 400
    assert api.put("/api/v1/settings/discovery", json={"ad": {"enabled": True, "urls": "dc1"}}).status_code == 400
    r = api.put("/api/v1/settings/discovery", json={"ad": {"enabled": True, "urls": "ldaps://dc1.firma.lan",
                                                            "base_dn": "DC=firma,DC=lan", "bind_dn": "svc@firma.lan",
                                                            "bind_password": "Geheim-123"}})
    assert r.status_code == 200 and r.json()["ad"]["bind_password_set"] and "Geheim-123" not in r.text
    api.put("/api/v1/settings/discovery", json={"ad": {"base_dn": "OU=Clients,DC=firma,DC=lan"}})
    assert discovery.config(app.state.db)["ad"]["bind_password"] == "Geheim-123"       # bleibt
    assert "Kea DHCP" in web.get("/settings/discovery").text                  # Übersicht: Karte je Quelle
    page = web.get("/settings/discovery/ad").text
    assert "Geheim-123" not in page and "OU=Clients" in page
    # Abschnitt speichern: nur dieser Abschnitt ändert sich (AD bleibt an, Passwort bleibt)
    r = web.post("/settings/discovery", data={"section": "general", "interval_minutes": "20"}, follow_redirects=False)
    assert r.headers["location"].startswith("/settings/discovery?")
    cfg = discovery.config(app.state.db)
    assert cfg["interval_minutes"] == 20 and cfg["ad"]["base_dn"] == "OU=Clients,DC=firma,DC=lan"
    assert cfg["ad"]["bind_password"] == "Geheim-123"
    r = web.post("/settings/discovery", data={"interval_minutes": "15", "kea_rows": "1", "kea-0-enabled": "1",
                                              "kea-0-url": "http://dhcp1:8000"})
    assert "Gespeichert" in r.text and discovery.config(app.state.db)["ad"]["enabled"] is False
    assert [i["name"] for i in discovery.config(app.state.db)["kea"]] == ["dhcp1"]          # Name aus der Adresse


def test_sync_merge_link_and_notify(app, api, web, client, dhcp, monkeypatch):
    db = app.state.db
    setup_sources(api, dhcp["url"], ad={"enabled": True, "urls": "ldaps://dc1", "base_dn": "DC=firma,DC=lan"})
    sent = []
    monkeypatch.setattr(discovery, "notifier", type("N", (), {"emit": lambda s, *a, **k: sent.append(a)})())
    monkeypatch.setattr(discovery, "fetch_ad", lambda db_, ad: discovery.ad_parse(AD))
    res = api.post("/api/v1/discovery/run").json()
    assert res["ad"] == {"ok": True, "count": 2} and res["kea:dhcp1"]["ok"] and res["opnsense:fw"]["ok"]
    assert dhcp["auth"][0].startswith("Basic ") and "/api/dnsmasq/leases/search" in dhcp["calls"]
    devs = {d["hostname"]: d for d in api.get("/api/v1/discovery/devices?filter=").json()}
    assert set(devs) == {"pc-0815", "pc-alt", "nb-anna"}                    # Drucker außerhalb der Client-Netze
    pc = devs["pc-0815"]
    assert pc["mac"] == "aa:bb:cc:00:00:15" and pc["ad_enabled"] == 1 and set(pc["sources"].split(",")) == {"ad", "kea:dhcp1"}
    assert devs["nb-anna"]["mac"] == "aa:bb:cc:00:00:30"
    assert sent == []                                                       # erster Abgleich: keine Flut
    # neues Gerät -> Meldung
    dhcp["kea"].append({"ip-address": "10.20.0.77", "hw-address": "aa:bb:cc:00:00:77", "hostname": "neu1", "state": 0})
    api.post("/api/v1/discovery/run")
    assert sent and sent[0][0] == "device_discovered" and "neu1" in sent[0][2]
    # Agent meldet sich -> verknüpft
    creds = enroll(client, "nb-anna")
    a = TestClient(app)
    a.headers["Authorization"] = f"Bearer {creds['agent_token']}"
    a.post("/api/v1/agent/report", json=make_report("nb-anna"))
    assert db.one("SELECT host_id FROM discovered_devices WHERE hostname = 'nb-anna'")["host_id"] == creds["host_id"]
    unmanaged = {d["hostname"] for d in api.get("/api/v1/discovery/devices?filter=unmanaged").json()}
    assert unmanaged == {"pc-0815", "pc-alt", "neu1"}
    # Status: fremd
    dev_id = devs["pc-alt"]["id"]
    r = api.patch(f"/api/v1/discovery/devices/{dev_id}", json={"status": "foreign", "note": "Gerät des Dienstleisters"})
    assert r.status_code == 200 and r.json()["status"] == "foreign"
    assert api.patch(f"/api/v1/discovery/devices/{dev_id}", json={"status": "weg"}).status_code == 400
    page = web.get("/discovery?filter=foreign").text
    assert "pc-alt" in page and "Gerät des Dienstleisters" in page
    assert discovery.ad_match(db, "PC-0815") and not discovery.ad_match(db, "pc-alt")   # deaktiviert
    srcs = {s["source"]: s for s in api.get("/api/v1/discovery/sources").json()}
    assert srcs["kea:dhcp1"]["count"] == 3 and srcs["ad"]["ok"] == 1


def test_source_errors_and_test_button(app, api, web, dhcp):
    setup_sources(api, dhcp["url"])
    dhcp["opn"] = None                                       # OPNsense liefert nichts Brauchbares
    r = api.post("/api/v1/settings/discovery/test/kea").json()      # „kea“ allein: es gibt genau eine Instanz
    assert r["ok"] and r["count"] == 2                       # abgelaufene Lease zählt nicht
    assert api.post("/api/v1/settings/discovery/test/kea:dhcp1").json()["count"] == 2
    api.put("/api/v1/settings/discovery", json={"opnsense": {"url": "http://127.0.0.1:1"}})   # Kurzform: die eine
    r = api.post("/api/v1/settings/discovery/test/opnsense:fw").json()
    assert not r["ok"] and "nicht erreichbar" in r["error"]
    r = web.post("/discovery/run")
    assert "opnsense:fw" in r.text and "nicht erreichbar" in r.text
    assert api.post("/api/v1/settings/discovery/test/xyz").status_code == 404
    assert api.post("/api/v1/settings/discovery/test/kea:gibtsnicht").status_code == 404


def test_windows_dhcp_via_agent(app, api, client):
    db = app.state.db
    creds = enroll(client, "dc1")
    a = TestClient(app)
    a.headers["Authorization"] = f"Bearer {creds['agent_token']}"
    rep = win_report("dc1", updates=[])
    assert "collect_dhcp" not in a.post("/api/v1/agent/report", json=rep).json()
    api.put("/api/v1/settings/discovery", json={"windows_dhcp": {"enabled": True, "host_ids": [creds["host_id"]]}})
    assert a.post("/api/v1/agent/report", json=rep).json()["collect_dhcp"] is True
    rep["dhcp_leases"] = [{"ip": "10.20.1.5", "mac": "AA-BB-CC-11-22-33", "hostname": "PC-4711.firma.lan",
                           "state": "ActiveReservation", "expires": 1760000000},
                          {"ip": "10.20.1.6", "mac": "aa-bb-cc-11-22-34", "hostname": "x", "state": "Expired"}]
    a.post("/api/v1/agent/report", json=rep)
    rows = db.query("SELECT hostname, mac, sources FROM discovered_devices")
    assert rows == [{"hostname": "pc-4711", "mac": "aa:bb:cc:11:22:33", "sources": "windows:dc1"}]
    assert "dhcp_leases" not in json.dumps(db.get_host(creds["host_id"])["facts"])


def test_fetch_ad_against_real_ldap(app, api, slapd, tmp_path):
    """Echter LDAP-Weg (Verbindung, Bind mit Lesekonto, seitenweise Suche) gegen OpenLDAP – dort mit objectClass
    device statt AD-Computerobjekten."""
    import subprocess
    base = slapd["base"]
    ldif = tmp_path / "pc.ldif"
    ldif.write_text(f"dn: ou=rechner,{base}\nobjectClass: organizationalUnit\nou: rechner\n\n"
                    + "".join(f"dn: cn=PC-{i:03d},ou=rechner,{base}\nobjectClass: device\ncn: PC-{i:03d}\n\n"
                              for i in range(3)))
    r = subprocess.run(["ldapadd", "-x", "-H", f"ldap://127.0.0.1:{slapd['port']}", "-D", f"cn=root,{base}",
                        "-w", "root-pw", "-f", str(ldif)], capture_output=True, text=True)
    assert r.returncode in (0, 68), r.stderr                                 # 68 = schon da (Sitzungs-Fixture)
    ad = {"urls": f"ldap://127.0.0.1:{slapd['port']}", "starttls": False, "use_login_ldap": False,
          "bind_dn": f"cn=syschecker,ou=dienste,{base}", "bind_password": "dienst-pw",
          "base_dn": f"ou=rechner,{base}", "filter": "(objectClass=device)"}
    got = discovery.fetch_ad(app.state.db, ad)
    assert sorted(c["hostname"] for c in got) == ["pc-000", "pc-001", "pc-002"]
    with pytest.raises(discovery.DiscoveryError, match="Lesekonto"):
        discovery.fetch_ad(app.state.db, dict(ad, bind_password="falsch"))


def test_all_sources_at_once(app, api, client, web, dhcp, monkeypatch):
    """AD + OPNsense + Windows-DHCP gleichzeitig: dasselbe Gerät landet in einem Eintrag mit allen Quellen."""
    db = app.state.db
    creds = enroll(client, "dc1")
    a = TestClient(app)
    a.headers["Authorization"] = f"Bearer {creds['agent_token']}"
    api.put("/api/v1/settings/clients", json={"networks": "10.20.0.0/16"})
    r = api.put("/api/v1/settings/discovery", json={
        "ad": {"enabled": True, "urls": "ldaps://dc1", "base_dn": "DC=firma,DC=lan"},
        "opnsense": {"enabled": True, "url": dhcp["url"], "api_key": "k", "api_secret": "s"},   # Kurzform
        "windows_dhcp": {"enabled": True, "host_ids": [creds["host_id"]]}})
    assert r.status_code == 200
    monkeypatch.setattr(discovery, "fetch_ad", lambda db_, ad: discovery.ad_parse(
        [{"cn": ["NB-ANNA"], "operatingSystem": ["Windows 11 Pro"], "userAccountControl": ["4096"],
          "distinguishedName": ["CN=NB-ANNA,OU=Clients,DC=firma,DC=lan"]}]))
    res = api.post("/api/v1/discovery/run").json()
    assert res["ad"]["ok"] and res["opnsense:127-0-0-1"]["ok"] and not any(k.startswith("kea") for k in res)
    rep = win_report("dc1", updates=[])
    rep["dhcp_leases"] = [{"ip": "10.20.0.30", "mac": "AA-BB-CC-00-00-30", "hostname": "nb-anna", "state": "Active"}]
    a.post("/api/v1/agent/report", json=rep)
    rows = db.query("SELECT hostname, mac, os, sources FROM discovered_devices")
    assert len(rows) == 1
    assert rows[0]["mac"] == "aa:bb:cc:00:00:30" and rows[0]["os"] == "Windows 11 Pro"
    assert set(rows[0]["sources"].split(",")) == {"ad", "opnsense:127-0-0-1", "windows:dc1"}
    page = web.get("/settings/discovery").text
    assert "Alle Quellen lassen sich gleichzeitig nutzen" in page


def test_multiple_instances(app, api, web, dhcp):
    """Mehrere Standorte: je Standort eine Kea- und eine OPNsense-Instanz, alle gleichzeitig."""
    db = app.state.db
    api.put("/api/v1/settings/clients", json={"networks": "10.20.0.0/16"})
    r = api.put("/api/v1/settings/discovery", json={
        "kea": [{"name": "dhcp-berlin", "url": dhcp["url"], "username": "kea", "password": "pw-berlin"},
                {"name": "DHCP Hamburg", "url": dhcp["url"], "password": "pw-hamburg", "enabled": False}],
        "opnsense": [{"name": "fw-berlin", "url": dhcp["url"], "api_key": "k1", "api_secret": "s1"},
                     {"name": "fw-hamburg", "url": dhcp["url"], "api_key": "k2", "api_secret": "s2"}]})
    assert r.status_code == 200, r.text
    out = r.json()
    assert [i["name"] for i in out["kea"]] == ["dhcp-berlin", "dhcp-hamburg"]               # Name bereinigt
    assert out["kea"][0]["password_set"] and "password" not in out["kea"][0] and "pw-berlin" not in r.text
    assert all(i["api_secret_set"] for i in out["opnsense"])
    # doppelte Namen, Kurzform bei mehreren Instanzen, fehlende Adresse
    assert api.put("/api/v1/settings/discovery", json={"kea": [{"name": "a", "url": dhcp["url"]},
                                                               {"name": "a", "url": dhcp["url"]}]}).status_code == 400
    r = api.put("/api/v1/settings/discovery", json={"kea": {"enabled": False}})
    assert r.status_code == 400 and "Liste" in r.json()["detail"]
    assert api.put("/api/v1/settings/discovery", json={"kea": [{"name": "x"}]}).status_code == 400
    res = api.post("/api/v1/discovery/run").json()
    assert set(res) == {"kea:dhcp-berlin", "opnsense:fw-berlin", "opnsense:fw-hamburg", "new"}  # Hamburg-Kea aus
    pc = db.one("SELECT sources FROM discovered_devices WHERE hostname = 'nb-anna'")
    assert set(pc["sources"].split(",")) == {"opnsense:fw-berlin", "opnsense:fw-hamburg"}
    assert api.post("/api/v1/settings/discovery/test/kea").status_code == 404                # zwei Instanzen
    assert api.post("/api/v1/settings/discovery/test/kea:dhcp-hamburg").json()["ok"]          # Test auch wenn aus
    # Liste mit nur geänderten Feldern: Geheimnisse bleiben, umbenennen mit previous_name, entfernen mit delete
    r = api.put("/api/v1/settings/discovery", json={"opnsense": [
        {"name": "fw-berlin-neu", "previous_name": "fw-berlin"}, {"name": "fw-hamburg", "delete": True}]})
    assert r.status_code == 200, r.text
    opn = discovery.config(db)["opnsense"]
    assert [(i["name"], i["api_key"], i["api_secret"]) for i in opn] == [("fw-berlin-neu", "k1", "s1")]
    assert {s["source"] for s in db.query("SELECT source FROM discovery_sources")} == {"kea:dhcp-berlin"}
    # Seite der Quelle: eine aufklappbare Zeile je Instanz + leere neue Zeile, Test-Knopf je Instanz
    page = web.get("/settings/discovery/kea").text
    assert 'name="kea_rows" value="3"' in page and "pw-berlin" not in page
    assert 'formaction="/settings/discovery/test/kea:dhcp-hamburg"' in page and "dhcp-berlin testen" in page
    assert "Beliebig viele Instanzen" in page
    assert "2 Instanzen" in web.get("/settings/discovery").text
    # Formular: neue OPNsense-Instanz in der leeren Zeile, Kea Hamburg entfernen, Passwort Berlin bleibt
    r = web.post("/settings/discovery", data={
        "interval_minutes": "30",
        "kea_rows": "3", "kea-0-previous_name": "dhcp-berlin", "kea-0-name": "dhcp-berlin", "kea-0-enabled": "1",
        "kea-0-url": dhcp["url"], "kea-0-username": "kea", "kea-0-password": "",
        "kea-1-previous_name": "dhcp-hamburg", "kea-1-name": "dhcp-hamburg", "kea-1-url": dhcp["url"],
        "kea-1-delete": "1", "kea-2-name": "", "kea-2-url": "",
        "opnsense_rows": "2", "opnsense-0-previous_name": "fw-berlin-neu", "opnsense-0-name": "fw-berlin-neu",
        "opnsense-0-enabled": "1", "opnsense-0-url": dhcp["url"], "opnsense-0-api_key": "k1",
        "opnsense-1-name": "fw-muenchen", "opnsense-1-enabled": "1", "opnsense-1-url": dhcp["url"],
        "opnsense-1-api_key": "k3", "opnsense-1-api_secret": "s3"})
    assert "Gespeichert" in r.text, r.text
    cfg = discovery.config(db)
    assert [(i["name"], i["password"]) for i in cfg["kea"]] == [("dhcp-berlin", "pw-berlin")]
    assert [(i["name"], i["api_secret"]) for i in cfg["opnsense"]] == [("fw-berlin-neu", "s1"), ("fw-muenchen", "s3")]


def test_single_instance_settings_migrate(app, api):
    """Einstellungen bis 0.10 (je eine Instanz als Objekt) werden ohne Zutun zur Liste."""
    db = app.state.db
    db.set_setting("discovery_config", json.dumps({
        "kea": {"enabled": True, "url": "http://dhcp1.firma.lan:8000", "username": "kea", "password": "alt"},
        "opnsense": {"enabled": False, "url": "", "api_key": "", "api_secret": "", "fingerprint": ""}}))
    db.execute("INSERT INTO discovery_sources(source, last_run, ok, count, error) VALUES('kea', 1, 1, 5, '')")
    cfg = discovery.config(db)
    assert [(i["name"], i["enabled"], i["password"]) for i in cfg["kea"]] == [("dhcp1", True, "alt")]
    assert cfg["opnsense"] == []
    assert discovery.default_name("opnsense", "https://10.1.0.1") == "10-1-0-1"
    r = api.put("/api/v1/settings/discovery", json={"kea": {"fingerprint": "ab" * 32}})   # Kurzform: die eine
    assert r.status_code == 200 and r.json()["kea"][0]["fingerprint"] == "AB" * 32
    assert discovery.config(db)["kea"][0]["password"] == "alt"
    assert not db.query("SELECT 1 FROM discovery_sources WHERE source = 'kea'")              # alter Eintrag weg


def test_about_page_and_footer(app, api, web, client):
    from syschecker_server import __version__, signing
    a = api.get("/api/v1/about").json()
    assert a["server"]["version"] == __version__
    from syschecker_server.web_about import release_notes
    assert a["changes"] and a["changes"] == release_notes(__version__)          # aus CHANGELOG.md, Abschnitt der Version
    assert a["linux_agent"]["version"] == signing.agent_release(app.state.settings)["version"]
    assert a["windows_agent"]["version"].endswith("-win") and a["windows_agent"]["signed"] is True
    creds = enroll(client, "web01")
    t = TestClient(app)
    t.headers["Authorization"] = f"Bearer {creds['agent_token']}"
    rep = make_report("web01")
    rep["agent_version"] = "0.1.0"
    t.post("/api/v1/agent/report", json=rep)
    assert {"os": "Linux", "version": "0.1.0", "hosts": 1, "state": "veraltet"} in api.get(
        "/api/v1/about").json()["agents_in_use"]
    page = web.get("/about").text
    assert f"Neu in {__version__}" in page and a["windows_agent"]["version"] in page and "veraltet" in page
    dash = web.get("/").text
    assert f"Linux-Agent {a['linux_agent']['version']}" in dash and 'href="/about"' in dash
    assert "Windows-Agent" not in client.get("/login").text                # Versionen der Agents nur angemeldet
    assert "nicht in SYSVOL ablegen" in web.get("/clients/gpo").text


def test_not_configured_pages_point_to_settings(app, web):
    # ohne Quelle bzw. ohne Proxmox: Leerzustand mit Weg zur Einrichtung statt leerer Tabelle
    page = web.get("/discovery").text
    assert "Erkennung ist nicht eingerichtet" in page and 'href="/settings/discovery"' in page
    assert "/discovery/run" not in page
    for path in ("/vms", "/proxmox-health", "/vm-policies", "/vm-templates"):
        page = web.get(path).text
        assert "Proxmox ist nicht eingerichtet" in page and 'href="/settings/proxmox"' in page, path
