"""IPAM: NetBox und die Intranet-API – Abgleich, Rückwärtsauflösung, Auswahl im Bauplan, Prüfen und Eintragen."""

import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import pytest

from syschecker_server import ipam, series
from test_plans import configure_pve, create_plan, plan_form, pve  # noqa: F401 - Fixture pve


class _Fake:
    """Kleiner HTTP-Server; route(method, path, query, body, headers) -> (status, json)."""

    def __init__(self, route):
        fake = self
        self.calls = []

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _go(self, method):
                u = urlsplit(self.path)
                q = {k: v[0] for k, v in parse_qs(u.query).items()}
                raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)) if method == "POST" else b""
                body = json.loads(raw) if raw else None
                fake.calls.append((method, u.path, q, body, dict(self.headers)))
                status, data = route(method, u.path, q, body, self.headers)
                out = json.dumps(data).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)

            def do_GET(self):
                self._go("GET")

            def do_POST(self):
                self._go("POST")

        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.srv.server_address[1]}"

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()


@pytest.fixture
def netbox():
    st = {"prefixes": [{"id": 1, "prefix": "10.0.10.0/24", "description": "Server Netz", "status": {"value": "active"},
                        "vlan": {"vid": 10, "name": "Server"}, "custom_fields": {"gateway": "10.0.10.1/24"},
                        "scope": {"name": "Berlin"}},
                       {"id": 2, "prefix": "10.0.0.0/8", "status": {"value": "container"}},
                       {"id": 3, "prefix": "10.0.20.0/24", "description": "Clients", "status": {"value": "active"}}],
          "ips": [{"address": "10.0.10.20/24", "dns_name": "nas-01.firma.lan"},
                  {"address": "10.0.10.21/24", "dns_name": "", "assigned_object": {"device": {"name": "web01"}}},
                  {"address": "10.0.20.254/24", "role": {"value": "vrrp"}, "description": "Gateway Clients"},
                  {"address": "10.0.10.26/24", "dns_name": "printer-01"}]}

    def route(method, path, q, body, headers):
        if headers.get("Authorization") != "Token nb-token":
            return 403, {"detail": "Invalid token"}
        if path == "/api/status/":
            return 200, {"netbox-version": "4.2.1"}
        if path == "/api/ipam/prefixes/":
            items = st["prefixes"]
            off, lim = int(q.get("offset", 0)), int(q.get("limit", 50))
            return 200, {"count": len(items), "results": items[off:off + lim]}
        if path == "/api/ipam/ip-addresses/" and method == "GET":
            items = [i for i in st["ips"] if "address" not in q or i["address"].split("/")[0] == q["address"]]
            off, lim = int(q.get("offset", 0)), int(q.get("limit", 50))
            return 200, {"count": len(items), "results": items[off:off + lim]}
        if path == "/api/ipam/ip-addresses/" and method == "POST":
            st["ips"].append(body)
            return 201, dict(body, id=99)
        if path == "/api/ipam/prefixes/5/available-ips/":
            used = {i["address"].split("/")[0] for i in st["ips"]}
            free = [f"2001:db8:10::{n:x}/64" for n in range(2, 400) if f"2001:db8:10::{n:x}" not in used]
            return 200, [{"address": a, "family": 6} for a in free[:int(q.get("limit", 50))]]
        if path == "/api/ipam/prefixes/1/available-ips/":
            used = {i["address"].split("/")[0] for i in st["ips"]}
            free = [f"10.0.10.{n}/24" for n in range(2, 255) if f"10.0.10.{n}" not in used]
            return 200, [{"address": a, "family": 4} for a in free[:int(q.get("limit", 50))]]
        return 404, {"detail": "Not found"}

    f = _Fake(route)
    f.state = st
    yield f
    f.close()


@pytest.fixture
def intranet():
    st = {"networks": [{"id": 1, "ip_networks_id": 1, "subnet_ip": "10.0.10.0", "subnet_mask": 24,
                        "network_name": "Server Netz", "gateway_address": "10.0.10.250", "reserved": False,
                        "vlan_number": 10, "vlan_name": "Server", "building_name": "Hauptquartier",
                        "area_name": "Rechenzentrum"},
                       {"id": 2, "ip_networks_id": 2, "subnet_ip": "10.0.30.0", "subnet_mask": 28,
                        "network_name": "DMZ", "gateway_address": "0.0.0.0", "reserved": True, "vlan_number": 30}],
          "entries": [{"id": 4, "ip_address": "10.0.10.20", "device_name": "nas-01", "fk_ip_networks_id": 1,
                       "description": "Backup", "mac_address": "aa:bb:cc:dd:ee:01"},
                      {"id": 5, "ip_address": "10.0.10.2", "device_name": "switch-01", "fk_ip_networks_id": 1}]}

    def route(method, path, q, body, headers):
        if path == "/api/v1/health":
            return 200, {"status": "ok"}
        if headers.get("X-API-Key") != "tik_geheim":
            return 401, {"error": {"code": "unauthorized", "message": "Token fehlt"}}
        if path == "/api/v1/ip-networks":
            return 200, {"data": st["networks"], "meta": {"total": len(st["networks"])}}
        if path == "/api/v1/ip-entries" and method == "GET":
            items = st["entries"]
            if "filter[network]" in q:
                items = [e for e in items if str(e["fk_ip_networks_id"]) == q["filter[network]"]]
            if "q" in q:
                items = [e for e in items if q["q"] in e["ip_address"] or q["q"] in (e["device_name"] or "")]
            return 200, {"data": items, "meta": {"total": len(items)}}
        if path == "/api/v1/ip-entries" and method == "POST":
            e = dict(body, id=len(st["entries"]) + 10)
            st["entries"].append(e)
            return 201, {"data": e}
        return 404, {"error": {"code": "not_found", "message": "unbekannt"}}

    f = _Fake(route)
    f.state = st
    yield f
    f.close()


def connect(web, provider, url, token):
    return web.post("/settings/ipam", data={"enabled": "1", "provider": provider, "url": url, "token": token,
                                            "register": "1", "interval_minutes": "15", "action": "test"},
                    follow_redirects=False)


def report_ip(client, hostname, ip):
    from conftest import enroll, make_report
    token = enroll(client, hostname)["agent_token"]
    rep = make_report(hostname)
    rep["net"] = {"interfaces": [{"name": "ens18", "kind": "ether", "mac": "bc:24:11:00:00:01",
                                  "addresses": [{"address": ip, "prefix": 24, "family": "inet", "scope": "global"}]}]}
    r = client.post("/api/v1/agent/report", json=rep, headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 200, r.text


def test_settings_masked_validated_and_netbox_sync(web, api, app, netbox):
    r = web.post("/settings/ipam", data={"enabled": "1", "provider": "netbox", "url": "netbox.lan", "token": "x"},
                 follow_redirects=False)
    assert "err=" in r.headers["location"]                         # Adresse ohne https://
    r = web.post("/settings/ipam", data={"enabled": "1", "provider": "netbox", "url": netbox.url},
                 follow_redirects=False)
    assert "err=" in r.headers["location"]                         # Token fehlt
    r = connect(web, "netbox", netbox.url, "nb-token")
    assert "msg=" in r.headers["location"], r.headers["location"]
    page = web.get(r.headers["location"]).text
    assert "NetBox 4.2.1" in page and "nb-token" not in page
    assert api.get("/api/v1/settings/ipam").json()["token_set"] is True
    assert "nb-token" not in json.dumps(api.get("/api/v1/settings/ipam").json())
    nets = {n["prefix"]: n for n in ipam.networks(app.state.db)}
    assert set(nets) == {"10.0.10.0/24", "10.0.20.0/24"}            # Container fehlt
    assert nets["10.0.10.0/24"]["gateway"] == "10.0.10.1" and nets["10.0.10.0/24"]["vlan"] == 10
    assert nets["10.0.10.0/24"]["site"] == "Berlin" and nets["10.0.10.0/24"]["name"] == "Server Netz"
    assert nets["10.0.20.0/24"]["gateway"] == "10.0.20.254"         # Adresse mit VRRP-Rolle
    look = ipam.lookup(app.state.db)
    assert look["10.0.10.20"]["name"] == "nas-01.firma.lan" and look["10.0.10.21"]["name"] == "web01"
    # nur lesend; Abgleich von Hand steht unter Jobs
    assert {m for m, *_ in netbox.calls} == {"GET"}
    jobs = web.get("/jobs?area=server").text
    assert "IPAM abgleichen" in jobs
    # Token bleibt bei leerem Feld, Ausschalten leert den Stand
    web.post("/settings/ipam", data={"provider": "netbox", "url": netbox.url, "token": "", "register": "1",
                                     "interval_minutes": "15"})
    assert ipam.config(app.state.db)["token"] == "nb-token" and ipam.networks(app.state.db) == []


def test_network_page_reverse_lookup_and_missing(web, client, app, netbox):
    report_ip(client, "web01", "10.0.10.21")                       # im IPAM als web01
    report_ip(client, "app07", "10.0.10.77")                       # fehlt im IPAM
    report_ip(client, "nas-02", "10.0.10.20")                      # im IPAM als nas-01
    page = web.get("/network").text
    assert 'href="#ipam"' in page and "Kein IPAM angebunden" in page    # Admin sieht den Weg zum Einrichten
    connect(web, "netbox", netbox.url, "nb-token")
    page = web.get("/network").text
    assert "Im IPAM" in page and "Server Netz · VLAN 10" in page
    assert '<span class="badge warn">fehlt</span>' in page
    assert 'title="Im IPAM steht ein anderer Name">nas-01.firma.lan</span>' in page
    assert "1 Adresse fehlt im IPAM" in page and ">10.0.10.77</span>" in page
    from fastapi.testclient import TestClient
    api = TestClient(app, headers={"Authorization": "Bearer api-456"})
    net = api.get("/api/v1/network").json()
    assert net["ipam"]["missing"] == 1
    row = next(a for s in net["subnets"] for a in s["members"] if a["address"] == "10.0.10.21")
    assert row["ipam_name"] == "web01" and row["ipam_state"] == "ok"
    assert api.get("/api/v1/ipam/lookup", params={"ip": "10.0.10.20"}).json()["name"] == "nas-01.firma.lan"
    miss = api.get("/api/v1/ipam/lookup", params={"ip": "10.0.10.99"}).json()
    assert miss["found"] is False and miss["network"]["name"] == "Server Netz"


def test_free_ips_skip_ipam_and_syschecker(web, client, app, netbox):
    connect(web, "netbox", netbox.url, "nb-token")
    report_ip(client, "app03", "10.0.10.2")                        # in syschecker belegt, im IPAM frei
    free = web.get("/ipam/free", params={"network": "1", "count": "3"}).json()
    assert free["ips"] == ["10.0.10.3", "10.0.10.4", "10.0.10.5"] and free["prefixlen"] == 24
    assert free["gateway"] == "10.0.10.1" and free["vlan"] == 10
    # Serien überspringen im IPAM vergebene Adressen
    assert "10.0.10.20" in series.taken_ips(app.state.db) and "10.0.10.20" not in series.taken_ips(app.state.db, False)
    assert series.next_ips(app.state.db, "10.0.10.19", "10.0.10.30", 3) == ["10.0.10.19", "10.0.10.22", "10.0.10.23"]
    assert web.get("/ipam/free", params={"network": "77"}).status_code == 502


def test_plan_form_keeps_ipam_network(web, app, netbox):
    connect(web, "netbox", netbox.url, "nb-token")
    page = web.get("/plans/new").text
    assert "Netz aus dem IPAM" in page and "Server Netz · 10.0.10.0/24 · VLAN 10" in page
    pid = create_plan(web, ipam_network="1", ipam_label="Server Netz · 10.0.10.0/24 · VLAN 10", ipam_register="1",
                      ipv4_address="10.0.10.30", ipv4_gateway="10.0.10.1")
    plan = app.state.db.get_plan(pid)["plan"]
    assert plan["network"]["ipam"] == {"network_id": "1", "label": "Server Netz · 10.0.10.0/24 · VLAN 10",
                                       "register": True}
    page = web.get(f"/plans/{pid}").text
    assert '<span class="badge warn">fehlt</span>' in page and "wird beim Erstellen der VM eingetragen" in page
    edit = web.get(f"/plans/{pid}/edit").text
    assert '<option value="1" data-prefix="10.0.10.0/24" data-gw="10.0.10.1" data-vlan="10" selected>' in edit
    # „Im IPAM eintragen“ von Hand
    r = web.post(f"/plans/{pid}/ipam", follow_redirects=False)
    assert "msg=" in r.headers["location"]
    post = [b for m, p, q, b, h in netbox.calls if m == "POST"]
    assert post == [{"address": "10.0.10.30/24", "status": "active", "dns_name": "web01",
                     "description": f"syschecker: Bauplan #{pid}"}]
    assert '<span class="badge ok">eingetragen</span>' in web.get(f"/plans/{pid}").text
    assert "IPAM: Adresse eintragen" in web.get("/jobs?area=server").text


def wait_build(app, pid):
    for _ in range(100):
        if app.state.db.get_plan(pid)["status"] in ("installiert", "fehlgeschlagen"):
            break
        time.sleep(0.1)
    return app.state.db.get_plan(pid)


def test_build_registers_with_intranet_and_blocks_conflict(web, app, pve, intranet):
    configure_pve(web, pve)
    r = connect(web, "intranet", intranet.url, "tik_geheim")
    assert "msg=" in r.headers["location"], r.headers["location"]
    nets = {n["prefix"]: n for n in ipam.networks(app.state.db)}
    assert nets["10.0.10.0/24"]["gateway"] == "10.0.10.250" and nets["10.0.30.0/28"]["gateway"] == ""
    assert nets["10.0.30.0/28"]["reserved"] and nets["10.0.10.0/24"]["site"] == "Hauptquartier · Rechenzentrum"
    free = ipam.free_ips(app.state.db, "1", 2)
    assert free["ips"] == ["10.0.10.1", "10.0.10.3"]                # .2 vergeben, Gateway .250 nie
    # Bauplan mit „im IPAM eintragen“: VM entsteht, Adresse steht mit MAC im IPAM
    r = web.post("/plans", data=plan_form(method="proxmox", hostname="app21", px_node="pve1", px_template="9000",
                                          ipv4_address="10.0.10.21", ipv4_gateway="10.0.10.250", ipam_network="1",
                                          ipam_register="1"), follow_redirects=False)
    pid = int(r.headers["location"].split("/")[2].split("?")[0])
    row = wait_build(app, pid)
    assert row["status"] == "installiert", row["log"]
    entry = intranet.state["entries"][-1]
    assert entry["ip_address"] == "10.0.10.21" and entry["device_name"] == "app21"
    assert entry["fk_ip_networks_id"] == 1 and entry["mac_address"] == row["plan"]["mac"]
    assert "10.0.10.21 im IPAM als app21 eingetragen" in row["log"]
    # Adresse im IPAM unter anderem Namen: keine VM
    before = len([c for c in pve.calls if c[1].endswith("/clone")])
    r = web.post("/plans", data=plan_form(method="proxmox", hostname="app22", px_node="pve1", px_template="9000",
                                          ipv4_address="10.0.10.20", ipv4_gateway="10.0.10.250"), follow_redirects=False)
    pid = int(r.headers["location"].split("/")[2].split("?")[0])
    row = wait_build(app, pid)
    assert row["status"] == "fehlgeschlagen"
    assert "10.0.10.20 ist im IPAM schon vergeben an „nas-01“" in row["log"] and "keine VM angelegt" in row["log"]
    assert len([c for c in pve.calls if c[1].endswith("/clone")]) == before
    # IPAM nicht erreichbar: nur Hinweis, VM entsteht trotzdem
    intranet.close()
    r = web.post("/plans", data=plan_form(method="proxmox", hostname="app23", px_node="pve1", px_template="9000",
                                          ipv4_address="10.0.10.23", ipv4_gateway="10.0.10.250"), follow_redirects=False)
    row = wait_build(app, int(r.headers["location"].split("/")[2].split("?")[0]))
    assert row["status"] == "installiert", row["log"]
    assert "IPAM nicht erreichbar" in row["log"]


def test_api(api, app, intranet):
    assert api.get("/api/v1/ipam").json() == {"configured": False, "provider": None, "fetched_at": None, "error": "",
                                              "networks": []}
    assert api.put("/api/v1/settings/ipam", json={"enabled": True, "provider": "foo"}).status_code == 400
    r = api.put("/api/v1/settings/ipam", json={"enabled": True, "provider": "intranet", "url": intranet.url,
                                               "token": "tik_geheim", "register": False})
    assert r.status_code == 200 and r.json()["token_set"] is True and "token" not in r.json()
    assert "2 Netze" in api.post("/api/v1/settings/ipam/test").json()["message"]
    st = api.get("/api/v1/ipam").json()
    assert st["configured"] and st["provider"] == "intranet" and len(st["networks"]) == 2
    assert st["networks"][0]["addresses"][0]["name"] in ("switch-01", "nas-01")
    assert api.post("/api/v1/ipam/sync").json()["addresses"] == 2
    assert api.get("/api/v1/ipam/networks/1/free", params={"count": 1}).json()["ips"] == ["10.0.10.1"]
    # Bauplan per API mit Netz aus dem IPAM, dann eintragen; zweites Mal: schon eingetragen
    plan = {"hostname": "db05", "method": "iso", "profile": "ubuntu-24.04",
            "network": {"ipv4": {"mode": "static", "address": "10.0.10.40/24", "gateway": "10.0.10.250"},
                        "dns": ["10.0.10.53"], "ipam": {"network_id": "1"}}}
    r = api.post("/api/v1/plans", json=plan)
    assert r.status_code in (200, 201), r.text
    pid = r.json()["plan_id"]
    assert app.state.db.get_plan(pid)["plan"]["network"]["ipam"]["network_id"] == "1"
    assert "eingetragen" in api.post(f"/api/v1/plans/{pid}/ipam").json()["message"]
    assert "schon als db05" in api.post(f"/api/v1/plans/{pid}/ipam").json()["message"]
    intranet.state["entries"].append({"ip_address": "10.0.10.41", "device_name": "alt", "fk_ip_networks_id": 1})
    plan["hostname"], plan["network"]["ipv4"]["address"] = "db06", "10.0.10.41/24"
    pid = api.post("/api/v1/plans", json=plan).json()["plan_id"]
    assert api.post(f"/api/v1/plans/{pid}/ipam").status_code == 409
    assert api.post("/api/v1/plans/999999/ipam").status_code == 404


def report_ips(client, hostname, addrs):
    """Agent-Bericht mit mehreren Adressen [(ip, prefix, family)] auf ens18."""
    from conftest import enroll, make_report
    token = enroll(client, hostname)["agent_token"]
    rep = make_report(hostname)
    rep["net"] = {"interfaces": [{"name": "ens18", "kind": "ether", "mac": "bc:24:11:00:00:02",
                                  "addresses": [{"address": ip, "prefix": pl, "family": fam, "scope": "global"}
                                                for ip, pl, fam in addrs]}]}
    r = client.post("/api/v1/agent/report", json=rep, headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 200, r.text


V6_PREFIX = {"id": 5, "prefix": "2001:db8:10::/64", "description": "Server v6", "status": {"value": "active"},
             "vlan": {"vid": 10, "name": "Server"}, "custom_fields": {"gateway": "2001:db8:10::1"}}


def test_ipv6_netbox_plan_and_network_page(web, client, app, netbox):
    netbox.state["prefixes"].append(V6_PREFIX)
    netbox.state["ips"] += [{"address": "2001:db8:10::20/64", "dns_name": "nas-01.firma.lan"},
                            {"address": "2001:db8:10::21/64", "assigned_object": {"virtual_machine": {"name": "web01"}}}]
    connect(web, "netbox", netbox.url, "nb-token")
    db = app.state.db
    v6 = ipam.networks(db, family=6)
    assert [n["prefix"] for n in v6] == ["2001:db8:10::/64"] and v6[0]["gateway"] == "2001:db8:10::1"
    assert v6[0]["family"] == 6 and all(n["family"] == 4 for n in ipam.networks(db, family=4))
    assert ipam.lookup(db)["2001:db8:10::20"]["name"] == "nas-01.firma.lan"
    assert ipam.network_of(db, "2001:DB8:10:0::99")["id"] == "5"        # Schreibweise egal
    # Netzwerk-Seite: Name aus dem IPAM auch für IPv6; automatische IPv6-Adressen gelten nicht als „fehlt“
    report_ips(client, "web01", [("10.0.10.21", 24, "inet"), ("2001:db8:10::21", 64, "inet6"),
                                 ("2001:db8:10:0:be24:11ff:fe00:2", 64, "inet6"), ("fe80::be24:11ff:fe00:2", 64, "inet6")])
    from fastapi.testclient import TestClient
    api = TestClient(app, headers={"Authorization": "Bearer api-456"})
    net = api.get("/api/v1/network").json()
    rows = {a["address"]: a for s in net["subnets"] for a in s["members"]}
    # GET /api/v1/ipam nennt die Familie auch für Stände älterer Versionen (ohne „family“ gespeichert)
    snap = json.loads(db.get_setting("ipam_snapshot"))
    for n in snap["networks"]:
        n.pop("family", None)
    db.set_setting("ipam_snapshot", json.dumps(snap))
    fam = {n["prefix"]: n["family"] for n in api.get("/api/v1/ipam").json()["networks"]}
    assert fam["2001:db8:10::/64"] == 6 and fam["10.0.10.0/24"] == 4
    assert rows["2001:db8:10::21"]["ipam_state"] == "ok" and rows["2001:db8:10::21"]["ipam_name"] == "web01"
    assert "ipam_state" not in rows.get("2001:db8:10:0:be24:11ff:fe00:2", {})
    assert net["ipam"]["missing"] == 0
    nets = {n["prefix"]: n for n in net["ipam"]["networks"]}
    assert nets["2001:db8:10::/64"]["size"] == 0 and nets["2001:db8:10::/64"]["seen"] == 2
    page = web.get("/network").text
    assert "Server v6" in page and "2 im IPAM · 2 von Agents gemeldet" in page
    # Bauplan: eigene Auswahl für IPv6, nur IPv6-Netze darin
    form = web.get("/plans/new").text
    assert "IPv6-Netz aus dem IPAM" in form and 'name="ipam6_network"' in form
    v4sel = form.split('name="ipam_network"')[1].split("</select>")[0]
    v6sel = form.split('name="ipam6_network"')[1].split("</select>")[0]
    assert "2001:db8:10::/64" in v6sel and "2001:db8:10::/64" not in v4sel and "10.0.10.0/24" not in v6sel
    free = web.get("/ipam/free", params={"network": "5", "count": "2"}).json()
    assert free == {"network": "5", "prefix": "2001:db8:10::/64", "prefixlen": 64, "family": 6,
                    "gateway": "2001:db8:10::1", "vlan": 10, "ips": ["2001:db8:10::2", "2001:db8:10::3"]}
    pid = create_plan(web, ipv6_mode="static", ipv6_address="2001:db8:10::30/64", ipv6_gateway="2001:db8:10::1",
                      ipam6_network="5", ipam6_label="Server v6 · 2001:db8:10::/64 · VLAN 10", ipam6_register="1")
    plan = db.get_plan(pid)["plan"]
    assert plan["network"]["ipam6"] == {"network_id": "5", "label": "Server v6 · 2001:db8:10::/64 · VLAN 10",
                                        "register": True}
    page = web.get(f"/plans/{pid}").text
    assert "IPAM (IPv6)" in page and "wird beim Erstellen der VM eingetragen" in page
    edit = web.get(f"/plans/{pid}/edit").text
    assert '<option value="5" data-prefix="2001:db8:10::/64" data-gw="2001:db8:10::1" data-vlan="10" selected>' in edit
    r = web.post(f"/plans/{pid}/ipam", follow_redirects=False)
    assert "msg=" in r.headers["location"], r.headers["location"]
    post = [b for m, p, q, b, h in netbox.calls if m == "POST"]
    assert post[-1]["address"] == "2001:db8:10::30/64" and post[-1]["dns_name"] == "web01"
    # IPv6 belegt in syschecker → nicht mehr frei
    assert "2001:db8:10::30" in series.taken_ips(db, with_ipam=False, family=6)
    assert "2001:db8:10::30" not in series.taken_ips(db, with_ipam=False)          # Serien: nur IPv4


def test_ipv6_intranet_and_conflict_before_build(app, web, intranet):
    intranet.state["networks"].append({"id": 3, "ip_networks_id": 3, "subnet_ip": "2001:db8:30::", "subnet_mask": 64,
                                       "network_name": "DMZ v6", "gateway_address": "::", "reserved": False})
    intranet.state["entries"].append({"id": 9, "ip_address": "2001:DB8:30::5", "device_name": "mail01",
                                      "fk_ip_networks_id": 3})
    connect(web, "intranet", intranet.url, "tik_geheim")
    db = app.state.db
    net = ipam.network(db, "3")
    assert net["family"] == 6 and net["prefix"] == "2001:db8:30::/64" and net["gateway"] == ""
    assert ipam.lookup(db)["2001:db8:30::5"]["name"] == "mail01"
    assert ipam.free_ips(db, "3", 2)["ips"] == ["2001:db8:30::1", "2001:db8:30::2"]
    notes = []
    plan = {"hostname": "app30", "network": {"ipv4": {"mode": "dhcp"},
                                             "ipv6": {"mode": "static", "address": "2001:db8:30::5/64"}}}
    with pytest.raises(ipam.IpamConflict, match="mail01"):
        ipam.before_build(db, 1, plan, notes.append)
    plan["network"]["ipv6"]["address"] = "2001:db8:30::6/64"
    plan["network"]["ipam6"] = {"network_id": "3", "register": True}
    ipam.before_build(db, 1, plan, notes.append)
    entry = intranet.state["entries"][-1]
    assert entry["ip_address"] == "2001:db8:30::6" and entry["fk_ip_networks_id"] == 3
    assert any("2001:db8:30::6 im IPAM als app30 eingetragen" in n for n in notes)
