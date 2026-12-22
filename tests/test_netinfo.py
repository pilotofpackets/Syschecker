"""Netzwerk-Kachel: aktive Karte mit Gateway, DNS und Suchdomänen – je Wert DHCP oder statisch."""

import os
import sys

from fastapi.testclient import TestClient

from conftest import enroll, make_report
from syschecker_server import netinfo

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "agent"))
import syschecker_agent as agent  # noqa: E402

NET = {"interfaces": [
    {"name": "lo", "state": "unknown", "addresses": [{"family": "inet", "address": "127.0.0.1", "scope": "host"}]},
    {"name": "docker0", "state": "up", "addresses": [{"family": "inet", "address": "172.17.0.1", "prefix": 16,
                                                     "scope": "global"}]},
    {"name": "eth0", "state": "up", "mac": "52:54:00:aa:bb:cc", "speed": "1000",
     "addresses": [{"family": "inet", "address": "10.20.1.15", "prefix": 24, "scope": "global", "dynamic": True},
                   {"family": "inet6", "address": "fe80::1", "prefix": 64, "scope": "link"}]},
    {"name": "eth1", "state": "up", "addresses": [{"family": "inet", "address": "192.168.5.2", "prefix": 24,
                                                  "scope": "global"}]}],
    "routes": [{"dst": "default", "gateway": "10.20.1.1", "dev": "eth0", "metric": 100, "family": "inet"},
               {"dst": "10.20.1.0/24", "dev": "eth0", "family": "inet"}],
    "dns": {"servers": ["10.20.0.10", "1.1.1.1"], "search": ["firma.lan"], "servers_source": "mixed",
            "search_source": "dhcp"}}


def test_summary_picks_default_route_card():
    s = netinfo.summary({"net": NET})
    assert s["iface"] == "eth0" and s["gateway4"] == "10.20.1.1" and s["mac"] == "52:54:00:aa:bb:cc"
    assert s["v4"] == [{"address": "10.20.1.15", "prefix": 24, "dhcp": True}] and s["v6"] == []
    assert s["dns_source"] == "mixed" and s["search_source"] == "dhcp"
    assert s["others"] == ["eth1"]                                  # lo und docker0 zählen nicht
    # ohne Standardroute: erste Karte mit globaler Adresse; unbekannte Herkunft bleibt leer
    s = netinfo.summary({"net": {"interfaces": NET["interfaces"][2:], "dns": {"servers": ["x"],
                                                                             "servers_source": "erfunden"}}})
    assert s["iface"] == "eth0" and s["gateway4"] == "" and s["dns_source"] == ""
    assert netinfo.summary({}) is None


def test_linux_agent_dns_source_from_leases(tmp_path, monkeypatch):
    nm = tmp_path / "internal-abc-eth0.lease"
    nm.write_text("# This is private data.\nADDRESS=10.20.1.15\nDNS=10.20.0.10 10.20.0.11\nDOMAINNAME=firma.lan\n")
    dh = tmp_path / "dhclient.eth1.leases"
    dh.write_text('lease {\n  option domain-name-servers 9.9.9.9;\n}\nlease {\n  option domain-name-servers '
                  '192.168.5.1,192.168.5.2;\n  option domain-search "ad.firma.lan.", "firma.lan.";\n}\n')
    monkeypatch.setattr(agent, "DHCP_LEASES_KV", (str(tmp_path / "internal-*.lease"),))
    monkeypatch.setattr(agent, "DHCP_LEASES_DHCLIENT", (str(tmp_path / "dhclient*.leases"),))
    lease = agent.dhcp_dns()
    assert lease["found"] and lease["servers"] == ["10.20.0.10", "10.20.0.11", "192.168.5.1", "192.168.5.2"]
    assert lease["search"] == ["firma.lan", "ad.firma.lan", "firma.lan"]           # nur die letzte dhclient-Lease
    ifaces = NET["interfaces"]
    assert agent.dns_with_source({"servers": ["10.20.0.10"], "search": ["firma.lan"]}, ifaces)["servers_source"] == "dhcp"
    out = agent.dns_with_source({"servers": ["10.20.0.10", "1.1.1.1"], "search": ["corp.lan"]}, ifaces)
    assert out["servers_source"] == "mixed" and out["search_source"] == "static"
    # keine Lease: ohne DHCP-Adresse statisch, mit DHCP-Adresse unbekannt (nicht raten)
    none = {"servers": [], "search": [], "found": False}
    static = [{"addresses": [{"family": "inet", "dynamic": False}]}]
    assert agent.dns_with_source({"servers": ["1.1.1.1"]}, static, none)["servers_source"] == "static"
    assert agent.dns_with_source({"servers": ["1.1.1.1"]}, ifaces, none)["servers_source"] == ""


def test_overview_tiles(app, client, web):
    db = app.state.db
    # Linux: Gateway, DNS und Suchdomänen unter den Netzwerkkarten
    creds = enroll(client, "web01")
    a = TestClient(app)
    a.headers["Authorization"] = f"Bearer {creds['agent_token']}"
    rep = make_report("web01")
    rep["net"] = NET
    assert a.post("/api/v1/agent/report", json=rep).status_code == 200
    page = web.get(f"/hosts/{creds['host_id']}").text
    assert "10.20.1.1" in page and "automatisch (DHCP)" in page
    # gemischt: je Server die Herkunft und was der DHCP-Server gemeldet hat (statt nur „teils, teils“)
    import json as _json
    db.execute("UPDATE hosts SET facts_json = REPLACE(facts_json, '\"servers_source\": \"mixed\"', "
               "'\"servers_source\": \"mixed\", \"servers_dhcp\": [\"10.20.0.10\"]') WHERE id = ?", (creds["host_id"],))
    assert _json.loads(db.one("SELECT facts_json FROM hosts WHERE id = ?", (creds["host_id"],))["facts_json"])["net"]["dns"]["servers_dhcp"]
    page = web.get(f"/hosts/{creds['host_id']}").text
    assert "vom DHCP-Server gemeldet" in page and ">statisch<" in page
    # macOS und Windows: eigene Kachel „Netzwerk“ neben der Hardware
    for os_id, name in (("macos", "mac01"), ("windows", "win01")):
        c2 = enroll(client, name)
        b = TestClient(app)
        b.headers["Authorization"] = f"Bearer {c2['agent_token']}"
        r = make_report(name)
        r["os"] = {"id": os_id, "version_id": "15.1" if os_id == "macos" else "10.0.26100", "pretty_name": name}
        r["net"] = dict(NET, dns=dict(NET["dns"], servers_source="static"))
        assert b.post("/api/v1/agent/report", json=r).status_code == 200
        html = web.get(f"/hosts/{c2['host_id']}").text
        assert 'id="netzwerk"' in html and "Aktive Karte" in html and "eth0" in html and ">statisch<" in html
    # ältere Agents ohne Herkunft: Hinweis statt Plakette
    db.execute("UPDATE hosts SET facts_json = REPLACE(facts_json, '\"servers_source\": \"static\"', '') "
               "WHERE id = ?", (c2["host_id"],))


def test_static_dns_wins_over_coincidence(tmp_path, monkeypatch):
    """Fest eingetragene DNS-Server, von denen einer zufällig auch in der DHCP-Vorgabe steht: statisch, nicht gemischt."""
    plan = tmp_path / "50-cloud-init.yaml"
    plan.write_text("network:\n  ethernets:\n    eth0:\n      dhcp4: true\n      nameservers:\n"
                    "        addresses: [10.20.30.11, \"10.20.30.12\"]\n        search: [firma.lan]\n")
    nm = tmp_path / "Firma.nmconnection"
    nm.write_text("[ipv4]\nmethod=auto\ndns=10.1.1.1;10.1.1.2;\ndns-search=corp.lan;\nignore-auto-dns=true\n")
    import glob as _glob
    real = _glob.glob

    def fake(pattern, *a, **k):
        if pattern.startswith("/etc/netplan/") and pattern.endswith(".yaml"):
            return [str(plan)]
        if pattern.startswith("/etc/NetworkManager/"):
            return [str(nm)]
        if pattern.startswith("/etc/"):
            return []
        return real(pattern, *a, **k)
    monkeypatch.setattr(_glob, "glob", fake)
    manual = agent.static_dns()
    assert manual["servers"] == ["10.20.30.11", "10.20.30.12", "10.1.1.1", "10.1.1.2"]
    assert manual["search"] == ["firma.lan", "corp.lan"]
    lease = {"servers": ["10.10.20.1", "10.20.30.11"], "search": ["dynamic.firma.de"], "found": True}
    out = agent.dns_with_source({"servers": ["10.20.30.11", "10.20.30.12"], "search": ["firma.lan"]},
                                NET["interfaces"], lease)
    assert out["servers_source"] == "static" and out["search_source"] == "static"
    assert out["servers_dhcp"] == ["10.10.20.1", "10.20.30.11"]
    # nur DHCP: dhcp
    monkeypatch.setattr(_glob, "glob", lambda p, *a, **k: [] if p.startswith("/etc/") else real(p, *a, **k))
    out = agent.dns_with_source({"servers": ["10.10.20.1", "10.20.30.11"]}, NET["interfaces"], lease)
    assert out["servers_source"] == "dhcp"


def test_link_kind_wifi_or_lan():
    assert netinfo.link_kind({"name": "en0", "kind": "wifi"}) == "wifi"                    # vom Mac-Agent
    assert netinfo.link_kind({"name": "wlp3s0"}) == "wifi"                                  # Linux
    assert netinfo.link_kind({"name": "Ethernet", "description": "Intel(R) Wi-Fi 6 AX201"}) == "wifi"   # Windows
    assert netinfo.link_kind({"name": "enp0s31f6"}) == "ethernet"
    assert netinfo.link_kind({"name": "wg0"}) == "vpn"
    nic = dict(NET["interfaces"][2], kind="wifi", ssid="Firma-WLAN", description="Wi-Fi")
    s = netinfo.summary({"net": dict(NET, interfaces=[nic])})
    assert s["kind_label"] == "WLAN" and s["ssid"] == "Firma-WLAN"


@__import__("pytest").mark.skipif(not __import__("shutil").which("node"), reason="node nicht installiert")
def test_mac_agent_link_kind(tmp_path):
    import json
    import subprocess
    agent_js = os.path.join(os.path.dirname(__file__), "..", "agent", "syschecker-agent-macos.js")
    (tmp_path / "k.js").write_text(
        "const a = require(%s);\n" % json.dumps(os.path.abspath(agent_js)) +
        "process.stdout.write(JSON.stringify([a.linkKind('Wi-Fi', 'en0'), a.linkKind('USB 10/100/1000 LAN', 'en7'),"
        " a.linkKind('Thunderbolt Bridge', 'bridge0'), a.parseSsid('  SSID : Firma-WLAN\\n'),"
        " a.parseSsid('SSID : <redacted>')]));")
    r = subprocess.run(["node", str(tmp_path / "k.js")], capture_output=True, text=True, timeout=60)
    assert json.loads(r.stdout) == ["wifi", "ethernet", "bridge", "Firma-WLAN", ""]
