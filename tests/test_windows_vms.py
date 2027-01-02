"""Windows-VMs auf Proxmox (ohne Agent) und Ping-Überwachung von VMs ohne Agent."""

import shutil
import time

import pytest

from fake_pve import FakePve
from syschecker_server import hostplan, pinger, vms
from test_plans import configure_pve, plan_form


@pytest.fixture
def pve(tmp_path, web):
    if not shutil.which("openssl"):
        pytest.skip("openssl fehlt")
    f = FakePve(tmp_path)
    configure_pve(web, f)
    yield f
    f.close()


def test_windows_plan_rules():
    with pytest.raises(hostplan.PlanError, match="nur als Proxmox-VM"):
        hostplan.normalize_plan({"hostname": "win01", "method": "iso", "os": "windows",
                                 "network": {"ipv4": {"mode": "dhcp"}}})
    p = hostplan.normalize_plan({"hostname": "win01", "method": "proxmox", "os": "windows", "managed": "0",
                                 "network": {"ipv4": {"mode": "dhcp"}}, "proxmox": {"template": 9000}})
    assert p["os"] == "windows" and p["managed"] is False and p["users"] == []
    p = hostplan.normalize_plan({"hostname": "win01", "method": "proxmox", "os": "windows", "managed": "1",
                                 "network": {"ipv4": {"mode": "dhcp"}}, "proxmox": {"template": 9000}})
    assert p["managed"] is True                       # eigene Windows-VM: mit syschecker-Windows-Agent


def test_windows_vm_build_without_snippet_or_agent(app, web, pve):
    pve.snippets = None                     # Linux bräuchte das Snippet – Windows nicht
    form = plan_form(method="proxmox", hostname="win01", os="windows", ipv6_mode="auto", px_node="pve1",
                     px_template="9000", managed="0")
    assert "Windows (11 Pro, Server)" in web.get("/plans/new").text
    r = web.post("/plans", data=form, follow_redirects=False)
    assert r.status_code == 303, r.text
    pid = int(r.headers["location"].split("/")[2].split("?")[0])
    for _ in range(100):
        if app.state.db.get_plan(pid)["status"] in ("installiert", "fehlgeschlagen"):
            break
        time.sleep(0.1)
    row = app.state.db.get_plan(pid)
    assert row["status"] == "installiert", row["log"]
    assert "Windows-VM ohne Agent" in row["log"]
    c = pve.vm_config
    assert "cicustom" not in c and "ciuser" not in c and c["ipconfig0"].startswith("ip=10.0.10.25/24")


def test_ping_for_vms_without_agent(app, web, pve, monkeypatch):
    db = app.state.db
    vms.sync_all(db, details=True)
    cid = vms.proxmox.list_clusters(db)[0]["id"]
    assert "keine IP bekannt" in web.get(f"/vms/{cid}/100").text
    assert "Ungültige" in web.post(f"/vms/{cid}/100/ip", data={"ip": "kaputt"}).text
    web.post(f"/vms/{cid}/100/ip", data={"ip": "10.0.0.50"})
    events = []

    class N:
        def emit(self, kind, title, body="", host=None, **kw):
            events.append(kind)
    p = pinger.Pinger(db)
    p.method, p.notifier = "socket", N()
    answers = iter([1.5, None, None, None, None, 2.0])     # ohne Antwort wird je Runde zweimal gefragt
    monkeypatch.setattr(pinger, "ping", lambda ip, method, timeout=1.0: next(answers))
    p.run_vms(now=1000)
    assert vms.get_vm(db, cid, 100)["ping_ms"] == 1.5
    p.run_vms(now=1030)                                    # noch innerhalb der Frist
    assert events == []
    p.run_vms(now=1100)
    assert events == ["vm_unreachable"] and vms.get_vm(db, cid, 100)["ping_alert"] == 1
    p.run_vms(now=1110)
    assert events == ["vm_unreachable", "vm_reachable"]
    p.pool.shutdown(wait=False)
    assert "Ping an" in web.get(f"/vms/{cid}/100").text and "10.0.0.50" in web.get(f"/vms/{cid}/100").text


def test_cpu_type_hint(app, web, pve):
    db = app.state.db
    page = web.get("/plans/new").text
    assert "Gilt nur für neu erstellte VMs" in page and "nicht mehr live auf einen Proxmox-Node" in page
    pve.vms[100]["config"]["cpu"] = "kvm64"
    vms.sync_all(db, details=True)
    cid = vms.proxmox.list_clusters(db)[0]["id"]
    page = web.get(f"/vms/{cid}/100").text
    assert "keine AES-Befehle" in page and "x86-64-v2-AES" in page
    pve.vms[100]["config"]["cpu"] = "host"
    vms.sync_all(db, details=True)
    assert "keine Live-Migration" in web.get(f"/vms/{cid}/100").text


def test_assignment_box_rows(app, web, pve):
    """Kasten „Zuordnung“: Typ „other“ heißt unbekannt (nicht doppelt „other“), Knopf neben der Überwachung."""
    db = app.state.db
    pve.vms[100]["config"].update(ostype="other", cpu="host")
    vms.sync_all(db, details=True)
    cid = vms.proxmox.list_clusters(db)[0]["id"]
    page = web.get(f"/vms/{cid}/100").text
    box = page.split('<dl class="info-rows">')[1].split("</dl>")[0]
    assert "In Proxmox ist kein Betriebssystem ausgewählt." in box and "unbekannt" in box and "other" not in box
    assert "kein Agent zugeordnet" in box and "kein Ping – keine IP bekannt" in box and 'data-open="dlg-ip"' in box
    assert "Schnellste Variante, aber keine Live-Migration" in box and "nicht von syschecker erstellt" in box
    web.post(f"/vms/{cid}/100/ip", data={"ip": "10.0.0.50"})
    box = web.get(f"/vms/{cid}/100").text.split('<dl class="info-rows">')[1].split("</dl>")[0]
    assert "10.0.0.50" in box and "IP fest eingetragen" in box and "IP ändern" in box and "keine IP bekannt" not in box
    # Vorlagen laufen nicht: keine Überwachung, kein IP-Dialog
    tpl = web.get(f"/vms/{cid}/9000").text
    assert "kein Ping" not in tpl and "dlg-ip" not in tpl


def test_linux_and_windows_highlighted(app, web, pve):
    db = app.state.db
    pve.vms[100]["config"]["ostype"] = "win11"
    vms.sync_all(db, details=True)
    cid = vms.proxmox.list_clusters(db)[0]["id"]
    assert "os-win" in web.get("/vms").text and "Windows" in web.get(f"/vms/{cid}/100").text
    pve.vms[100]["config"]["ostype"] = "l26"
    vms.sync_all(db, details=True)
    assert "os-linux" in web.get("/vms").text


def test_unattend_files_are_valid_xml(web):
    import xml.etree.ElementTree as ET
    ns = {"u": "urn:schemas-microsoft-com:unattend"}
    for edition in ("server", "win11"):
        r = web.get(f"/windows/unattend.xml?edition={edition}")
        assert r.status_code == 200
        root = ET.fromstring(r.content)
        paths = [p.text for p in root.iterfind(".//u:RunSynchronousCommand/u:Path", ns)]
        assert any("icmpv4:8,any" in p for p in paths) and any("icmpv6:128,any" in p for p in paths)
        assert {s.get("pass") for s in root.iterfind("u:settings", ns)} == {"specialize", "oobeSystem"}
        assert root.find(".//u:FirewallGroup/u:Group", ns).text == "@FirewallAPI.dll,-28752"        # RDP
        assert root.find(".//u:UILanguage", ns).text == "de-DE"
        assert (root.find(".//u:LocalAccount", ns) is not None) == (edition == "win11")
    assert web.get("/windows/unattend.xml?edition=xp").status_code == 404


GUEST = {
    "network-get-interfaces": [
        {"name": "Loopback Pseudo-Interface 1", "ip-addresses": [{"ip-address": "127.0.0.1", "ip-address-type": "ipv4"}]},
        {"name": "Ethernet", "hardware-address": "bc:24:11:aa:00:64",
         "ip-addresses": [{"ip-address": "fe80::1", "ip-address-type": "ipv6", "prefix": 64},
                          {"ip-address": "10.0.0.50", "ip-address-type": "ipv4", "prefix": 24}]}],
    "get-osinfo": {"pretty-name": "Windows Server 2022 Standard", "kernel-release": "20348", "id": "mswindows"},
    "get-host-name": {"host-name": "WIN-APP01"},
    "get-fsinfo": [{"mountpoint": "C:\\", "type": "NTFS", "total-bytes": 64 << 30, "used-bytes": 16 << 30}],
    "get-users": [{"user": "admin1", "domain": "FIRMA", "login-time": 1760000000.5}],
    "get-timezone": {"zone": "W. Europe Standard Time", "offset": 3600},
}


def test_guest_agent_info_read_only(app, web, pve):
    db = app.state.db
    pve.vms[100]["config"]["agent"] = "1"
    pve.guest[100] = GUEST
    vms.sync_all(db, details=True)
    cid = vms.proxmox.list_clusters(db)[0]["id"]
    vm = vms.get_vm(db, cid, 100)
    assert vm["ip_guest"] == "10.0.0.50"
    page = web.get(f"/vms/{cid}/100").text
    assert "Windows Server 2022 Standard" in page and "WIN-APP01" in page and "10.0.0.50/24" in page
    assert "FIRMA\\admin1" in page and "NTFS" in page and "25 %" in page
    assert not [c for c in pve.calls if c[0] != "GET" and "/agent/" in c[1]]          # nur lesend
    del pve.guest[100]
    r = web.post(f"/vms/{cid}/100/guest")
    assert "Guest-Agent antwortet nicht" in r.text
    pve.guest[100] = GUEST
    assert "Gastsystem gelesen" in web.post(f"/vms/{cid}/100/guest").text
