"""Proxmox-VM-Inventar, VM-Sicht am Host, Lebenszyklus (gegen nachgebaute Proxmox-API)."""

import shutil
import time

import pytest
from fastapi.testclient import TestClient

from conftest import enroll, make_report
from fake_pve import FakePve
from syschecker_server import vms
from test_plans import configure_pve, plan_form


@pytest.fixture
def pve(tmp_path, web):
    if not shutil.which("openssl"):
        pytest.skip("openssl fehlt")
    f = FakePve(tmp_path)
    configure_pve(web, f)
    yield f
    f.close()


def host_with_mac(app, client, name, mac):
    creds = enroll(client, name)
    a = TestClient(app)
    a.headers["Authorization"] = f"Bearer {creds['agent_token']}"
    rep = make_report(name)
    rep["network"][0]["mac"] = mac
    a.post("/api/v1/agent/report", json=rep)
    return creds["host_id"]


def test_inventory_and_host_view(app, client, web, pve):
    db = app.state.db
    hid = host_with_mac(app, client, "fremd01", "bc:24:11:aa:00:64")
    result = vms.sync_all(db, details=True)
    assert result == {"Standort A": 2}
    vm = vms.get_vm(db, vms.proxmox.list_clusters(db)[0]["id"], 100)
    assert vm["status"] == "running" and vm["macs"] == "bc:24:11:aa:00:64" and vm["host_id"] == hid
    assert vm["snapshots"][0]["name"] == "vor-update" and vm["backups"][0]["storage"] == "pbs"
    page = web.get(f"/hosts/{hid}").text
    assert "Proxmox-VM" in page and "läuft" in page and "vor-update" in page and "pbs" in page
    assert "unabhängig vom Agent" in page
    # Agent ist weg -> Proxmox-Sicht bleibt
    db.execute("UPDATE hosts SET last_seen = 0 WHERE id = ?", (hid,))
    assert "Proxmox-VM" in web.get(f"/hosts/{hid}").text
    listing = web.get("/vms").text
    assert "fremd01" in listing and 'id="templates"' in listing and "ubuntu-2404" in listing and "/vms/1/9000" in listing
    r = web.post("/vms/sync")
    assert "Abgleich fertig – Standort A: 1 VM und 1 Template" in r.text      # Template nicht als VM zählen


def test_lifecycle_actions(app, client, web, pve):
    db = app.state.db
    vms.sync_all(db, details=True)
    cid = vms.proxmox.list_clusters(db)[0]["id"]
    r = web.post(f"/vms/{cid}/100/action", data={"what": "shutdown", "back": "/vms"}, follow_redirects=False)
    assert r.headers["location"].startswith("/vms") and "msg=" in r.headers["location"]
    assert pve.vms[100]["status"] == "stopped"
    web.post(f"/vms/{cid}/100/action", data={"what": "start"})
    assert pve.vms[100]["status"] == "running"
    assert web.post(f"/vms/{cid}/9000/action", data={"what": "start"}, follow_redirects=False).headers["location"] \
        .count("err=") == 1                                           # Templates werden nicht gesteuert
    from test_users import login, make_user
    make_user(web, "otto", "operator")
    make_user(web, "vera", "viewer")
    o = login(app, "otto", "langes-passwort-1")
    v = login(app, "vera", "langes-passwort-1")
    assert v.post(f"/vms/{cid}/100/action", data={"what": "stop"}).status_code == 403
    assert o.post(f"/vms/{cid}/100/delete", data={"confirm_name": "fremd01"}).status_code == 403
    # Löschen nur mit Namen; laufende VM wird erst gestoppt
    r = web.post(f"/vms/{cid}/100/delete", data={"confirm_name": "falsch"}, follow_redirects=False)
    assert "err=" in r.headers["location"] and 100 in pve.vms
    web.post(f"/vms/{cid}/100/delete", data={"confirm_name": "fremd01"})
    assert 100 not in pve.vms and vms.get_vm(db, cid, 100) is None
    assert ("POST", "/nodes/pve1/qemu/100/status/stop", {}) in pve.calls


def test_rebuild_from_plan(app, client, web, pve):
    db = app.state.db
    r = web.post("/plans", data=plan_form(method="proxmox", hostname="app01", px_node="pve1", px_template="9000"),
                 follow_redirects=False)
    pid = int(r.headers["location"].split("/")[2].split("?")[0])
    for _ in range(100):
        if db.get_plan(pid)["status"] == "installiert":
            break
        time.sleep(0.1)
    assert 123 in pve.vms and pve.vms[123]["status"] == "running"
    vms.sync_all(db, details=True)
    cid = vms.proxmox.list_clusters(db)[0]["id"]
    vm = vms.get_vm(db, cid, 123)
    assert vm["plan_id"] == pid
    assert "Komplett neu aufsetzen" in web.get(f"/vms/{cid}/123").text
    old_token = db.get_plan(pid)["enroll_token"]
    web.post(f"/vms/{cid}/123/rebuild", data={"confirm_name": "app01"})
    for _ in range(150):
        row = db.get_plan(pid)
        if row["status"] == "installiert" and row["plan"]["proxmox"].get("vmid") == 124:
            break
        time.sleep(0.1)
    row = db.get_plan(pid)
    assert 123 not in pve.vms and 124 in pve.vms, row["log"]
    assert row["enroll_token"] and row["enroll_token"] != old_token
    assert "neu aufsetzen" in row["log"].lower()


def test_scheduled_sync_runs_in_background(app, pve):
    db = app.state.db
    task = vms.scheduled_task(db)
    vms._last.update(status=0.0, details=0.0)
    task(time.time())
    for _ in range(50):
        if db.one("SELECT COUNT(*) AS n FROM proxmox_vms")["n"]:
            break
        time.sleep(0.1)
    assert db.one("SELECT COUNT(*) AS n FROM proxmox_vms")["n"] == 2


def test_remove_host_optionally_deletes_vm(app, client, web, pve):
    db = app.state.db
    hid = host_with_mac(app, client, "fremd01", "bc:24:11:aa:00:64")
    vms.sync_all(db, details=True)
    page = web.get(f"/hosts/{hid}").text
    assert 'id="dlg-delete"' in page and "Auch die Proxmox-VM 100 löschen" in page and "(fremd01) läuft weiter" in page
    # falscher Name: weder VM noch Host gelöscht
    r = web.post(f"/hosts/{hid}/delete", data={"delete_vm": "1", "confirm_name": "falsch"})
    assert "VM-Namen exakt" in r.text and 100 in pve.vms and db.get_host(hid)
    # nur aus syschecker entfernen: VM bleibt
    web.post(f"/hosts/{hid}/delete", data={"delete_vm": "", "confirm_name": "fremd01"})
    assert db.get_host(hid) is None and 100 in pve.vms
    # erneut anmelden, dann mit VM löschen
    hid = host_with_mac(app, client, "fremd01", "bc:24:11:aa:00:64")
    vms.sync_all(db, details=True)
    r = web.post(f"/hosts/{hid}/delete", data={"delete_vm": "1", "confirm_name": "fremd01"})
    assert "VM 100 (fremd01) in Proxmox gelöscht" in r.text
    assert db.get_host(hid) is None and 100 not in pve.vms


def test_vm_ips_shown_for_foreign_vm(app, web, pve):
    """Fremde VM ohne syschecker-Agent: Adressen aus dem QEMU-Guest-Agent anzeigen – ohne Loopback,
    Link-local und Docker-Brücken; fest eingetragene IP zuerst."""
    import json
    db = app.state.db
    vms.sync_all(db, details=True)
    cid = vms.proxmox.list_clusters(db)[0]["id"]
    guest = {"at": int(time.time()), "interfaces": [
        {"name": "ens18", "mac": "bc:24:11:aa:00:64", "ips": ["10.20.1.50/24", "fe80::1/64", "2001:db8::50/64"]},
        {"name": "docker0", "mac": "02:42:00:00:00:01", "ips": ["172.17.0.1/16"]}]}
    db.execute("UPDATE proxmox_vms SET guest_json = ?, ip_manual = '10.9.9.9' WHERE cluster_id = ? AND vmid = 100",
               (json.dumps(guest), cid))
    vm = vms.get_vm(db, cid, 100)
    assert [a["ip"] for a in vm["ips"]] == ["10.9.9.9", "10.20.1.50", "2001:db8::50"]
    assert vm["ips"][0]["src"] == "manual" and vm["ips"][1]["nic"] == "ens18"
    page = web.get(f"/vms/{cid}/100").text
    assert "IP-Adressen" in page and "10.20.1.50" in page and "2001:db8::50" in page and "fest eingetragen" in page
    assert '<span class="mono">172.17.0.1</span>' not in page
    # ohne Guest-Agent: ehrlich „unbekannt“ statt einer falschen Adresse
    db.execute("UPDATE proxmox_vms SET guest_json = NULL, ip_manual = '', ip_guest = '' WHERE cluster_id = ? AND vmid = 100",
               (cid,))
    assert vms.get_vm(db, cid, 100)["ips"] == []
    assert "unbekannt – Proxmox kennt die Adressen nur über den QEMU-Guest-Agent" in web.get(f"/vms/{cid}/100").text


def test_lxc_interfaces_parsed():
    from syschecker_server import proxmox

    class C(proxmox.ProxmoxClient):
        def __init__(self):
            pass

        def request(self, method, path, **kw):
            assert path == "/nodes/pve1/lxc/105/interfaces"
            return [{"name": "lo", "inet": "127.0.0.1/8"},
                    {"name": "eth0", "hwaddr": "bc:24:11:00:00:05", "inet": "10.20.1.105/24", "inet6": "fe80::5/64"}]

    info = C().lxc_interfaces("pve1", 105)
    assert info["interfaces"] == [{"name": "eth0", "mac": "bc:24:11:00:00:05", "ips": ["10.20.1.105/24", "fe80::5/64"]}]
    assert proxmox.ProxmoxClient.first_ipv4(info) == "10.20.1.105"
