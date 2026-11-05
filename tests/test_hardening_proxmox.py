"""Härtung Proxmox/Provisionierung: VM-Zuordnung, Eingaben, Neu-Aufsetzen, VLAN-Freigaben."""

import time

import pytest

from conftest import enroll, make_report
from fastapi.testclient import TestClient
from syschecker_server import catalog, hostplan, proxmox, vms
from syschecker_server.cryptutil import is_crypt_hash, sha512_crypt
from test_plans import KEY, plan_form
from test_vm_orders import order, setup  # noqa: F401  (Fixture)
from test_vms import pve  # noqa: F401  (Fixture)


_creds: dict = {}


def report_host(app, client, name, mac, uuid=""):
    creds = _creds.get(name)
    if not creds or not app.state.db.get_host(creds["host_id"]):
        creds = _creds[name] = enroll(client, name)
    a = TestClient(app)
    a.headers["Authorization"] = f"Bearer {creds['agent_token']}"
    rep = make_report(name)
    rep["network"][0]["mac"] = mac
    rep["hardware"] = {"uuid": uuid}
    a.post("/api/v1/agent/report", json=rep)
    return creds["host_id"]


def test_input_validation():
    assert is_crypt_hash(sha512_crypt("x")) and not is_crypt_hash("$6$a$b\nruncmd: [id]")
    assert not is_crypt_hash("$6$a$b\n")
    with pytest.raises(hostplan.PlanError):
        hostplan.normalize_user({"name": "kunde", "ssh_keys": ["ssh-ed25519\nAAAAC3NzaC1lZDI1NTE5AAAAIExample123456"]})
    with pytest.raises(hostplan.PlanError):
        hostplan.normalize_user({"name": "kunde", "ssh_keys": [KEY + "\r\nssh-rsa AAAA"]})
    base = {"hostname": "app01", "method": "proxmox", "proxmox": {"template": 9000}}
    with pytest.raises(hostplan.PlanError, match="MAC"):
        hostplan.normalize_plan(dict(base, mac="02:11:22:33:44:55,firewall=0"))
    assert hostplan.normalize_plan(dict(base, mac="02:11:22:33:44:55"))["mac"] == "02:11:22:33:44:55"
    assert catalog.parse_vlans("") == set() and catalog.parse_vlans("*") is None
    assert catalog.parse_vlans("30, 40-42") == {30, 40, 41, 42}
    with pytest.raises(ValueError):
        catalog.parse_vlans("5000")


def test_mac_spoofing_does_not_steal_vm(app, client, pve):
    db = app.state.db
    victim = report_host(app, client, "fremd01", "bc:24:11:aa:00:64")
    vms.sync_all(db, details=True)
    cid = proxmox.list_clusters(db)[0]["id"]
    assert vms.get_vm(db, cid, 100)["host_id"] == victim
    # zweiter Host meldet dieselbe MAC -> mehrdeutig, keiner bekommt die VM
    attacker = report_host(app, client, "boese", "bc:24:11:aa:00:64")
    vms.link(db)
    assert vms.vm_for_host(db, attacker) is None and vms.get_vm(db, cid, 100)["host_id"] is None
    # SMBIOS-UUID entscheidet
    pve.vms[100]["config"]["smbios1"] = "uuid=6f1c0f6e-8a7b-4c3d-9e2f-0a1b2c3d4e5f"
    report_host(app, client, "fremd01", "bc:24:11:aa:00:64", uuid="6f1c0f6e-8a7b-4c3d-9e2f-0a1b2c3d4e5f")
    vms.sync_all(db, details=True)
    assert vms.get_vm(db, cid, 100)["host_id"] == victim
    # eine falsche UUID verhindert die Zuordnung, auch wenn die MAC eindeutig ist
    db.delete_host(victim)
    report_host(app, client, "boese", "bc:24:11:aa:00:64", uuid="00000000-0000-0000-0000-000000000000")
    vms.link(db)
    assert vms.get_vm(db, cid, 100)["host_id"] is None


def test_vlan_restriction(app, setup):
    pve, api, cid = setup
    r = order(api, hostname="kunde02", network={"vlan": 99, "ipv4": {"mode": "dhcp"}})
    assert r.status_code == 422 and "VLAN 99" in r.json()["detail"]
    r = order(api, hostname="kunde03", network={"vlan": 41, "ipv4": {"mode": "dhcp"}})
    assert r.status_code == 201


def test_no_parallel_rebuild(app, setup):
    pve, api, cid = setup
    vid = order(api).json()["id"]
    for _ in range(100):
        state = api.get(f"/api/v1/vms/{vid}").json()["state"]
        if not proxmox.is_building(app.state.db, vid) and state != "creating":
            break
        time.sleep(0.1)
    assert proxmox.claim_build(app.state.db, vid)               # simuliert ein laufendes Neu-Aufsetzen
    try:
        r = api.post(f"/api/v1/vms/{vid}/rebuild", json={"backup": False})
        assert r.status_code == 409
    finally:
        proxmox.release_build(app.state.db, vid)
    clones = [c for c in pve.calls if c[1].endswith("/clone")]
    assert len(clones) == 1


def test_plan_edit_keeps_vm_binding(app, web, pve):
    db = app.state.db
    r = web.post("/plans", data=plan_form(method="proxmox", hostname="app01", px_node="pve1", px_template="9000"),
                 follow_redirects=False)
    pid = int(r.headers["location"].split("/")[2].split("?")[0])
    for _ in range(100):
        if db.get_plan(pid)["plan"].get("proxmox", {}).get("vmid") and not proxmox.is_building(app.state.db, pid):
            break
        time.sleep(0.1)
    before = dict(db.get_plan(pid)["plan"]["proxmox"])
    form = plan_form(method="proxmox", hostname="app01", px_node="pve2", px_template="9001")
    form["plan_id"] = str(pid)
    web.post("/plans", data=form)
    after = db.get_plan(pid)["plan"]["proxmox"]
    # VMID, Umgebung und Node bleiben (sonst zeigte die VMID auf eine fremde VM); das Template gilt beim Neu-Aufsetzen
    assert {k: after[k] for k in ("vmid", "cluster", "node")} == {k: before[k] for k in ("vmid", "cluster", "node")}
    assert str(after["template"]) == "9001" and str(after["built_template"]) == str(before["template"])
    assert "Template geändert" in db.get_plan(pid)["log"]
