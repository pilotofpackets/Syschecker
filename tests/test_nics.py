"""Mehrere Netzwerkkarten: im Bauplan (Proxmox net1…, cloud-init ipconfigN, PXE per Agent) und nachträglich."""

import shutil

import pytest

import syschecker_agent as agent
from conftest import enroll
from fake_pve import FakePve
from syschecker_server import hostplan, proxmox, vms
from test_plans import configure_pve, plan_form
from test_vms import host_with_mac


@pytest.fixture
def pve(tmp_path, web):
    if not shutil.which("openssl"):
        pytest.skip("openssl fehlt")
    f = FakePve(tmp_path)
    configure_pve(web, f)
    yield f
    f.close()


def test_normalize_nic_and_vm_params():
    nic = hostplan.normalize_nic({"bridge": "vmbr1", "vlan": "30", "mac": "02:00:00:00:00:01",
                                  "ipv4": {"mode": "static", "address": "10.30.0.5/24"}})
    assert nic["vlan"] == 30 and nic["net"]["ipv4"]["address"] == "10.30.0.5/24" and nic["net"]["ipv6"]["mode"] == "off"
    with pytest.raises(hostplan.PlanError):
        hostplan.normalize_nic({"bridge": "vmbr1;rm", "ipv4": {"mode": "dhcp"}})
    plan = {"hostname": "x", "network": hostplan.normalize_network({"ipv4": {"mode": "dhcp"}}),
            "proxmox": {"cores": 2, "memory": 1024, "cpu": "x86-64-v2-AES"}, "extra_nics": [nic]}
    p = proxmox.vm_config_params(plan, {"bridge": "vmbr0", "snippet_name": "s.yaml"}, "02:00:00:00:00:00")
    assert p["cpu"] == "x86-64-v2-AES" and p["net1"] == "virtio=02:00:00:00:00:01,bridge=vmbr1,tag=30"
    assert p["ipconfig1"] == "ip=10.30.0.5/24"
    # bei Proxmox setzt Proxmox das VLAN-Tag – im System kein VLAN
    assert hostplan.nic_network({"method": "proxmox"}, nic)["vlan"] is None
    assert hostplan.nic_network({"method": "pxe"}, nic)["vlan"] == 30


def test_plan_form_with_extra_nic_and_pxe_jobs(app, client, web):
    from syschecker_server.api import queue_initial_plan_jobs
    db = app.state.db
    form = plan_form(method="iso", hostname="multi01", n0_iface="ens19", n0_vlan="", n0_ipv4_mode="static",
                     n0_ipv4_address="10.30.0.5/24", n0_ipv6_mode="off")
    assert "Weitere Netzwerkkarten" in web.get("/plans/new").text
    r = web.post("/plans", data=form, follow_redirects=False)
    assert r.status_code == 303, r.text
    pid = int(r.headers["location"].split("/")[2].split("?")[0])
    plan = db.get_plan(pid)["plan"]
    assert plan["extra_nics"][0]["interface"] == "ens19"
    assert "ens19" in web.get(f"/plans/{pid}/edit").text
    bad = web.post("/plans", data=plan_form(method="iso", hostname="multi02", n0_ipv4_mode="dhcp")).text
    assert "Name im System" in bad
    hid = enroll(client, "multi01")["host_id"]
    queue_initial_plan_jobs(db, pid, hid)
    job = db.query("SELECT params_json FROM jobs WHERE host_id = ? AND type = 'nic_apply'", (hid,))[0]
    assert '"interface": "ens19"' in job["params_json"] and "10.30.0.5/24" in job["params_json"]


def test_proxmox_build_with_extra_nic(web, pve, app):
    import time
    form = plan_form(method="proxmox", hostname="app09", net_mode="direct", ipv6_mode="auto", px_node="pve1",
                     px_template="9000", px_cpu="host", n0_bridge="vmbr1", n0_vlan="40", n0_ipv4_mode="dhcp",
                     n0_ipv6_mode="off")
    r = web.post("/plans", data=form, follow_redirects=False)
    pid = int(r.headers["location"].split("/")[2].split("?")[0])
    for _ in range(100):
        if app.state.db.get_plan(pid)["status"] in ("installiert", "fehlgeschlagen"):
            break
        time.sleep(0.1)
    row = app.state.db.get_plan(pid)
    assert row["status"] == "installiert", row["log"]
    mac = row["plan"]["extra_nics"][0]["mac"]
    assert mac.startswith("02:") and mac != row["plan"]["mac"]
    assert pve.vm_config["net1"] == f"virtio={mac},bridge=vmbr1,tag=40" and pve.vm_config["ipconfig1"] == "ip=dhcp"
    assert pve.vm_config["cpu"] == "host"


def test_add_and_remove_nic_later_on_vm(app, client, web, pve):
    db = app.state.db
    hid = host_with_mac(app, client, "fremd01", "bc:24:11:aa:00:64")
    vms.sync_all(db, details=True)
    page = web.get(f"/hosts/{hid}?tab=network").text                       # Netzwerkkarten im Reiter Netzwerk
    assert "Netzwerkkarte hinzufügen" in page and "Proxmox-VM 100" in page
    r = web.post(f"/hosts/{hid}/nics", data={"n0_bridge": "vmbr1", "n0_vlan": "20", "n0_ipv4_mode": "static",
                                            "n0_ipv4_address": "10.20.0.9/24", "n0_ipv6_mode": "off"},
                 follow_redirects=False)
    assert r.status_code == 303, r.text
    job = db.get_job(int(r.headers["location"].rsplit("/", 1)[1]))
    mac = job["params"]["mac"]
    assert job["type"] == "nic_apply" and pve.vms[100]["config"]["net1"].startswith(f"virtio={mac},bridge=vmbr1,tag=20")
    assert job["params"]["network"]["vlan"] is None and "net1 an VM 100" in web.get(r.headers["location"]).text
    r = web.post(f"/hosts/{hid}/nics/remove", data={"mac": mac}, follow_redirects=False)
    job = db.get_job(int(r.headers["location"].rsplit("/", 1)[1]))
    assert job["type"] == "nic_remove" and pve.vms[100]["config"].get("delete") == "net1"


def test_agent_extra_nic_render_and_rollback(tmp_path, monkeypatch):
    sysfs = tmp_path / "sys"
    (sysfs / "ens19").mkdir(parents=True)
    (sysfs / "ens19/address").write_text("02:00:00:00:00:09\n")
    assert agent.iface_for_mac("02:00:00:00:00:09", str(sysfs)) == "ens19"
    net = agent.validate_net({"ipv4": {"mode": "static", "address": "10.30.0.5/24"}, "ipv6": {"mode": "off"}})
    files = agent.render_extra_nic("ifupdown", net, "ens19")
    body = files["/etc/network/interfaces.d/syschecker-ens19"]
    assert "auto ens19" in body and "address 10.30.0.5/24" in body and "iface lo" not in body
    target = tmp_path / "61-syschecker-ens19.yaml"
    monkeypatch.setattr(agent, "render_extra_nic", lambda b, n, i: {str(target): "network: {}\n"})
    monkeypatch.setattr(agent, "_apply_extra", lambda *a, **kw: (0, "", ""))
    monkeypatch.setattr(agent, "default_interface", lambda: "ens18")
    rc, _, err = agent.nic_apply({"interface": "ens19", "network": net}, {}, {}, backend="netplan",
                                 confirm=lambda: False)
    assert rc == 1 and "zurückgenommen" in err and not target.exists()
    rc, out, _ = agent.nic_apply({"interface": "ens19", "network": net}, {}, {}, backend="netplan",
                                 confirm=lambda: True)
    assert rc == 0 and target.exists()
    rc, _, err = agent.nic_apply({"interface": "ens18", "network": net}, {}, {}, backend="netplan",
                                 confirm=lambda: True)
    assert rc == 2 and "Hauptkarte" in err
