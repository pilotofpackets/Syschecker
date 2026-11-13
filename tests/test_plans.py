"""Host-Baupläne: Validierung, Installer-Ausgaben, Verknüpfung, Soll-Zustand und Proxmox (gegen Fake-API)."""

import base64
import json
import shutil
import struct
import subprocess
import time
from urllib.parse import unquote

import pytest
import yaml
from fastapi.testclient import TestClient

from conftest import enroll, make_report
from fake_pve import FakePve
from syschecker_server import hostplan, proxmox
from test_installers import DEBIAN, ROCKY


def ssh_key(seed: int = 1, comment: str = "ops@laptop") -> str:
    def s(b):
        return struct.pack(">I", len(b)) + b
    blob = s(b"ssh-ed25519") + s(bytes([seed]) * 32)
    return f"ssh-ed25519 {base64.b64encode(blob).decode()} {comment}"


KEY = ssh_key()

STATIC = {"ipv4": {"mode": "static", "address": "10.0.10.25", "netmask": "255.255.255.0", "gateway": "10.0.10.1"},
          "ipv6": {"mode": "off"}, "dns": "10.0.10.53\n10.0.10.54", "search": "lan"}


# --------------------------------------------------------------------------
# Validierung
# --------------------------------------------------------------------------

def test_normalize_network_static_and_vlan():
    net = hostplan.normalize_network({**STATIC, "vlan": "20", "mtu": "9000", "interface": "ens18"})
    assert net["ipv4"] == {"mode": "static", "address": "10.0.10.25/24", "gateway": "10.0.10.1"}
    assert net["vlan"] == 20 and net["mtu"] == 9000 and net["dns"] == ["10.0.10.53", "10.0.10.54"]
    # Maske als /24 oder Präfix im Adressfeld
    assert hostplan.normalize_network({**STATIC, "ipv4": {**STATIC["ipv4"], "netmask": "/24"}})["ipv4"]["address"] \
        == "10.0.10.25/24"
    v6 = hostplan.normalize_network({"ipv6": {"mode": "static", "address": "2001:db8:10::25/64",
                                              "gateway": "fe80::1"}})
    assert v6["ipv4"]["mode"] == "dhcp" and v6["ipv6"]["address"] == "2001:db8:10::25/64"


@pytest.mark.parametrize("net, msg", [
    ({"ipv4": {"mode": "static", "address": "10.0.10.25"}, "dns": "1.1.1.1"}, "Subnetzmaske"),
    ({"ipv4": {"mode": "static", "address": "10.0.10.25/24", "gateway": "10.0.11.1"}, "dns": "1.1.1.1"}, "Subnetz"),
    ({"ipv4": {"mode": "static", "address": "10.0.10.0/24"}, "dns": "1.1.1.1"}, "Netz- oder Broadcast"),
    ({"ipv4": {"mode": "static", "address": "10.0.10.5/24"}}, "DNS-Server"),
    ({"vlan": 5000}, "VLAN-ID"),
    ({"dns": "nicht-ip"}, "DNS-Server"),
    ({"ipv6": {"mode": "static", "address": "2001:db8::5"}}, "Präfix"),
    ({"interface": "eth0; rm -rf /"}, "Schnittstellenname"),
])
def test_normalize_network_errors(net, msg):
    with pytest.raises(hostplan.PlanError, match=msg):
        hostplan.normalize_network(net)


def test_normalize_user_key_only_and_errors():
    u = hostplan.normalize_user({"name": "ops", "ssh_keys": KEY, "sudo": True, "groups": "docker, adm"})
    assert u["password_hash"] == "" and u["ssh_keys"] == [KEY] and u["groups"] == ["docker", "adm"]
    pw = hostplan.normalize_user({"name": "anna", "password": "geheim-123"})
    assert pw["password_hash"].startswith("$6$")
    for bad, msg in (({"name": "Root!"}, "Benutzername"), ({"name": "root", "ssh_keys": KEY}, "Systemkonto"), ({"name": "ops"}, "Passwort oder einen SSH-Key"),
                     ({"name": "ops", "password": "kurz"}, "zu kurz"),
                     ({"name": "ops", "ssh_keys": "kein key"}, "SSH-Key"),
                     ({"name": "ops", "ssh_keys": KEY, "shell": "/tmp/x"}, "Shell")):
        with pytest.raises(hostplan.PlanError, match=msg):
            hostplan.normalize_user(bad)


def test_post_install_network_rules():
    vlan = {"method": "pxe", "network": hostplan.normalize_network({"vlan": 20})}
    plain = {"method": "pxe", "network": hostplan.normalize_network({})}
    v6off = {"method": "iso", "network": hostplan.normalize_network({"ipv6": {"mode": "off"}})}
    assert hostplan.installer_network(vlan) is None and hostplan.needs_post_install_network(vlan)
    assert not hostplan.needs_post_install_network(plain, "debian")
    assert hostplan.needs_post_install_network(v6off, "debian")
    assert not hostplan.needs_post_install_network(v6off, "ubuntu")
    assert hostplan.needs_post_install_network({**v6off, "method": "proxmox"})
    assert not hostplan.needs_post_install_network({**vlan, "method": "proxmox"})   # VLAN = Tag an der VM-NIC


# --------------------------------------------------------------------------
# Web: Bauplan anlegen, Installer-Ausgaben
# --------------------------------------------------------------------------

def plan_form(**kw):
    data = {"hostname": "web01", "profile": "ubuntu-24.04", "method": "iso", "mac": "", "net_mode": "direct",
            "vlan": "", "iface": "", "mtu": "", "ipv4_mode": "static", "ipv4_address": "10.0.10.25",
            "ipv4_netmask": "255.255.255.0", "ipv4_gateway": "10.0.10.1", "ipv6_mode": "off", "ipv6_address": "",
            "ipv6_gateway": "", "dns": "10.0.10.53", "search": "lan",
            "u0_name": "deploy", "u0_password": "", "u0_keys": KEY, "u0_sudo": "1", "u0_groups": "", "u0_shell": "/bin/bash",
            "packages": "htop\nnginx"}
    data.update(kw)
    return data


def create_plan(web, **kw) -> int:
    r = web.post("/plans", data=plan_form(**kw), follow_redirects=False)
    assert r.status_code == 303, r.text
    loc = r.headers["location"]
    assert loc.startswith("/plans/"), loc
    return int(loc.split("/")[2].split("?")[0])


@pytest.fixture
def profiles(api):
    assert api.put("/api/v1/profiles/debian-13", json=DEBIAN).status_code == 200
    assert api.put("/api/v1/profiles/rocky-9", json=ROCKY).status_code == 200
    return api


def test_plan_form_validation_keeps_input(web):
    r = web.post("/plans", data=plan_form(ipv4_gateway="192.168.1.1"))
    assert "liegt nicht im Subnetz" in r.text
    assert 'value="10.0.10.25"' in r.text and KEY in r.text     # Eingaben bleiben erhalten
    assert web.get("/plans/new").status_code == 200
    assert "Proxmox ist noch nicht eingerichtet" in web.get("/plans/new").text
    r = web.post("/plans", data=plan_form(method="proxmox", px_template="9000"))
    assert "Proxmox ist noch nicht eingerichtet" in r.text


def test_iso_plan_ubuntu_autoinstall_network(web, client, tmp_path):
    pid = create_plan(web)
    page = web.get(f"/plans/{pid}").text
    assert f"--seed plan-{pid}" in page and "nur SSH-Key" in page and "10.0.10.25/24" in page
    assert "web01" in web.get("/plans").text

    info = client.get(f"/provision/enroll-123/installer/ubuntu-24.04?seed=plan-{pid}").json()
    assert info["kernel_args"].startswith("ip=10.0.10.25::10.0.10.1:255.255.255.0:web01")

    ud = yaml.safe_load(client.get(f"/provision/enroll-123/nocloud/ubuntu-24.04/plan-{pid}/user-data").text)
    ai = ud["autoinstall"]
    plan_token = web.app.state.db.get_plan(pid)["enroll_token"]
    assert plan_token in page                                        # ISO-Befehl nutzt das Einmal-Token
    late = " ".join(str(c) for c in ai["late-commands"])
    assert f"/provision/{plan_token}/late.sh" in late and "enroll-123" not in late
    # mit dem Einmal-Token gibt es nur den eigenen Bauplan, egal welches Segment angefragt wird
    other = create_plan(web, hostname="web02", ipv4_address="10.0.10.26")
    own = yaml.safe_load(client.get(f"/provision/{plan_token}/nocloud/ubuntu-24.04/plan-{other}/user-data").text)
    assert own["autoinstall"]["identity"]["hostname"] == "web01"
    assert client.get("/provision/pl_falsch/nocloud/ubuntu-24.04/usb/user-data").status_code == 403
    assert ai["identity"]["hostname"] == "web01"
    assert "htop" in ai["packages"] and "nginx" in ai["packages"]
    net = ai["network"]
    eth = net["ethernets"]["uplink"]
    assert eth["addresses"] == ["10.0.10.25/24"] and eth["routes"] == [{"to": "default", "via": "10.0.10.1"}]
    assert eth["nameservers"] == {"addresses": ["10.0.10.53"], "search": ["lan"]} and eth["link-local"] == []
    if shutil.which("netplan"):
        root = tmp_path / "root"
        (root / "etc/netplan").mkdir(parents=True)
        f = root / "etc/netplan/50-installer.yaml"
        f.write_text(yaml.safe_dump({"network": net}))
        f.chmod(0o600)
        r = subprocess.run(["netplan", "generate", "--root-dir", str(root)], capture_output=True, text=True)
        assert r.returncode == 0, r.stderr
        content = "".join(p.read_text() for p in (root / "run/systemd/network").glob("*.network"))
        assert "Address=10.0.10.25/24" in content and "DNS=10.0.10.53" in content


def test_iso_plan_debian_preseed(web, client, profiles, tmp_path):
    pid = create_plan(web, profile="debian-13", hostname="deb01", ipv6_mode="auto")
    text = client.get(f"/provision/enroll-123/preseed/debian-13/plan-{pid}").text
    for line in ("d-i netcfg/get_hostname string deb01", "d-i netcfg/get_ipaddress string 10.0.10.25",
                 "d-i netcfg/get_netmask string 255.255.255.0", "d-i netcfg/get_gateway string 10.0.10.1",
                 "d-i netcfg/get_nameservers string 10.0.10.53", "d-i netcfg/disable_autoconfig boolean true",
                 "d-i debian-installer/exit/poweroff boolean true"):
        assert line in text, line
    assert "nginx" in text
    info = client.get(f"/provision/enroll-123/installer/debian-13?seed=plan-{pid}").json()
    assert "netcfg/get_ipaddress=10.0.10.25" in info["kernel_args"]
    if shutil.which("debconf-set-selections"):
        f = tmp_path / "preseed.cfg"
        f.write_text(text)
        subprocess.run(["debconf-set-selections", "-c", str(f)], check=True)


def test_pxe_plan_rocky_kickstart_and_ipxe(web, client, profiles, tmp_path):
    mac = "52:54:00:aa:00:01"
    pid = create_plan(web, profile="rocky-9", hostname="rocky01", method="pxe", mac=mac.upper(),
                      ipv6_mode="static", ipv6_address="2001:db8:10::25/64", ipv6_gateway="2001:db8:10::1",
                      mtu="9000", iface="ens18")
    assert "PXE" in web.get(f"/plans/{pid}").text
    machines = web.get("/provisioning").text
    assert mac in machines and "rocky01" in machines
    ks = client.get(f"/provision/enroll-123/kickstart/rocky-9/{mac}").text
    netline = next(line for line in ks.splitlines() if line.startswith("network "))
    for part in ("--device=ens18", "--bootproto=static", "--ip=10.0.10.25", "--netmask=255.255.255.0",
                 "--gateway=10.0.10.1", "--nameserver=10.0.10.53", "--ipv6=2001:db8:10::25/64",
                 "--ipv6gateway=2001:db8:10::1", "--mtu=9000", "--hostname=rocky01"):
        assert part in netline, part
    if shutil.which("ksvalidator"):
        f = tmp_path / "ks.cfg"
        f.write_text(ks)
        r = subprocess.run(["ksvalidator", "-v", "RHEL9", str(f)], capture_output=True, text=True)
        assert r.returncode == 0, r.stdout + r.stderr
    boot = client.get(f"/provision/enroll-123/ipxe?mac={mac}").text
    assert "ip=10.0.10.25::10.0.10.1:255.255.255.0:rocky01:ens18:none" in boot


def test_vlan_plan_installs_untagged_then_agent_applies(web, client, app):
    mac = "52:54:00:aa:00:02"
    pid = create_plan(web, method="pxe", mac=mac, net_mode="vlan", vlan="30", hostname="vlan01")
    ud = yaml.safe_load(client.get(f"/provision/enroll-123/nocloud/ubuntu-24.04/{mac}/user-data").text)
    assert "network" not in ud["autoinstall"]       # Installationsnetz: ungetaggt per DHCP
    assert "VLAN 30" in web.get(f"/plans/{pid}").text

    creds = enroll(client, "vlan01")
    agent = TestClient(app)
    agent.headers["Authorization"] = f"Bearer {creds['agent_token']}"
    rep = make_report("vlan01")
    rep["network"][0]["mac"] = mac
    assert agent.post("/api/v1/agent/report", json=rep).status_code == 200
    row = app.state.db.get_plan(pid)
    assert row["status"] == "verbunden" and row["host_id"] == creds["host_id"]
    jobs = {j["type"]: j for j in app.state.db.list_jobs(creds["host_id"], 50)}
    assert set(jobs) == {"install", "remove", "user_ensure", "root_set", "time_set", "network_apply", "linux_harden",
                         "full_upgrade", "reboot", "autoremove"}
    params = jobs["network_apply"]["params"]
    params = json.loads(params) if isinstance(params, str) else params
    assert params["network"]["vlan"] == 30
    # zweiter Report legt nichts doppelt an
    agent.post("/api/v1/agent/report", json=rep)
    assert len(app.state.db.list_jobs(creds["host_id"], 50)) == 11


# --------------------------------------------------------------------------
# Bestehender Host: Soll-Zustand anzeigen, nur auf Knopfdruck anwenden
# --------------------------------------------------------------------------

def test_desired_state_for_existing_host(web, client, app):
    from test_inventory import inv_report
    creds = enroll(client, "web01")
    hid = creds["host_id"]
    agent = TestClient(app)
    agent.headers["Authorization"] = f"Bearer {creds['agent_token']}"
    agent.post("/api/v1/agent/report", json=inv_report())

    page = web.get(f"/hosts/{hid}?tab=desired").text
    assert "noch kein Bauplan" in page
    assert web.get(f"/plans/new?host_id={hid}").status_code == 200
    r = web.post("/plans", data=plan_form(method="agent", host_id=hid, packages="nginx\nhtop"), follow_redirects=False)
    assert r.headers["location"].startswith(f"/hosts/{hid}?tab=desired")
    # nichts wird automatisch angelegt
    assert app.state.db.list_jobs(hid, 50) == []
    page = web.get(f"/hosts/{hid}?tab=desired").text
    assert "Abweichungen" in page and "htop fehlt" in page and "IPv4 10.0.10.25/24" in page
    assert "Netzwerk anwenden" in page and "90 Sekunden" in page
    # Bauplan existiert -> "neu" leitet auf Bearbeiten um
    assert web.get(f"/plans/new?host_id={hid}", follow_redirects=False).status_code == 303

    for what in ("packages", "users", "network"):
        r = web.post(f"/hosts/{hid}/apply/{what}", follow_redirects=False)
        assert r.status_code == 303
    jobs = app.state.db.list_jobs(hid, 50)
    by_type = {j["type"]: j for j in jobs}
    # Testhost meldet Agent 0.1.0: vor der Netzwerkänderung zuerst signiertes Agent-Update (MAC-Bindung ab 0.11.7)
    assert set(by_type) == {"install", "user_ensure", "agent_update", "network_apply"}
    assert by_type["agent_update"]["id"] < by_type["network_apply"]["id"]
    p = by_type["install"]["params"]
    p = json.loads(p) if isinstance(p, str) else p
    assert "htop" in p["packages"] and "nginx" not in p["packages"]    # nginx ist schon installiert


def test_viewer_cannot_apply_or_edit(app, web, client):
    from test_users import login, make_user
    make_user(web, "vera", "viewer")
    creds = enroll(client, "web01")
    v = login(app, "vera", "langes-passwort-1")
    assert v.get(f"/hosts/{creds['host_id']}?tab=desired").status_code == 200
    assert v.post(f"/hosts/{creds['host_id']}/apply/packages").status_code == 403
    assert v.get("/plans/new").status_code == 403
    assert v.post("/plans", data=plan_form()).status_code == 403
    assert v.get("/settings/proxmox").status_code == 403


def test_api_validates_new_job_types(api, client):
    creds = enroll(client, "web01")
    hid = creds["host_id"]
    ok = api.post(f"/api/v1/hosts/{hid}/jobs", json={"type": "user_ensure", "params": {"name": "ops", "ssh_keys": [KEY]}})
    assert ok.status_code in (200, 201), ok.text
    bad = api.post(f"/api/v1/hosts/{hid}/jobs", json={"type": "user_ensure", "params": {"name": "ops"}})
    assert bad.status_code in (400, 422)
    bad = api.post(f"/api/v1/hosts/{hid}/jobs", json={"type": "network_apply",
                                                      "params": {"network": {"vlan": 9999}}})
    assert bad.status_code in (400, 422)
    ok = api.post(f"/api/v1/hosts/{hid}/jobs", json={"type": "network_apply", "params": {"network": STATIC}})
    assert ok.status_code in (200, 201), ok.text


def test_profile_extra_users(web, api):
    form = {"os_id": "ubuntu", "os_version": "24.04", "username": "admin", "storage_layout": "lvm",
            "u0_name": "deploy", "u0_keys": KEY, "u0_shell": "/bin/bash", "u1_name": "anna",
            "u1_password": "sehr-geheim-1", "u1_sudo": "1", "u1_shell": "/bin/bash"}
    r = web.post("/profiles/ubuntu-24.04", data=form, follow_redirects=False)
    assert "msg=" in r.headers["location"], r.headers["location"]
    users = api.app.state.db.get_profile("ubuntu-24.04")["install"]["users"]
    assert [u["name"] for u in users] == ["deploy", "anna"]
    assert users[0]["password_hash"] == "" and users[1]["password_hash"].startswith("$6$") and users[1]["sudo"]
    # Passwort bleibt beim erneuten Speichern ohne Eingabe erhalten
    form2 = {**form, "u1_password": "", "keep_pw_anna": "1"}
    web.post("/profiles/ubuntu-24.04", data=form2)
    assert api.app.state.db.get_profile("ubuntu-24.04")["install"]["users"][1]["password_hash"] == \
        users[1]["password_hash"]
    page = web.get("/profiles/ubuntu-24.04").text
    assert "deploy" in page and users[1]["password_hash"] not in page
    r = web.post("/profiles/ubuntu-24.04", data={**form, "u0_keys": ""}, follow_redirects=False)
    assert "err=" in r.headers["location"]


# --------------------------------------------------------------------------
# Proxmox gegen eine Fake-API (HTTPS, selbst signiert)
# --------------------------------------------------------------------------

@pytest.fixture
def pve(tmp_path):
    if not shutil.which("openssl"):
        pytest.skip("openssl fehlt")
    f = FakePve(tmp_path)
    yield f
    f.close()


def configure_pve(web, pve, name="Standort A", cluster_id=""):
    r = web.post("/settings/proxmox", data={"name": name, "cluster_id": cluster_id, "url": pve.url,
                                           "token_id": "root@pam!syschecker",
                                           "token_secret": "geheim", "tls_mode": "fingerprint", "node": "pve1",
                                           "bridge": "vmbr0", "fetch_fingerprint": "1"})
    assert r.status_code == 200
    return r.text


def test_proxmox_settings_and_fingerprint_pinning(web, pve, app):
    page = web.get("/settings/proxmox").text                         # noch keine Umgebung: gleich das Formular
    assert "Neue Proxmox-Umgebung" in page and 'name="token_secret"' in page
    setup = web.get("/settings/proxmox/setup").text
    assert "#cloud-config" in setup and "product_serial" in setup
    assert "enroll-123" not in setup                                 # Snippet enthält kein Geheimnis
    r = web.post("/settings/proxmox", data={"name": "X", "url": "http://pve:8006", "token_id": "x"},
                 follow_redirects=False)
    assert "err=" in r.headers["location"]
    page = configure_pve(web, pve)
    assert "verbunden" in page and "8.2.4" in page and "9000 ubuntu-2404" in page and "vmbr1" in page
    cfg = proxmox.load_config(app.state.db)
    assert len(cfg["fingerprint"].split(":")) == 32
    assert "geheim" not in web.get("/settings/proxmox").text      # Secret wird nie angezeigt
    # Secret bleibt bei leerem Feld erhalten
    web.post("/settings/proxmox", data={"name": "Standort A", "cluster_id": str(cfg["id"]), "url": pve.url,
                                        "token_id": "root@pam!syschecker", "token_secret": ""})
    assert proxmox.load_config(app.state.db)["token_secret"] == "geheim"
    assert len(proxmox.list_clusters(app.state.db)) == 1
    # falscher Fingerprint -> Verbindung wird abgelehnt
    bad = dict(cfg, fingerprint="AA:" * 31 + "AA")
    with pytest.raises(proxmox.ProxmoxError, match="Fingerprint"):
        proxmox.ProxmoxClient(bad).version()
    # falsches Token
    with pytest.raises(proxmox.ProxmoxError, match="401"):
        proxmox.ProxmoxClient(dict(cfg, token_secret="falsch")).version()


def test_proxmox_build_vm_end_to_end(web, client, pve, app, monkeypatch):
    configure_pve(web, pve)
    app.state.db.set_setting("global_enroll_enabled", "0")    # nur noch Einmal-Tokens
    form = plan_form(method="proxmox", hostname="app01", net_mode="vlan", vlan="20", ipv6_mode="auto",
                     px_node="pve1", px_template="9000", px_cores="4", px_memory="4096", px_disk="40G",
                     px_bridge="vmbr1", px_storage="local-lvm")
    assert "9000 – ubuntu-2404" in web.get("/plans/new").text
    r = web.post("/plans", data=form, follow_redirects=False)
    pid = int(r.headers["location"].split("/")[2].split("?")[0])
    for _ in range(100):
        if app.state.db.get_plan(pid)["status"] in ("installiert", "fehlgeschlagen"):
            break
        time.sleep(0.1)
    row = app.state.db.get_plan(pid)
    assert row["status"] == "installiert", row["log"]
    mac = row["plan"]["mac"]
    assert mac.startswith("02:") and row["plan"]["proxmox"]["vmid"] == 123

    seq = [(m, p) for m, p, _ in pve.calls if not p.startswith("/nodes/pve1/tasks/")]
    assert seq[-7:] == [("GET", "/cluster/nextid"), ("POST", "/nodes/pve1/qemu/9000/clone"),
                        ("GET", "/nodes/pve1/qemu/123/config"), ("POST", "/nodes/pve1/qemu/123/config"),
                        ("PUT", "/nodes/pve1/qemu/123/resize"),
                        ("GET", "/nodes/pve1/qemu/123/config"),       # noch gesperrt? (Sperre vor dem Start)
                        ("POST", "/nodes/pve1/qemu/123/status/start")]
    clone = next(f for m, p, f in pve.calls if p.endswith("/clone"))
    assert clone == {"newid": "123", "name": "app01", "full": "1", "storage": "local-lvm"}
    c = pve.vm_config
    assert c["net0"] == f"virtio={mac},bridge=vmbr1,tag=20"
    assert c["ipconfig0"] == "ip=10.0.10.25/24,gw=10.0.10.1,ip6=auto"
    assert c["nameserver"] == "10.0.10.53" and c["searchdomain"] == "lan"
    assert c["cores"] == "4" and c["memory"] == "4096" and c["ciuser"] == "deploy"
    assert unquote(c["sshkeys"]) == KEY and "cipassword" not in c
    assert c["cicustom"] == "vendor=local:snippets/syschecker-firstboot.yaml"
    # Einmal-Token als SMBIOS-Seriennummer, UUID des Klons bleibt
    plan_token = row["enroll_token"]
    assert plan_token.startswith("pl_")
    assert c["smbios1"] == ("uuid=6f1c0f6e-8a7b-4c3d-9e2f-0a1b2c3d4e5f,serial="
                            + base64.b64encode(plan_token.encode()).decode() + ",base64=1")
    resize = next(f for m, p, f in pve.calls if p.endswith("/resize"))
    assert resize == {"disk": "scsi0", "size": "40G"}
    page = web.get(f"/plans/{pid}").text
    assert "VM 123" in page and "gestartet" in page
    assert '<li class="wait">Erster Start' in page                      # Bereitstellung: Schritt läuft
    # nach 5 Minuten ohne Meldung aus der VM: Hilfe (Snippet aktualisieren, Netzwerk, Template)
    db = app.state.db
    db.execute("UPDATE host_plans SET updated_at = updated_at - 900 WHERE id = ?", (pid,))
    page = web.get(f"/plans/{pid}").text
    assert "keine Meldung aus der VM" in page and "Firstboot-Snippet aktualisieren" in page
    assert '<li class="fail">Erster Start' in page and '<li class="todo">Agent' in page
    from syschecker_server import vms
    vms.sync_all(db)
    cid = db.one("SELECT cluster_id FROM proxmox_vms WHERE vmid = 123")["cluster_id"]
    vm_page = web.get(f"/vms/{cid}/123").text
    assert "Bereitstellung läuft" in vm_page and f'href="/plans/{pid}"' in vm_page
    # Firstboot-Skript meldet sich: erster Start mit Netzwerkdaten; falsches Token und Schritt werden abgewiesen
    assert client.post(f"/provision/firstboot?token=pl_falsch&step=start", content="x").status_code == 404
    assert client.post(f"/provision/firstboot?token={plan_token}&step=rm", content="x").status_code == 400
    net = "lo UNKNOWN 127.0.0.1/8\nens18 UP 10.0.10.25/24\ndefault via 10.0.10.1 dev ens18\nnameserver 10.0.10.53\n"
    assert client.post(f"/provision/firstboot?token={plan_token}&step=start", content=net).json() == {"ok": True}
    log = db.get_plan(pid)["log"]
    assert "Firstboot: VM hat den ersten Start erreicht" in log and "ens18 UP 10.0.10.25/24" in log and "lo UNKNOWN" not in log
    page = web.get(f"/plans/{pid}").text
    assert '<li class="done">Erster Start' in page

    # VM meldet sich mit dem Token aus der Seriennummer -> Bauplan verbunden, Pakete/Benutzer als Jobs
    assert client.get(f"/install.sh?token=enroll-123&mac={mac}").status_code == 403   # global gesperrt
    sh = client.get(f"/install.sh?token={plan_token}&mac={mac}").text
    assert "ubuntu-24.04" in sh and plan_token in sh
    assert "Maschine hat install.sh geladen" in db.get_plan(pid)["log"]       # Beleg: VM erreicht syschecker
    db.execute("UPDATE host_plans SET updated_at = updated_at - 900 WHERE id = ?", (pid,))
    page = web.get(f"/plans/{pid}").text
    assert "Die VM erreicht syschecker" in page and "keine Meldung aus der VM" not in page
    # Installation in der VM scheitert: Skript schickt seine Ausgabe, Seite verweist darauf
    fail = "\n".join(f"Zeile {i}" for i in range(100)) + "\nE: Paket python3 nicht gefunden\n"
    client.post(f"/provision/firstboot?token={plan_token}&step=failed", content=fail)
    log = db.get_plan(pid)["log"]
    assert "FEHLER in der VM" in log and "E: Paket python3 nicht gefunden" in log and "Zeile 10\n" not in log
    page = web.get(f"/plans/{pid}").text
    assert "Die Installation in der VM ist gescheitert" in page and '<li class="fail">Agent' in page
    r = client.post("/api/v1/agent/enroll", json={"enroll_token": plan_token, "machine_id": "app01-mid",
                                                  "hostname": "app01"})
    assert r.status_code == 200, r.text
    creds = r.json()
    row = app.state.db.get_plan(pid)
    assert row["status"] == "verbunden" and row["host_id"] == creds["host_id"] and row["enroll_token"] == ""
    jobs = app.state.db.query("SELECT type, params_json FROM jobs WHERE host_id = ? ORDER BY id", (creds["host_id"],))
    types = [j["type"] for j in jobs]
    # root gesperrt, Zeitzone aus dem Profil; Grundschutz nach den Benutzern; zum Schluss Updates + Neustart
    # verbotene Pakete des Profils weg (nur wenn installiert), Sprache/Tastatur fürs Cloud-Image
    # Zeit zuerst (Paketquellen, TLS), dann Pakete …, zum Schluss Updates und Neustart
    assert types == ["time_set", "install", "remove", "user_ensure", "root_set", "linux_harden", "locale_set",
                     "full_upgrade", "reboot", "autoremove", "reboot"]
    assert json.loads(jobs[2]["params_json"])["only_installed"] is True
    harden = json.loads(jobs[5]["params_json"])
    assert harden["actions"] == ["cloud_users", "cloud_sudo", "fwupd_off", "x11_off"] and "ubuntu" in harden["users"]
    assert not set(harden["keep"]) & set(harden["users"])
    assert json.loads(jobs[-3]["params_json"]) == {"delay_minutes": 1}               # immer neu starten
    cleanup = json.loads(jobs[-2]["params_json"])                                    # danach alte Kernel weg
    assert cleanup["old_kernels"] and cleanup["after_reboot_job"]
    last = json.loads(jobs[-1]["params_json"])                                       # und bei Bedarf neu starten
    assert last["only_if_required"] and last["after_job"]
    # neue Maschine: alles sofort, kein Wartungsfenster
    assert all(r["immediate"] for r in app.state.db.query("SELECT immediate FROM jobs WHERE host_id = ?",
                                                          (creds["host_id"],)))
    # Token ist verbraucht: weder Registrierung noch Installer-Daten
    r = client.post("/api/v1/agent/enroll", json={"enroll_token": plan_token, "machine_id": "evil", "hostname": "x"})
    assert r.status_code == 403
    assert client.get(f"/install.sh?token={plan_token}").status_code == 403
    # erster Report legt keine Jobs doppelt an
    agent = TestClient(app)
    agent.headers["Authorization"] = f"Bearer {creds['agent_token']}"
    rep = make_report("app01")
    rep["network"][0]["mac"] = mac
    agent.post("/api/v1/agent/report", json=rep)
    assert len(app.state.db.list_jobs(creds["host_id"], 50)) == 11
    # verbundene Maschine: „Komplett neu aufsetzen“ (alte VM weg, neu bauen) statt einer zweiten VM daneben
    page = web.get(f"/plans/{pid}").text
    assert "Komplett neu aufsetzen" in page and "verbraucht" in page and "Neu installieren" not in page
    assert "Host aus syschecker entfernen" in page
    r = web.post(f"/plans/{pid}/rebuild", data={"confirm_name": "falsch"})
    assert "Namen der VM exakt eingeben" in r.text
    r = web.post(f"/plans/{pid}/reinstall")
    assert "Komplett neu aufsetzen" in r.text                         # Proxmox: kein „zweite VM daneben“ mehr
    vmid_before = app.state.db.get_plan(pid)["plan"]["proxmox"]["vmid"]
    from syschecker_server.hostactions import ActionError
    from syschecker_server.web_plans import rebuild_plan
    with pytest.raises(ActionError, match="nur Admins"):                 # Operator: keine laufende Maschine löschen
        rebuild_plan(app.state.db, pid, "app01", False, "op", may_replace=False)
    web.post(f"/plans/{pid}/rebuild", data={"confirm_name": "app01"})
    for _ in range(100):
        row = app.state.db.get_plan(pid)
        if row["plan"]["proxmox"].get("vmid") not in (None, vmid_before) and row["status"] == "installiert":
            break
        time.sleep(0.1)
    row = app.state.db.get_plan(pid)
    assert row["plan"]["proxmox"]["vmid"] != vmid_before and vmid_before not in pve.vms, row["log"]
    assert app.state.db.get_host(creds["host_id"]) is None              # alter Host entfernt, neuer meldet sich


def test_proxmox_build_failure_is_logged(web, pve, app):
    configure_pve(web, pve)
    r = web.post("/plans", data=plan_form(method="proxmox", px_node="pve1", px_template="9999"),
                 follow_redirects=False)
    pid = int(r.headers["location"].split("/")[2].split("?")[0])
    for _ in range(100):
        if app.state.db.get_plan(pid)["status"] == "fehlgeschlagen":
            break
        time.sleep(0.1)
    row = app.state.db.get_plan(pid)
    assert row["status"] == "fehlgeschlagen" and "HTTP 404" in row["log"]
    assert "VM erstellen" in web.get(f"/plans/{pid}").text


@pytest.mark.parametrize("breakage,expect", [
    ("no_cloudinit", "kein Cloud-Init-Laufwerk"),
    ("no_snippet", "Firstboot-Snippet „syschecker-firstboot.yaml“ fehlt auf Node pve1"),
    ("no_snippet_storage", "pvesm set local --content iso,vztmpl,backup,import,snippets"),
])
def test_proxmox_preflight_stops_before_clone(web, pve, app, breakage, expect):
    """Häufigster Grund für „VM läuft, aber kein Agent“: Template ohne Cloud-Init oder Snippet fehlt."""
    configure_pve(web, pve)
    if breakage == "no_cloudinit":
        del pve.vms[9000]["config"]["ide2"]
    elif breakage == "no_snippet":
        pve.snippets = []
    else:
        pve.snippets = None
    page = web.get("/settings/proxmox?test=1").text                  # schon beim Verbindungstest sichtbar
    assert expect in page
    r = web.post("/plans", data=plan_form(method="proxmox", px_node="pve1", px_template="9000"),
                 follow_redirects=False)
    pid = int(r.headers["location"].split("/")[2].split("?")[0])
    for _ in range(100):
        if app.state.db.get_plan(pid)["status"] == "fehlgeschlagen":
            break
        time.sleep(0.1)
    row = app.state.db.get_plan(pid)
    assert row["status"] == "fehlgeschlagen" and expect in row["log"] and "keine VM angelegt" in row["log"]
    assert not any(p.endswith("/clone") for _, p, _ in pve.calls)                # nichts geklont


def test_stuck_vm_can_be_recreated(web, pve, app):
    """VM läuft, Agent kommt nie: Hilfe anzeigen und per Knopf alte VM löschen + neu erstellen."""
    db = app.state.db
    configure_pve(web, pve)
    r = web.post("/plans", data=plan_form(method="proxmox", px_node="pve1", px_template="9000"),
                 follow_redirects=False)
    pid = int(r.headers["location"].split("/")[2].split("?")[0])
    for _ in range(100):
        if db.get_plan(pid)["status"] == "installiert":
            break
        time.sleep(0.1)
    assert db.get_plan(pid)["status"] == "installiert" and 123 in pve.vms
    assert "keine Meldung aus der VM" not in web.get(f"/plans/{pid}").text          # noch nicht lange genug
    db.execute("UPDATE host_plans SET updated_at = updated_at - 3600 WHERE id = ?", (pid,))
    page = web.get(f"/plans/{pid}").text
    assert "keine Meldung aus der VM" in page and "cloud-init status" in page and "Komplett neu aufsetzen" in page
    assert "samt Festplatte und Snapshots gelöscht" in page and "vorher Backup" in page
    pve.vms[123]["status"] = "stopped"
    name = db.get_plan(pid)["plan"]["hostname"]
    r = web.post(f"/plans/{pid}/rebuild", data={"confirm_name": "falsch"})
    assert "Namen der VM exakt eingeben" in r.text and 123 in pve.vms           # ohne Bestätigung: nichts gelöscht
    web.post(f"/plans/{pid}/rebuild", data={"confirm_name": name, "backup": "1"})
    for _ in range(100):
        row = db.get_plan(pid)
        if row["status"] == "installiert" and row["plan"]["proxmox"].get("vmid") == 124:
            break
        time.sleep(0.1)
    row = db.get_plan(pid)
    assert row["plan"]["proxmox"]["vmid"] == 124 and 123 not in pve.vms, row["log"]
    assert any(p == "/nodes/pve1/vzdump" for _, p, _ in pve.calls) and "Backup von VM 123" in row["log"]


def test_proxmox_test_shows_all_good(web, pve):
    configure_pve(web, pve)
    page = web.get("/settings/proxmox?test=1").text
    assert "Cloud-Init</span>" in page and "liegt auf allen Nodes" in page


def test_firstboot_snippet_is_valid_cloud_config(tmp_path):
    text = proxmox.firstboot_snippet("https://checker.lan", "-----BEGIN CERTIFICATE-----\nABC\n"
                                     "-----END CERTIFICATE-----")
    assert text.startswith("#cloud-config\n")
    data = yaml.safe_load(text)
    assert "BEGIN CERTIFICATE" in data["ca_certs"]["trusted"][0]
    # kein blockierendes „packages:“ – der Guest-Agent kommt nach dem Agent, mit Zeitlimit
    assert "packages" not in data
    # losgelöst von Cloud-Init, ohne Konsolenausgabe (sonst wartet der erste Start auf eine geöffnete Konsole)
    run = data["runcmd"][0][2]
    assert data["runcmd"][0][:2] == ["sh", "-c"] and "systemctl start --no-block syschecker-firstboot" in run \
        and ">/dev/null 2>&1" in run
    script = data["write_files"][0]["content"]
    assert data["write_files"][0]["path"] == "/usr/local/sbin/syschecker-firstboot"
    assert "U='https://checker.lan'" in script and "/sys/class/dmi/id/product_serial" in script
    assert '"$U/install.sh?token=$T&mac=$MAC"' in script and "--connect-timeout 10" in script
    assert "report start" in script and "report failed" in script and "timeout 300" in script
    p = tmp_path / "fb.sh"
    p.write_text(script)
    assert subprocess.run(["sh", "-n", str(p)]).returncode == 0           # gültiges Shell-Skript
    # Adresse landet in einfachen Anführungszeichen: nichts, was daraus ausbrechen kann
    assert "U='https://x.lan/areboot'" in proxmox.firstboot_snippet("https://x.lan/a';reboot;'")


def test_firstboot_script_reports_to_syschecker(tmp_path):
    """Das Skript wirklich ausführen (curl/ip/sh als Attrappen): meldet „start“, lädt install.sh, meldet „failed“,
    wenn install.sh scheitert – und bleibt nie hängen."""
    script = yaml.safe_load(proxmox.firstboot_snippet("http://srv:8000"))["write_files"][0]["content"]
    bindir = tmp_path / "bin"
    bindir.mkdir()
    calls = tmp_path / "calls"
    (bindir / "curl").write_text(f"""#!/bin/sh
echo "curl $*" >> {calls}
case "$*" in *install.sh*) out=""; while [ $# -gt 0 ]; do [ "$1" = -o ] && out=$2; shift; done
  printf 'echo installiere; echo kaputt >&2; exit 3\n' > "$out";; esac
exit 0
""")
    (bindir / "ip").write_text("#!/bin/sh\necho 'default via 10.0.0.1 dev eth0'\n")
    for name in ("curl", "ip"):
        (bindir / name).chmod(0o755)
    body = (script.replace("/var/log/syschecker-firstboot.log", str(tmp_path / "fb.log"))
            .replace("/run/", str(tmp_path) + "/").replace("/sys/class/dmi/id/product_serial", str(tmp_path / "serial"))
            .replace("command -v qemu-ga", "true || command -v qemu-ga").replace("systemctl", "true")
            .replace("/var/lib/syschecker", str(tmp_path / "state")).replace("sleep 120", "sleep 0")
            .replace('sleep "$pause"', "sleep 0"))
    (tmp_path / "serial").write_text("pl_TOKEN\n")
    (tmp_path / "fb.sh").write_text(body)
    env = {"PATH": f"{bindir}:/usr/bin:/bin"}
    r = subprocess.run(["sh", str(tmp_path / "fb.sh")], env=env, capture_output=True, text=True, timeout=30)
    log = calls.read_text()
    assert "step=start" in log and "token=pl_TOKEN" in log and "install.sh?token=pl_TOKEN" in log
    assert "step=failed" in log and log.count("install.sh?token") == 3, log    # 3 Versuche, dann Fehler
    assert "kaputt" in (tmp_path / "syschecker-fail.txt").read_text()
    assert "FEHLER" in (tmp_path / "fb.log").read_text() and r.stdout == ""      # nichts auf die Konsole
    assert (tmp_path / "state" / "firstboot.done").exists()                     # nach einem Neustart nicht nochmal
    # ohne Netz (VLAN fehlt): wartet, statt aufzugeben – geht weiter, sobald syschecker erreichbar ist
    (tmp_path / "state" / "firstboot.done").unlink()
    calls.write_text("")
    (bindir / "curl").write_text(f"""#!/bin/sh
echo "curl $*" >> {calls}
case "$*" in *healthz*) n=$(grep -c healthz {calls}); [ "$n" -le 4 ] && {{ echo "Failed to connect" >&2; exit 7; }};; esac
case "$*" in *install.sh*) out=""; while [ $# -gt 0 ]; do [ "$1" = -o ] && out=$2; shift; done
  printf 'echo ok\n' > "$out";; esac
exit 0
""")
    subprocess.run(["sh", str(tmp_path / "fb.sh")], env=env, capture_output=True, text=True, timeout=30)
    log = calls.read_text()
    assert log.count("healthz") == 5 and "step=start" in log and "step=failed" not in log
    assert "syschecker nicht erreichbar" in (tmp_path / "fb.log").read_text()
    assert "Agent installiert" in (tmp_path / "fb.log").read_text()


def test_pxe_uses_plan_token_when_global_enrollment_is_disabled(web, client, app, profiles):
    db = app.state.db
    db.set_setting("global_enroll_enabled", "0")
    mac = "52:54:00:aa:00:09"
    pid = create_plan(web, profile="rocky-9", hostname="rk09", method="pxe", mac=mac)
    token = db.get_plan(pid)["enroll_token"]
    boot = client.get(f"/provision/enroll-123/ipxe?mac={mac}").text       # DHCP-URL mit globalem Token
    assert f"/provision/{token}/kickstart/rocky-9/{mac}" in boot and "enroll-123" not in boot
    ks = client.get(f"/provision/{token}/kickstart/rocky-9/{mac}").text
    assert f"/provision/{token}/late.sh" in ks
    late = client.get(f"/provision/{token}/late.sh?profile=rocky-9&mac={mac}").text
    assert token in late and "enroll-123" not in late
    # globales Token darf keine Agents mehr registrieren, das Bauplan-Token schon (genau einmal)
    r = client.post("/api/v1/agent/enroll", json={"enroll_token": "enroll-123", "machine_id": "m", "hostname": "x"})
    assert r.status_code == 403
    r = client.post("/api/v1/agent/enroll", json={"enroll_token": token, "machine_id": "rk09-mid", "hostname": "rk09"})
    assert r.status_code == 200 and db.get_plan(pid)["status"] == "verbunden"
    # Neu installieren: neues Token, Maschine für PXE vorgemerkt, altes Token bleibt ungültig
    web.post(f"/plans/{pid}/reinstall")
    row = db.get_plan(pid)
    assert row["enroll_token"] and row["enroll_token"] != token and row["host_id"] is None
    assert db.get_machine(mac)["reinstall"]
    assert client.get(f"/provision/{token}/kickstart/rocky-9/{mac}").status_code == 403
    assert row["enroll_token"] in client.get(f"/provision/enroll-123/ipxe?mac={mac}").text


def test_plan_log_is_live(web, client):
    pid = create_plan(web)
    page = web.get(f"/plans/{pid}").text
    assert 'id="planlog"' in page and f"/plans/{pid}/live" in page and '<meta http-equiv="refresh"' not in page
    d = web.get(f"/plans/{pid}/live").json()
    assert d["status"] and "badge" in d["status_html"] and d["log"]
    assert client.get(f"/plans/{pid}/live", follow_redirects=False).status_code in (303, 401)   # nur angemeldet


def test_template_commands_follow_cluster(web, pve, app):
    """Einrichtung → Cloud-Image-Template: Befehle je Umgebung/Node, VMID gegen belegte IDs geprüft."""
    configure_pve(web, pve)
    page = web.get("/settings/proxmox/setup").text
    assert "Ubuntu 26.04 LTS" in page and "resolute-server-cloudimg-amd64.img" in page
    assert "ID=9000;" not in page                                    # 9000 ist im Fake schon ein Template
    assert 'name="node"' in page and "<option selected>vmbr0</option>" in page and "local-lvm:cloudinit" in page
    taken = web.get("/settings/proxmox/setup?image=debian-13&vmid=9000&bridge=vmbr1&name=deb13").text
    assert "VMID 9000 ist schon belegt" in taken and "debian-13-genericcloud-amd64.qcow2" in taken
    assert "bridge=vmbr1" in taken and "--name deb13" in taken
    free = web.get("/settings/proxmox/setup?vmid=9100").text
    assert "ID=9100; IMG=/var/tmp/resolute-server-cloudimg-amd64.img" in free and "import-from=&#34;$IMG&#34;" in free
    bad = web.get("/settings/proxmox/setup?image=custom&url=https://x/a.img;rm%20-rf%20/").text
    assert "Ungültige Image-URL" in bad and "rm -rf" not in bad.split('id="tplcmd"', 1)[1].split("</pre>", 1)[0]


def test_cloudimages_commands():
    from syschecker_server import cloudimages
    assert cloudimages.free_vmid({9000, 9001}) == 9002 and cloudimages.free_vmid({9000}, 123) == 123
    assert cloudimages.free_vmid({9000}, 9000) == 9001
    cmds = cloudimages.commands("ubuntu-24.04", 9005, "zfs-pool", "vmbr2")
    text = "\n".join(cmds)
    assert cmds[0] == "(" and cmds[1] == "set -e" and cmds[-1] == ")"     # Subshell: bricht beim ersten Fehler ab
    assert "ID=9005; IMG=/var/tmp/noble-server-cloudimg-amd64.img" in text and "/etc/pve/nodes/*/qemu-server/$ID.conf" in text
    assert "wget -N -P /var/tmp https://cloud-images.ubuntu.com/noble/current/noble-server-cloudimg-amd64.img ||" in text
    assert '--scsi0 zfs-pool:0,import-from="$IMG"' in text and "qm template $ID" in text and "qm destroy $ID" in text
    for bad in (dict(storage="a b"), dict(bridge="vmbr0;reboot"), dict(name="x y"), dict(url="ftp://x")):
        args = {"image": "ubuntu-24.04", "vmid": 9005, "storage": "local", "bridge": "vmbr0", **bad}
        try:
            cloudimages.commands(**args)
            raise AssertionError(bad)
        except ValueError:
            pass


@pytest.mark.parametrize("scenario", ["ok", "no_download", "import_fails", "vmid_taken"])
def test_cloudimage_block_on_proxmox_shell(tmp_path, scenario):
    """Den erzeugten Block mit nachgebauten qm/wget ausführen: belegte VMID und gescheiterter Download brechen vor
    dem Anlegen ab, ein Fehler danach entfernt die halbe VM wieder – die Shell bleibt offen."""
    from syschecker_server import cloudimages
    script = "\n".join(cloudimages.commands("ubuntu-26.04", 9002, "local-lvm", "vmbr0"))
    bindir, calls = tmp_path / "bin", tmp_path / "calls"
    bindir.mkdir(); (tmp_path / "var/tmp").mkdir(parents=True); (tmp_path / "etc/pve/nodes/pve/qemu-server").mkdir(parents=True)
    if scenario == "vmid_taken":
        (tmp_path / "etc/pve/nodes/pve/qemu-server/9002.conf").write_text("")
    (bindir / "qm").write_text(f'#!/bin/sh\necho "qm $*" >> {calls}\n'
                               f'[ "$1 $3" = "set --scsi0" ] && [ "{scenario}" = import_fails ] && exit 2\nexit 0\n')
    (bindir / "wget").write_text(f'#!/bin/sh\n[ "{scenario}" = no_download ] && exit 4\n'
                                 f'echo x > {tmp_path}/var/tmp/resolute-server-cloudimg-amd64.img\n')
    for f in ("qm", "wget"):
        (bindir / f).chmod(0o755)
    body = script.replace("/etc/pve", str(tmp_path / "etc/pve")).replace("/var/tmp", str(tmp_path / "var/tmp"))
    r = subprocess.run(["bash", "-c", body + "\necho noch-da"], env={"PATH": f"{bindir}:/usr/bin:/bin"},
                       capture_output=True, text=True, timeout=30)
    log = calls.read_text() if calls.exists() else ""
    assert "noch-da" in r.stdout
    if scenario == "ok":
        assert "Fertig: Template 9002" in r.stdout and "qm template 9002" in log
    elif scenario == "no_download":
        assert "Download gescheitert" in r.stdout and log == ""
    elif scenario == "import_fails":
        assert "wird entfernt" in r.stdout and "qm destroy 9002 --purge" in log and "qm template" not in log
    else:
        assert "schon vergeben" in r.stdout and log == ""


def test_template_without_system_disk_is_blocked():
    """Template nur mit Cloud-Init-Laufwerk (Import gescheitert): Vorab-Prüfung stoppt, statt eine VM zu bauen, die nie
    bootet."""
    class Client:
        def __init__(self, cfg):
            self.cfg = cfg

        def request(self, method, path):
            return self.cfg
    broken = {"ide2": "local-lvm:vm-9001-cloudinit,media=cdrom", "boot": "order=scsi0", "name": "ubuntu-26.04.01"}
    assert "keine Systemplatte" in proxmox.check_template(Client(broken), "pve", 9001)
    ok = dict(broken, scsi0="local-lvm:base-9001-disk-0,size=3584M")
    assert proxmox.check_template(Client(ok), "pve", 9001) is None


def test_broken_templates_are_monitored_and_marked(web, pve, app):
    """Kaputte Templates (ohne Systemplatte) meldet die Proxmox-Überwachung; Bauplan und VM-Vorlagen markieren sie,
    bevor jemand daraus baut."""
    import json as _json
    from syschecker_server import pvemon
    configure_pve(web, pve)
    db = app.state.db
    cluster = proxmox.list_clusters(db)[0]
    data = pvemon.collect(proxmox.ProxmoxClient(cluster))
    assert [t["vmid"] for t in data["templates"]] == [9000] and data["templates"][0]["problem"] is None
    broken = dict(data["templates"][0], problem=proxmox.template_problem(9000, {"ide2": "local-lvm:vm-9000-cloudinit"}))
    issues = pvemon.evaluate(dict(data, templates=[broken]), pvemon.config(db))
    assert any(i["key"] == "template:9000" and "keine Systemplatte" in i["message"] for i in issues)
    db.execute("INSERT OR REPLACE INTO pve_health(cluster_id, data_json, issues_json, checked_at, error) "
               "VALUES(?, ?, ?, 0, '')", (cluster["id"], _json.dumps(dict(data, templates=[broken])), _json.dumps(issues)))
    assert pvemon.template_problems(db) == {9000: broken["problem"]}
    page = web.get("/plans/new").text
    assert "9000 – ubuntu-2404 – ⚠ kaputt" in page and 'id="tplwarn"' in page
    choices = web.get(f"/proxmox/choices?cluster={cluster['id']}").json()
    assert "keine Systemplatte" in choices["templates"][0]["problem"]


def test_build_removes_serial_console(web, pve, app):
    """Template mit serieller Konsole (serial0, vga=serial0): der Klon bekommt normale Grafik – sonst wartet der erste
    Start, bis jemand die Konsole öffnet. Das erzeugte Template hat gar keine serielle Konsole mehr."""
    from syschecker_server import cloudimages
    configure_pve(web, pve)
    pve.vms[9000].setdefault("config", {}).update(serial0="socket", vga="serial0")
    r = web.post("/plans", data=plan_form(method="proxmox", px_node="pve1", px_template="9000"), follow_redirects=False)
    pid = int(r.headers["location"].split("/")[2].split("?")[0])
    for _ in range(100):
        if app.state.db.get_plan(pid)["status"] in ("installiert", "fehlgeschlagen"):
            break
        time.sleep(0.1)
    row = app.state.db.get_plan(pid)
    assert row["status"] == "installiert", row["log"]
    assert pve.vm_config["vga"] == "std" and pve.vm_config["delete"] == "serial0"
    assert "Serielle Konsole aus dem Template entfernt" in row["log"]
    assert "serial" not in "\n".join(cloudimages.commands("ubuntu-26.04", 9002, "local-lvm", "vmbr0"))


def test_vm_start_waits_for_lock_and_retries(web, pve, app, monkeypatch):
    """„got no worker upid - start worker failed“ direkt nach dem Klonen: warten, erneut versuchen, nicht scheitern."""
    monkeypatch.setattr(proxmox, "START_RETRY", (0, 0, 0, 0, 0))
    configure_pve(web, pve)
    pve.start_busy, pve.config_upid = 2, True
    r = web.post("/plans", data=plan_form(method="proxmox", hostname="app09", px_node="pve1", px_template="9000"),
                 follow_redirects=False)
    pid = int(r.headers["location"].split("/")[2].split("?")[0])
    for _ in range(100):
        if app.state.db.get_plan(pid)["status"] in ("installiert", "fehlgeschlagen"):
            break
        time.sleep(0.1)
    row = app.state.db.get_plan(pid)
    assert row["status"] == "installiert", row["log"]
    assert row["log"].count("Start noch nicht möglich") == 2 and "start worker failed" in row["log"]
    paths = [p for _, p, _ in pve.calls]
    assert any("qmconfig" in p for p in paths)                      # Konfigurations-Aufgabe abgewartet
    # bleibt es gesperrt: nach allen Versuchen ehrlich scheitern
    pve.start_busy = 99
    pve.vms[123]["status"] = "stopped"
    with pytest.raises(proxmox.ProxmoxError, match="start worker failed"):
        proxmox.start_vm(proxmox.ProxmoxClient(proxmox.get_cluster(app.state.db)), "pve1", 123, sleep=lambda s: None)


def test_plan_jobs_ignore_maintenance_window_and_run_now(app, web, client):
    """Neue Maschine: Einrichtung inkl. Updates und Neustart sofort – alte, noch wartende Jobs werden freigegeben;
    einzelne wartende Jobs lassen sich mit „▶ jetzt“ sofort ausführen."""
    from syschecker_server.web_plans import release_plan_jobs
    db = app.state.db
    hid = enroll(client, "neu01")["host_id"]
    old = db.create_job(hid, "upgrade", {"security_only": True}, created_by="bauplan")       # wie vor 0.12
    other = db.create_job(hid, "upgrade", {}, created_by="admin")
    assert release_plan_jobs(db) == 1
    assert db.get_job(old)["immediate"] and not db.get_job(other)["immediate"]
    r = web.post(f"/jobs/{other}/now", data={"back": "/jobs"}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"].startswith("/jobs")
    assert db.get_job(other)["immediate"]
