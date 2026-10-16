"""REST-API für Host-Funktionen, Profile, Inventar-Übersichten, PXE-Maschinen und Bauplan-Aktionen
(dieselbe Logik wie die Web-Oberfläche)."""

import json
import shutil
import time

import pytest
from fastapi.testclient import TestClient

import syschecker_agent as agent
from conftest import enroll, make_report
from fake_pve import FakePve
from test_api_tokens import bearer, create_token
from test_users import login, make_user


def agent_client(app, client, name):
    creds = enroll(client, name)
    a = TestClient(app)
    a.headers["Authorization"] = f"Bearer {creds['agent_token']}"
    return creds["host_id"], a


def tokens(app, web):
    """Viewer- und Operator-Client per persönlichem API-Token."""
    make_user(web, "vera", "viewer")
    make_user(web, "otto", "operator")
    v = bearer(app, create_token(login(app, "vera", "langes-passwort-1"), "lesen", "viewer"))
    o = bearer(app, create_token(login(app, "otto", "langes-passwort-1"), "jobs", "operator"))
    return v, o


def job(db, hid, jtype):
    rows = db.query("SELECT * FROM jobs WHERE host_id = ? AND type = ? ORDER BY id DESC", (hid, jtype))
    return dict(rows[0], params=json.loads(rows[0]["params_json"])) if rows else None


def test_accounts_ssh_password_root_and_network(app, client, api, web):
    db = app.state.db
    hid, a = agent_client(app, client, "web01")
    rep = make_report("web01")
    rep["users"] = [{"name": "anna", "uid": 1000, "shell": "/bin/bash", "password": "set", "login": True},
                    {"name": "root", "uid": 0, "shell": "/bin/bash", "password": "locked", "login": True,
                     "system": True}]
    rep["net"] = {"interfaces": [{"name": "eth0", "mac": "02:8f:48:19:1e:27", "physical": True, "addresses": [
        {"family": "inet", "address": "10.10.10.118", "prefix": 24, "scope": "global"}]}],
        "routes": [{"dst": "default", "gateway": "10.10.10.1", "family": "inet"}],
        "listening": [{"proto": "tcp", "address": "0.0.0.0", "port": 22, "process": "sshd"}],
        "dns": {"servers": ["10.10.10.53"], "search": []}}
    rep["hardening"] = {"sshd": {"port": "2222"}}
    assert a.post("/api/v1/agent/report", json=rep).status_code == 200

    r = api.post(f"/api/v1/hosts/{hid}/ssh-password", json={"mode": "users", "users": ["anna"]})
    assert r.status_code == 200, r.text
    assert job(db, hid, "ssh_password")["params"] == {"mode": "users", "users": ["anna"]}
    r = api.post(f"/api/v1/hosts/{hid}/ssh-password", json={"mode": "users"})
    assert r.status_code == 400 and "mindestens einen Benutzer" in r.json()["detail"]
    acc = api.get(f"/api/v1/hosts/{hid}/accounts").json()
    assert {u["name"] for u in acc["accounts"]} == {"anna", "root"}
    assert acc["ssh_password_job"]["params"]["users"] == ["anna"]

    r = api.post(f"/api/v1/hosts/{hid}/root", json={"ssh": "password"})
    assert r.status_code == 409 and "kein Passwort" in r.json()["detail"]
    assert api.post(f"/api/v1/hosts/{hid}/root", json={"password": "kurz"}).status_code == 400
    r = api.post(f"/api/v1/hosts/{hid}/root", json={"ssh": "no", "lock": True})
    assert r.status_code == 200 and db.get_job(r.json()["job_id"])["params"]["password_mode"] == "lock"
    r = api.post(f"/api/v1/hosts/{hid}/root", json={"ssh": "password", "password": "Sehr-geheim-1"})
    params = db.get_job(r.json()["job_id"])["params"]
    assert params["password_mode"] == "set" and params["password_hash"].startswith("$6$")
    assert any(e["action"] == "host.root" for e in db.query("SELECT action FROM audit_log"))

    net = api.get(f"/api/v1/hosts/{hid}/network").json()
    assert net["nics"][0]["v4"] == ["10.10.10.118/24"] and net["ssh"]["port"] == 2222
    assert any(p["port"] == 22 for p in net["ports"]) and net["addresses"]
    fleet = api.get("/api/v1/network").json()
    assert fleet["subnets"][0]["members"][0]["address"] == "10.10.10.118"
    assert fleet["dns"][0]["hosts"] == [{"id": hid, "hostname": "web01"}] and fleet["gateways"]
    accs = api.get("/api/v1/accounts?filter=human").json()
    assert [x["name"] for x in accs["accounts"]] == ["anna"]
    assert api.get(f"/api/v1/hosts/{hid}/services").json()["comparison"]["peers"] == 0

    # Rechte: Viewer liest, steuert nicht; Windows-Hosts kennen den Job nicht
    v, o = tokens(app, web)
    assert v.get(f"/api/v1/hosts/{hid}/accounts").status_code == 200
    assert v.post(f"/api/v1/hosts/{hid}/root", json={"ssh": "no"}).status_code == 403
    assert o.post(f"/api/v1/hosts/{hid}/ssh-password", json={"mode": "all"}).status_code == 200
    db.execute("UPDATE hosts SET os_id = 'windows' WHERE id = ?", (hid,))
    r = api.post(f"/api/v1/hosts/{hid}/ssh-password", json={"mode": "all"})
    assert r.status_code == 400 and "Windows" in r.json()["detail"]
    assert api.post("/api/v1/hosts/gibtsnicht/root", json={}).status_code == 404


def test_diagnose_time_dns_and_profile_time(app, client, api):
    db = app.state.db
    hid, a = agent_client(app, client, "web01")
    rep = make_report("web01")
    rep["net"] = {"interfaces": [{"name": "eth0", "mac": "52:54:00:aa:bb:cc", "addresses": [
        {"family": "inet", "address": "10.0.0.5", "prefix": 24, "scope": "global", "dynamic": True}]}],
        "routes": [], "listening": [], "dns": {"servers": ["10.0.0.1"], "search": []}}
    a.post("/api/v1/agent/report", json=rep)

    assert "ntp" in api.get("/api/v1/diagnose-topics").json()
    r = api.post(f"/api/v1/hosts/{hid}/diagnose", json={"topic": "ntp"})
    assert r.status_code == 200 and r.json()["job"] == f"/api/v1/jobs/{r.json()['job_id']}"
    jid = r.json()["job_id"]
    assert api.post(f"/api/v1/hosts/{hid}/diagnose", json={"topic": "shell"}).status_code == 400
    assert api.post(f"/api/v1/hosts/{hid}/diagnose", json={"topic": "unit", "unit": "a b"}).status_code == 400
    # Agent liefert die Ausgabe, die API zeigt sie
    assert any(j["id"] == jid for j in a.get("/api/v1/agent/jobs").json()["jobs"])
    a.post(f"/api/v1/agent/jobs/{jid}", json={"status": "success", "exit_code": 0, "output": "### timedatectl\nok"})
    out = api.get(f"/api/v1/hosts/{hid}/diagnose").json()
    assert out[0]["id"] == jid and "timedatectl" in out[0]["output"] and out[0]["params"] == {"topic": "ntp"}
    assert "timedatectl" in api.get(f"/api/v1/jobs/{jid}").json()["output"]

    r = api.post(f"/api/v1/hosts/{hid}/time", json={"servers": ["10.0.0.1", "ntp.intern"], "timezone": "Europe/Berlin"})
    assert r.status_code == 200
    assert job(db, hid, "time_set")["params"]["servers"] == ["10.0.0.1", "ntp.intern"]
    assert api.post(f"/api/v1/hosts/{hid}/time", json={"servers": []}).status_code == 400

    r = api.post(f"/api/v1/hosts/{hid}/dns", json={"dns": ["10.0.0.53"]})
    assert r.status_code == 409 and "Soll-Zustand mit Netzwerk" in r.json()["detail"]
    db.update_host_meta(hid, profile="ubuntu-24.04", tags="")
    r = api.post("/api/v1/plans", json={"hostname": "web01", "method": "agent", "host_id": hid,
                                        "profile": "ubuntu-24.04",
                                        "network": {"ipv4": {"mode": "dhcp"}, "ipv6": {"mode": "auto"}}})
    assert r.status_code == 200, r.text
    assert api.post(f"/api/v1/hosts/{hid}/dns", json={"dns": "kaputt"}).status_code == 400
    r = api.post(f"/api/v1/hosts/{hid}/dns", json={"dns": ["10.0.0.53", "10.0.0.54"], "search": "intern"})
    assert r.status_code == 200, r.text
    assert db.plan_for_host(hid)["plan"]["network"]["dns"] == ["10.0.0.53", "10.0.0.54"]
    assert db.get_job(r.json()["job_id"])["params"]["network"]["search"] == ["intern"]

    # Profil: NTP auf alle Hosts anwenden, Passwort entfernen
    prof = api.get("/api/v1/profiles/ubuntu-24.04").json()
    prof["install"]["ntp_servers"] = ["10.1.1.1"]
    prof["install"]["password_hash"] = "$6$abc$def"
    assert api.put("/api/v1/profiles/ubuntu-24.04", json=prof).status_code == 200
    db.execute("DELETE FROM host_plans")
    other = enroll(client, "web02")["host_id"]
    db.update_host_meta(other, profile="ubuntu-24.04", tags="")
    assert api.post("/api/v1/profiles/ubuntu-24.04/apply-time").json() == {"hosts": 2}
    assert job(db, other, "time_set")["params"]["servers"] == ["10.1.1.1"]
    assert api.post("/api/v1/profiles/ubuntu-24.04/clear-password").status_code == 200
    assert db.get_profile("ubuntu-24.04")["install"]["password_hash"] == ""
    assert api.post("/api/v1/profiles/gibtsnicht/apply-time").status_code == 404


@pytest.fixture
def pve(tmp_path, web):
    if not shutil.which("openssl"):
        pytest.skip("openssl fehlt")
    from test_plans import configure_pve
    f = FakePve(tmp_path)
    configure_pve(web, f)
    yield f
    f.close()


def test_nics_on_vm_and_without_vm(app, client, api, pve):
    from syschecker_server import vms
    from test_vms import host_with_mac
    db = app.state.db
    hid = host_with_mac(app, client, "fremd01", "bc:24:11:aa:00:64")
    vms.sync_all(db, details=True)
    r = api.post(f"/api/v1/hosts/{hid}/nics", json={"bridge": "vmbr1", "vlan": 20,
                                                   "ipv4": {"mode": "static", "address": "10.20.0.9/24"}})
    assert r.status_code == 200, r.text
    mac = r.json()["mac"]
    j = db.get_job(r.json()["job_id"])
    assert j["type"] == "nic_apply" and pve.vms[100]["config"]["net1"].startswith(f"virtio={mac},bridge=vmbr1,tag=20")
    assert j["params"]["network"]["vlan"] is None and "net1 an VM 100" in r.json()["note"]
    r = api.post(f"/api/v1/hosts/{hid}/nics/remove", json={"mac": mac})
    assert r.status_code == 200 and db.get_job(r.json()["job_id"])["type"] == "nic_remove"
    assert pve.vms[100]["config"].get("delete") == "net1"

    other = enroll(client, "blech01")["host_id"]
    r = api.post(f"/api/v1/hosts/{other}/nics", json={"ipv4": {"mode": "dhcp"}})
    assert r.status_code == 400 and "Name der Karte" in r.json()["detail"]
    r = api.post(f"/api/v1/hosts/{other}/nics", json={"interface": "ens19", "ipv4": {"mode": "dhcp"}})
    assert r.status_code == 200 and db.get_job(r.json()["job_id"])["params"]["interface"] == "ens19"
    assert api.post(f"/api/v1/hosts/{other}/nics/remove", json={}).status_code == 400


def test_proxmox_plan_rebuild(app, api, pve):
    db = app.state.db
    r = api.post("/api/v1/plans", json={"hostname": "app07", "method": "proxmox", "profile": "ubuntu-24.04",
                                        "network": {"ipv4": {"mode": "dhcp"}},
                                        "proxmox": {"node": "pve1", "template": 9000}})
    assert r.status_code == 200, r.text
    pid = r.json()["plan_id"]
    for _ in range(100):
        if db.get_plan(pid)["status"] == "installiert":
            break
        time.sleep(0.1)
    assert db.get_plan(pid)["status"] == "installiert" and 123 in pve.vms
    r = api.post(f"/api/v1/plans/{pid}/rebuild", json={"confirm_name": "falsch"})
    assert r.status_code == 400 and "exakt eingeben" in r.json()["detail"] and 123 in pve.vms
    r = api.post(f"/api/v1/plans/{pid}/rebuild", json={"confirm_name": "app07"})
    assert r.status_code == 200 and "Alte VM 123" in r.json()["message"]
    for _ in range(100):
        row = db.get_plan(pid)
        if row["status"] == "installiert" and row["plan"]["proxmox"].get("vmid") == 124:
            break
        time.sleep(0.1)
    assert db.get_plan(pid)["plan"]["proxmox"]["vmid"] == 124 and 123 not in pve.vms


def test_issues_fix_draft_cron_baseline_health(app, client, api, web, tmp_path):
    from test_cron import fake_root
    from test_health import cert, report
    db = app.state.db
    hid, a = agent_client(app, client, "fw01")
    rep = report("fw01", failed=["e2scrub_all.service"], certs=[cert(10)])
    rep["net"] = {"interfaces": [], "routes": [], "listening": [
        {"proto": "tcp", "address": "0.0.0.0", "port": 22, "process": "sshd"},
        {"proto": "tcp", "address": "0.0.0.0", "port": 443, "process": "nginx"}],
        "firewall": {"type": "ufw", "active": False}}
    rep["cron"] = agent.get_cron(str(fake_root(tmp_path)))
    assert a.post("/api/v1/agent/report", json=rep).status_code == 200

    # Auffälligkeiten mit Fix-Schlüssel -> Entwurf -> ausführen
    data = api.get(f"/api/v1/hosts/{hid}/issues").json()
    assert any(i["fix"] == "firewall_on" for i in data["issues"])
    assert any(c["check_id"] == "firewall" and c["fix"] == "firewall_on" for c in data["baseline"])
    r = api.post(f"/api/v1/hosts/{hid}/fix", json={"key": "firewall_on"})
    assert r.status_code == 200 and r.json()["status"] == "draft" and r.json()["type"] == "firewall_enable"
    jid = r.json()["job_id"]
    assert db.get_job(jid)["params"]["ports"] == [{"port": 22, "proto": "tcp"}, {"port": 443, "proto": "tcp"}]
    assert a.get("/api/v1/agent/jobs").json()["jobs"] == []
    assert api.post(r.json()["run"]).status_code == 200 and db.get_job(jid)["status"] == "pending"
    r = api.post(f"/api/v1/hosts/{hid}/fix", json={"key": "rm -rf"})
    assert r.status_code == 400 and "keinen automatischen Fix" in r.json()["detail"]

    # Cron
    cron = api.get(f"/api/v1/hosts/{hid}/cron").json()
    assert cron["cron_edit"] is False
    e = next(x for x in cron["entries"] if "backup.sh" in x["command"])
    r = api.post(f"/api/v1/hosts/{hid}/cron/{e['id']}", json={"action": "schedule", "schedule": "0 4 * * 0"})
    assert r.status_code == 200
    assert db.get_job(r.json()["job_id"])["params"] == {"id": e["id"], "source": "/etc/cron.d/backup",
                                                        "action": "schedule", "schedule": "0 4 * * 0"}
    assert api.post(f"/api/v1/hosts/{hid}/cron/{e['id']}", json={"action": "schedule",
                                                                 "schedule": "jeden Tag"}).status_code == 400
    r = api.post(f"/api/v1/hosts/{hid}/cron/{e['id']}", json={"action": "command", "command": "id"})
    assert r.status_code == 409 and "gesperrt" in r.json()["detail"]
    assert api.post(f"/api/v1/hosts/{hid}/cron/{e['id']}", json={"action": "kaputt"}).status_code == 400
    assert api.post(f"/api/v1/hosts/{hid}/cron/nix", json={"action": "disable"}).status_code == 404
    groups = api.get("/api/v1/cron").json()
    assert any("backup.sh" in g["command"] and g["hosts"][0]["hostname"] == "fw01" for g in groups)
    assert not any("logrotate" in g["command"] for g in groups)

    # Grundcheck: Ausnahme mit Begründung
    before = api.get(f"/api/v1/hosts/{hid}/baseline").json()
    assert next(c for c in before["checks"] if c["id"] == "firewall")["status"] == "fail"
    r = api.post(f"/api/v1/hosts/{hid}/baseline/exceptions", json={"check_id": "firewall", "reason": " "})
    assert r.status_code == 400 and "Begründung" in r.json()["detail"]
    assert api.post(f"/api/v1/hosts/{hid}/baseline/exceptions",
                    json={"check_id": "gibtsnicht", "reason": "x"}).status_code == 404
    r = api.post(f"/api/v1/hosts/{hid}/baseline/exceptions", json={"check_id": "firewall", "reason": "pfSense davor"})
    assert r.status_code == 200 and r.json()["score"] > before["score"]
    assert next(c for c in api.get(f"/api/v1/hosts/{hid}/baseline").json()["checks"]
                if c["id"] == "firewall")["excepted"] == "pfSense davor"
    fleet = api.get("/api/v1/baseline").json()
    assert fleet["exceptions"][0]["reason"] == "pfSense davor" and fleet["hosts"][0]["id"] == hid
    assert any(c["id"] == "firewall" and c["enabled"] for c in fleet["checks"])
    assert not any(c["check_id"] == "firewall" for c in api.get(f"/api/v1/hosts/{hid}/issues").json()["baseline"])
    assert api.delete(f"/api/v1/hosts/{hid}/baseline/exceptions/firewall").json()["score"] == before["score"]

    # Betriebszustand: ignorieren und wieder melden
    health = api.get(f"/api/v1/hosts/{hid}/health").json()
    assert any(i["key"] == "unit:e2scrub_all.service" and not i["ignored"] for i in health["issues"])
    assert db.get_host(hid)["health_crit"] == 1
    r = api.post(f"/api/v1/hosts/{hid}/health/ignore", json={"key": "unit:e2scrub_all.service"})
    assert r.status_code == 200 and db.get_host(hid)["health_crit"] == 0
    assert any(i["key"] == "unit:e2scrub_all.service" and i["ignored"]
               for i in api.get(f"/api/v1/hosts/{hid}/health").json()["issues"])
    api.post(f"/api/v1/hosts/{hid}/health/ignore", json={"key": "unit:e2scrub_all.service", "ignored": False})
    assert db.get_host(hid)["health_crit"] == 1
    certs = api.get("/api/v1/certs?q=web01.lan").json()
    assert certs[0]["hostname"] == "fw01" and api.get("/api/v1/certs?q=nirgends").json() == []

    v, o = tokens(app, web)
    assert v.post(f"/api/v1/hosts/{hid}/health/ignore", json={"key": "x"}).status_code == 403
    assert v.post(f"/api/v1/hosts/{hid}/fix", json={"key": "reboot"}).status_code == 403
    assert v.get(f"/api/v1/hosts/{hid}/issues").status_code == 200
    assert o.post(f"/api/v1/hosts/{hid}/baseline/exceptions",
                  json={"check_id": "ntp", "reason": "intern"}).status_code == 200


def test_inventory_overviews_categories_files_minversions(app, client, api, web):
    db = app.state.db
    hid, a = agent_client(app, client, "web01")
    rep = make_report("web01", reboot=True,
                      packages=[{"name": "nginx", "version": "1.24.0", "arch": "amd64"},
                                {"name": "openssl", "version": "3.0.13-0ubuntu3.1", "arch": "amd64"}])
    rep["services"] = [{"name": "nginx.service", "active": "active", "sub": "running", "enabled": "enabled"}]
    a.post("/api/v1/agent/report", json=rep)

    k = api.get("/api/v1/kernels").json()
    assert k["kernels"][0]["kernel"] == "6.8.0-45-generic" and k["reboot_required"] == [{"id": hid,
                                                                                          "hostname": "web01"}]
    assert api.get("/api/v1/services/nginx.service").json()[0]["hostname"] == "web01"
    assert api.get("/api/v1/services/gibtsnicht").status_code == 404
    assert any(s["name"] == "nginx.service" for s in api.get(f"/api/v1/hosts/{hid}/services").json()["services"])
    for path in ("software", "files", "vulns", "history", "inventory-events"):
        assert api.get(f"/api/v1/hosts/{hid}/{path}").status_code == 200, path

    # Software-Kategorien
    r = api.post("/api/v1/software/categories", json={"name": "Eigene", "patterns": ["openssl"], "sort_order": 1})
    assert r.status_code == 200, r.text
    sw = api.get("/api/v1/software?category=Eigene").json()
    assert sw["software"][0]["name"] == "openssl" and sw["software"][0]["hostname"] == "web01"
    assert any(c["name"] == "Eigene" for c in api.get("/api/v1/software/categories").json())
    assert any(s["category"] == "Eigene" for s in api.get(f"/api/v1/hosts/{hid}/software").json()["software"])
    assert api.post("/api/v1/software/categories", json={"name": " "}).status_code == 400
    assert api.post("/api/v1/software/categories", json={"name": "Eigene2", "original": "Eigene",
                                                         "patterns": "nginx"}).status_code == 200
    assert not db.query("SELECT 1 FROM categories WHERE name = 'Eigene'")
    assert api.delete("/api/v1/software/categories/Eigene2").status_code == 200
    assert api.delete("/api/v1/software/categories/Eigene2").status_code == 404
    assert isinstance(api.get("/api/v1/software/added").json(), list)

    # überwachte Dateien
    r = api.put("/api/v1/files/patterns", json={"patterns": ["/etc/ssh/sshd_config", "/root/.ssh/id_rsa"]})
    assert r.status_code == 400
    r = api.put("/api/v1/files/patterns", json={"patterns": "/etc/ssh/sshd_config\n/etc/nginx/*.conf"})
    assert r.status_code == 200 and r.json()["custom"]
    assert api.get("/api/v1/files/patterns").json()["patterns"] == ["/etc/ssh/sshd_config", "/etc/nginx/*.conf"]
    assert api.get("/api/v1/files").json()["custom"] is True
    assert api.delete("/api/v1/files/patterns").json()["custom"] is False
    assert api.get("/api/v1/files/patterns").json()["custom"] is False

    # Mindestversion: Betroffene aktualisieren
    r = api.post("/api/v1/min-versions", json={"package": "openssl", "min_version": "3.0.13-0ubuntu3.4"})
    rule = r.json()["id"] if "id" in r.json() else api.get("/api/v1/min-versions").json()[0]["id"]
    r = api.post(f"/api/v1/min-versions/{rule}/upgrade")
    assert r.status_code == 200 and r.json()["count"] == 1
    assert db.get_job(r.json()["jobs"][0]["job_id"])["params"]["packages"] == ["openssl"]
    assert api.post("/api/v1/min-versions/999/upgrade").status_code == 404

    v, o = tokens(app, web)
    assert v.get("/api/v1/accounts").status_code == 200 and v.get("/api/v1/kernels").status_code == 200
    assert o.post("/api/v1/software/categories", json={"name": "X"}).status_code == 403
    assert o.put("/api/v1/files/patterns", json={"patterns": "/etc/x"}).status_code == 403


def test_provisioning_machines(app, api, web):
    db = app.state.db
    r = api.post("/api/v1/provisioning/machines", json={"mac": "52-54-00-AA-BB-CC", "hostname": "DB01",
                                                        "profile": "ubuntu-24.04"})
    assert r.status_code == 200, r.text
    assert r.json()["mac"] == "52:54:00:aa:bb:cc" and r.json()["hostname"] == "db01"
    assert api.post("/api/v1/provisioning/machines", json={"mac": "kaputt", "hostname": "x"}).status_code == 400
    assert api.post("/api/v1/provisioning/machines", json={"mac": "52:54:00:00:00:01",
                                                           "hostname": "a_b"}).status_code == 400
    assert api.post("/api/v1/provisioning/machines", json={"mac": "52:54:00:00:00:01", "hostname": "ab",
                                                           "profile": "gibtsnicht"}).status_code == 400
    assert [m["hostname"] for m in api.get("/api/v1/provisioning/machines").json()] == ["db01"]
    assert api.post("/api/v1/provisioning/machines/52:54:00:aa:bb:cc/reinstall").json()["reinstall"] == 1
    r = api.post("/api/v1/provisioning/machines/52:54:00:aa:bb:cc/reinstall", json={"enable": False})
    assert r.json()["reinstall"] == 0
    assert api.post("/api/v1/provisioning/machines/52:54:00:00:00:09/reinstall").status_code == 404
    assert api.delete("/api/v1/provisioning/machines/52:54:00:aa:bb:cc").status_code == 200
    assert db.list_machines() == []
    assert api.delete("/api/v1/provisioning/machines/52:54:00:aa:bb:cc").status_code == 404
    v, _ = tokens(app, web)
    assert v.get("/api/v1/provisioning/machines").status_code == 403


def test_plan_reinstall_and_desired_state(app, client, api, web):
    db = app.state.db
    # USB/ISO: neues Einmal-Token
    r = api.post("/api/v1/plans", json={"hostname": "iso01", "method": "iso", "profile": "ubuntu-24.04",
                                        "network": {"ipv4": {"mode": "dhcp"}}})
    pid, token = r.json()["plan_id"], r.json()["enroll_token"]
    r = api.post(f"/api/v1/plans/{pid}/reinstall")
    assert r.status_code == 200 and r.json()["enroll_token"].startswith("pl_") and r.json()["enroll_token"] != token
    assert "USB-Stick" in r.json()["message"]
    # PXE: Maschine wird vorgemerkt
    mac = "52:54:00:aa:00:09"
    pid = api.post("/api/v1/plans", json={"hostname": "pxe01", "method": "pxe", "mac": mac, "profile": "ubuntu-24.04",
                                          "network": {"ipv4": {"mode": "dhcp"}}}).json()["plan_id"]
    db.set_machine_reinstall(mac, False)
    assert "PXE" in api.post(f"/api/v1/plans/{pid}/reinstall").json()["message"]
    assert db.get_machine(mac)["reinstall"]
    assert api.post("/api/v1/plans/9999/reinstall").status_code == 404
    assert api.post("/api/v1/plans/9999/rebuild").status_code == 404
    assert api.post(f"/api/v1/plans/{pid}/rebuild").status_code == 404           # kein Proxmox

    # bestehender Host: Soll-Zustand vergleichen und anwenden
    hid, a = agent_client(app, client, "web01")
    a.post("/api/v1/agent/report", json=make_report("web01"))
    r = api.post("/api/v1/plans", json={"hostname": "web01", "method": "agent", "host_id": hid,
                                        "profile": "ubuntu-24.04", "packages": ["htop"],
                                        "users": [{"name": "ops", "password": "Sehr-geheim-1", "sudo": True}],
                                        "network": {"ipv4": {"mode": "dhcp"}, "ipv6": {"mode": "auto"}}})
    plan_id = r.json()["plan_id"]
    assert api.post(f"/api/v1/plans/{plan_id}/reinstall").status_code == 404      # bestehender Host
    d = api.get(f"/api/v1/hosts/{hid}/desired").json()
    assert d["plan_id"] == plan_id and any(p["name"] == "htop" and not p["ok"] for p in d["comparison"]["packages"])
    r = api.post(f"/api/v1/hosts/{hid}/apply/packages")
    assert r.status_code == 200, r.text
    assert "htop" in db.get_job(r.json()["job_ids"][0])["params"]["packages"]
    r = api.post(f"/api/v1/hosts/{hid}/apply/users")
    assert r.status_code == 200 and db.get_job(r.json()["job_ids"][0])["type"] == "user_ensure"
    r = api.post(f"/api/v1/hosts/{hid}/apply/network")
    assert r.status_code == 200 and db.get_job(r.json()["job_ids"][0])["type"] == "network_apply"
    assert api.post(f"/api/v1/hosts/{hid}/apply/alles").status_code == 404
    api.patch(f"/api/v1/hosts/{hid}", json={"update_lock": True, "update_lock_reason": "Abschluss"})
    r = api.post(f"/api/v1/hosts/{hid}/apply/packages")
    assert r.status_code == 409 and "Abschluss" in r.json()["detail"]

    v, o = tokens(app, web)
    vd = v.get(f"/api/v1/hosts/{hid}/desired").json()
    assert all(u["user"]["password_hash"] in ("***", "") for u in vd["comparison"]["users"])
    assert v.post(f"/api/v1/hosts/{hid}/apply/users").status_code == 403
    assert o.post(f"/api/v1/hosts/{hid}/apply/users").status_code == 200
