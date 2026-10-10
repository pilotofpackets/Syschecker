import yaml
from fastapi.testclient import TestClient

from conftest import enroll, make_report


def agent_client(app, token):
    c = TestClient(app)
    c.headers["Authorization"] = f"Bearer {token}"
    return c


def test_enroll_rejects_bad_token(client):
    r = client.post("/api/v1/agent/enroll", json={"enroll_token": "wrong", "machine_id": "x", "hostname": "x"})
    assert r.status_code == 403


def test_enroll_report_and_query(app, client, api):
    creds = enroll(client, profile="ubuntu-24.04")
    agent = agent_client(app, creds["agent_token"])
    r = agent.post("/api/v1/agent/report", json=make_report())
    assert r.status_code == 200 and r.json()["ok"]

    hosts = api.get("/api/v1/hosts").json()
    assert len(hosts) == 1
    h = hosts[0]
    assert h["hostname"] == "web01" and h["update_count"] == 1 and h["security_count"] == 1
    assert h["status"] == "online" and h["profile"] == "ubuntu-24.04"

    detail = api.get(f"/api/v1/hosts/{h['id']}").json()
    assert "token_hash" not in detail
    kinds = {i["kind"] for i in detail["issues"]}
    # Default-Profil verlangt openssh-server, chrony, unattended-upgrades
    assert {"missing", "security"} <= kinds

    pkg = api.get("/api/v1/packages/openssl").json()
    assert pkg["installed"][0]["new_version"] == "3.0.13-0ubuntu3.4"


def test_reenroll_same_machine_keeps_host(app, client, api):
    first = enroll(client)
    # mit dem bisherigen Token: gleicher Host, neues Token, altes ungültig
    r = client.post("/api/v1/agent/enroll", json={"enroll_token": "enroll-123", "machine_id": "web01-mid",
                                                  "hostname": "web01", "previous_token": first["agent_token"]})
    second = r.json()
    assert first["host_id"] == second["host_id"] and not second.get("pending")
    assert first["agent_token"] != second["agent_token"]
    r = agent_client(app, first["agent_token"]).post("/api/v1/agent/report", json=make_report())
    assert r.status_code == 401


def test_reenroll_without_old_token_needs_approval(app, client, web, api):
    """Wer nur Registrierungs-Token und Machine-ID kennt, kann einen Host nicht übernehmen."""
    first = enroll(client)
    r = client.post("/api/v1/agent/enroll", json={"enroll_token": "enroll-123", "machine_id": "web01-mid",
                                                  "hostname": "boese"})
    taken = r.json()
    assert taken["pending"] is True
    # der echte Agent arbeitet weiter, der neue bekommt nichts
    assert agent_client(app, first["agent_token"]).post("/api/v1/agent/report", json=make_report()).status_code == 200
    assert agent_client(app, taken["agent_token"]).get("/api/v1/agent/jobs").json()["jobs"] == []
    assert "bekannter Host" in web.get("/").text or "boese" in web.get("/").text


def test_package_events(app, client, api):
    creds = enroll(client)
    agent = agent_client(app, creds["agent_token"])
    agent.post("/api/v1/agent/report", json=make_report())
    new_pkgs = [
        {"name": "openssl", "version": "3.0.13-0ubuntu3.4", "arch": "amd64"},
        {"name": "nginx", "version": "1.24.0-2ubuntu7", "arch": "amd64"},
    ]
    r = agent.post("/api/v1/agent/report", json=make_report(packages=new_pkgs, updates=[]))
    ch = r.json()["changes"]
    assert (ch["installed"], ch["removed"], ch["changed"]) == (1, 1, 1)
    events = api.get(f"/api/v1/hosts/{creds['host_id']}/events").json()
    assert {e["action"] for e in events} == {"installed", "removed", "changed"}


def test_job_lifecycle(app, client, api):
    creds = enroll(client)
    agent = agent_client(app, creds["agent_token"])
    agent.post("/api/v1/agent/report", json=make_report())

    bad = api.post(f"/api/v1/hosts/{creds['host_id']}/jobs", json={"type": "install", "params": {"packages": ["$(id)"]}})
    assert bad.status_code == 400
    bad = api.post(f"/api/v1/hosts/{creds['host_id']}/jobs", json={"type": "shell", "params": {}})
    assert bad.status_code == 400

    job_id = api.post(f"/api/v1/hosts/{creds['host_id']}/jobs",
                      json={"type": "upgrade", "params": {"security_only": True}}).json()["job_id"]
    jobs = agent.get("/api/v1/agent/jobs").json()["jobs"]
    assert jobs == [{"id": job_id, "type": "upgrade", "params": {"security_only": True}}]
    assert agent.get("/api/v1/agent/jobs").json()["jobs"] == []  # nur einmal ausgeliefert

    r = agent.post(f"/api/v1/agent/jobs/{job_id}", json={"status": "success", "exit_code": 0, "output": "done"})
    assert r.status_code == 200
    job = api.get(f"/api/v1/jobs/{job_id}").json()
    assert job["status"] == "success" and job["output"] == "done"


def test_other_host_cannot_finish_job(app, client, api):
    a = enroll(client, "a")
    b = enroll(client, "b")
    job_id = api.post(f"/api/v1/hosts/{a['host_id']}/jobs", json={"type": "refresh"}).json()["job_id"]
    agent_client(app, a["agent_token"]).get("/api/v1/agent/jobs")
    r = agent_client(app, b["agent_token"]).post(f"/api/v1/agent/jobs/{job_id}", json={"status": "success"})
    assert r.status_code == 404


def test_bulk_jobs_target_security(app, client, api):
    for name, ups in (("a", None), ("b", [])):
        creds = enroll(client, name)
        agent_client(app, creds["agent_token"]).post("/api/v1/agent/report", json=make_report(name, updates=ups))
    r = api.post("/api/v1/jobs/bulk", json={"type": "upgrade", "target": "security"})
    assert r.json()["hosts"] == ["a"]


def test_fleet_version_spread(app, client, api):
    for name, ver in (("a", "1.0-1"), ("b", "1.0-2"), ("c", "1.0-2")):
        creds = enroll(client, name)
        agent_client(app, creds["agent_token"]).post("/api/v1/agent/report", json=make_report(
            name, packages=[{"name": "foo", "version": ver, "arch": "amd64"}], updates=[]))
    spread = api.get("/api/v1/drift").json()["version_spread"]
    assert len(spread) == 1
    assert spread[0]["newest"] == "1.0-2" and spread[0]["behind"] == 1


def test_admin_api_requires_auth(client):
    assert client.get("/api/v1/hosts").status_code == 401
    client.headers["Authorization"] = "Bearer nope"
    assert client.get("/api/v1/hosts").status_code == 401


def test_metrics(app, client, api):
    creds = enroll(client)
    agent_client(app, creds["agent_token"]).post("/api/v1/agent/report", json=make_report(reboot=True))
    text = api.get("/api/v1/metrics").text
    assert 'syschecker_host_security_updates{host="web01"' in text
    assert "syschecker_host_reboot_required" in text


# -- Web-UI -------------------------------------------------------------------

def test_web_requires_login(client):
    r = client.get("/", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"].startswith("/login")
    r = client.post("/login", data={"username": "admin", "password": "wrong"})
    assert "falsch" in r.text


def test_web_pages_render(app, client, web):
    creds = enroll(client, profile="ubuntu-24.04")
    agent_client(app, creds["agent_token"]).post("/api/v1/agent/report", json=make_report(reboot=True))
    hid = creds["host_id"]
    pages = ["/", "/packages", "/packages?only_updates=1", "/packages/openssl", "/kernels", "/drift", "/jobs",
             "/profiles", "/profiles/ubuntu-24.04", "/profiles/_new", "/provisioning"]
    pages += [f"/hosts/{hid}?tab={t}" for t in ("overview", "updates", "drift", "packages", "changes", "history", "jobs")]
    for page in pages:
        r = web.get(page)
        assert r.status_code == 200, page
    assert "web01" in web.get("/").text


def test_web_job_and_bulk(app, client, web):
    creds = enroll(client)
    agent_client(app, creds["agent_token"]).post("/api/v1/agent/report", json=make_report())
    r = web.post(f"/hosts/{creds['host_id']}/jobs", data={"type": "install", "packages": "nginx curl"},
                 follow_redirects=False)
    assert r.status_code == 303 and "msg=" in r.headers["location"]
    r = web.post("/bulk", data={"target": "security", "type": "upgrade"}, follow_redirects=False)
    assert "1%20Job" in r.headers["location"]
    r = web.get("/jobs")
    assert "Pakete installieren" in r.text


def test_web_csrf_origin_check(web):
    r = web.post("/bulk", data={"target": "all", "type": "reboot"}, headers={"Origin": "https://evil.example"})
    assert r.status_code == 403


def test_web_profile_create_hashes_password(web, api):
    r = web.post("/profiles/_new", data={"new_name": "web", "os_id": "ubuntu", "os_version": "24.04",
                                         "password": "geheim", "ssh_keys": "ssh-ed25519 AAAA test@x\n",
                                         "extra_packages": "nginx, curl", "storage_layout": "direct"},
                 follow_redirects=False)
    assert r.status_code == 303
    prof = api.get("/api/v1/profiles/web").json()
    assert prof["install"]["password_hash"].startswith("$6$")
    assert prof["install"]["extra_packages"] == ["nginx", "curl"]
    # Speichern ohne Passwort behält den Hash
    web.post("/profiles/web", data={"os_id": "ubuntu", "description": "x"})
    assert api.get("/api/v1/profiles/web").json()["install"]["password_hash"] == prof["install"]["password_hash"]


# -- Provisionierung ----------------------------------------------------------

def test_provisioning_token_required(client):
    assert client.get("/provision/wrong/cloud-init/ubuntu-24.04").status_code == 403
    assert client.get("/install.sh?token=wrong").status_code == 403


def test_autoinstall_user_data(client):
    r = client.get("/provision/enroll-123/nocloud/ubuntu-24.04/usb/user-data")
    assert r.status_code == 200
    assert r.text.startswith("#cloud-config\n")
    data = yaml.safe_load(r.text)["autoinstall"]
    assert data["version"] == 1
    assert data["shutdown"] == "poweroff"
    assert data["identity"]["hostname"] == "ubuntu"
    assert data["keyboard"]["layout"] == "de"
    assert any("late.sh" in c for c in data["late-commands"])
    # ohne Passwort: Konto gesperrt, sudo ohne Passwort richtet late.sh ein
    assert data["identity"]["password"] == "!"
    late = client.get("/provision/enroll-123/late.sh?profile=ubuntu-24.04&mac=usb").text
    assert "NOPASSWD" in late
    assert client.get("/provision/enroll-123/nocloud/ubuntu-24.04/usb/meta-data").status_code == 200


def test_pxe_flow_with_registered_machine(client, web):
    web.post("/provisioning/machines", data={"mac": "52-54-00-AA-BB-CC", "hostname": "db01", "profile": "ubuntu-24.04"})
    r = client.get("/provision/enroll-123/ipxe?mac=52:54:00:aa:bb:cc")
    assert r.text.startswith("#!ipxe") and "autoinstall" in r.text
    assert "nocloud/ubuntu-24.04/52:54:00:aa:bb:cc/" in r.text

    ud = yaml.safe_load(client.get("/provision/enroll-123/nocloud/ubuntu-24.04/52:54:00:aa:bb:cc/user-data").text)
    assert ud["autoinstall"]["identity"]["hostname"] == "db01"
    assert ud["autoinstall"]["shutdown"] == "reboot"

    assert client.get("/provision/enroll-123/hostname?mac=52:54:00:aa:bb:cc").text.strip() == "db01"
    late = client.get("/provision/enroll-123/late.sh?profile=ubuntu-24.04&mac=52:54:00:aa:bb:cc").text
    assert "syschecker-agent" in late and "enroll_token = $TOKEN" in late

    client.post("/provision/enroll-123/done?profile=ubuntu-24.04&mac=52:54:00:aa:bb:cc&hostname=db01")
    r = client.get("/provision/enroll-123/ipxe?mac=52:54:00:aa:bb:cc")
    assert "exit" in r.text and "autoinstall" not in r.text  # keine Installationsschleife

    web.post("/provisioning/machines/52:54:00:aa:bb:cc/reinstall", data={"enable": "1"})
    assert "autoinstall" in client.get("/provision/enroll-123/ipxe?mac=52:54:00:aa:bb:cc").text


def test_pxe_entry_without_mac_chains_with_mac(client):
    r = client.get("/provision/enroll-123/ipxe")
    assert r.text.startswith("#!ipxe") and "ipxe?mac=${netX/mac}" in r.text


def test_pxe_unknown_mac_shows_menu(client, web):
    r = client.get("/provision/enroll-123/ipxe?mac=11:22:33:44:55:66")
    assert "menu" in r.text and "--default local" in r.text
    assert client.get("/provision/enroll-123/hostname?profile=ubuntu-24.04&mac=11:22:33:44:55:66").text.strip() \
        == "ubuntu-445566"
    web.post("/provisioning/settings", data={"default_profile": "ubuntu-24.04", "pxe_unknown_action": "install"})
    assert "autoinstall" in client.get("/provision/enroll-123/ipxe?mac=11:22:33:44:55:66").text


def test_cloud_init_and_install_sh(client):
    ci = client.get("/provision/enroll-123/cloud-init/ubuntu-24.04").text
    data = yaml.safe_load(ci)
    assert ci.startswith("#cloud-config")
    assert data["users"][0]["name"] == "admin"
    assert "qemu-guest-agent" in data["packages"]
    assert any("install.sh?token=enroll-123" in " ".join(c) for c in data["runcmd"])

    sh = client.get("/install.sh?token=enroll-123&profile=ubuntu-24.04").text
    assert sh.startswith("#!/bin/sh") and "ENROLL_TOKEN=enroll-123" in sh
    assert client.get("/agent/syschecker_agent.py").status_code == 200
    assert client.get("/agent/../../etc/passwd").status_code == 404
