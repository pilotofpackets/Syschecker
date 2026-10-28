import copy

from fastapi.testclient import TestClient

from conftest import enroll, make_report


def inv_report(name="web01", ip="10.0.0.5", extra_user=None, admin_bob=False, port_8080=False, dns=None,
               services=None):
    r = make_report(name, packages=[
        {"name": "nginx", "version": "1.24.0-2ubuntu7", "arch": "amd64", "manual": True, "added": True},
        {"name": "postgresql-16", "version": "16.4-1", "arch": "amd64", "manual": True, "added": True},
        {"name": "bash", "version": "5.2-1", "arch": "amd64", "manual": False, "added": False},
    ], updates=[])
    users = [
        {"name": "root", "uid": 0, "gid": 0, "home": "/root", "shell": "/bin/bash", "groups": ["root"],
         "system": False, "login": True, "admin": True, "password": "locked", "ssh_keys": []},
        {"name": "alice", "uid": 1000, "gid": 1000, "home": "/home/alice", "shell": "/bin/bash",
         "groups": ["alice", "sudo"], "system": False, "login": True, "admin": True, "password": "set",
         "ssh_keys": [{"type": "ssh-ed25519", "fingerprint": "SHA256:abc", "comment": "alice@laptop"}]},
        {"name": "bob", "uid": 1001, "gid": 1001, "home": "/home/bob", "shell": "/bin/bash", "groups": ["bob"],
         "system": False, "login": True, "admin": admin_bob, "password": "set", "ssh_keys": []},
        {"name": "www-data", "uid": 33, "gid": 33, "home": "/var/www", "shell": "/usr/sbin/nologin",
         "groups": ["www-data"], "system": True, "login": False, "admin": False, "password": "locked", "ssh_keys": []},
    ]
    if extra_user:
        users.append(extra_user)
    r["users"] = users
    r["services"] = services if services is not None else [
        {"name": "ssh", "enabled": "enabled", "preset": "enabled", "active": "active", "sub": "running"},
        {"name": "nginx", "enabled": "enabled", "preset": "enabled", "active": "active", "sub": "running"},
        {"name": "cups", "enabled": "disabled", "preset": "enabled", "active": "inactive", "sub": "dead"},
    ]
    listening = [{"proto": "tcp", "address": "0.0.0.0", "port": 22, "process": "sshd", "loopback": False},
                 {"proto": "tcp", "address": "127.0.0.1", "port": 5432, "process": "postgres", "loopback": True}]
    if port_8080:
        listening.append({"proto": "tcp", "address": "0.0.0.0", "port": 8080, "process": "python3", "loopback": False})
    r["net"] = {
        "interfaces": [
            {"name": "lo", "kind": "loopback", "mac": "00:00:00:00:00:00", "state": "unknown",
             "addresses": [{"family": "inet", "address": "127.0.0.1", "prefix": 8, "scope": "host"}]},
            {"name": "eth0", "kind": "physical", "mac": "52:54:00:aa:bb:01", "state": "up", "mtu": 1500,
             "driver": "virtio_net", "speed_mbps": 1000,
             "addresses": [{"family": "inet", "address": ip, "prefix": 24, "scope": "global", "dynamic": True}]},
            {"name": "docker0", "kind": "bridge", "mac": "02:42:00:00:00:01", "state": "up",
             "addresses": [{"family": "inet", "address": "172.17.0.1", "prefix": 16, "scope": "global"}]},
        ],
        "routes": [{"dst": "default", "gateway": "10.0.0.1", "dev": "eth0", "family": "inet"}],
        "dns": dns or {"servers": ["10.0.0.1"], "search": ["lan"], "resolver": "systemd-resolved"},
        "listening": listening,
    }
    return r


def agent(app, token):
    c = TestClient(app)
    c.headers["Authorization"] = f"Bearer {token}"
    return c


def test_inventory_stored_and_pages(app, client, web, api):
    creds = enroll(client, "web01")
    agent(app, creds["agent_token"]).post("/api/v1/agent/report", json=inv_report())
    hid = creds["host_id"]
    host = api.get("/api/v1/hosts").json()[0]
    assert host["added_count"] == 2 and host["admin_count"] == 2 and host["service_count"] == 3
    for tab, needle in (("software", "postgresql-16"), ("services", "cups"), ("accounts", "www-data"),
                        ("network", "virtio_net"), ("changes", "Konten, Dienste")):
        page = web.get(f"/hosts/{hid}?tab={tab}").text
        assert needle in page, tab
    # Kategorien: nginx -> Webserver, postgresql-16 -> Datenbank
    sw = web.get("/software").text
    assert "Webserver / Proxy" in sw and "postgresql-16" in sw
    assert "nginx" in web.get("/software?view=added").text
    acc = web.get("/accounts?filter=all").text
    assert "alice" in acc and "www-data" in acc and "SHA256:abc" in acc
    net = web.get("/network").text
    assert "10.0.0.0/24" in net and "172.17.0.1" not in net          # Docker-Bridge ausgeblendet
    assert "172.17.0.1" in web.get("/network?show_virtual=1").text
    s = web.get("/search?q=52:54:00:aa").text
    assert "web01" in s
    assert "nginx" in web.get("/services/nginx").text


def test_duplicate_ip_and_docker_bridge_not_duplicate(app, client, api, web):
    a = enroll(client, "web01")
    b = enroll(client, "web02")
    agent(app, a["agent_token"]).post("/api/v1/agent/report", json=inv_report("web01", ip="10.0.0.5"))
    agent(app, b["agent_token"]).post("/api/v1/agent/report", json=inv_report("web02", ip="10.0.0.5"))
    issues = api.get(f"/api/v1/hosts/{a['host_id']}").json()["issues"]
    msgs = [i["message"] for i in issues if i["kind"] == "duplicate_ip"]
    assert msgs == ["IP-Adresse 10.0.0.5 wird auch von web02 verwendet"]   # 172.17.0.1 nicht
    assert "Doppelt vergebene IP-Adressen: 10.0.0.5" in web.get("/network").text


def test_inventory_change_events_and_notifications(app, client, api):
    creds = enroll(client, "web01")
    a = agent(app, creds["agent_token"])
    a.post("/api/v1/agent/report", json=inv_report())
    eve = {"name": "eve", "uid": 1002, "gid": 1002, "home": "/home/eve", "shell": "/bin/bash", "groups": ["eve"],
           "system": False, "login": True, "admin": False, "password": "empty",
           "ssh_keys": [{"type": "ssh-rsa", "fingerprint": "SHA256:evil", "comment": "x"}]}
    resp = a.post("/api/v1/agent/report", json=inv_report(ip="10.0.0.6", extra_user=eve, admin_bob=True,
                                                          port_8080=True)).json()
    kinds = {e["kind"] for e in resp["changes"]["events"]}
    assert {"user_added", "admin_added", "ssh_key_added", "port_opened"} <= kinds
    rows = app.state.db.query("SELECT kind, name, action FROM inventory_events")
    got = {(r["kind"], r["action"]) for r in rows}
    assert {("user", "added"), ("admin", "added"), ("ssh_key", "added"), ("port", "added"), ("ip", "added"),
            ("ip", "removed")} <= got
    issues = api.get(f"/api/v1/hosts/{creds['host_id']}").json()["issues"]
    assert any("eve hat ein leeres Passwort" in i["message"] for i in issues)


def test_profile_checks_users_admins_services_dns(app, client, api):
    api.put("/api/v1/profiles/web", json={
        "os_id": "ubuntu", "required_users": "deploy\n", "forbidden_users": "bob\n", "allowed_admins": "alice\n",
        "required_services": "ssh\nchrony\n", "forbidden_services": "nginx\n", "expected_dns": "10.0.0.53\n"})
    creds = enroll(client, "web01", profile="web")
    agent(app, creds["agent_token"]).post("/api/v1/agent/report", json=inv_report(admin_bob=True))
    msgs = {i["message"] for i in api.get(f"/api/v1/hosts/{creds['host_id']}").json()["issues"]}
    assert "Benutzerkonto deploy fehlt" in msgs
    assert "Unerwünschtes Benutzerkonto bob vorhanden" in msgs
    assert "bob hat Admin-Rechte, ist aber nicht freigegeben" in msgs
    assert "Dienst chrony fehlt" in msgs
    assert "Unerwünschter Dienst nginx ist aktiv/aktiviert" in msgs
    assert any(m.startswith("DNS-Server 10.0.0.1 statt 10.0.0.53") for m in msgs)


def test_service_peer_comparison(app, client, web):
    hosts = []
    for i in range(4):
        creds = enroll(client, f"web0{i}")
        svcs = [{"name": "ssh", "enabled": "enabled", "active": "active", "sub": "running"},
                {"name": "chrony", "enabled": "enabled", "active": "active", "sub": "running"}]
        if i == 0:
            svcs = [svcs[0], {"name": "telnetd", "enabled": "enabled", "active": "active", "sub": "running"}]
        agent(app, creds["agent_token"]).post("/api/v1/agent/report",
                                              json=inv_report(f"web0{i}", ip=f"10.0.0.{10 + i}", services=svcs))
        hosts.append(creds["host_id"])
    page = web.get(f"/hosts/{hosts[0]}?tab=services").text
    assert "Nur hier aktiviert" in page and "telnetd" in page and "chrony" in page
    drift = web.get("/drift").text
    assert "Dienste-Abgleich" in drift and "telnetd" in drift


def test_category_editing_recomputes(app, client, web):
    creds = enroll(client, "web01")
    agent(app, creds["agent_token"]).post("/api/v1/agent/report", json=inv_report())
    r = web.post("/software/categories", data={"name": "Eigene", "patterns": "bash\n", "sort_order": "1"},
                 follow_redirects=False)
    assert "msg=" in r.headers["location"]
    rows = app.state.db.query("SELECT name FROM host_software WHERE category = 'Eigene'")
    assert [r["name"] for r in rows] == ["bash"]


def test_old_agent_without_inventory_still_works(app, client, web):
    creds = enroll(client, "old01")
    agent(app, creds["agent_token"]).post("/api/v1/agent/report", json=make_report("old01"))
    for tab in ("software", "services", "accounts", "network"):
        assert web.get(f"/hosts/{creds['host_id']}?tab={tab}").status_code == 200
    assert web.get("/network").status_code == 200 and web.get("/accounts").status_code == 200


def test_stats_dashboard(app, client, web):
    for i, (ver, kernel) in enumerate((("24.04", "6.8.0-45-generic"), ("24.04", "6.8.0-48-generic"),
                                       ("22.04", "5.15.0-122-generic"))):
        creds = enroll(client, f"h{i}")
        r = inv_report(f"h{i}", ip=f"10.0.0.{20 + i}")
        r["os"]["version_id"] = ver
        r["os"]["pretty_name"] = f"Ubuntu {ver} LTS"
        r["kernel"]["release"] = kernel
        if i == 0:
            r["updates"] = [{"name": "openssl", "current_version": "3.0.13-0ubuntu3.1", "new_version": "3.0.13-0ubuntu3.4",
                             "arch": "amd64", "source": "noble-security", "security": True}]
        agent(app, creds["agent_token"]).post("/api/v1/agent/report", json=r)
    page = web.get("/dashboard").text
    assert "verschiedene Kernel" in page and "Ubuntu 24.04 LTS" in page and "6.8.0-48-generic" in page
    assert ">3</div><div class=\"label\">Hosts" in page.replace("\n", "").replace("  ", "")
    assert "Software-Kategorien" in page and "Webserver / Proxy" in page
    # ausstehende Updates mit Sicherheitsmarke; leere Verteilungen (keine Container) entfallen
    assert 'href="/packages/openssl"' in page and 'badge crit">Sicherheit' in page
    assert "Container-Images</h2>" not in page and "Verteilung" in page
