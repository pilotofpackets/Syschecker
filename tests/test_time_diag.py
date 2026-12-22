"""Logs auf Wunsch (Diagnose-Job) und Zeit/NTP/DNS aus Profil und Bauplan."""

import pytest
import yaml

import syschecker_agent as agent
from conftest import enroll, make_report
from syschecker_server import hostplan
from syschecker_server.api import queue_initial_plan_jobs

POOL = "# Ubuntu\npool ntp.ubuntu.com iburst maxsources 4\nserver 0.pool.ntp.org\nmakestep 1 3\n"


def fake_run(monkeypatch, active=()):
    calls = []

    def run(cmd, timeout=600, env=None, check=False):
        calls.append(cmd)
        if cmd[:2] == ["systemctl", "is-active"]:
            return (0, "active\n", "") if cmd[2] in active else (3, "inactive\n", "")
        if cmd[:2] == ["timedatectl", "show"]:
            return 0, "yes\n", ""
        return 0, "ausgabe von " + cmd[0] + "\n", ""
    monkeypatch.setattr(agent, "run", run)
    return calls


def test_time_set_timesyncd(tmp_path, monkeypatch):
    (tmp_path / "etc/systemd").mkdir(parents=True)
    calls = fake_run(monkeypatch)
    rc, out, _ = agent.time_set({"servers": ["10.0.0.1", "ntp.intern", "bad;rm"], "timezone": "Europe/Berlin",
                                 "_wait": 0}, str(tmp_path))
    conf = (tmp_path / "etc/systemd/timesyncd.conf.d/50-syschecker.conf").read_text()
    assert rc == 0 and "NTP=10.0.0.1 ntp.intern\n" in conf and "FallbackNTP=\n" in conf and "bad" not in conf
    assert ["timedatectl", "set-timezone", "Europe/Berlin"] in calls
    assert ["systemctl", "restart", "systemd-timesyncd"] in calls
    assert "synchronisiert: ja" in out
    with pytest.raises(ValueError):
        agent.time_set({"timezone": "../etc/passwd"}, str(tmp_path))
    with pytest.raises(ValueError):
        agent.time_set({}, str(tmp_path))


def test_time_set_chrony_idempotent(tmp_path, monkeypatch):
    conf = tmp_path / "etc/chrony/chrony.conf"
    conf.parent.mkdir(parents=True)
    conf.write_text(POOL)
    calls = fake_run(monkeypatch, active=("chrony",))
    agent.time_set({"servers": ["10.0.0.1"], "_wait": 0}, str(tmp_path))
    agent.time_set({"servers": ["10.0.0.2", "10.0.0.3"], "_wait": 0}, str(tmp_path))
    text = conf.read_text()
    assert "#syschecker-off# pool ntp.ubuntu.com" in text and "#syschecker-off# server 0.pool" in text
    assert text.count("#syschecker-off# pool") == 1 and text.count("BEGIN syschecker: NTP") == 1
    assert "server 10.0.0.2 iburst\nserver 10.0.0.3 iburst" in text and "10.0.0.1" not in text
    assert "makestep 1 3" in text and ["systemctl", "restart", "chrony"] in calls
    assert agent._strip_ntp_block(text).strip() == POOL.strip()        # rückgängig machbar


def test_diagnose_topics(monkeypatch):
    calls = fake_run(monkeypatch)
    monkeypatch.setattr(agent.shutil, "which", lambda name: "/usr/bin/" + name if name == "timedatectl" else None)
    rc, out, _ = agent.diagnose({"topic": "ntp"})
    assert rc == 0 and "### timedatectl status" in out and "ausgabe von timedatectl" in out
    assert all(c[0] == "timedatectl" for c in calls)                   # fehlende Programme übersprungen
    with pytest.raises(ValueError):
        agent.diagnose({"topic": "rm -rf /"})
    with pytest.raises(ValueError):
        agent.diagnose({"topic": "unit", "unit": "x; reboot"})
    monkeypatch.setattr(agent.shutil, "which", lambda name: "/usr/bin/" + name)
    agent.diagnose({"topic": "unit", "unit": "nginx.service"})
    assert ["journalctl", "-u", "nginx.service", "-n", "80", "--no-pager"] in calls
    # auch erlaubt, wenn der Host per allowed_jobs eingeschränkt ist – time_set dagegen nicht
    status, _, _, _ = agent.execute_job({"type": "diagnose", "params": {"topic": "disk"}}, None,
                                        {"allowed_jobs": "refresh"})
    assert status == "success"
    status, _, out, _ = agent.execute_job({"type": "time_set", "params": {"servers": ["x"]}}, None,
                                          {"allowed_jobs": "refresh"})
    assert status == "failed" and "allowed_jobs" in out


def test_hostplan_helpers():
    assert hostplan.normalize_ntp("10.0.0.1, ntp.intern\n10.0.0.1") == ["10.0.0.1", "ntp.intern"]
    with pytest.raises(hostplan.PlanError):
        hostplan.normalize_ntp("ntp$(id)")
    with pytest.raises(hostplan.PlanError):
        hostplan.normalize_dns("kein-dns")
    profile = {"install": {"ntp_servers": ["p.ntp"], "timezone": "Europe/Berlin", "dns": ["10.0.0.53"],
                           "search": ["intern"]}}
    # Profil hat Vorrang, der Bauplan ergänzt; nur diese Server (keine Standardserver der Distribution)
    assert hostplan.desired_time(profile, {"ntp_servers": ["b.ntp"]}) == {"servers": ["p.ntp", "b.ntp"],
                                                                         "timezone": "Europe/Berlin"}
    assert hostplan.desired_time(profile, {})["servers"] == ["p.ntp"]
    plan = {"method": "proxmox", "network": {"dns": "", "search": ""}}
    assert hostplan.with_profile_defaults(plan, profile)["network"]["dns"] == ["10.0.0.53"]
    agent_plan = {"method": "agent", "network": {"dns": ""}}
    assert hostplan.with_profile_defaults(agent_plan, profile)["network"]["dns"] == ""   # bestehende Maschine, DHCP
    static = {"mode": "static", "address": "10.0.0.9/24", "gateway": "10.0.0.1"}
    agent_static = {"method": "agent", "network": {"dns": "", "ipv4": static}}
    assert hostplan.with_profile_defaults(agent_static, profile)["network"]["dns"] == ["10.0.0.53"]
    own = {"method": "agent", "network": {"dns": "10.0.0.1", "ipv4": static}}
    assert hostplan.with_profile_defaults(own, profile)["network"]["dns"] == ["10.0.0.53", "10.0.0.1"]  # Profil zuerst
    listed = {"name": "p", "install": {}, "expected_dns": "10.0.0.53, 10.0.0.54  # intern"}
    assert hostplan.with_profile_defaults({"method": "proxmox", "network": {"dns": ""}}, listed)["network"]["dns"] \
        == ["10.0.0.53", "10.0.0.54"]


def save_profile(web, **kw):
    data = {"description": "", "os_id": "ubuntu", "os_version": "24.04", "locale": "de_DE.UTF-8", "keyboard": "de",
            "timezone": "Europe/Berlin", "username": "admin"}
    data.update(kw)
    return web.post("/profiles/ubuntu-24.04", data=data)


def test_profile_and_plan_ntp_dns(app, client, web):
    db = app.state.db
    assert "Ungültiger NTP-Server" in save_profile(web, ntp_servers="ntp$(id)").text
    assert "Ungültiger DNS-Server" in save_profile(web, dns="nameserver").text
    assert "Profil gespeichert" in save_profile(web, ntp_servers="ntp.intern\n10.0.0.1", dns="10.0.0.53",
                                                search="intern.example").text
    inst = db.get_profile("ubuntu-24.04")["install"]
    assert inst["ntp_servers"] == ["ntp.intern", "10.0.0.1"] and inst["dns"] == ["10.0.0.53"]
    page = web.get("/profiles/ubuntu-24.04").text
    assert "ntp.intern\n10.0.0.1</textarea>" in page

    # Installer: cloud-init, Autoinstall
    ci = yaml.safe_load(client.get("/provision/enroll-123/cloud-init/ubuntu-24.04").text)
    assert ci["ntp"] == {"enabled": True, "servers": ["ntp.intern", "10.0.0.1"]}
    ai = yaml.safe_load(client.get("/provision/enroll-123/nocloud/ubuntu-24.04/usb/user-data").text)
    assert ai["autoinstall"]["user-data"]["ntp"]["servers"] == ["ntp.intern", "10.0.0.1"]

    # Bauplan ohne eigenes DNS (statische IP) übernimmt das Profil; NTP aus dem Bauplan kommt dazu
    form = {"hostname": "app02", "profile": "ubuntu-24.04", "method": "iso", "net_mode": "direct",
            "ipv4_mode": "static", "ipv4_address": "10.0.10.26", "ipv4_netmask": "24", "ipv4_gateway": "10.0.10.1",
            "ipv6_mode": "off", "dns": "", "search": "", "ntp_servers": "10.9.9.9"}
    assert "Zeit (NTP)" in web.get("/plans/new").text
    r = web.post("/plans", data=form, follow_redirects=False)
    assert r.status_code == 303, r.text
    pid = int(r.headers["location"].split("/")[2].split("?")[0])
    plan = db.get_plan(pid)["plan"]
    assert plan["network"]["dns"] == ["10.0.0.53"] and plan["network"]["search"] == ["intern.example"]
    assert plan["ntp_servers"] == ["10.9.9.9"]
    hid = enroll(client, "app02")["host_id"]
    queue_initial_plan_jobs(db, pid, hid)
    job = db.query("SELECT * FROM jobs WHERE host_id = ? AND type = 'time_set'", (hid,))[0]
    assert '"servers": ["ntp.intern", "10.0.0.1", "10.9.9.9"]' in job["params_json"]
    assert '"timezone": "Europe/Berlin"' in job["params_json"]
    # install.sh stellt die Uhr als Allererstes auf genau diese Server (ohne Standardserver der Distribution)
    sh = client.get(f"/install.sh?token={db.get_plan(pid)['enroll_token'] or 'x'}")
    if sh.status_code == 200:
        assert "NTP=ntp.intern 10.0.0.1 10.9.9.9" in sh.text and "FallbackNTP=" in sh.text


def test_host_buttons_and_routes(app, client, web):
    from fastapi.testclient import TestClient
    db = app.state.db
    creds = enroll(client, "web01")
    hid = creds["host_id"]
    a = TestClient(app)
    a.headers["Authorization"] = f"Bearer {creds['agent_token']}"
    rep = make_report("web01")
    rep["hardening"] = {"ntp_synced": False}
    a.post("/api/v1/agent/report", json=rep)
    page = web.get(f"/hosts/{hid}?tab=baseline").text
    assert 'action="/hosts/%s/diagnose"' % hid in page and "Log anzeigen" in page and "NTP-Server setzen" in page
    assert "Log abrufen" in web.get(f"/hosts/{hid}?tab=jobs").text

    r = web.post(f"/hosts/{hid}/diagnose", data={"topic": "ntp"}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"].startswith("/jobs/")
    assert "Log abrufen (Diagnose)" in web.get(r.headers["location"]).text
    assert "unbekanntes Thema" in web.post(f"/hosts/{hid}/diagnose", data={"topic": "shell"}).text
    assert "ungültiger Dienstname" in web.post(f"/hosts/{hid}/diagnose", data={"topic": "unit",
                                                                              "unit": "a b"}).text

    r = web.post(f"/hosts/{hid}/time", data={"servers": "10.0.0.1 ntp.intern"}, follow_redirects=False)
    assert r.status_code == 303
    job = db.query("SELECT * FROM jobs WHERE host_id = ? AND type = 'time_set'", (hid,))[0]
    assert '"servers": ["10.0.0.1", "ntp.intern"]' in job["params_json"]
    assert "NTP-Server oder Zeitzone" in web.post(f"/hosts/{hid}/time", data={"servers": ""}).text
    # Agent bekommt den Job; Ausgabe landet am Job
    jobs = a.get("/api/v1/agent/jobs").json()
    assert any(j["type"] == "diagnose" and j["params"] == {"topic": "ntp"} for j in jobs.get("jobs", jobs))


def test_kickstart_and_preseed_ntp():
    import copy

    from syschecker_server import installers
    from test_installers import DEBIAN, ROCKY
    rocky = dict(copy.deepcopy(ROCKY), name="rocky-9")
    rocky["install"]["ntp_servers"] = ["10.0.0.1", "ntp.intern"]
    ks = installers.render_kickstart(rocky, "http://s", "t", "rk1", "", {"ntp_servers": []})
    assert "timezone Europe/Berlin --utc --ntpservers=10.0.0.1,ntp.intern" in ks
    deb = dict(copy.deepcopy(DEBIAN), name="debian-13")
    ps = installers.render_preseed(deb, "http://s", "t", "d1", "", {"ntp_servers": ["10.0.0.9"]})
    assert "d-i clock-setup/ntp-server string 10.0.0.9" in ps


def test_change_dns_and_ntp_later(app, client, web):
    db = app.state.db
    from fastapi.testclient import TestClient
    creds = enroll(client, "web01")
    hid = creds["host_id"]
    a = TestClient(app)
    a.headers["Authorization"] = f"Bearer {creds['agent_token']}"
    rep = make_report("web01")
    rep["net"] = {"interfaces": [{"name": "eth0", "mac": "52:54:00:aa:bb:cc", "addresses": [
        {"family": "inet", "address": "10.0.0.5", "prefix": 24, "scope": "global", "dynamic": True}]}],
        "routes": [], "listening": [], "dns": {"servers": ["10.0.0.1"], "search": []}}
    assert a.post("/api/v1/agent/report", json=rep).status_code == 200
    db.update_host_meta(hid, profile="ubuntu-24.04", tags="")
    page = web.get(f"/hosts/{hid}").text
    assert "Zeit &amp; DNS" in page and "Netzwerk festlegen" in page          # ohne Soll-Zustand kein DNS-Formular
    assert "Soll-Zustand mit Netzwerk" in web.post(f"/hosts/{hid}/dns", data={"dns": "10.0.0.53"}).text
    # Soll-Zustand für den bestehenden Host anlegen (DHCP), dann DNS ändern
    r = web.post("/plans", data={"hostname": "web01", "profile": "ubuntu-24.04", "method": "agent", "host_id": hid,
                                 "net_mode": "direct", "ipv4_mode": "dhcp", "ipv6_mode": "auto"},
                 follow_redirects=False)
    assert r.status_code == 303, r.text
    assert 'action="/hosts/%s/dns"' % hid in web.get(f"/hosts/{hid}").text
    assert "Ungültiger DNS-Server" in web.post(f"/hosts/{hid}/dns", data={"dns": "kaputt"}).text
    r = web.post(f"/hosts/{hid}/dns", data={"dns": "10.0.0.53 10.0.0.54", "search": "intern"},
                 follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"].startswith("/jobs/")
    assert db.plan_for_host(hid)["plan"]["network"]["dns"] == ["10.0.0.53", "10.0.0.54"]
    job = db.query("SELECT * FROM jobs WHERE host_id = ? AND type = 'network_apply'", (hid,))[0]
    assert '"dns": ["10.0.0.53", "10.0.0.54"]' in job["params_json"] and '"search": ["intern"]' in job["params_json"]

    # NTP später für alle Hosts des Profils ändern
    save_profile(web, ntp_servers="10.1.1.1")
    other = enroll(client, "web02")["host_id"]
    db.update_host_meta(other, profile="ubuntu-24.04", tags="")
    assert "auf alle Hosts anwenden" in web.get("/profiles/ubuntu-24.04").text
    assert "auf 2 Hosts" in web.post("/profiles/ubuntu-24.04/apply-time").text
    for h in (hid, other):
        job = db.query("SELECT * FROM jobs WHERE host_id = ? AND type = 'time_set'", (h,))[0]
        assert '"servers": ["10.1.1.1"]' in job["params_json"]


def test_proxmox_vlan_not_inside_vm_and_dhcp_dns_override():
    plan = {"method": "proxmox", "network": hostplan.normalize_network(
        {"vlan": 20, "ipv4": {"mode": "dhcp"}, "ipv6": {"mode": "auto"}, "dns": "10.0.0.53"})}
    assert hostplan.agent_network(plan)["vlan"] is None and plan["network"]["vlan"] == 20
    assert hostplan.agent_network(dict(plan, method="pxe"))["vlan"] == 20
    net = agent.validate_net(hostplan.agent_network(plan))
    assert "use-dns: false" in agent.render_netplan(net, "eth0", "networkd")       # DHCP-DNS nicht zusätzlich
    assert "[DHCPv4]\nUseDNS=no" in agent.render_networkd(net, "eth0")["61-syschecker-eth0.network"]
    static = agent.validate_net({"ipv4": {"mode": "static", "address": "10.0.0.5/24", "gateway": "10.0.0.1"},
                                 "ipv6": {"mode": "off"}, "dns": ["10.0.0.53"]})
    assert "overrides" not in agent.render_netplan(static, "eth0", "networkd")


def test_dns_change_refused_when_plan_differs(app, client, web):
    db = app.state.db
    creds = enroll(client, "web03")
    hid = creds["host_id"]
    web.post("/plans", data={"hostname": "web03", "profile": "ubuntu-24.04", "method": "agent", "host_id": hid,
                             "net_mode": "direct", "ipv4_mode": "static", "ipv4_address": "10.0.0.99",
                             "ipv4_netmask": "24", "ipv4_gateway": "10.0.0.1", "ipv6_mode": "auto",
                             "dns": "10.0.0.53"})
    page = web.post(f"/hosts/{hid}/dns", data={"dns": "10.0.0.54"}).text
    assert "Soll-Zustand passt nicht zum Ist" in page and "IPv4 10.0.0.99/24" in page
    assert not db.query("SELECT 1 FROM jobs WHERE host_id = ? AND type = 'network_apply'", (hid,))


def test_job_page_shows_diagnose_output_live(app, client, web):
    from fastapi.testclient import TestClient
    creds = enroll(client, "live01")
    hid = creds["host_id"]
    a = TestClient(app)
    a.headers["Authorization"] = f"Bearer {creds['agent_token']}"
    r = web.post(f"/hosts/{hid}/diagnose", data={"topic": "ntp"}, follow_redirects=False)
    url = r.headers["location"]
    page = web.get(url).text
    assert f"{url}/live" in page and '<meta http-equiv="refresh"' not in page and "wartet auf den Agent" in page
    assert "refresh-auto" in page                                   # Aktualisieren-Knopf in der Kopfzeile
    assert web.get(url + "/live").json()["status"] == "pending"
    job = a.get("/api/v1/agent/jobs").json()["jobs"][0]
    a.post(f"/api/v1/agent/jobs/{job['id']}", json={"status": "success", "exit_code": 0,
                                                    "output": "### timedatectl status\nNTP service: active\n"})
    d = web.get(url + "/live").json()
    assert d["status"] == "success" and "NTP service: active" in d["output"]
    assert f"{url}/live" not in web.get(url).text                  # fertig: keine Abfrage mehr


def test_chrony_only_given_servers_and_reapplied_after_install(tmp_path, monkeypatch):
    # Ubuntu 24.04: chrony nachträglich installiert löst timesyncd ab und bringt Pools + sourcedir mit –
    # der Agent wendet die gesetzten Server danach erneut an, und zwar NUR diese
    conf = tmp_path / "etc/chrony/chrony.conf"
    conf.parent.mkdir(parents=True)
    conf.write_text(POOL + "sourcedir /run/chrony-dhcp\nsourcedir /etc/chrony/sources.d\n")
    calls = fake_run(monkeypatch, active=("chrony",))
    state = {"ntp_servers": ["10.20.32.11", "ntp.die-temps.com"]}
    assert agent.ntp_config_missing(str(tmp_path))
    out = agent.reapply_ntp(state, str(tmp_path))
    text = conf.read_text()
    assert "erneut angewendet" in out and "server 10.20.32.11 iburst" in text and "server ntp.die-temps.com iburst" in text
    assert "#syschecker-off# sourcedir /run/chrony-dhcp" in text and "#syschecker-off# pool ntp.ubuntu.com" in text
    assert not agent.ntp_config_missing(str(tmp_path)) and agent.reapply_ntp(state, str(tmp_path)) == ""
    assert ["systemctl", "restart", "chrony"] in calls
    assert agent.reapply_ntp({}, str(tmp_path)) == ""              # nie gesetzt: nichts anfassen


def test_time_set_job_remembers_servers(monkeypatch):
    fake_run(monkeypatch)
    monkeypatch.setattr(agent, "time_set", lambda params, root="/": (0, "ok\n", ""))
    state = {}
    agent.execute_job({"type": "time_set", "params": {"servers": ["10.0.0.1", "bad;x"]}}, None, {}, state)
    assert state["ntp_servers"] == ["10.0.0.1"]


def test_apt_waits_for_dpkg_lock(monkeypatch):
    # erster Start: cloud-init (Guest-Agent) bzw. apt-daily halten den Lock – warten statt „Could not get lock“
    calls = fake_run(monkeypatch)
    backend = agent.AptBackend()
    backend.refresh()
    backend.install(["chrony"])
    backend.upgrade()
    apt = [c for c in calls if c[0] == "apt-get"]
    assert len(apt) == 3 and all("DPkg::Lock::Timeout=600" in c for c in apt)


def test_static_ip_takes_expected_dns_from_profile():
    # nur „Erwartete DNS-Server“ im Profil eingetragen: Bauplan mit statischer IP übernimmt diese
    profile = {"expected_dns": "10.20.1.53\n10.20.1.54  # zweiter\n", "install": {}}
    plan = {"method": "proxmox", "network": {"dns": "", "search": "",
                                            "ipv4": {"mode": "static", "address": "10.20.1.130/24",
                                                     "gateway": "10.20.1.1"}}}
    plan = hostplan.with_profile_defaults(plan, profile)
    assert plan["network"]["dns"] == ["10.20.1.53", "10.20.1.54"]
    assert hostplan.normalize_network(plan["network"])["dns"] == ["10.20.1.53", "10.20.1.54"]
    with pytest.raises(hostplan.PlanError, match="Profil"):
        hostplan.normalize_network({"ipv4": {"mode": "static", "address": "10.20.1.130/24", "gateway": "10.20.1.1"}})
