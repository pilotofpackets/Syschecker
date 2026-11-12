"""Neue Cloud-Init-VMs wie im Profil: Standardkonto und „sudo ohne Passwort“ weg, X11 aus, Firewall nur mit den
Profil-Ports, Socket-aktiviertes SSH zählt als laufend, Kernel-Vorgabe „>=7.0“, OS-Version ohne Punktstand."""

import os

from fastapi.testclient import TestClient

import syschecker_agent as agent
from conftest import enroll, make_report
from syschecker_server import drift, firewall, fixes, health, proxmox


def _root(tmp_path, users, sudoers="", shadow=None, group=""):
    for d in ("etc/sudoers.d", "etc/ssh/sshd_config.d", "home"):
        (tmp_path / d).mkdir(parents=True, exist_ok=True)
    (tmp_path / "etc/passwd").write_text("root:x:0:0::/root:/bin/bash\n" + "".join(
        f"{u}:x:{1000 + i}:{1000 + i}::/home/{u}:/bin/bash\n" for i, u in enumerate(users)))
    (tmp_path / "etc/shadow").write_text("".join(f"{u}:{(shadow or {}).get(u, '!')}:19000::::::\n" for u in users))
    (tmp_path / "etc/group").write_text(group or "sudo:x:27:" + ",".join(users) + "\n")
    if sudoers:
        (tmp_path / "etc/sudoers.d/90-cloud-init-users").write_text(sudoers)
    return str(tmp_path)


def test_cloud_sudo_rule_removed_only_when_admin_access_stays(tmp_path):
    rules = "# Created by cloud-init\n\n# User rules for ubuntu\nubuntu ALL=(ALL) NOPASSWD:ALL\n" \
            "# User rules for deploy\ndeploy ALL=(ALL) NOPASSWD:ALL\n"
    root = _root(tmp_path, ["ubuntu", "deploy", "ops"], rules, shadow={"deploy": "$6$abc$def"})
    (tmp_path / "etc/sudoers.d/90-syschecker-ops").write_text("ops ALL=(ALL) ALL\n")
    calls = []

    def run(cmd, **kw):
        calls.append(cmd)
        return 0, "", ""
    rc, out, _ = agent.linux_harden({"actions": ["cloud_users", "cloud_sudo"], "users": ["ubuntu", "debian"],
                                     "keep": ["deploy", "ops"]}, root, run)
    assert rc == 0 and ["userdel", "-r", "ubuntu"] in calls       # Standardkonto gelöscht (fake: Datei bleibt)
    # ubuntu gibt es im Test-Root noch und hat kein Passwort -> Regel bleibt; deploy hat Passwort + sudo-Gruppe
    left = (tmp_path / "etc/sudoers.d/90-cloud-init-users").read_text()
    assert "deploy ALL" not in left and "ubuntu ALL" in left and "Passwort setzen" in out
    # ubuntu wirklich weg -> Datei verschwindet ganz
    (tmp_path / "etc/passwd").write_text("deploy:x:1001:1001::/home/deploy:/bin/bash\n")
    rc, out, _ = agent.linux_harden({"actions": ["cloud_sudo"]}, root, run)
    assert not os.path.exists(tmp_path / "etc/sudoers.d/90-cloud-init-users") and "entfernt" in out


def test_cloud_users_never_touches_kept_or_last_admin(tmp_path):
    root = _root(tmp_path, ["ubuntu"])
    calls = []
    rc, out, _ = agent.linux_harden({"actions": ["cloud_users"], "users": ["ubuntu"], "keep": ["ubuntu"]}, root,
                                    lambda cmd, **kw: (calls.append(cmd), (0, "", ""))[1])
    assert calls == []                                            # im Bauplan vorgesehen -> bleibt
    rc, out, _ = agent.linux_harden({"actions": ["cloud_users"], "users": ["ubuntu"]}, root,
                                    lambda cmd, **kw: (calls.append(cmd), (0, "", ""))[1])
    assert calls == [] and "letzte Admin" in out                  # einziger Admin -> nicht löschen


def test_x11_off_uses_dropin_or_main_config(tmp_path):
    root = _root(tmp_path, [])
    (tmp_path / "etc/ssh/sshd_config").write_text("Include /etc/ssh/sshd_config.d/*.conf\nX11Forwarding yes\n")
    agent.linux_harden({"actions": ["x11_off"]}, root, lambda cmd, **kw: (0, "", ""))
    assert (tmp_path / "etc/ssh/sshd_config.d/05-syschecker-hardening.conf").read_text().endswith("X11Forwarding no\n")
    (tmp_path / "etc/ssh/sshd_config").write_text("Port 22\nX11Forwarding yes\n")
    agent.linux_harden({"actions": ["x11_off"]}, root, lambda cmd, **kw: (0, "", ""))
    assert "X11Forwarding no" in (tmp_path / "etc/ssh/sshd_config").read_text()


def test_agent_reboot_only_if_required(monkeypatch):
    class B:
        name = "apt"
    monkeypatch.setattr(agent, "reboot_required", lambda backend, kernel: (False, []))
    st, rc, out, after = agent.execute_job({"type": "reboot", "params": {"only_if_required": True}}, B())
    assert st == "success" and after is None and "Kein Neustart nötig" in out
    monkeypatch.setattr(agent, "reboot_required", lambda backend, kernel: (True, ["reboot-required"]))
    assert agent.execute_job({"type": "reboot", "params": {"only_if_required": True}}, B())[3] == ("reboot", 1)


def test_socket_activated_ssh_counts_as_running(monkeypatch):
    out = {"--type=service": "ssh.service loaded inactive dead OpenBSD Secure Shell server\n",
           "--type=socket": "ssh.socket loaded active listening OpenBSD Secure Shell server socket\n"}

    def run(cmd, timeout=60):
        if cmd[1] == "list-unit-files":
            return 0, "ssh.service disabled enabled\n", ""
        return 0, out[cmd[2]], ""
    monkeypatch.setattr(agent, "run", run)
    svc = agent.get_services()[0]
    assert svc["name"] == "ssh" and svc["active"] == "inactive" and svc["sub"] == "socket"


def test_kernel_and_os_version_rules():
    assert drift.kernel_matches("7.0.0-12-generic", ">=7.0") and not drift.kernel_matches("6.8.0-142-generic", ">=7.0")
    assert drift.kernel_matches("6.8.0-45-generic", "6.8.*") and drift.kernel_matches("6.8.0-45-generic", "< 7")
    assert drift.same_os_version("26.04", "26.04.1") and drift.same_os_version("26.04", "26.04.01")
    assert not drift.same_os_version("24.04", "26.04.1") and drift.same_os_version("12", "12.5")


def test_exposed_port_reported_once_for_ipv4_and_ipv6():
    exp = [{"port": 80, "proto": "tcp", "process": "nginx", "exposure": firewall.NO_FIREWALL},
           {"port": 80, "proto": "tcp6", "process": "nginx", "exposure": firewall.NO_FIREWALL}]
    issues = firewall.profile_issues({"allowed_ports": "22/tcp"}, {"type": "ufw", "active": False}, exp)
    assert [i["message"] for i in issues if "Port 80" in i["message"]] == [
        "Port 80/tcp (nginx) ist von außen erreichbar, aber im Profil nicht freigegeben"]


def test_fwupd_refresh_failure_ignored_in_vms():
    cfg = dict(health.DEFAULTS)
    vm = {"hardware": {"virtualization": "kvm"}, "failed_units": ["fwupd-refresh.service", "nginx.service"]}
    keys = {i["key"] for i in health.evaluate(vm, cfg)}
    assert "unit:nginx.service" in keys and "unit:fwupd-refresh.service" not in keys
    metal = dict(vm, hardware={"virtualization": "none"})
    assert "unit:fwupd-refresh.service" in {i["key"] for i in health.evaluate(metal, cfg)}


def test_proxmox_ciuser_from_profile_when_plan_has_no_users():
    plan = {"hostname": "lx01", "os": "linux", "proxmox": {"cores": 2, "memory": 2048},
            "network": {"ipv4": {"mode": "dhcp"}, "ipv6": {"mode": "auto"}, "dns": []}, "users": []}
    prof = {"install": {"username": "deploy", "ssh_keys": ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGq0 a@b"]}}
    params = proxmox.vm_config_params(plan, {"snippet_name": "s.yaml"}, "02:00:00:00:00:01", prof)
    assert params["ciuser"] == "deploy" and "sshkeys" in params


def _host(app, client, name="lx01"):
    db = app.state.db
    db.save_profile({"name": "srv", "allowed_admins": "deploy", "allowed_ports": "22/tcp",
                     "firewall_required": "1", "install": {"username": "deploy", "password_hash": "$6$a$b"}})
    creds = enroll(client, name, profile="srv")
    a = TestClient(app)
    a.headers["Authorization"] = f"Bearer {creds['agent_token']}"
    rep = make_report(name)
    rep["users"] = [{"name": "ubuntu", "uid": 1000, "admin": True, "shell": "/bin/bash"},
                    {"name": "deploy", "uid": 1001, "admin": True, "shell": "/bin/bash"}]
    rep["net"] = {"interfaces": [], "routes": [], "firewall": {"type": "ufw", "active": False}, "listening": [
        {"proto": "tcp", "address": "0.0.0.0", "port": 22, "process": "sshd"},
        {"proto": "tcp", "address": "0.0.0.0", "port": 80, "process": "nginx"}]}
    assert a.post("/api/v1/agent/report", json=rep).status_code == 200
    return creds["host_id"]


def test_fix_buttons_for_cloud_user_firewall_and_checks(app, client, web):
    db = app.state.db
    hid = _host(app, client)
    host = db.get_host(hid)
    issues = drift.host_issues(db, host, 3600, 0)
    admin = next(i for i in issues if i["kind"] == "admin")
    assert admin["user"] == "ubuntu" and fixes.for_issue(admin) == "cloud_user:ubuntu"
    fw = next(i for i in issues if "inaktiv (vom Profil gefordert)" in i["message"])
    assert fixes.for_issue(fw) == "firewall_on"
    # Firewall-Fix öffnet nur die Profil-Ports (nginx/80 bleibt zu)
    jtype, params, text = fixes.build(db, host, "firewall_on")
    assert params == {"ports": [{"port": 22, "proto": "tcp"}]} and "im Profil freigegebenen" in text
    jtype, params, _ = fixes.build(db, host, "cloud_user:ubuntu")
    assert jtype == "linux_harden" and params["users"] == ["ubuntu"] and "deploy" in params["keep"]
    page = web.get(f"/hosts/{hid}").text
    assert 'value="cloud_user:ubuntu"' in page
    r = web.post(f"/hosts/{hid}/fix", data={"key": "cloud_user:ubuntu"}, follow_redirects=False)
    job = db.get_job(int(r.headers["location"].rsplit("/", 1)[1]))
    assert job["status"] == "draft" and job["params"]["actions"] == ["cloud_users", "cloud_sudo"]
    # Grundcheck: sudo-Fix nur für die Cloud-Init-Regel, X11 immer, Lücken nur mit Update
    sudo = {"id": "sudo_nopasswd", "status": "partial",
            "detail": "sudo ohne Passwort für alles: /etc/sudoers.d/90-cloud-init-users: ubuntu ALL=(ALL) NOPASSWD:ALL"}
    assert fixes.for_check(db, host, sudo) == "linux:cloud_sudo"
    assert fixes.for_check(db, host, dict(sudo, detail="/etc/sudoers.d/admins: x ALL=(ALL) NOPASSWD:ALL")) is None
    assert fixes.for_check(db, host, {"id": "x11", "status": "partial"}) == "linux:x11_off"
    assert fixes.for_check(db, host, {"id": "vulns", "status": "fail"}) is None       # keine Lücke mit Update
    jtype, params, _ = fixes.build(db, host, "linux:x11_off")
    assert (jtype, params) == ("linux_harden", {"actions": ["x11_off"]})


def test_linux_harden_job_validation(api, client):
    hid = enroll(client, "lx02")["host_id"]
    r = api.post(f"/api/v1/hosts/{hid}/jobs", json={"type": "linux_harden", "params": {"actions": ["rm"]}})
    assert r.status_code == 400
    r = api.post(f"/api/v1/hosts/{hid}/jobs", json={"type": "linux_harden",
                                                    "params": {"actions": ["cloud_users"], "users": ["Bad Name"]}})
    assert r.status_code == 400
    r = api.post(f"/api/v1/hosts/{hid}/jobs", json={"type": "linux_harden", "params": {"actions": ["x11_off"]}})
    assert r.status_code in (200, 201), r.text


def test_new_vm_applies_whole_profile(app, client):
    """Neuinstallation: auch verbotene Pakete, Dienste, Pflicht- und verbotene Benutzer, VM-Pakete, Sprache."""
    from syschecker_server.api import queue_initial_plan_jobs
    db = app.state.db
    db.save_profile({"name": "web", "forbidden_packages": "telnetd\nnginx", "required_services": "ssh\nnginx",
                     "forbidden_services": "apache2\nnginx", "required_users": "svc-backup\ndeploy",
                     "forbidden_users": "guest\ndeploy", "allowed_admins": "root",
                     "required_containers": "grafana",
                     "install": {"username": "deploy", "password_hash": "$6$a$b", "locale": "de_DE.UTF-8",
                                 "keyboard": "de", "vm_packages": ["qemu-guest-agent"], "extra_packages": ["nginx"]}})
    pid = db.save_plan({"hostname": "lx09", "profile": "web", "method": "proxmox", "os": "linux", "users": [],
                        "packages": [], "network": {}, "proxmox": {}}, "admin")
    hid = enroll(client, "lx09")["host_id"]
    queue_initial_plan_jobs(db, pid, hid)
    jobs = [(j["type"], j["params"]) for j in sorted(db.list_jobs(hid, 50), key=lambda j: j["id"])]
    by = {}
    for t, p in jobs:
        by.setdefault(t, []).append(p)
    assert by["install"][0]["packages"] == ["nginx", "qemu-guest-agent"]             # VM-Pakete auch bei Proxmox
    assert by["remove"] == [{"packages": ["telnetd"], "only_installed": True}]        # nginx ist gewollt -> bleibt
    ensured = {p["name"]: p for p in by["user_ensure"]}
    assert ensured["svc-backup"]["locked"] and "deploy" in ensured and not ensured["deploy"].get("locked")
    assert [p["name"] for p in by["user_remove"]] == ["guest"]                         # deploy ist vorgesehen
    assert by["service_set"] == [{"enable": ["ssh", "nginx"], "disable": ["apache2"]}]
    assert by["locale_set"] == [{"locale": "de_DE.UTF-8", "keyboard": "de"}]
    log = db.get_plan(pid)["log"]
    assert "nginx steht in Profil/Bauplan als Paket und zugleich als verboten" in log
    assert "deploy ist im Profil verboten" in log and "Erlaubte Admins" in log and "Pflicht-Container" in log
    order = [t for t, _ in jobs]
    assert order.index("service_set") < order.index("full_upgrade") < order.index("reboot") < order.index("autoremove")
    assert order[-2:] == ["autoremove", "reboot"]


def test_agent_service_set_and_locale(monkeypatch, tmp_path):
    calls = []

    def run(cmd, timeout=60):
        calls.append(cmd)
        if cmd[:2] == ["systemctl", "is-active"]:
            return (0, "active\n", "") if cmd[2] == "ssh.socket" else (3, "inactive\n", "")
        if cmd[:3] == ["systemctl", "disable", "--now"] and cmd[3] == "telnet.service":
            return 1, "", "Failed to disable unit: Unit file telnet.service does not exist."
        return 0, "", ""
    rc, out, _ = agent.service_set({"enable": ["ssh", "nginx"], "disable": ["telnet", "syschecker-agent"]}, run)
    assert rc == 0 and "ssh.socket" in out and ["systemctl", "enable", "--now", "nginx.service"] in calls
    assert "gibt es nicht" in out and not any("syschecker-agent" in " ".join(c) for c in calls)
    calls.clear()
    (tmp_path / "etc/default").mkdir(parents=True)
    (tmp_path / "etc/default/keyboard").write_text('XKBMODEL="pc105"\nXKBLAYOUT="us"\nXKBVARIANT=""\nBACKSPACE="guess"\n')
    rc, out, _ = agent.locale_set({"locale": "de_DE.UTF-8", "keyboard": "de-nodeadkeys"}, run, root=str(tmp_path))
    assert rc == 0 and ["localectl", "set-locale", "LANG=de_DE.UTF-8"] in calls
    assert ["localectl", "set-x11-keymap", "de", "pc105", "nodeadkeys"] in calls
    kb = (tmp_path / "etc/default/keyboard").read_text()
    assert 'XKBLAYOUT="de"' in kb and 'XKBVARIANT="nodeadkeys"' in kb and kb.count("XKBMODEL") == 1


def test_keyboard_on_cloud_image_without_console_setup(tmp_path):
    """Ubuntu-Cloud-Image: kein /etc/default/keyboard, localectl verweigert („Access denied“) – trotzdem gesetzt."""
    (tmp_path / "etc").mkdir()
    (tmp_path / "etc/debian_version").write_text("trixie/sid\n")
    calls = []

    def run(cmd, timeout=60):
        calls.append(cmd)
        if cmd[:2] == ["localectl", "set-x11-keymap"]:
            return 1, "", "Failed to set X11 keyboard layout: Access denied"
        return 0, "", ""
    rc, out, _ = agent.locale_set({"keyboard": "de"}, run, root=str(tmp_path))
    assert rc == 0 and "Tastatur de gesetzt (/etc/default/keyboard; localectl: Failed" in out, out
    kb = (tmp_path / "etc/default/keyboard").read_text()
    assert 'XKBLAYOUT="de"' in kb and 'XKBMODEL="pc105"' in kb
    assert not any(c[:2] == ["localectl", "set-keymap"] for c in calls)


def test_locked_required_user(tmp_path):
    (tmp_path / "etc").mkdir()
    (tmp_path / "etc/passwd").write_text("root:x:0:0::/root:/bin/bash\nsvc:x:998:998::/srv:/usr/sbin/nologin\n")
    (tmp_path / "etc/group").write_text("sudo:x:27:\n")
    rc, out, _ = agent.ensure_user({"name": "svc", "locked": True}, str(tmp_path))
    assert rc == 0 and "gibt es bereits" in out                     # auch als Systemkonto: nichts zu tun
    try:
        agent.validate_user_params({"name": "x"})
        raise AssertionError("ohne Zugangsdaten muss es scheitern")
    except ValueError:
        pass


def test_fix_buttons_for_services_and_users(app, client):
    db = app.state.db
    hid = _host(app, client)
    host = db.get_host(hid)
    assert fixes.for_issue({"kind": "service", "service": "nginx", "message": "Dienst nginx läuft nicht"}) == \
        "service_on:nginx"
    assert fixes.for_issue({"kind": "service", "service": "x", "missing": True, "message": "fehlt"}) is None
    assert fixes.for_issue({"kind": "service", "service": "telnet", "forbidden": True, "message": "."}) == \
        "service_off:telnet"
    assert fixes.for_issue({"kind": "user", "user": "svc", "missing": True, "message": "."}) == "user_create:svc"
    assert fixes.for_issue({"kind": "user", "user": "guest", "message": "."}) == "user_delete:guest"
    assert fixes.build(db, host, "service_on:nginx")[:2] == ("service_set", {"enable": ["nginx"]})
    assert fixes.build(db, host, "user_create:svc")[:2] == ("user_ensure", {"name": "svc", "locked": True})
    from syschecker_server.hostactions import fix_draft
    _, jtype, _ = fix_draft(db, host, "user_create:svc", "admin")
    assert jtype == "user_ensure"
