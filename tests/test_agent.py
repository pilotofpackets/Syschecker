import syschecker_agent as agent


def test_parse_os_release():
    text = 'NAME="Ubuntu"\nVERSION_ID="24.04"\nID=ubuntu\n# comment\nPRETTY_NAME="Ubuntu 24.04.1 LTS"\n'
    r = agent.parse_os_release(text)
    assert r["ID"] == "ubuntu"
    assert r["VERSION_ID"] == "24.04"
    assert r["PRETTY_NAME"] == "Ubuntu 24.04.1 LTS"


def test_parse_dpkg_query_only_installed():
    text = (
        "bash\t5.2.21-2ubuntu4\tamd64\tii \n"
        "removed-pkg\t1.0\tamd64\trc \n"
        "held\t2.0\tall\thi \n"
        "broken line\n"
    )
    pkgs = agent.parse_dpkg_query(text)
    assert [p["name"] for p in pkgs] == ["bash", "held"]
    assert pkgs[0] == {"name": "bash", "version": "5.2.21-2ubuntu4", "arch": "amd64"}


def test_parse_apt_upgradable():
    text = (
        "Listing...\n"
        "openssl/noble-updates,noble-security 3.0.13-0ubuntu3.4 amd64 [upgradable from: 3.0.13-0ubuntu3.1]\n"
        "vim/noble-updates 2:9.1.0016-1ubuntu7.3 amd64 [upgradable from: 2:9.1.0016-1ubuntu7.2]\n"
    )
    ups = agent.parse_apt_upgradable(text)
    assert len(ups) == 2
    assert ups[0]["name"] == "openssl"
    assert ups[0]["security"] is True
    assert ups[0]["current_version"] == "3.0.13-0ubuntu3.1"
    assert ups[0]["new_version"] == "3.0.13-0ubuntu3.4"
    assert ups[1]["security"] is False


def test_parse_rpm_qa_strips_zero_epoch():
    pkgs = agent.parse_rpm_qa("bash\t0:5.1.8-9.el9\tx86_64\nopenssl\t1:3.0.7-27.el9\tx86_64\n")
    assert pkgs[0]["version"] == "5.1.8-9.el9"
    assert pkgs[1]["version"] == "1:3.0.7-27.el9"


def test_parse_dnf_check_update_and_security():
    text = (
        "\n"
        "openssl.x86_64            1:3.0.7-28.el9_4      baseos\n"
        "kernel-core.x86_64        5.14.0-427.el9        baseos\n"
        "Obsoleting Packages\n"
        "foo.noarch  1.0-1  appstream\n"
    )
    installed = {("openssl", "x86_64"): "1:3.0.7-27.el9"}
    ups = agent.parse_dnf_check_update(text, installed)
    names = [u["name"] for u in ups]
    assert "openssl" in names and "kernel-core" in names
    assert ups[0]["current_version"] == "1:3.0.7-27.el9"
    sec = agent.parse_dnf_security("RHSA-2024:1234 Important/Sec. openssl-3.0.7-28.el9_4.x86_64\n")
    assert sec == {"openssl"}


def test_validate_packages():
    assert agent.validate_packages("nginx curl") == ["nginx", "curl"]
    assert agent.validate_packages(["nginx=1.24.0-2ubuntu7"]) == ["nginx=1.24.0-2ubuntu7"]
    for bad in (["rm -rf /"], ["; reboot"], ["$(id)"], [], ["-y"]):
        try:
            agent.validate_packages(bad)
        except ValueError:
            continue
        raise AssertionError("should reject %r" % (bad,))


class FakeBackend(agent.PackageBackend):
    name = "fake"

    def __init__(self):
        self.calls = []

    def refresh(self):
        self.calls.append("refresh")
        return 0, "", ""

    def upgrade(self, security_only=False, packages=None):
        self.calls.append(("upgrade", security_only, packages))
        return 0, "ok", ""

    def install(self, packages):
        self.calls.append(("install", packages))
        return 1, "", "E: not found"


def test_execute_job_dispatch():
    b = FakeBackend()
    status, rc, out, after = agent.execute_job({"type": "upgrade", "params": {"security_only": True}}, b)
    assert status == "success" and rc == 0
    assert ("upgrade", True, None) in b.calls

    status, rc, out, _ = agent.execute_job({"type": "install", "params": {"packages": ["nginx"]}}, b)
    assert status == "failed" and "E: not found" in out

    status, _, out, _ = agent.execute_job({"type": "install", "params": {"packages": ["$(id)"]}}, b)
    assert status == "failed" and "Ungültiger Paketname" in out

    status, _, _, after = agent.execute_job({"type": "reboot", "params": {}}, b)
    assert status == "success" and after == ("reboot", 1)

    status, _, out, _ = agent.execute_job({"type": "shell", "params": {"cmd": "id"}}, b)
    assert status == "failed"


def test_collect_runs_locally():
    inv = agent.collect(backend=FakeBackend())
    assert inv["machine_id"]
    assert inv["kernel"]["release"]
    assert inv["package_manager"] == "fake"


def test_collect_without_root(monkeypatch, tmp_path):
    """Ohne root (z. B. CI-Runner) sind manche Verzeichnisse nicht lesbar – das Inventar muss trotzdem klappen."""
    real = agent.os.listdir

    def listdir(path):
        if "cron" in str(path):
            raise PermissionError(13, "Permission denied", str(path))
        return real(path)
    monkeypatch.setattr(agent.os, "listdir", listdir)
    (tmp_path / "etc/cron.d").mkdir(parents=True)
    (tmp_path / "var/spool/cron/crontabs").mkdir(parents=True)
    assert agent.get_cron(str(tmp_path)) == []
    monkeypatch.setattr(agent, "get_users", lambda: 1 / 0)              # ein kaputter Teil
    inv = agent.collect(backend=FakeBackend())
    assert inv["users"] == [] and inv["machine_id"]


def test_reboot_required_newer_kernel(tmp_path):
    for name in ("vmlinuz-6.1.0-25-amd64", "vmlinuz-6.1.0-26-amd64", "vmlinuz-0-rescue-abc"):
        (tmp_path / name).write_text("")
    assert agent.newest_boot_kernel(str(tmp_path)) == "6.1.0-26-amd64"
    needed, reasons = agent.reboot_required(agent.PackageBackend(), "6.1.0-25-amd64", str(tmp_path))
    assert needed and "6.1.0-26-amd64" in reasons[0]
    needed, _ = agent.reboot_required(agent.PackageBackend(), "6.1.0-26-amd64", str(tmp_path))
    assert not needed


def test_natural_sort_rhel_kernels(tmp_path):
    for name in ("vmlinuz-5.14.0-70.el9.x86_64", "vmlinuz-5.14.0-427.el9.x86_64"):
        (tmp_path / name).write_text("")
    assert agent.newest_boot_kernel(str(tmp_path)) == "5.14.0-427.el9.x86_64"


# -- Docker -------------------------------------------------------------------

def test_collect_docker_with_fake_api(tmp_path):
    import fake_docker
    sock = str(tmp_path / "docker.sock")
    srv = fake_docker.start(sock)
    try:
        cfg = {"docker_socket": sock, "image_check_interval": "3600"}
        state = {}
        info = agent.collect_docker(cfg, state)
        assert info["available"] and info["version"] == "27.3.1"
        by_name = {c["name"]: c for c in info["containers"]}
        fr = by_name["frigate"]
        assert fr["image"] == "ghcr.io/blakeblackshear/frigate:stable"
        assert fr["health"] == "healthy" and fr["compose_project"] == "nvr"
        assert fr["recreate_needed"] is True          # Tag zeigt lokal schon auf neueres Image
        assert fr["update_available"] is True         # Registry hat anderen Digest als laufendes Image
        mq = by_name["mosquitto"]
        assert mq["state"] == "exited" and mq["exit_code"] == 1 and mq["restart_count"] == 7
        assert mq["update_available"] is False and mq["recreate_needed"] is False
        # zweiter Lauf nutzt den Cache (keine erneute Registry-Abfrage)
        n = len([c for c in fake_docker.Handler.calls if c[1].startswith("/distribution/")])
        agent.collect_docker(cfg, state)
        assert len([c for c in fake_docker.Handler.calls if c[1].startswith("/distribution/")]) == n

        status, rc, out, _ = agent.execute_job(
            {"type": "container_restart", "params": {"container": "mosquitto"}}, FakeBackend(), cfg)
        assert status == "success", out
        status, _, out, _ = agent.execute_job(
            {"type": "container_restart", "params": {"container": "../etc"}}, FakeBackend(), cfg)
        assert status == "failed" and "Ungültiger Containername" in out
    finally:
        srv.shutdown()


def test_docker_disabled_or_missing():
    assert agent.collect_docker({"docker": "false"}) is None
    assert agent.collect_docker({"docker_socket": "/nonexistent.sock"}) is None
    assert agent.ref_repo("ghcr.io/x/y:1.2@sha256:abc") == "ghcr.io/x/y"
    assert agent.ref_repo("localhost:5000/app:v1") == "localhost:5000/app"
    assert agent.short_ref("docker.io/library/nginx:latest") == "nginx:latest"


# -- Erweitertes Inventar -------------------------------------------------------

def test_systemctl_parsers():
    units = agent.parse_systemctl_units(
        "ssh.service loaded active running OpenBSD Secure Shell server\n"
        "nginx.service loaded failed failed A high performance web server\n"
        "foo.service not-found inactive dead foo.service\n"
        "something.socket loaded active listening Socket\n")
    assert units["ssh"]["sub"] == "running" and units["nginx"]["active"] == "failed"
    assert "something" not in units
    files = agent.parse_systemctl_unit_files(
        "ssh.service enabled enabled\ngetty@.service enabled enabled\ncups.service disabled enabled\n")
    assert files["cups"] == ("disabled", "enabled")


def test_users_from_fake_root(tmp_path):
    etc = tmp_path / "etc"
    (etc / "sudoers.d").mkdir(parents=True)
    (etc / "passwd").write_text(
        "root:x:0:0:root:/root:/bin/bash\n"
        "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
        "alice:x:1000:1000:Alice:/home/alice:/bin/bash\n"
        "bob:x:1001:1001::/home/bob:/bin/bash\n"
        "carol:x:1002:1002::/home/carol:/bin/zsh\n"
        "nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n")
    (etc / "group").write_text("root:x:0:\nsudo:x:27:alice\nalice:x:1000:\nbob:x:1001:\ncarol:x:1002:\nops:x:2000:carol\n")
    (etc / "shadow").write_text("root:!:1::::::\nalice:$6$abc$def:1::::::\nbob::1::::::\ncarol:*:1::::::\n")
    (etc / "sudoers").write_text("Defaults env_reset\nroot ALL=(ALL:ALL) ALL\n%sudo ALL=(ALL:ALL) ALL\n#includedir /etc/sudoers.d\n")
    (etc / "sudoers.d" / "ops").write_text("%ops ALL=(ALL) NOPASSWD: ALL\n")
    ssh = tmp_path / "home" / "alice" / ".ssh"
    ssh.mkdir(parents=True)
    key = "AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"
    (ssh / "authorized_keys").write_text(f'# kommentar\nno-pty ssh-ed25519 {key} alice@laptop\n')
    users = {u["name"]: u for u in agent.get_users(str(tmp_path))}
    assert users["root"]["admin"] and not users["root"]["system"]
    assert users["daemon"]["system"] and not users["daemon"]["login"]
    assert users["alice"]["admin"] and users["alice"]["password"] == "set"
    assert users["bob"]["password"] == "empty" and not users["bob"]["admin"]
    assert users["carol"]["admin"]                      # über %ops in sudoers.d
    assert users["nobody"]["system"]
    k = users["alice"]["ssh_keys"][0]
    assert k["type"] == "ssh-ed25519" and k["comment"] == "alice@laptop"
    assert k["fingerprint"] == agent.ssh_key_fingerprint(key)


def test_ssh_fingerprint_matches_ssh_keygen(tmp_path):
    import shutil
    import subprocess
    if not shutil.which("ssh-keygen"):
        return
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(tmp_path / "k")], check=True)
    pub = (tmp_path / "k.pub").read_text().split()
    ref = subprocess.run(["ssh-keygen", "-lf", str(tmp_path / "k.pub")], capture_output=True, text=True).stdout.split()[1]
    assert agent.ssh_key_fingerprint(pub[1]) == ref


def test_network_parsers():
    routes = agent.parse_proc_routes(
        "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n"
        "eth0\t00000000\t0100A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n"
        "eth0\t0000A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n")
    assert routes[0] == {"dst": "default", "gateway": "192.168.0.1", "dev": "eth0", "metric": 100, "family": "inet"}
    assert routes[1]["dst"] == "192.168.0.0/24"
    tcp = agent.parse_proc_net(
        "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
        "   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1234 1\n"
        "   1: 0100007F:1F90 0100007F:9C40 01 00000000:00000000 00:00000000 00000000     0        0 999 1\n",
        "tcp", False)
    assert tcp == [{"proto": "tcp", "address": "0.0.0.0", "port": 22, "inode": "1234"}]
    tcp6 = agent.parse_proc_net(
        "header\n   0: 00000000000000000000000001000000:0050 00000000000000000000000000000000:0000 0A "
        "00000000:00000000 00:00000000 00000000 0 0 77 1\n", "tcp", True)
    assert tcp6[0]["address"] == "::1" and tcp6[0]["port"] == 80
    assert agent.parse_resolv_conf("# x\nnameserver 10.0.0.1\nnameserver 10.0.0.2\nsearch lan corp.lan\n") == \
        {"servers": ["10.0.0.1", "10.0.0.2"], "search": ["lan", "corp.lan"]}
    links = '[{"ifname":"br0","address":"aa:bb:cc:dd:ee:ff","operstate":"UP","mtu":1500,"linkinfo":{"info_kind":"bridge"}}]'
    addrs = '[{"ifname":"br0","addr_info":[{"family":"inet","local":"10.0.0.5","prefixlen":24,"scope":"global","dynamic":true}]}]'
    ifs = agent.parse_ip_link_addr(links, addrs)
    assert ifs[0]["kind"] == "bridge" and ifs[0]["addresses"][0]["prefix"] == 24 and ifs[0]["addresses"][0]["dynamic"]


def test_added_package_detection():
    hist = agent.parse_apt_history(
        "Start-Date: 2026-01-01\nCommandline: apt install nginx\n"
        "Install: nginx:amd64 (1.24.0-2ubuntu7), libnginx-mod-http:amd64 (1.24.0, automatic), htop:amd64 (3.3.0-4)\n")
    assert hist == {"nginx", "htop"}
    manual = {"nginx", "openssh-server", "vim"}
    assert agent.is_added_deb({"name": "nginx", "priority": "optional"}, manual, set(), hist)
    assert not agent.is_added_deb({"name": "vim", "priority": "optional"}, manual, set(), hist)
    assert not agent.is_added_deb({"name": "openssh-server", "priority": "standard"}, manual, set(), None)
    assert agent.is_added_deb({"name": "vim", "priority": "optional"}, manual, {"openssh-server"}, None)
    pkgs = agent.parse_rpm_qa("basesystem\t11-13.el9\tnoarch\t1700000000\n"
                              "bash\t5.1.8-9.el9\tx86_64\t1700000100\n"
                              "nginx\t1:1.20.1-14.el9\tx86_64\t1700500000\n")
    assert [p["name"] for p in pkgs if p.get("added")] == ["nginx"]


def test_ssh_keys_checked_for_system_accounts(tmp_path):
    etc = tmp_path / "etc"
    etc.mkdir()
    (etc / "passwd").write_text("www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n")
    (etc / "group").write_text("www-data:x:33:\n")
    ssh = tmp_path / "var" / "www" / ".ssh"
    ssh.mkdir(parents=True)
    (ssh / "authorized_keys").write_text(
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl evil\n")
    u = agent.get_users(str(tmp_path))[0]
    assert u["system"] and len(u["ssh_keys"]) == 1


def test_allowed_jobs_restricts_remote_actions():
    b = FakeBackend()
    status, rc, out, _ = agent.execute_job({"type": "install", "params": {"packages": ["nginx"]}}, b,
                                           {"allowed_jobs": "none"})
    assert status == "failed" and rc == 3 and "deaktiviert" in out and not b.calls
    status, _, _, _ = agent.execute_job({"type": "refresh"}, b, {"allowed_jobs": "none"})
    assert status == "success"
    status, _, _, _ = agent.execute_job({"type": "upgrade", "params": {}}, b, {"allowed_jobs": "update_cache,upgrade"})
    assert status == "success"
    status, _, _, _ = agent.execute_job({"type": "reboot", "params": {}}, b, {"allowed_jobs": "update_cache,upgrade"})
    assert status == "failed"


# -- Firewall -------------------------------------------------------------------

UFW_VERBOSE = """Status: active
Logging: on (low)
Default: deny (incoming), allow (outgoing), disabled (routed)
New profiles: skip

To                         Action      From
--                         ------      ----
22/tcp                     ALLOW IN    Anywhere                   # SSH
80,443/tcp                 ALLOW IN    Anywhere
8080 on eth0               ALLOW IN    10.0.0.0/8
60000:61000/udp            ALLOW IN    Anywhere
23                         DENY IN     Anywhere
OpenSSH                    ALLOW IN    Anywhere
3000,3001/tcp (MyApp)      ALLOW IN    Anywhere
10.0.0.5 9100/tcp          ALLOW IN    192.168.1.0/24
22/tcp (v6)                ALLOW IN    Anywhere (v6)              # SSH
25/tcp                     REJECT OUT  Anywhere
"""


def test_parse_ufw_status():
    fw = agent.parse_ufw_status(UFW_VERBOSE, lambda name: [([[22, 22]], "tcp")] if name == "OpenSSH" else [])
    assert fw["active"] and fw["default_incoming"] == "deny" and fw["default_routed"] == "disabled"
    r = fw["rules"]
    assert r[0]["ports"] == [[22, 22]] and r[0]["proto"] == "tcp" and r[0]["comment"] == "SSH"
    assert r[1]["ports"] == [[80, 80], [443, 443]]
    assert r[2]["iface"] == "eth0" and r[2]["source"] == "10.0.0.0/8" and r[2]["proto"] == ""
    assert r[3]["ports"] == [[60000, 61000]] and r[3]["proto"] == "udp"
    assert r[4]["action"] == "deny"
    assert r[5]["app"] == "OpenSSH" and r[5]["ports"] == [[22, 22]]
    assert r[6]["app"] == "MyApp" and r[6]["ports"] == [[3000, 3000], [3001, 3001]]
    assert r[7]["dest"] == "10.0.0.5" and r[7]["ports"] == [[9100, 9100]]
    assert r[8]["v6"] and r[8]["source"] == "Anywhere"
    assert r[9]["direction"] == "out" and r[9]["action"] == "reject"
    inactive = agent.parse_ufw_status("Status: inactive\n")
    assert not inactive["active"] and inactive["rules"] == []


def test_parse_ufw_app_ports():
    info = "Profile: Nginx Full\nTitle: Web Server\n\nPorts:\n  80,443/tcp\n"
    assert agent.parse_ufw_app_ports(info) == [([[80, 80], [443, 443]], "tcp")]


FIREWALLD_ZONE = """public (active)
  target: default
  icmp-block-inversion: no
  interfaces: eth0
  sources: 
  services: cockpit dhcpv6-client ssh
  ports: 9100/tcp 60000-61000/udp
  protocols: 
  forward: yes
  masquerade: no
  forward-ports: 
  source-ports: 
  icmp-blocks: 
  rich rules: 
\trule family="ipv4" source address="10.0.0.0/8" port port="5432" protocol="tcp" accept
\trule family="ipv6" source address="fd00::/8" port port="6379" protocol="tcp" reject
"""


def test_parse_firewalld_zone():
    zone = agent.parse_firewalld_zone(FIREWALLD_ZONE)
    assert zone["name"] == "public" and zone["services"] == "cockpit dhcpv6-client ssh"
    assert len(zone["rich_rules"]) == 2
    svc = {"ssh": [([[22, 22]], "tcp")], "cockpit": [([[9090, 9090]], "tcp")]}
    rules = agent.firewalld_rules(zone, lambda s: svc.get(s, []))
    by_raw = {r["raw"]: r for r in rules}
    assert by_raw["ssh"]["ports"] == [[22, 22]] and by_raw["ssh"]["source"] == "Anywhere"
    assert by_raw["60000-61000/udp"]["ports"] == [[60000, 61000]]
    rich = [r for r in rules if "rich" in r["comment"]]
    assert rich[0]["source"] == "10.0.0.0/8" and rich[0]["ports"] == [[5432, 5432]] and rich[0]["action"] == "allow"
    assert rich[1]["action"] == "reject" and rich[1]["v6"] and rich[1]["source"] == "fd00::/8"


def test_http_refused_and_enroll_token_forgotten(tmp_path):
    import pytest
    cfg = {"server_url": "http://srv:8000", "verify_tls": "true", "ca_file": "", "_path": "x"}
    with pytest.raises(SystemExit):
        agent.Client(cfg, {})
    agent.Client(dict(cfg, allow_http="true"), {})        # bewusst erlaubt
    conf = tmp_path / "agent.conf"
    conf.write_text("[agent]\nserver_url = https://srv\nenroll_token = geheim123\nprofile = web\n")
    assert agent.forget_enroll_token(str(conf))
    text = conf.read_text()
    assert "geheim123" not in text and "profile = web" in text
    assert agent.load_config(str(conf))["enroll_token"] == ""
    assert not agent.forget_enroll_token(str(conf))


# -- Benutzer & Netzwerk (Host-Bauplan) ----------------------------------------

KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl ops@laptop"


def test_merge_authorized_keys_keeps_manual_keys():
    existing = "ssh-rsa AAAAB3Nza manual@pc\n"
    merged = agent.merge_authorized_keys(existing, [KEY])
    assert "manual@pc" in merged and KEY in merged and agent.KEYS_BEGIN in merged
    again = agent.merge_authorized_keys(merged, [])
    assert again == existing                       # Block entfernt, Rest unverändert


def test_ensure_user_files_in_fake_root(tmp_path):
    etc = tmp_path / "etc"
    etc.mkdir()
    (etc / "passwd").write_text("root:x:0:0::/root:/bin/bash\nops:x:1000:1000::/home/ops:/bin/bash\n")
    (etc / "group").write_text("root:x:0:\nsudo:x:27:\ndocker:x:999:\n")
    rc, out, err = agent.ensure_user({"name": "ops", "ssh_keys": [KEY], "sudo": True, "groups": ["docker", "nope"],
                                      "shell": "/bin/sh"}, root=str(tmp_path))
    assert rc == 0, err
    assert "nope" in out                                       # unbekannte Gruppe gemeldet
    sudo = (etc / "sudoers.d" / "90-syschecker-ops").read_text()
    assert sudo == "ops ALL=(ALL) NOPASSWD: ALL\n"            # ohne Passwort -> NOPASSWD
    assert KEY in (tmp_path / "home/ops/.ssh/authorized_keys").read_text()
    rc, _, _ = agent.ensure_user({"name": "ops", "ssh_keys": [KEY], "password_hash": "$6$abc$def", "sudo": False},
                                 root=str(tmp_path))
    assert rc == 0 and not (etc / "sudoers.d" / "90-syschecker-ops").exists()
    # root und Systemkonten bleiben unangetastet
    (etc / "passwd").write_text((etc / "passwd").read_text() + "www-data:x:33:33::/var/www:/usr/sbin/nologin\n")
    for name in ("root", "www-data"):
        rc, _, err = agent.ensure_user({"name": name, "ssh_keys": [KEY], "sudo": True}, root=str(tmp_path))
        assert rc != 0 and "Systemkonto" in err
    assert not (etc / "sudoers.d" / "90-syschecker-root").exists()
    import pytest
    for bad in ({"name": "Root!", "ssh_keys": [KEY]}, {"name": "x", "ssh_keys": ["ssh-rsa kurz"]},
                {"name": "x"}, {"name": "x", "password_hash": "klartext"}):
        with pytest.raises(ValueError):
            agent.validate_user_params(bad)


NET_STATIC_VLAN = {"vlan": 20, "mtu": 1500,
                   "ipv4": {"mode": "static", "address": "10.20.0.5/24", "gateway": "10.20.0.1"},
                   "ipv6": {"mode": "static", "address": "2001:db8:20::5/64", "gateway": "2001:db8:20::1"},
                   "dns": ["10.20.0.53", "2001:db8::53"], "search": ["lan"]}
NET_DHCP = {"ipv4": {"mode": "dhcp"}, "ipv6": {"mode": "off"}, "dns": [], "search": []}


def test_netplan_validated_by_netplan_generate(tmp_path):
    import shutil
    import subprocess
    for i, net in enumerate((NET_STATIC_VLAN, NET_DHCP)):
        text = agent.render_netplan(net, "eth0")
        if not shutil.which("netplan"):
            continue
        root = tmp_path / f"r{i}"
        (root / "etc/netplan").mkdir(parents=True)
        (root / "etc/netplan/60-syschecker.yaml").write_text(text)
        (root / "etc/netplan/60-syschecker.yaml").chmod(0o600)
        r = subprocess.run(["netplan", "generate", "--root-dir", str(root)], capture_output=True, text=True)
        assert r.returncode == 0, text + r.stderr
        units = list((root / "run/systemd/network").glob("*.network"))
        content = "".join(u.read_text() for u in units)
        if net is NET_STATIC_VLAN:
            assert "Address=10.20.0.5/24" in content and "Gateway=10.20.0.1" in content and "VLAN=eth0.20" in content
            assert "DNS=10.20.0.53" in content and "Domains=lan" in content
        else:
            assert "DHCP=ipv4" in content and "LinkLocalAddressing=no" in content


def test_ifupdown_validated_by_ifquery(tmp_path):
    import shutil
    import subprocess
    text = agent.render_ifupdown(NET_STATIC_VLAN, "eth0")
    assert "iface eth0.20 inet static" in text and "vlan-raw-device eth0" in text
    if not shutil.which("ifquery"):
        return
    f = tmp_path / "interfaces"
    f.write_text(text.replace("source /etc/network/interfaces.d/*\n", ""))
    r = subprocess.run(["ifquery", "-i", str(f), "eth0.20"], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    assert "address: 10.20.0.5" in r.stdout and "netmask: 255.255.255.0" in r.stdout and "gateway: 10.20.0.1" in r.stdout


def test_nm_keyfiles():
    files = agent.render_nm_keyfiles(NET_STATIC_VLAN, "ens18")
    vlan = files["syschecker-ens18.20.nmconnection"]
    assert "type=vlan" in vlan and "id=20" in vlan and "parent=ens18" in vlan
    assert "address1=10.20.0.5/24,10.20.0.1" in vlan and "dns=10.20.0.53;" in vlan and "dns=2001:db8::53;" in vlan
    eth = agent.render_nm_keyfiles(NET_DHCP, "ens18")["syschecker-ens18.nmconnection"]
    assert "method=auto" in eth and "[ipv6]\nmethod=disabled" in eth


def test_apply_network_rolls_back(tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr(agent, "NET_PENDING", str(tmp_path / "pending.json"))
    monkeypatch.setattr(agent, "_backup_net", lambda b: {"files": {}, "nm_active": ""})
    monkeypatch.setattr(agent, "write_net_config", lambda b, n, i: calls.append(("write", i)) or ["/x"])
    monkeypatch.setattr(agent, "_apply", lambda b: calls.append("apply") or (0, "", ""))
    monkeypatch.setattr(agent, "restore_net", lambda p: calls.append(("restore", p["iface"])) or (0, "", ""))
    rc, out, err = agent.apply_network(dict(NET_DHCP, interface="eth0"), {}, {}, backend="netplan",
                                       confirm=lambda: False)
    assert rc == 1 and "zurückgerollt" in err and ("restore", "eth0") in calls
    assert not (tmp_path / "pending.json").exists()
    calls.clear()
    rc, out, err = agent.apply_network(dict(NET_DHCP, interface="eth0"), {}, {}, backend="netplan",
                                       confirm=lambda: True)
    assert rc == 0 and not any(isinstance(c, tuple) and c[0] == "restore" for c in calls)


def test_to_yaml_roundtrip():
    import yaml
    data = {"network": {"version": 2, "ethernets": {"eth0": {"dhcp4": True, "addresses": ["10.0.0.5/24"],
                                                             "routes": [{"to": "default", "via": "10.0.0.1"}],
                                                             "link-local": []}}}}
    assert yaml.safe_load(agent.to_yaml(data)) == data


CLOUD_INIT_NETPLAN = """network:
  version: 2
  ethernets:
    eth0:
      match:
        macaddress: "bc:24:11:aa:bb:cc"
      set-name: "eth0"
      dhcp4: true
    eth1:
      match:
        macaddress: "bc:24:11:aa:bb:dd"
      set-name: "eth1"
      addresses:
      - "10.30.0.5/24"
"""


def test_netplan_keeps_nic_name_after_reboot(tmp_path):
    # Ubuntu-Cloud-Image auf Proxmox: cloud-init benennt ens18 -> eth0 per match/set-name in 50-cloud-init.yaml.
    # Wird diese Datei abgeschaltet, muss die neue Konfiguration die Karte selbst per MAC binden, sonst heißt sie
    # nach dem Neustart wieder ens18 und bekommt keine IP. Weitere Karten aus der Datei bleiben erhalten.
    import shutil
    import subprocess
    sysfs = tmp_path / "sys"
    (sysfs / "eth0" / "device").mkdir(parents=True)
    (sysfs / "eth0" / "address").write_text("BC:24:11:AA:BB:CC\n")
    (sysfs / "br0").mkdir()
    (sysfs / "br0" / "address").write_text("bc:24:11:00:00:01\n")
    assert agent.nic_mac("eth0", str(sysfs)) == "bc:24:11:aa:bb:cc"
    assert agent.nic_mac("br0", str(sysfs)) == ""          # Bridge: keine Bindung per MAC
    old = tmp_path / "50-cloud-init.yaml"
    old.write_text(CLOUD_INIT_NETPLAN)
    keep = agent.netplan_keep("eth0", [str(old)])
    assert list(keep["ethernets"]) == ["eth1"]
    net = {"ipv4": {"mode": "static", "address": "10.20.1.130/24", "gateway": "10.20.1.1"}, "ipv6": {"mode": "off"},
           "dns": ["10.20.1.53"], "search": []}
    text = agent.render_netplan(net, "eth0", "networkd", "bc:24:11:aa:bb:cc", keep)
    import yaml
    eth = yaml.safe_load(text)["network"]["ethernets"]
    assert eth["eth0"]["match"] == {"macaddress": "bc:24:11:aa:bb:cc"} and eth["eth0"]["set-name"] == "eth0"
    assert eth["eth1"]["addresses"] == ["10.30.0.5/24"]
    if not shutil.which("netplan"):
        return
    root = tmp_path / "root"
    (root / "etc/netplan").mkdir(parents=True)
    (root / "etc/netplan/60-syschecker.yaml").write_text(text)
    (root / "etc/netplan/60-syschecker.yaml").chmod(0o600)
    r = subprocess.run(["netplan", "generate", "--root-dir", str(root)], capture_output=True, text=True)
    assert r.returncode == 0, text + r.stderr
    units = "".join(u.read_text() for u in (root / "run/systemd/network").glob("*"))
    assert "MACAddress=bc:24:11:aa:bb:cc" in units and "Name=eth0" in units      # .link: Umbenennung bleibt
    assert "Address=10.20.1.130/24" in units and "Address=10.30.0.5/24" in units


def test_heartbeat_while_long_job_runs(monkeypatch):
    # langer Job (Klonen, Startskript, Updates): der Agent meldet sich trotzdem regelmäßig, sonst gälte er als offline
    import time as _t
    pings = []
    monkeypatch.setattr(agent.Client, "request",
                        lambda self, method, path, *a, **k: pings.append(path) or {})
    hb = agent.JobHeartbeat({"server_url": "https://s", "verify_tls": "true", "ca_file": ""}, {}, 30)
    assert hb.interval == 30
    hb.interval = 0.05
    with hb:
        _t.sleep(0.3)
    n = len(pings)
    assert n >= 2 and set(pings) == {"/api/v1/agent/ping"}
    _t.sleep(0.15)
    assert len(pings) == n and not hb.thread.is_alive()          # nach dem Job: Schluss


# -- Bauplan: Paketlisten, needrestart, Reste -----------------------------------

def test_apt_refresh_waits_for_the_lists_lock(monkeypatch):
    """„apt update“ wartet nicht selbst auf die Sperre der Listen (frische VM: cloud-init holt sie gerade)."""
    lock = (100, "", "E: Could not get lock /var/lib/apt/lists/lock. It is held by process 7 (apt-get)")
    answers, slept = [lock, lock, (0, "ok", "")], []
    monkeypatch.setattr(agent, "run", lambda *a, **k: answers.pop(0))
    assert agent.AptBackend().refresh(sleep=slept.append)[0] == 0 and slept == [5, 5]
    clock = iter(range(0, 10000, 400))
    monkeypatch.setattr(agent, "run", lambda *a, **k: lock)
    assert agent.AptBackend().refresh(sleep=slept.append, clock=lambda: next(clock))[0] == 100      # irgendwann Schluss


def test_install_retries_when_lists_were_not_loaded(monkeypatch):
    monkeypatch.setattr(agent, "protect_from_needrestart", lambda: None)
    offline = (0, "", "W: Failed to fetch http://archive/InRelease  Could not resolve 'archive'\n"
                      "W: Some index files failed to download. They have been ignored, or old ones used instead.")

    class B(agent.PackageBackend):
        name = "apt"

        def __init__(self, bad):
            self.bad, self.installs = bad, 0

        def refresh(self):
            self.bad -= 1
            return offline if self.bad >= 0 else (0, "", "")

        def install(self, packages):
            self.installs += 1
            return (0, "ok", "") if self.bad < 0 else (100, "", "E: Unable to locate package qemu-guest-agent")
    b, slept = B(2), []
    assert agent.install_packages(b, ["qemu-guest-agent"], sleep=slept.append)[0] == 0
    assert b.installs == 3 and slept == [20, 20]
    b = B(99)                                                                   # bleibt offline: Grund steht dabei
    rc, _, err = agent.install_packages(b, ["qemu-guest-agent"], sleep=slept.append)
    assert rc == 100 and b.installs == 4 and "Paketlisten nicht vollständig aktualisiert" in err and "Failed to fetch" in err
    b = B(0)                                                                    # Listen gut, Name falsch: kein Warten
    b.install = lambda p: (100, "", "E: Unable to locate package gibtsnicht")
    slept.clear()
    rc, _, err = agent.install_packages(b, ["gibtsnicht"], sleep=slept.append)
    assert rc == 100 and slept == [] and "Paketlisten" not in err


def test_needrestart_leaves_the_agent_alone(tmp_path):
    path = tmp_path / "conf.d" / "syschecker-agent.conf"
    agent.protect_from_needrestart(str(path))
    assert not path.exists()                                                    # kein needrestart: nichts anlegen
    path.parent.mkdir()
    agent.protect_from_needrestart(str(path))
    assert "override_rc" in path.read_text() and "syschecker-agent" in path.read_text()


def test_apt_leaves_no_package_files():
    assert "APT::Keep-Downloaded-Packages=false" in agent.AptBackend.APT_OPTS


def test_compose_update_removes_replaced_images():
    deleted = []

    class C:
        def get(self, url):
            if url.startswith("/containers"):
                return [{"ImageID": "sha256:new"}, {"ImageID": "sha256:shared"}]
            return [{"Id": "sha256:old", "RepoTags": None, "Size": 5 << 20}, {"Id": "sha256:shared", "RepoTags": []},
                    {"Id": "sha256:tagged", "RepoTags": ["app:1"]}, {"Id": "sha256:foreign", "RepoTags": []},
                    {"Id": "sha256:new", "RepoTags": ["app:latest"]}]

        def request(self, method, url, timeout=None):
            deleted.append((method, url))
            return 200, []
    out = agent.drop_old_images(C(), {"sha256:old", "sha256:shared", "sha256:tagged"})
    assert deleted == [("DELETE", "/images/sha256:old")] and "5 MB" in out
