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
