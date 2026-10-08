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
