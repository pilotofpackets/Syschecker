"""SUSE (zypper) und Arch Linux (pacman) im Agent; Ausgaben stammen von echten zypper-/pacman-Läufen."""

import shutil
import subprocess

import pytest

import syschecker_agent as agent

ZYPPER_LU = """<?xml version='1.0'?>
<stream>
<message type="info">Loading repository data...</message>
<message type="info">Reading installed packages...</message>
<update-status version="0.6">
<update-list>
<update kind="package" name="demo-tool" edition="1.1-1" arch="noarch" edition-old="1.0-1"><summary>demo</summary><description>demo</description><license/><source url="file:/srv/repo" alias="local"/></update></update-list>
</update-status>
</stream>
"""

ZYPPER_PATCH_XML = """<?xml version='1.0'?>
<stream>
<message type="info">Resolving package dependencies...</message>
<install-summary download-size="5517" space-usage-diff="0" packages-to-change="1" need-restart="0" need-reboot="0">
<to-upgrade>
<solvable type="package" name="demo-tool" edition="1.1-1" arch="noarch" repository="local" edition-old="1.0-1" arch-old="noarch" summary="demo">
<description>demo</description></solvable>
</to-upgrade>
<to-install>
<solvable type="patch" name="TEST-SU-2026:0001-1" edition="1" arch="noarch" repository="local" summary="Security update">
<description>fix</description></solvable>
</to-install>
</install-summary>
<prompt id="0"><text>Continue?</text></prompt>
</stream>
"""

ZYPPER_PATCH_TEXT = """Loading repository data...
Reading installed packages...
Resolving package dependencies...

The following 2 packages are going to be upgraded:
  libopenssl3 openssl-3

The following NEW patch is going to be installed:
  TEST-SU-2026:0001-1

2 packages to upgrade.
"""

ZYPPER_LOCKS = """
# | Name      | Type    | Repository | Comment
--+-----------+---------+------------+--------
1 | demo-tool | package | (any)      |
"""

PACMAN_DESC = """%NAME%
demo-tool

%VERSION%
1.0-1

%BASE%
demo-base

%DESC%
demo

%URL%


%ARCH%
any

%INSTALLDATE%
1791508133

%REASON%
1
"""


def test_zypper_parsers():
    u = agent.parse_zypper_updates(ZYPPER_LU)
    assert u == [{"name": "demo-tool", "current_version": "1.0-1", "new_version": "1.1-1", "arch": "noarch",
                  "source": "local", "security": False}]
    assert agent.parse_zypper_patch_dryrun(ZYPPER_PATCH_XML) == {"demo-tool"}
    assert agent.parse_zypper_patch_dryrun(ZYPPER_PATCH_TEXT) == {"libopenssl3", "openssl-3"}
    assert agent.parse_zypper_patch_dryrun("Nothing to do.\n") == set()
    assert agent.parse_zypper_table(ZYPPER_LOCKS) == ["demo-tool"]
    assert agent.parse_zypper_updates("Fehler") == []


def test_zypper_backend_commands(monkeypatch):
    calls = []

    def fake_run(cmd, timeout=600, env=None, check=False):
        calls.append(cmd)
        if "list-updates" in cmd:
            return 0, ZYPPER_LU, ""
        if "patch" in cmd and "--dry-run" in cmd:
            return 0, ZYPPER_PATCH_XML, ""
        if cmd[-2:] == ["update", "--auto-agree-with-licenses"]:
            return 103, "zypper aktualisiert", ""          # erst sich selbst, dann der Rest
        return 0, "", ""
    monkeypatch.setattr(agent, "run", fake_run)
    b = agent.ZypperBackend()
    assert b.upgradable()[0]["security"] is True
    rc, _, _ = b.upgrade()
    assert rc == 0 and sum(1 for c in calls if c[-2:] == ["update", "--auto-agree-with-licenses"]) == 2
    b.upgrade(security_only=True)
    assert calls[-1][3:6] == ["patch", "--category", "security"]
    b.full_upgrade()
    assert "dist-upgrade" in calls[-1] and "--no-allow-vendor-change" in calls[-1]


def test_pacman_local_db(tmp_path):
    for name, desc in (("demo-tool-1.0-1", PACMAN_DESC),
                       ("filesystem-2024-1", "%NAME%\nfilesystem\n\n%VERSION%\n2024-1\n\n%INSTALLDATE%\n1700000000\n"),
                       ("htop-3.3-1", "%NAME%\nhtop\n\n%VERSION%\n3.3-1\n\n%ARCH%\nx86_64\n\n%INSTALLDATE%\n1700090000\n")):
        (tmp_path / name).mkdir()
        (tmp_path / name / "desc").write_text(desc)
    pkgs = {p["name"]: p for p in agent.pacman_installed(str(tmp_path))}
    assert pkgs["demo-tool"]["source"] == "demo-base" and pkgs["demo-tool"]["manual"] is False
    assert pkgs["htop"]["manual"] is True and pkgs["htop"]["added"] is True       # explizit, später installiert
    assert pkgs["filesystem"]["added"] is False and "source" not in pkgs["htop"]


def test_pacman_parsers():
    assert agent.parse_pacman_updates("demo-tool 1.0-1 -> 1.1-1\nlinux 6.10.1.arch1-1 -> 6.10.2.arch1-1 [ignoriert]\n") \
        == [{"name": "demo-tool", "current_version": "1.0-1", "new_version": "1.1-1", "arch": "", "source": "",
             "security": False},
            {"name": "linux", "current_version": "6.10.1.arch1-1", "new_version": "6.10.2.arch1-1", "arch": "",
             "source": "", "security": False}]
    conf = "[options]\nIgnorePkg = linux linux-headers\n#IgnorePkg = nein\nIgnorePkg=nvidia\n"
    assert agent.parse_pacman_ignored(conf) == ["linux", "linux-headers", "nvidia"]


def test_pacman_backend_no_partial_upgrades(monkeypatch):
    calls = []
    monkeypatch.setattr(agent, "run", lambda cmd, timeout=600, env=None, check=False: (calls.append(cmd), (0, "", ""))[1])
    b = agent.PacmanBackend()
    b.install(["htop"])
    assert calls[-1][:3] == ["pacman", "-Syu", "--noconfirm"] and calls[-1][-1] == "htop"
    rc, out, _ = b.upgrade(security_only=True)
    assert "keine reinen Sicherheitsupdates" in out
    monkeypatch.setattr(agent, "run", lambda cmd, timeout=600, env=None, check=False: (1, "", ""))
    assert b.autoremove()[1] == "Keine verwaisten Pakete.\n"


def test_backend_detection(monkeypatch, tmp_path):
    have = set()
    monkeypatch.setattr(agent.shutil, "which", lambda c: "/usr/bin/" + c if c in have else None)
    have.update({"rpm", "zypper"})
    assert agent.detect_backend().name == "zypper"
    have.clear()
    have.add("pacman")
    monkeypatch.setattr(agent, "PACMAN_DB", str(tmp_path))
    assert agent.detect_backend().name == "pacman"


def test_arch_kernel_image_without_version_is_ignored(tmp_path):
    (tmp_path / "vmlinuz-linux").write_text("")
    (tmp_path / "vmlinuz-6.8.0-45-generic").write_text("")
    assert agent.newest_boot_kernel(str(tmp_path)) == "6.8.0-45-generic"
    (tmp_path / "vmlinuz-6.8.0-45-generic").unlink()
    assert agent.newest_boot_kernel(str(tmp_path)) == ""


def test_networkd_renderer():
    net = {"vlan": 20, "mtu": 9000, "ipv4": {"mode": "static", "address": "10.20.0.5/24", "gateway": "10.20.0.1"},
           "ipv6": {"mode": "off"}, "dns": ["10.20.0.53"], "search": ["lan"]}
    files = agent.render_networkd(net, "eth0")
    assert set(files) == {"60-syschecker-eth0.20.netdev", "60-syschecker-eth0.network", "61-syschecker-eth0.20.network"}
    assert "Kind=vlan" in files["60-syschecker-eth0.20.netdev"] and "Id=20" in files["60-syschecker-eth0.20.netdev"]
    assert "VLAN=eth0.20" in files["60-syschecker-eth0.network"] and "MTUBytes=9000" in files["60-syschecker-eth0.network"]
    target = files["61-syschecker-eth0.20.network"]
    for line in ("DHCP=no", "Address=10.20.0.5/24", "Gateway=10.20.0.1", "DNS=10.20.0.53", "Domains=lan",
                 "LinkLocalAddressing=no", "IPv6AcceptRA=no"):
        assert line in target
    dhcp = agent.render_networkd({"ipv4": {"mode": "dhcp"}, "ipv6": {"mode": "dhcp"}, "dns": []}, "enp1s0")
    assert "DHCP=yes" in dhcp["61-syschecker-enp1s0.network"]


@pytest.mark.skipif(not shutil.which("vercmp"), reason="pacman (vercmp) nicht installiert")
def test_pacman_versions_follow_rpmvercmp():
    from syschecker_server import versions
    for a, b in (("1.0-1", "1.1-1"), ("1:1.0-1", "2.0-1"), ("6.10.1.arch1-1", "6.10.2.arch1-1"), ("1.0a-1", "1.0-1"),
                 ("1.0rc1-1", "1.0-1"), ("2.0-1", "2.0-2")):
        expected = int(subprocess.run(["vercmp", a, b], capture_output=True, text=True).stdout)
        assert (versions.compare(a, b, "pacman") > 0) - (versions.compare(a, b, "pacman") < 0) == expected, (a, b)


def test_server_flavor_and_profiles(api):
    from syschecker_server import installers, versions
    assert versions.flavor_for("zypper") == "rpm" and versions.flavor_for("pacman") == "pacman"
    assert installers.installer({"os_id": "opensuse-leap"}) == installers.installer({"os_id": "arch"}) == "cloud-init"
    assert installers.admin_group({"os_id": "sles"}) == "wheel"
    r = api.put("/api/v1/profiles/leap-15", json={"os_id": "opensuse-leap", "os_version": "15.6", "install": {}})
    assert r.status_code == 200
