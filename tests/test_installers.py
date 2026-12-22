import shutil
import subprocess
from pathlib import Path

import pytest

DEBIAN = {"os_id": "debian", "os_version": "13", "description": "Debian 13",
          "install": {"locale": "de_DE.UTF-8", "keyboard": "de", "timezone": "Europe/Berlin", "username": "ops",
                      "ssh_keys": ["ssh-ed25519 AAAAC3Nza test@host"], "extra_packages": ["htop"],
                      "netboot_path": "debian-13", "hostname_prefix": "deb"}}
ROCKY = {"os_id": "rocky", "os_version": "9", "description": "Rocky 9",
         "install": {"locale": "de_DE.UTF-8", "keyboard": "de", "timezone": "Europe/Berlin", "username": "ops",
                     "password_hash": "$6$saltsalt$TVLlQcbpFVof5W3Yz4DTP6gRstiNuHwwTt6GLc1E5n0U0aDehy0S5knV8wiOQSpT0Y77vwPZN.Pq.H91p5hVO1",
                     "ssh_keys": ["ssh-ed25519 AAAAC3Nza test@host"], "extra_packages": ["htop"],
                     "netboot_path": "rocky-9", "storage_layout": "direct"}}


@pytest.fixture
def profiles(api):
    assert api.put("/api/v1/profiles/debian-13", json=DEBIAN).status_code == 200
    assert api.put("/api/v1/profiles/rocky-9", json=ROCKY).status_code == 200
    return api


def test_installer_info(client, profiles):
    assert client.get("/provision/enroll-123/installer/debian-13").json()["installer"] == "preseed"
    assert client.get("/provision/enroll-123/installer/rocky-9").json()["installer"] == "kickstart"
    assert client.get("/provision/enroll-123/installer/ubuntu-24.04").json()["installer"] == "autoinstall"
    # falscher Installer-Typ wird abgelehnt
    assert client.get("/provision/enroll-123/kickstart/debian-13/auto").status_code == 409


def test_preseed(client, profiles, tmp_path):
    text = client.get("/provision/enroll-123/preseed/debian-13/usb").text
    assert "d-i mirror/suite string trixie" in text
    assert "d-i passwd/username string ops" in text
    assert "d-i debian-installer/exit/poweroff boolean true" in text
    assert "d-i netcfg/hostname string deb" in text
    assert "wget -qO /tmp/syschecker-late.sh" in text
    if shutil.which("debconf-set-selections"):
        f = tmp_path / "preseed.cfg"
        f.write_text(text)
        subprocess.run(["debconf-set-selections", "-c", str(f)], check=True)


def test_kickstart(client, profiles, tmp_path):
    text = client.get("/provision/enroll-123/kickstart/rocky-9/52:54:00:00:00:01").text
    assert "url --url=https://dl.rockylinux.org/pub/rocky/9/BaseOS/x86_64/os/" in text
    assert "user --name=ops --groups=wheel --iscrypted --password=$6$" in text
    assert "sshkey --username=ops 'ssh-ed25519 AAAAC3Nza test@host'" in text
    assert "autopart --type=plain" in text
    assert "reboot" in text and "TARGET=/ sh /tmp/syschecker-late.sh" in text
    if shutil.which("ksvalidator"):
        f = tmp_path / "ks.cfg"
        f.write_text(text)
        r = subprocess.run(["ksvalidator", "-v", "RHEL9", str(f)], capture_output=True, text=True)
        assert r.returncode == 0, r.stdout + r.stderr


def test_ipxe_per_distro(client, profiles, web):
    web.post("/provisioning/machines", data={"mac": "52:54:00:00:00:02", "hostname": "deb01", "profile": "debian-13"})
    web.post("/provisioning/machines", data={"mac": "52:54:00:00:00:03", "hostname": "rocky01", "profile": "rocky-9"})
    deb = client.get("/provision/enroll-123/ipxe?mac=52:54:00:00:00:02").text
    assert "preseed/url=http://checker.test/provision/enroll-123/preseed/debian-13/52:54:00:00:00:02" in deb
    assert "hostname=deb01" in deb and "/boot/debian-13/vmlinuz" in deb
    rocky = client.get("/provision/enroll-123/ipxe?mac=52:54:00:00:00:03").text
    assert "inst.ks=http://checker.test/provision/enroll-123/kickstart/rocky-9/52:54:00:00:00:03" in rocky
    assert "inst.repo=https://dl.rockylinux.org" in rocky
    ks = client.get("/provision/enroll-123/kickstart/rocky-9/52:54:00:00:00:03").text
    assert "--hostname=rocky01" in ks


def test_late_script_variants(client, profiles, tmp_path):
    deb = client.get("/provision/enroll-123/late.sh?profile=debian-13&mac=usb").text
    assert "authorized_keys" in deb and "NOPASSWD" in deb and "wget" in deb
    rocky = client.get("/provision/enroll-123/late.sh?profile=rocky-9&mac=auto").text
    assert "authorized_keys" not in rocky      # Kickstart setzt Keys selbst
    assert "NOPASSWD" not in rocky             # Passwort gesetzt -> normales sudo
    assert "restorecon" in rocky
    for name, text in (("deb", deb), ("rocky", rocky)):
        f = tmp_path / f"{name}.sh"
        f.write_text(text)
        subprocess.run(["sh", "-n", str(f)], check=True)


def test_cloud_init_rhel_uses_wheel(client, profiles):
    import yaml
    data = yaml.safe_load(client.get("/provision/enroll-123/cloud-init/rocky-9").text)
    assert data["users"][0]["groups"] == ["wheel"]


def test_profile_pages_render_for_all_distros(profiles, web):
    for name in ("debian-13", "rocky-9", "ubuntu-24.04"):
        r = web.get(f"/profiles/{name}")
        assert r.status_code == 200
    assert "Debian Preseed" in web.get("/profiles/debian-13").text
    assert "/kickstart/rocky-9/usb" in web.get("/profiles/rocky-9").text
    web.post("/profiles/rocky-9", data={"os_id": "almalinux", "os_version": "9", "mirror": "http://mirror.lan/alma/9/BaseOS/x86_64/os"})
    prof = profiles.get("/api/v1/profiles/rocky-9").json()
    assert prof["os_id"] == "almalinux" and prof["install"]["mirror"].startswith("http://mirror.lan")


def test_fedora_default_is_current_and_valid(tmp_path):
    from syschecker_server import eol, installers
    profile = {"name": "fed", "os_id": "fedora", "install": {}}
    assert installers.rhel_repo(profile).endswith(f"/releases/{installers.FEDORA}/Everything/x86_64/os/")
    assert installers.rhel_repo({**profile, "os_version": "44"}).endswith("/releases/44/Everything/x86_64/os/")
    assert f"fedora {installers.FEDORA}" not in eol.BUILTIN                # nicht als auslaufend bekannt
    script = Path(__file__).parent.parent / "tools" / "prepare-netboot.sh"
    assert f'fedora) RELEASE="${{RELEASE:-{installers.FEDORA}}}"' in script.read_text()
    if shutil.which("ksvalidator"):
        f = tmp_path / "ks.cfg"
        f.write_text(installers.render_kickstart(profile, "http://s", "t", "fed1", "", {}))
        r = subprocess.run(["ksvalidator", "-v", f"F{installers.FEDORA}", str(f)], capture_output=True, text=True)
        assert r.returncode == 0, r.stdout + r.stderr
