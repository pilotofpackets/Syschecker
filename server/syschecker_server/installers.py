"""Distributionsspezifische Installer-Konfigurationen.

| Familie | Distributionen                     | Installer        | Konfiguration |
|---------|------------------------------------|------------------|---------------|
| ubuntu  | Ubuntu 22.04+                      | Subiquity        | Autoinstall (cloud-config) |
| debian  | Debian 12+                         | debian-installer | Preseed |
| rhel    | Rocky, AlmaLinux, RHEL, Fedora     | Anaconda         | Kickstart |

Alle Varianten rufen am Ende `late.sh` vom Server auf, das Hostname, Agent, sudo-Regel
(und bei Debian die SSH-Keys) im Zielsystem einrichtet.
"""

from __future__ import annotations

import re
import shlex

from . import hostplan

RHEL_IDS = ("rocky", "almalinux", "rhel", "centos", "ol", "fedora")
FEDORA = "45"        # Vorgabe ohne Versionsangabe: die neueste Ausgabe (jede bekommt nur rund 13 Monate Updates)
SUSE_IDS = ("opensuse-leap", "opensuse-tumbleweed", "sles")
USERNAME_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")

DEBIAN_SUITES = {"11": "bullseye", "12": "bookworm", "13": "trixie", "14": "forky"}

# SUSE und Arch: Überwachung, bestehende Maschinen und Cloud-Images (Proxmox) – keine PXE/ISO-Installation
INSTALLERS = {"ubuntu": "autoinstall", "debian": "preseed", "rhel": "kickstart", "suse": "cloud-init",
              "arch": "cloud-init"}


def family(profile: dict) -> str:
    os_id = (profile.get("os_id") or "ubuntu").lower()
    if os_id in RHEL_IDS:
        return "rhel"
    if os_id == "debian":
        return "debian"
    if os_id in SUSE_IDS:
        return "suse"
    if os_id == "arch":
        return "arch"
    return "ubuntu"


def installer(profile: dict) -> str:
    return INSTALLERS[family(profile)]


def install_opts(profile: dict) -> dict:
    return profile.get("install") or {}


def username_for(profile: dict) -> str:
    name = install_opts(profile).get("username") or ""
    return name if USERNAME_RE.match(name) else "admin"


def password_hash_for(profile: dict) -> str:
    """Hinterlegter crypt-Hash oder '!' (gesperrt, Login nur per SSH-Key)."""
    return install_opts(profile).get("password_hash") or "!"


def ssh_keys_for(profile: dict) -> list[str]:
    return [k.strip() for k in install_opts(profile).get("ssh_keys") or [] if k.strip()]


def admin_group(profile: dict) -> str:
    return "wheel" if family(profile) in ("rhel", "suse", "arch") else "sudo"


def needs_nopasswd_sudo(profile: dict) -> bool:
    return password_hash_for(profile) == "!" or bool(install_opts(profile).get("passwordless_sudo"))


def powers_off(mac: str) -> bool:
    """Bei USB/ISO ausschalten statt neu starten, sonst bootet der Stick erneut den Installer."""
    return mac in ("usb", "iso")


def debian_suite(profile: dict) -> str:
    inst = install_opts(profile)
    if inst.get("suite"):
        return inst["suite"]
    major = (profile.get("os_version") or "13").split(".")[0]
    return DEBIAN_SUITES.get(major, "stable")


def rhel_repo(profile: dict) -> str:
    """Installationsquelle (BaseOS bzw. Everything) für Anaconda."""
    inst = install_opts(profile)
    if inst.get("mirror"):
        return inst["mirror"].rstrip("/") + "/"
    os_id = (profile.get("os_id") or "rocky").lower()
    version = (profile.get("os_version") or "9").split(".")[0] if os_id != "fedora" else (profile.get("os_version") or FEDORA)
    if os_id == "almalinux":
        return f"https://repo.almalinux.org/almalinux/{version}/BaseOS/x86_64/os/"
    if os_id == "fedora":
        return f"https://dl.fedoraproject.org/pub/fedora/linux/releases/{version}/Everything/x86_64/os/"
    return f"https://dl.rockylinux.org/pub/rocky/{version}/BaseOS/x86_64/os/"


def late_url(url: str, token: str, profile: dict, mac: str) -> str:
    return f"{url}/provision/{token}/late.sh?profile={profile['name']}&mac={mac}"


# --------------------------------------------------------------------------
# Debian Preseed
# --------------------------------------------------------------------------

def render_preseed(profile: dict, url: str, token: str, hostname: str, mac: str, plan: dict | None = None) -> str:
    inst = install_opts(profile)
    layout = inst.get("storage_layout") or "lvm"
    method = {"lvm": "lvm", "direct": "regular"}.get(layout, "lvm")
    mirror = inst.get("mirror") or "http://deb.debian.org/debian"
    m = re.match(r"^(https?)://([^/]+)(/.*)?$", mirror)
    proto, mirror_host, mirror_dir = (m.group(1), m.group(2), m.group(3) or "/debian") if m else \
        ("http", "deb.debian.org", "/debian")
    packages = list(dict.fromkeys(["openssh-server", "sudo", "curl", "python3", "ca-certificates"]
                                  + (inst.get("extra_packages") or []) + ((plan or {}).get("packages") or [])))
    locale = inst.get("locale") or "en_US.UTF-8"
    pw = password_hash_for(profile)
    user = username_for(profile)
    late = f"wget -qO /tmp/syschecker-late.sh {shlex.quote(late_url(url, token, profile, mac))}; " \
           f"TARGET=/target sh /tmp/syschecker-late.sh"
    extra = [c for c in inst.get("late_commands") or [] if c.strip()]
    if extra:
        late += "; " + "; ".join(f"in-target sh -c {shlex.quote(c)}" for c in extra)

    lines = [
        "# syschecker preseed – Profil " + profile["name"],
        f"d-i debian-installer/locale string {locale}",
        f"d-i localechooser/supported-locales multiselect {locale}",
        f"d-i keyboard-configuration/xkb-keymap select {inst.get('keyboard') or 'us'}",
        *(hostplan.preseed_network(hostplan.installer_network(plan)) if hostplan.installer_network(plan) else []),
        *([] if (hostplan.installer_network(plan) or {}).get("interface") else ["d-i netcfg/choose_interface select auto"]),
        f"d-i netcfg/get_hostname string {hostname}",
        f"d-i netcfg/hostname string {hostname}",
        "d-i netcfg/get_domain string",
        "d-i hw-detect/load_firmware boolean true",
        "d-i mirror/country string manual",
        f"d-i mirror/protocol string {proto}",
        f"d-i mirror/{proto}/hostname string {mirror_host}",
        f"d-i mirror/{proto}/directory string {mirror_dir}",
        f"d-i mirror/{proto}/proxy string {inst.get('proxy', '')}",
        f"d-i mirror/suite string {debian_suite(profile)}",
        "d-i passwd/root-login boolean false",
        f"d-i passwd/user-fullname string {user}",
        f"d-i passwd/username string {user}",
        f"d-i passwd/user-password-crypted password {pw}",
        "d-i clock-setup/utc boolean true",
        f"d-i time/zone string {inst.get('timezone') or 'Etc/UTC'}",
        "d-i clock-setup/ntp boolean true",
        *([f"d-i clock-setup/ntp-server string {hostplan.desired_time(profile, plan)['servers'][0]}"]
          if hostplan.desired_time(profile, plan)["servers"] else []),
    ]
    if inst.get("disk"):
        lines.append(f"d-i partman-auto/disk string {inst['disk']}")
    lines += [
        f"d-i partman-auto/method string {method}",
        "d-i partman-auto-lvm/guided_size string max",
        "d-i partman-lvm/device_remove_lvm boolean true",
        "d-i partman-md/device_remove_md boolean true",
        "d-i partman-lvm/confirm boolean true",
        "d-i partman-lvm/confirm_nooverwrite boolean true",
        "d-i partman-auto/choose_recipe select atomic",
        "d-i partman-partitioning/confirm_write_new_label boolean true",
        "d-i partman/choose_partition select finish",
        "d-i partman/confirm boolean true",
        "d-i partman/confirm_nooverwrite boolean true",
        "d-i partman-efi/non_efi_system boolean true",
        "d-i apt-setup/non-free-firmware boolean true",
        "d-i apt-setup/services-select multiselect security, updates",
        "tasksel tasksel/first multiselect standard, ssh-server",
        f"d-i pkgsel/include string {' '.join(packages)}",
        "d-i pkgsel/upgrade select safe-upgrade",
        "popularity-contest popularity-contest/participate boolean false",
        "d-i grub-installer/only_debian boolean true",
        "d-i grub-installer/with_other_os boolean false",
        "d-i grub-installer/bootdev string default",
        "d-i finish-install/reboot_in_progress note",
        f"d-i debian-installer/exit/poweroff boolean {'true' if powers_off(mac) else 'false'}",
        f"d-i preseed/late_command string {late}",
        "",
    ]
    return "\n".join(lines)


# --------------------------------------------------------------------------
# Kickstart (Rocky, Alma, RHEL, Fedora)
# --------------------------------------------------------------------------

def render_kickstart(profile: dict, url: str, token: str, hostname: str, mac: str, plan: dict | None = None) -> str:
    inst = install_opts(profile)
    user = username_for(profile)
    pw = password_hash_for(profile)
    layout = inst.get("storage_layout") or "lvm"
    autopart = "plain" if layout == "direct" else "lvm"
    q = shlex.quote
    packages = ["@^minimal-environment", "curl", "python3", "openssh-server", "tar"] + \
        [p for p in inst.get("extra_packages") or [] if p.strip()] + list((plan or {}).get("packages") or [])
    lines = [
        "# syschecker kickstart – Profil " + profile["name"],
        "text",
        f"url --url={rhel_repo(profile)}",
        f"lang {inst.get('locale') or 'en_US.UTF-8'}",
        f"keyboard --vckeymap={inst.get('keyboard') or 'us'} --xlayouts={inst.get('keyboard') or 'us'}",
        f"timezone {inst.get('timezone') or 'Etc/UTC'} --utc"
        + (f" --ntpservers={','.join(hostplan.desired_time(profile, plan)['servers'])}"
           if hostplan.desired_time(profile, plan)["servers"] else ""),
        hostplan.kickstart_network(hostplan.installer_network(plan), hostname) if hostplan.installer_network(plan)
        else f"network --bootproto=dhcp --activate --onboot=yes --hostname={hostname}",
        "firewall --enabled --service=ssh",
        "selinux --enforcing",
        "firstboot --disable",
        "rootpw --lock",
    ]
    if pw == "!":
        lines.append(f"user --name={user} --groups=wheel --lock")
    else:
        lines.append(f"user --name={user} --groups=wheel --iscrypted --password={pw}")
    for key in ssh_keys_for(profile):
        lines.append(f"sshkey --username={user} {q(key)}")
    if inst.get("disk"):
        lines.append(f"ignoredisk --only-use={inst['disk'].replace('/dev/', '')}")
    lines += [
        "zerombr",
        "clearpart --all --initlabel",
        f"autopart --type={autopart}",
        "bootloader --location=mbr",
        "poweroff" if powers_off(mac) else "reboot",
        "",
        "%packages",
        *packages,
        "%end",
        "",
        "%post --log=/root/syschecker-post.log",
        f"curl -fsSL -o /tmp/syschecker-late.sh {q(late_url(url, token, profile, mac))}",
        "TARGET=/ sh /tmp/syschecker-late.sh",
        *[c for c in inst.get("late_commands") or [] if c.strip()],
        "%end",
        "",
    ]
    return "\n".join(lines)


# --------------------------------------------------------------------------
# iPXE-Kernelzeilen
# --------------------------------------------------------------------------

def ipxe_kernel_args(profile: dict, url: str, token: str, mac: str, hostname: str, iso_url: str,
                     plan: dict | None = None) -> str:
    fam = family(profile)
    name = profile["name"]
    seg = mac or "auto"
    net = hostplan.installer_network(plan)
    ip_arg = hostplan.installer_ip_arg(net, hostname, fam) if net else ""
    return _ipxe_args(fam, name, url, token, seg, hostname, iso_url, profile, ip_arg)


def _ipxe_args(fam, name, url, token, seg, hostname, iso_url, profile, ip_arg) -> str:
    if fam == "debian":
        net = ip_arg or "netcfg/choose_interface=auto"
        return (f"auto=true priority=critical preseed/url={url}/provision/{token}/preseed/{name}/{seg} "
                f"{net} hostname={hostname} domain= ---")
    if fam == "rhel":
        return (f"inst.repo={rhel_repo(profile)} inst.ks={url}/provision/{token}/kickstart/{name}/{seg} "
                f"{ip_arg or 'ip=dhcp'}")
    return (f"{ip_arg or 'ip=dhcp'} url={iso_url} autoinstall ds=nocloud-net;s={url}/provision/{token}/nocloud/{name}/{seg}/ "
            f"cloud-config-url=/dev/null ---")
