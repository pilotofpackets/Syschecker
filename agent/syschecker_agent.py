#!/usr/bin/env python3
"""syschecker-agent – sammelt Inventar einer Linux-Maschine und meldet es an den
syschecker-Server. Führt außerdem freigegebene Jobs (Updates, Reboot, ...) aus.

Nur Python-Standardbibliothek, lauffähig ab Python 3.7 (Ubuntu 20.04+, Debian 10+, RHEL 8+).

Befehle:
  syschecker-agent collect      Inventar als JSON ausgeben (nichts senden)
  syschecker-agent enroll       Beim Server registrieren
  syschecker-agent run          Einmal melden und anstehende Jobs ausführen
  syschecker-agent daemon       Dauerbetrieb (für systemd)
"""

from __future__ import annotations

import argparse
import configparser
import http.client
import json
import os
import platform
import re
import shutil
import socket
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

AGENT_VERSION = "0.2.0"
DEFAULT_CONFIG = "/etc/syschecker/agent.conf"
DEFAULT_STATE = "/var/lib/syschecker/state.json"

# Paketnamen (optional mit "=version" für apt bzw. "-version" für dnf).
PACKAGE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9+._:~-]*(=[A-Za-z0-9+._:~-]+)?$")


# --------------------------------------------------------------------------
# Hilfsfunktionen
# --------------------------------------------------------------------------

def log(msg: str) -> None:
    sys.stderr.write("[syschecker-agent] %s\n" % msg)
    sys.stderr.flush()


def run(cmd, timeout=600, env=None, check=False):
    """Führt ein Kommando aus und liefert (returncode, stdout, stderr)."""
    full_env = dict(os.environ)
    full_env.setdefault("LC_ALL", "C")
    if env:
        full_env.update(env)
    try:
        proc = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout,
            env=full_env,
            universal_newlines=True,
        )
    except FileNotFoundError:
        return 127, "", "command not found: %s" % cmd[0]
    except subprocess.TimeoutExpired:
        return 124, "", "timeout after %ss: %s" % (timeout, " ".join(cmd))
    if check and proc.returncode != 0:
        raise RuntimeError("%s failed (%s): %s" % (" ".join(cmd), proc.returncode, proc.stderr.strip()))
    return proc.returncode, proc.stdout, proc.stderr


def read_file(path: str, default: str = "") -> str:
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError:
        return default


def parse_os_release(text: str) -> dict:
    result = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        result[key.strip()] = value
    return result


# --------------------------------------------------------------------------
# Paketmanager-Backends
# --------------------------------------------------------------------------

class PackageBackend:
    name = "none"

    def installed(self) -> list:
        return []

    def upgradable(self) -> list:
        return []

    def held(self) -> list:
        return []

    def refresh(self):
        return 0, "", ""

    def upgrade(self, security_only=False, packages=None):
        raise NotImplementedError

    def full_upgrade(self):
        raise NotImplementedError

    def install(self, packages):
        raise NotImplementedError

    def remove(self, packages):
        raise NotImplementedError

    def autoremove(self):
        raise NotImplementedError

    def installed_kernels(self) -> list:
        return []


def parse_dpkg_query(text: str) -> list:
    """Parst die Ausgabe von dpkg-query -W -f='${Package}\\t${Version}\\t${Architecture}\\t${db:Status-Abbrev}\\n'."""
    pkgs = []
    for line in text.splitlines():
        parts = line.split("\t")
        if len(parts) < 4:
            continue
        name, version, arch, status = parts[0], parts[1], parts[2], parts[3].strip()
        # "ii" = installiert, "hi" = gehalten+installiert
        if len(status) >= 2 and status[1] == "i":
            pkgs.append({"name": name, "version": version, "arch": arch})
    return pkgs


APT_UPGRADABLE_RE = re.compile(
    r"^(?P<name>[^/\s]+)/(?P<origin>\S+)\s+(?P<new>\S+)\s+(?P<arch>\S+)\s+\[upgradable from:\s+(?P<old>[^\]]+)\]"
)


def parse_apt_upgradable(text: str) -> list:
    """Parst `apt list --upgradable`."""
    updates = []
    for line in text.splitlines():
        m = APT_UPGRADABLE_RE.match(line.strip())
        if not m:
            continue
        origin = m.group("origin")
        updates.append({
            "name": m.group("name"),
            "current_version": m.group("old").strip(),
            "new_version": m.group("new"),
            "arch": m.group("arch"),
            "source": origin,
            "security": any(o.endswith("-security") for o in origin.split(",")),
        })
    return updates


class AptBackend(PackageBackend):
    name = "apt"
    ENV = {"DEBIAN_FRONTEND": "noninteractive", "NEEDRESTART_MODE": "a"}
    APT_OPTS = [
        "-y", "-q",
        "-o", "Dpkg::Options::=--force-confdef",
        "-o", "Dpkg::Options::=--force-confold",
        "-o", "Dpkg::Use-Pty=0",
    ]

    def installed(self):
        rc, out, err = run(["dpkg-query", "-W", "-f",
                            "${Package}\t${Version}\t${Architecture}\t${db:Status-Abbrev}\n"])
        if rc != 0:
            log("dpkg-query fehlgeschlagen: %s" % err.strip())
            return []
        return parse_dpkg_query(out)

    def upgradable(self):
        rc, out, _ = run(["apt", "list", "--upgradable"], timeout=300)
        if rc != 0:
            return []
        return parse_apt_upgradable(out)

    def held(self):
        rc, out, _ = run(["apt-mark", "showhold"])
        return [line.strip() for line in out.splitlines() if line.strip()] if rc == 0 else []

    def refresh(self):
        return run(["apt-get", "-q", "update"], timeout=900, env=self.ENV)

    def upgrade(self, security_only=False, packages=None):
        if packages:
            return run(["apt-get"] + self.APT_OPTS + ["install", "--only-upgrade"] + packages,
                       timeout=3600, env=self.ENV)
        if security_only:
            if shutil.which("unattended-upgrade"):
                return run(["unattended-upgrade", "-v"], timeout=3600, env=self.ENV)
            sec = [u["name"] for u in self.upgradable() if u["security"]]
            if not sec:
                return 0, "Keine Sicherheitsupdates verfügbar.\n", ""
            return run(["apt-get"] + self.APT_OPTS + ["install", "--only-upgrade"] + sec,
                       timeout=3600, env=self.ENV)
        return run(["apt-get"] + self.APT_OPTS + ["upgrade"], timeout=3600, env=self.ENV)

    def full_upgrade(self):
        return run(["apt-get"] + self.APT_OPTS + ["dist-upgrade"], timeout=3600, env=self.ENV)

    def install(self, packages):
        return run(["apt-get"] + self.APT_OPTS + ["install"] + packages, timeout=3600, env=self.ENV)

    def remove(self, packages):
        return run(["apt-get"] + self.APT_OPTS + ["remove"] + packages, timeout=3600, env=self.ENV)

    def autoremove(self):
        return run(["apt-get"] + self.APT_OPTS + ["autoremove", "--purge"], timeout=3600, env=self.ENV)

    def installed_kernels(self):
        kernels = []
        for p in self.installed():
            m = re.match(r"^linux-image-(\d.*)$", p["name"])
            if m:
                kernels.append(m.group(1))
        return kernels


def parse_rpm_qa(text: str) -> list:
    pkgs = []
    for line in text.splitlines():
        parts = line.split("\t")
        if len(parts) != 3:
            continue
        name, version, arch = parts
        if version.startswith("0:"):
            version = version[2:]
        pkgs.append({"name": name, "version": version, "arch": arch})
    return pkgs


def parse_dnf_check_update(text: str, installed: dict) -> list:
    """Parst `dnf -q check-update`. installed: {(name, arch): version}."""
    updates = []
    for line in text.splitlines():
        if not line.strip() or line.startswith(" ") or line.lower().startswith(("obsoleting", "security:")):
            continue
        parts = line.split()
        if len(parts) != 3 or "." not in parts[0]:
            continue
        name, _, arch = parts[0].rpartition(".")
        new = parts[1]
        if new.startswith("0:"):
            new = new[2:]
        updates.append({
            "name": name,
            "current_version": installed.get((name, arch), ""),
            "new_version": new,
            "arch": arch,
            "source": parts[2],
            "security": False,
        })
    return updates


def parse_dnf_security(text: str) -> set:
    """Parst `dnf -q updateinfo list --security` und liefert Paketnamen."""
    names = set()
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 3:
            continue
        nevra = parts[-1]
        # name-version-release.arch -> name
        m = re.match(r"^(.+)-[^-]+-[^-]+$", nevra)
        if m:
            names.add(m.group(1))
    return names


class DnfBackend(PackageBackend):
    name = "dnf"

    def __init__(self):
        self.cmd = "dnf" if shutil.which("dnf") else "yum"

    def installed(self):
        rc, out, err = run(["rpm", "-qa", "--qf", "%{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\t%{ARCH}\n"])
        if rc != 0:
            log("rpm -qa fehlgeschlagen: %s" % err.strip())
            return []
        return parse_rpm_qa(out)

    def upgradable(self):
        installed = {(p["name"], p["arch"]): p["version"] for p in self.installed()}
        rc, out, _ = run([self.cmd, "-q", "check-update"], timeout=600)
        if rc not in (0, 100):
            return []
        updates = parse_dnf_check_update(out, installed)
        rc, out, _ = run([self.cmd, "-q", "updateinfo", "list", "--security"], timeout=600)
        if rc == 0:
            sec = parse_dnf_security(out)
            for u in updates:
                u["security"] = u["name"] in sec
        return updates

    def held(self):
        rc, out, _ = run([self.cmd, "-q", "versionlock", "list"])
        if rc != 0:
            return []
        return [line.strip() for line in out.splitlines() if line.strip()]

    def refresh(self):
        return run([self.cmd, "-q", "makecache"], timeout=900)

    def upgrade(self, security_only=False, packages=None):
        cmd = [self.cmd, "-y", "upgrade"]
        if security_only:
            cmd.append("--security")
        return run(cmd + (packages or []), timeout=3600)

    def full_upgrade(self):
        return run([self.cmd, "-y", "distro-sync"], timeout=3600)

    def install(self, packages):
        return run([self.cmd, "-y", "install"] + packages, timeout=3600)

    def remove(self, packages):
        return run([self.cmd, "-y", "remove"] + packages, timeout=3600)

    def autoremove(self):
        return run([self.cmd, "-y", "autoremove"], timeout=3600)

    def installed_kernels(self):
        return sorted({"%s.%s" % (p["version"].split(":", 1)[-1], p["arch"])
                       for p in self.installed() if p["name"] in ("kernel", "kernel-core")})


def detect_backend() -> PackageBackend:
    if shutil.which("dpkg-query") and shutil.which("apt-get"):
        return AptBackend()
    if shutil.which("rpm") and (shutil.which("dnf") or shutil.which("yum")):
        return DnfBackend()
    return PackageBackend()


# --------------------------------------------------------------------------
# Inventar
# --------------------------------------------------------------------------

def get_machine_id() -> str:
    for path in ("/etc/machine-id", "/var/lib/dbus/machine-id"):
        mid = read_file(path).strip()
        if mid:
            return mid
    return socket.getfqdn()


def get_ips() -> list:
    rc, out, _ = run(["ip", "-j", "addr", "show"])
    ips = []
    if rc == 0:
        try:
            for iface in json.loads(out):
                if iface.get("ifname") == "lo":
                    continue
                for addr in iface.get("addr_info", []):
                    if addr.get("scope") == "global":
                        ips.append({"iface": iface.get("ifname"), "address": addr.get("local"),
                                    "family": addr.get("family"), "mac": iface.get("address")})
        except ValueError:
            pass
    return ips


def get_memory_kb() -> int:
    for line in read_file("/proc/meminfo").splitlines():
        if line.startswith("MemTotal:"):
            try:
                return int(line.split()[1])
            except (IndexError, ValueError):
                return 0
    return 0


def get_cpu() -> dict:
    model = ""
    for line in read_file("/proc/cpuinfo").splitlines():
        if line.lower().startswith("model name"):
            model = line.split(":", 1)[1].strip()
            break
    return {"model": model, "cores": os.cpu_count() or 0}


def get_disks() -> list:
    disks = []
    seen = set()
    for line in read_file("/proc/mounts").splitlines():
        parts = line.split()
        if len(parts) < 3:
            continue
        dev, mnt, fstype = parts[0], parts[1], parts[2]
        if not dev.startswith("/dev/") or dev in seen or fstype in ("squashfs", "iso9660"):
            continue
        seen.add(dev)
        try:
            usage = shutil.disk_usage(mnt)
        except OSError:
            continue
        disks.append({"device": dev, "mount": mnt, "fstype": fstype,
                      "total": usage.total, "used": usage.used, "free": usage.free})
    return disks


def get_failed_units() -> list:
    rc, out, _ = run(["systemctl", "--failed", "--plain", "--no-legend", "--no-pager"])
    if rc != 0:
        return []
    return [line.split()[0] for line in out.splitlines() if line.strip()]


def get_virtualization() -> str:
    rc, out, _ = run(["systemd-detect-virt"])
    return out.strip() if out.strip() else "unknown"


def _natural_key(value: str) -> list:
    return [(0, int(part), "") if part.isdigit() else (1, 0, part) for part in re.split(r"(\d+)", value) if part]


def newest_boot_kernel(boot_dir: str = "/boot") -> str:
    """Neuester Kernel unter /boot (vmlinuz-<release>), ohne Rescue-Images."""
    try:
        names = os.listdir(boot_dir)
    except OSError:
        return ""
    releases = [n[len("vmlinuz-"):] for n in names
                if n.startswith("vmlinuz-") and "rescue" not in n and not n.endswith((".old", ".bak"))]
    return max(releases, key=_natural_key) if releases else ""


def reboot_required(backend: PackageBackend, running_kernel: str = "", boot_dir: str = "/boot") -> tuple:
    reasons = []
    newest = newest_boot_kernel(boot_dir)
    if running_kernel and newest and newest != running_kernel and \
            _natural_key(newest) > _natural_key(running_kernel):
        reasons.append("neuerer Kernel installiert: %s (läuft: %s)" % (newest, running_kernel))
    if os.path.exists("/var/run/reboot-required"):
        pkgs = read_file("/var/run/reboot-required.pkgs").split()
        reasons.append("reboot-required" + (": " + ", ".join(sorted(set(pkgs))) if pkgs else ""))
    if backend.name == "dnf" and shutil.which("needs-restarting"):
        rc, _, _ = run(["needs-restarting", "-r"])
        if rc == 1:
            reasons.append("needs-restarting -r")
    return bool(reasons), reasons


def collect(backend: PackageBackend = None, config: dict = None, state: dict = None) -> dict:
    backend = backend or detect_backend()
    config = config or {}
    osr = parse_os_release(read_file("/etc/os-release") or read_file("/usr/lib/os-release"))
    uname = platform.uname()
    try:
        uptime = float(read_file("/proc/uptime", "0").split()[0])
    except (IndexError, ValueError):
        uptime = 0.0
    packages = backend.installed()
    updates = backend.upgradable()
    reboot, reboot_reasons = reboot_required(backend, uname.release)
    kernels = backend.installed_kernels()
    return {
        "agent_version": AGENT_VERSION,
        "collected_at": int(time.time()),
        "machine_id": get_machine_id(),
        "hostname": socket.gethostname(),
        "fqdn": socket.getfqdn(),
        "profile": config.get("profile", ""),
        "os": {
            "id": osr.get("ID", ""),
            "id_like": osr.get("ID_LIKE", ""),
            "version_id": osr.get("VERSION_ID", ""),
            "version_codename": osr.get("VERSION_CODENAME", ""),
            "pretty_name": osr.get("PRETTY_NAME", ""),
        },
        "kernel": {
            "release": uname.release,
            "version": uname.version,
            "installed": kernels,
        },
        "arch": uname.machine,
        "uptime_seconds": int(uptime),
        "boot_time": int(time.time() - uptime) if uptime else 0,
        "reboot_required": reboot,
        "reboot_reasons": reboot_reasons,
        "hardware": {
            "cpu": get_cpu(),
            "memory_kb": get_memory_kb(),
            "virtualization": get_virtualization(),
            "vendor": read_file("/sys/class/dmi/id/sys_vendor").strip(),
            "product": read_file("/sys/class/dmi/id/product_name").strip(),
        },
        "disks": get_disks(),
        "network": get_ips(),
        "failed_units": get_failed_units(),
        "package_manager": backend.name,
        "packages": packages,
        "updates": updates,
        "held_packages": backend.held(),
        "docker": collect_docker(config, state),
    }


# --------------------------------------------------------------------------
# Docker / Podman (Engine-API über Unix-Socket)
# --------------------------------------------------------------------------

CONTAINER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
DOCKER_SOCKETS = ("/var/run/docker.sock", "/run/docker.sock", "/run/podman/podman.sock")


class _UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, path, timeout=30):
        http.client.HTTPConnection.__init__(self, "localhost", timeout=timeout)
        self.unix_path = path

    def connect(self):
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect(self.unix_path)
        self.sock = sock


class DockerClient:
    def __init__(self, path: str, timeout: int = 30):
        self.path = path
        self.timeout = timeout

    def request(self, method: str, url: str, timeout: int = None):
        conn = _UnixHTTPConnection(self.path, timeout or self.timeout)
        try:
            conn.request(method, url, headers={"Host": "docker"})
            resp = conn.getresponse()
            body = resp.read().decode("utf-8", "replace")
            data = None
            if body:
                try:
                    data = json.loads(body)
                except ValueError:
                    data = body
            return resp.status, data
        finally:
            conn.close()

    def get(self, url: str, timeout: int = None):
        status, data = self.request("GET", url, timeout)
        if status != 200:
            raise RuntimeError("Docker-API %s: HTTP %s %s" % (url, status, data))
        return data


def find_docker_socket(config: dict):
    setting = (config.get("docker") or "auto").strip().lower()
    if setting in ("false", "no", "0", "off"):
        return None
    candidates = [config["docker_socket"]] if config.get("docker_socket") else list(DOCKER_SOCKETS)
    for path in candidates:
        if os.path.exists(path):
            return path
    return None


def short_ref(ref: str) -> str:
    """docker.io/library/nginx:latest -> nginx:latest"""
    for prefix in ("docker.io/library/", "docker.io/", "index.docker.io/library/", "index.docker.io/"):
        if ref.startswith(prefix):
            return ref[len(prefix):]
    return ref


def ref_repo(ref: str) -> str:
    """Repository-Teil einer Image-Referenz ohne Tag/Digest."""
    ref = ref.split("@", 1)[0]
    last = ref.rsplit("/", 1)[-1]
    if ":" in last:
        ref = ref[: len(ref) - len(last)] + last.split(":", 1)[0]
    return short_ref(ref)


def summarize_container(c: dict, inspect: dict, images_by_id: dict, tag_to_id: dict) -> dict:
    labels = c.get("Labels") or {}
    st = (inspect or {}).get("State") or {}
    cfg = (inspect or {}).get("Config") or {}
    image_ref = short_ref(cfg.get("Image") or c.get("Image") or "")
    image_id = c.get("ImageID") or (inspect or {}).get("Image") or ""
    img = images_by_id.get(image_id) or {}
    repo_digests = img.get("RepoDigests") or []
    digest = ""
    for rd in repo_digests:
        if ref_repo(rd) == ref_repo(image_ref):
            digest = rd.split("@", 1)[1]
            break
    if not digest and repo_digests:
        digest = repo_digests[0].split("@", 1)[-1]
    tag_id = tag_to_id.get(image_ref)
    names = c.get("Names") or []
    ports = []
    for p in c.get("Ports") or []:
        if p.get("PublicPort"):
            ports.append("%s:%s->%s/%s" % (p.get("IP", ""), p["PublicPort"], p.get("PrivatePort"), p.get("Type")))
    return {
        "id": (c.get("Id") or "")[:12],
        "name": (names[0] if names else "").lstrip("/"),
        "image": image_ref,
        "image_id": image_id,
        "image_digest": digest,
        "image_created": img.get("Created"),
        # Tag zeigt lokal bereits auf ein anderes (neueres) Image -> Container neu erstellen
        "recreate_needed": bool(tag_id and image_id and tag_id != image_id),
        "state": c.get("State") or st.get("Status") or "",
        "status": c.get("Status") or "",
        "health": ((st.get("Health") or {}).get("Status")) or "",
        "exit_code": st.get("ExitCode"),
        "restart_count": (inspect or {}).get("RestartCount", 0),
        "restart_policy": (((inspect or {}).get("HostConfig") or {}).get("RestartPolicy") or {}).get("Name", ""),
        "created": c.get("Created"),
        "started_at": st.get("StartedAt", ""),
        "compose_project": labels.get("com.docker.compose.project", ""),
        "compose_service": labels.get("com.docker.compose.service", ""),
        "ports": ports,
    }


def check_image_updates(client: DockerClient, containers: list, images_by_id: dict, config: dict,
                        state: dict) -> None:
    """Fragt über den Docker-Daemon den aktuellen Registry-Digest je Image-Tag ab (gecacht)."""
    interval = int(config.get("image_check_interval", "21600") or 0)
    if interval <= 0:
        return
    cache = state.setdefault("image_checks", {})
    now = time.time()
    for c in containers:
        ref = c["image"]
        if not ref or "@" in ref or ref.startswith("sha256:"):
            continue
        entry = cache.get(ref)
        if not entry or now - entry.get("ts", 0) >= interval:
            try:
                status, data = client.request("GET", "/distribution/%s/json" % ref, timeout=60)
                remote = ((data or {}).get("Descriptor") or {}).get("digest", "") if status == 200 else ""
                entry = {"ts": now, "digest": remote, "error": "" if status == 200 else "HTTP %s" % status}
            except (OSError, ValueError, http.client.HTTPException) as e:
                entry = {"ts": now, "digest": "", "error": str(e)[:200]}
            cache[ref] = entry
        remote = entry.get("digest", "")
        c["remote_digest"] = remote
        img = images_by_id.get(c["image_id"]) or {}
        local_digests = [rd.split("@", 1)[1] for rd in img.get("RepoDigests") or [] if "@" in rd]
        # Nur vergleichen, wenn das Image aus einer Registry stammt (sonst lokal gebaut)
        c["update_available"] = bool(remote and local_digests and remote not in local_digests)
    # Cache klein halten
    refs = {c["image"] for c in containers}
    for ref in list(cache):
        if ref not in refs:
            del cache[ref]


def collect_docker(config: dict = None, state: dict = None):
    config = config or {}
    path = find_docker_socket(config)
    if not path:
        return None
    client = DockerClient(path)
    try:
        version = client.get("/version")
        raw = client.get("/containers/json?all=1")
        images = client.get("/images/json")
    except (OSError, RuntimeError, http.client.HTTPException) as e:
        return {"available": False, "socket": path, "error": str(e)[:300], "containers": []}
    images_by_id = {i.get("Id"): i for i in images or []}
    tag_to_id = {}
    for i in images or []:
        for tag in i.get("RepoTags") or []:
            tag_to_id[short_ref(tag)] = i.get("Id")
    containers = []
    for c in raw or []:
        try:
            inspect = client.get("/containers/%s/json" % c["Id"])
        except (OSError, RuntimeError, http.client.HTTPException):
            inspect = {}
        containers.append(summarize_container(c, inspect, images_by_id, tag_to_id))
    if state is not None:
        check_image_updates(client, containers, images_by_id, config, state)
    return {
        "available": True,
        "socket": path,
        "engine": "podman" if "podman" in path or any(
            "podman" in (comp.get("Name", "").lower()) for comp in (version or {}).get("Components") or []) else "docker",
        "version": (version or {}).get("Version", ""),
        "api_version": (version or {}).get("ApiVersion", ""),
        "images": len(images or []),
        "containers": containers,
    }


def compose_command():
    if shutil.which("docker"):
        rc, _, _ = run(["docker", "compose", "version"], timeout=30)
        if rc == 0:
            return ["docker", "compose"]
    if shutil.which("docker-compose"):
        return ["docker-compose"]
    if shutil.which("podman-compose"):
        return ["podman-compose"]
    return None


def docker_job(jtype: str, params: dict, config: dict) -> tuple:
    path = find_docker_socket(config)
    if not path:
        return 2, "", "Kein Docker/Podman-Socket gefunden"
    client = DockerClient(path, timeout=120)
    if jtype in ("container_start", "container_stop", "container_restart"):
        name = params.get("container", "")
        if not CONTAINER_RE.match(name or ""):
            raise ValueError("Ungültiger Containername: %r" % (name,))
        action = jtype.split("_", 1)[1]
        status, data = client.request("POST", "/containers/%s/%s" % (name, action), timeout=120)
        if status in (204, 304):
            return 0, "Container %s: %s ok%s\n" % (name, action, " (keine Änderung)" if status == 304 else ""), ""
        return 1, "", "HTTP %s: %s" % (status, data)
    if jtype == "image_prune":
        status, data = client.request("POST", "/images/prune", timeout=600)
        if status == 200:
            freed = (data or {}).get("SpaceReclaimed", 0)
            return 0, "%d Image(s) entfernt, %d MB frei\n" % (
                len((data or {}).get("ImagesDeleted") or []), freed // 1048576), ""
        return 1, "", "HTTP %s: %s" % (status, data)
    if jtype == "compose_update":
        project = params.get("project", "")
        if not CONTAINER_RE.match(project or ""):
            raise ValueError("Ungültiger Projektname: %r" % (project,))
        flt = json.dumps({"label": ["com.docker.compose.project=%s" % project]})
        containers = client.get("/containers/json?all=1&filters=" + urllib.parse.quote(flt))
        if not containers:
            return 1, "", "Kein Compose-Projekt %s gefunden" % project
        labels = containers[0].get("Labels") or {}
        workdir = labels.get("com.docker.compose.project.working_dir", "")
        files = [f for f in labels.get("com.docker.compose.project.config_files", "").split(",") if f]
        if not workdir or not os.path.isdir(workdir):
            return 1, "", "Arbeitsverzeichnis des Projekts nicht gefunden: %s" % workdir
        cmd = compose_command()
        if not cmd:
            return 1, "", "docker compose / docker-compose nicht installiert"
        base = cmd + ["-p", project, "--project-directory", workdir]
        for f in files:
            base += ["-f", f]
        rc1, out1, err1 = run(base + ["pull"], timeout=3600)
        if rc1 != 0:
            return rc1, out1, err1
        rc2, out2, err2 = run(base + ["up", "-d", "--remove-orphans"], timeout=3600)
        return rc2, out1 + out2, err1 + err2
    raise ValueError("Unbekannter Docker-Job: %s" % jtype)


# --------------------------------------------------------------------------
# Konfiguration, Zustand und Server-Kommunikation
# --------------------------------------------------------------------------

def load_config(path: str) -> dict:
    cp = configparser.ConfigParser()
    if not cp.read(path):
        log("Konfigurationsdatei %s nicht gefunden" % path)
    cfg = dict(cp["agent"]) if cp.has_section("agent") else {}
    cfg["_path"] = path
    cfg.setdefault("server_url", "")
    cfg.setdefault("enroll_token", "")
    cfg.setdefault("profile", "")
    cfg.setdefault("verify_tls", "true")
    cfg.setdefault("ca_file", "")
    cfg.setdefault("report_interval", "900")
    cfg.setdefault("job_poll_interval", "60")
    cfg.setdefault("refresh_interval", "21600")
    cfg.setdefault("state_file", DEFAULT_STATE)
    cfg.setdefault("docker", "auto")
    cfg.setdefault("docker_socket", "")
    cfg.setdefault("image_check_interval", "21600")
    cfg["server_url"] = cfg["server_url"].rstrip("/")
    return cfg


def load_state(path: str) -> dict:
    try:
        with open(path, "r") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return {}


def save_state(path: str, state: dict) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        json.dump(state, fh)
    os.replace(tmp, path)


class ApiError(Exception):
    def __init__(self, status, message):
        super().__init__("HTTP %s: %s" % (status, message))
        self.status = status


class Client:
    def __init__(self, cfg: dict, state: dict):
        self.cfg = cfg
        self.state = state
        if cfg["server_url"].startswith("https://"):
            if cfg["verify_tls"].lower() in ("0", "false", "no"):
                self.ctx = ssl._create_unverified_context()
            else:
                self.ctx = ssl.create_default_context(cafile=cfg["ca_file"] or None)
        else:
            self.ctx = None

    def request(self, method: str, path: str, payload=None, auth=True):
        url = self.cfg["server_url"] + path
        data = json.dumps(payload).encode("utf-8") if payload is not None else None
        req = urllib.request.Request(url, data=data, method=method)
        req.add_header("Content-Type", "application/json")
        req.add_header("User-Agent", "syschecker-agent/%s" % AGENT_VERSION)
        if auth and self.state.get("agent_token"):
            req.add_header("Authorization", "Bearer %s" % self.state["agent_token"])
        try:
            with urllib.request.urlopen(req, timeout=60, context=self.ctx) as resp:
                body = resp.read().decode("utf-8")
                return json.loads(body) if body else {}
        except urllib.error.HTTPError as e:
            raise ApiError(e.code, e.read().decode("utf-8", "replace")[:500])


def enroll(cfg: dict, state: dict, inventory: dict = None) -> dict:
    if not cfg["server_url"] or not cfg["enroll_token"]:
        raise SystemExit("server_url und enroll_token müssen in %s gesetzt sein" % cfg.get("_path", DEFAULT_CONFIG))
    inventory = inventory or {"machine_id": get_machine_id(), "hostname": socket.gethostname()}
    client = Client(cfg, state)
    resp = client.request("POST", "/api/v1/agent/enroll", {
        "enroll_token": cfg["enroll_token"],
        "machine_id": inventory["machine_id"],
        "hostname": inventory["hostname"],
        "profile": cfg.get("profile", ""),
    }, auth=False)
    state["host_id"] = resp["host_id"]
    state["agent_token"] = resp["agent_token"]
    save_state(cfg["state_file"], state)
    log("Registriert als %s" % resp["host_id"])
    return state


def report(cfg: dict, state: dict, inventory: dict = None) -> dict:
    if inventory is None:
        inventory = collect(config=cfg, state=state)
        try:
            save_state(cfg["state_file"], state)  # Cache der Image-Prüfungen
        except OSError:
            pass
    client = Client(cfg, state)
    try:
        return client.request("POST", "/api/v1/agent/report", inventory)
    except ApiError as e:
        if e.status == 401:
            log("Token abgelehnt – registriere neu")
            enroll(cfg, state, inventory)
            return Client(cfg, state).request("POST", "/api/v1/agent/report", inventory)
        raise


# --------------------------------------------------------------------------
# Jobs
# --------------------------------------------------------------------------

def validate_packages(pkgs) -> list:
    if isinstance(pkgs, str):
        pkgs = pkgs.split()
    if not isinstance(pkgs, list) or not pkgs:
        raise ValueError("Keine Pakete angegeben")
    for p in pkgs:
        if not isinstance(p, str) or not PACKAGE_RE.match(p):
            raise ValueError("Ungültiger Paketname: %r" % (p,))
    return pkgs


DOCKER_JOBS = ("container_start", "container_stop", "container_restart", "compose_update", "image_prune")


def execute_job(job: dict, backend: PackageBackend, config: dict = None) -> tuple:
    """Führt einen Job aus. Liefert (status, exit_code, output, after_action)."""
    jtype = job.get("type")
    params = job.get("params") or {}
    after = None
    try:
        if jtype == "refresh":
            rc, out, err = 0, "Inventar wird neu gemeldet.\n", ""
        elif jtype == "update_cache":
            rc, out, err = backend.refresh()
        elif jtype == "upgrade":
            backend.refresh()
            pkgs = validate_packages(params["packages"]) if params.get("packages") else None
            rc, out, err = backend.upgrade(security_only=bool(params.get("security_only")), packages=pkgs)
        elif jtype == "full_upgrade":
            backend.refresh()
            rc, out, err = backend.full_upgrade()
        elif jtype == "install":
            backend.refresh()
            rc, out, err = backend.install(validate_packages(params.get("packages")))
        elif jtype == "remove":
            rc, out, err = backend.remove(validate_packages(params.get("packages")))
        elif jtype == "autoremove":
            rc, out, err = backend.autoremove()
        elif jtype == "reboot":
            delay = int(params.get("delay_minutes", 1))
            rc, out, err = 0, "Reboot in %d Minute(n) geplant.\n" % delay, ""
            after = ("reboot", delay)
        elif jtype in DOCKER_JOBS:
            rc, out, err = docker_job(jtype, params, config or {})
        else:
            return "failed", 2, "Unbekannter Job-Typ: %s" % jtype, None
    except (ValueError, KeyError, NotImplementedError, RuntimeError, OSError, http.client.HTTPException) as e:
        return "failed", 2, "Fehler: %s" % e, None
    output = (out or "") + (("\n--- stderr ---\n" + err) if err and err.strip() else "")
    # Ausgabe begrenzen (Ende ist meist interessanter)
    if len(output) > 60000:
        output = "[... gekürzt ...]\n" + output[-60000:]
    return ("success" if rc == 0 else "failed"), rc, output, after


def process_jobs(cfg: dict, state: dict, backend: PackageBackend) -> int:
    client = Client(cfg, state)
    jobs = client.request("GET", "/api/v1/agent/jobs").get("jobs", [])
    did_work = 0
    for job in jobs:
        log("Job %s: %s" % (job["id"], job["type"]))
        status, rc, output, after = execute_job(job, backend, cfg)
        client.request("POST", "/api/v1/agent/jobs/%s" % job["id"],
                       {"status": status, "exit_code": rc, "output": output})
        did_work += 1
        if after and after[0] == "reboot":
            run(["shutdown", "-r", "+%d" % after[1], "syschecker: geplanter Neustart"])
    if did_work:
        report(cfg, state)
    return did_work


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------

def ensure_enrolled(cfg, state):
    if not state.get("agent_token"):
        enroll(cfg, state)
    return state


def cmd_daemon(cfg, state):
    backend = detect_backend()
    ensure_enrolled(cfg, state)
    report_iv = int(cfg["report_interval"])
    poll_iv = int(cfg["job_poll_interval"])
    refresh_iv = int(cfg["refresh_interval"])
    last_report = 0.0
    last_refresh = float(state.get("last_refresh", 0))
    log("Daemon gestartet (Report alle %ss, Job-Abfrage alle %ss)" % (report_iv, poll_iv))
    while True:
        now = time.time()
        try:
            if refresh_iv > 0 and now - last_refresh >= refresh_iv:
                backend.refresh()
                last_refresh = now
                state["last_refresh"] = now
                save_state(cfg["state_file"], state)
                last_report = 0
            if now - last_report >= report_iv:
                resp = report(cfg, state)
                last_report = now
                if resp.get("report_interval"):
                    report_iv = int(resp["report_interval"])
            process_jobs(cfg, state, backend)
        except ApiError as e:
            log("Serverfehler: %s" % e)
        except (urllib.error.URLError, OSError, ValueError) as e:
            log("Verbindungsfehler: %s" % e)
        time.sleep(poll_iv)


def main(argv=None):
    parser = argparse.ArgumentParser(prog="syschecker-agent", description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("-c", "--config", default=os.environ.get("SYSCHECKER_AGENT_CONFIG", DEFAULT_CONFIG))
    parser.add_argument("--version", action="version", version=AGENT_VERSION)
    parser.add_argument("command", choices=["collect", "enroll", "run", "daemon"])
    args = parser.parse_args(argv)

    cfg = load_config(args.config)
    state = load_state(cfg["state_file"])

    if args.command == "collect":
        json.dump(collect(config=cfg), sys.stdout, indent=2)
        sys.stdout.write("\n")
    elif args.command == "enroll":
        enroll(cfg, state)
    elif args.command == "run":
        ensure_enrolled(cfg, state)
        report(cfg, state)
        process_jobs(cfg, state, detect_backend())
    elif args.command == "daemon":
        cmd_daemon(cfg, state)
    return 0


if __name__ == "__main__":
    sys.exit(main())
