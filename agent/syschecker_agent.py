#!/usr/bin/env python3
"""syschecker-agent – sammelt Inventar einer Linux-Maschine und meldet es an den
syschecker-Server. Führt außerdem freigegebene Jobs (Updates, Reboot, ...) aus.

Nur Python-Standardbibliothek, lauffähig ab Python 3.6 (Ubuntu 20.04+, Debian 10+, RHEL/Rocky/Alma 8+,
SLES 15, openSUSE Leap 15+ und Tumbleweed, Arch Linux).

Befehle:
  syschecker-agent collect      Inventar als JSON ausgeben (nichts senden)
  syschecker-agent enroll       Beim Server registrieren
  syschecker-agent run          Einmal melden und anstehende Jobs ausführen
  syschecker-agent daemon       Dauerbetrieb (für systemd)
"""

import argparse
import base64
import configparser
import hashlib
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
import xml.etree.ElementTree as ElementTree

AGENT_VERSION = "0.11.40"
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


def graphical_sessions():
    """[(Benutzer, UID)] der lokal grafisch angemeldeten Benutzer (systemd-logind, X11/Wayland)."""
    if not shutil.which("loginctl"):
        return []
    rc, out, _ = run(["loginctl", "list-sessions", "--no-legend"], timeout=10)
    sessions = []
    for line in out.splitlines() if rc == 0 else []:
        sid = line.split()[0] if line.split() else ""
        if not re.match(r"^[A-Za-z0-9_-]+$", sid):
            continue
        rc, info, _ = run(["loginctl", "show-session", sid, "-p", "Type", "-p", "Name", "-p", "User",
                           "-p", "Remote"], timeout=10)
        props = dict(x.split("=", 1) for x in info.splitlines() if "=" in x)
        if props.get("Type") not in ("x11", "wayland") or props.get("Remote") == "yes":
            continue
        user, uid = props.get("Name", ""), props.get("User", "")
        if not re.match(r"^[a-z_][a-z0-9_.-]{0,31}$", user) or not uid.isdigit():
            continue
        if (user, uid) not in sessions:
            sessions.append((user, uid))
    return sessions


def desktop_notify(title, message):
    """Grafisch angemeldete Benutzer per notify-send benachrichtigen – z. B. vor einem Neustart. Liefert die Zahl der
    benachrichtigten Sitzungen (0, wenn loginctl/notify-send fehlen)."""
    if not shutil.which("notify-send") or not shutil.which("runuser"):
        return 0
    count = 0
    for user, uid in graphical_sessions():
        rc, _, _ = run(["runuser", "-u", user, "--", "env", "DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/%s/bus" % uid,
                        "notify-send", "-u", "critical", "-a", "syschecker", title, message], timeout=15)
        count += rc == 0
    return count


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


def listdir(path: str) -> list:
    """Verzeichnisinhalt sortiert; [] wenn es fehlt oder nicht lesbar ist (z. B. ohne root)."""
    try:
        return sorted(os.listdir(path))
    except OSError:
        return []


def safe(name: str, func, default):
    """Ein Teil des Inventars darf den ganzen Bericht nicht verhindern."""
    try:
        return func()
    except Exception as e:  # noqa: BLE001
        log("Inventar %s: %s" % (name, e))
        return default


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

    def remove_old_kernels(self):
        """Alte Kernel entfernen (nach Update und Neustart). Standard: was die Paketverwaltung selbst aufräumt."""
        return self.autoremove()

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
            pkg = {"name": name, "version": version, "arch": arch}
            if len(parts) >= 5:
                pkg["priority"] = parts[4].strip()
            # Quellpaket (für den Abgleich mit Sicherheitsmeldungen), nur wenn abweichend
            if len(parts) >= 7:
                src, src_ver = parts[5].strip(), parts[6].strip()
                if src and src != name:
                    pkg["source"] = src
                if src_ver and src_ver != version:
                    pkg["source_version"] = src_ver
            pkgs.append(pkg)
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


def parse_apt_held_back(text: str) -> dict:
    """`apt-get -s upgrade`: zurückgehaltene Updates -> {Paket: Grund}. phased = Ubuntu verteilt das Update gestaffelt
    (kommt automatisch in den nächsten Tagen), kept_back = braucht neue/entfernte Abhängigkeiten (dist-upgrade)."""
    out, reason = {}, None
    for line in text.splitlines():
        low = line.lower()
        if "deferred due to phasing" in low:
            reason = "phased"
        elif "have been kept back" in low:
            reason = "kept_back"
        elif line.startswith("  ") and reason:
            for name in line.split():
                out.setdefault(name.split(":", 1)[0], reason)
        else:
            reason = None
    return out


BASE_PRIORITIES = ("required", "important", "standard")


def installer_package_set(path: str = "/var/log/installer/initial-status.gz") -> set:
    """Pakete, die der Installer (Subiquity/debian-installer) installiert hat, falls protokolliert."""
    import gzip
    try:
        with gzip.open(path, "rt", encoding="utf-8", errors="replace") as fh:
            return {line[9:].strip() for line in fh if line.startswith("Package: ")}
    except OSError:
        return set()


def parse_apt_history(text: str) -> set:
    """Explizit (nicht automatisch) installierte Pakete aus /var/log/apt/history.log."""
    names = set()
    for line in text.splitlines():
        if not line.startswith("Install: "):
            continue
        # "Install: nginx:amd64 (1.24.0-2), libfoo:amd64 (1.0, automatic)"
        for m in re.finditer(r"([A-Za-z0-9][A-Za-z0-9+._-]*)(?::[a-z0-9]+)? \(([^)]*)\)", line[9:]):
            if "automatic" not in m.group(2):
                names.add(m.group(1))
    return names


def apt_history_explicit(log_dir: str = "/var/log/apt") -> set:
    import glob
    import gzip
    names = set()
    for path in glob.glob(os.path.join(log_dir, "history.log*")):
        try:
            if path.endswith(".gz"):
                with gzip.open(path, "rt", encoding="utf-8", errors="replace") as fh:
                    names |= parse_apt_history(fh.read())
            else:
                names |= parse_apt_history(read_file(path))
        except OSError:
            continue
    return names


def is_added_deb(pkg: dict, manual: set, initial: set, history: set = None) -> bool:
    """Nachträglich installiert: manuell markiert, kein Basispaket, nicht vom Installer.

    Ohne Installer-Protokoll (Cloud-Images, Container) entscheidet die apt-Historie.
    """
    if pkg["name"] not in manual:
        return False
    if pkg.get("priority") in BASE_PRIORITIES:
        return False
    if initial:
        return pkg["name"] not in initial
    if history is not None:
        return pkg["name"] in history
    return True


class AptBackend(PackageBackend):
    name = "apt"
    ENV = {"DEBIAN_FRONTEND": "noninteractive", "NEEDRESTART_MODE": "a"}
    # Auf den dpkg-Lock warten statt abbrechen: beim ersten Start installiert cloud-init parallel (Guest-Agent),
    # dazu apt-daily/unattended-upgrades (apt ab 1.9.11, ältere ignorieren die Option)
    LOCK_WAIT = ["-o", "DPkg::Lock::Timeout=600"]
    APT_OPTS = LOCK_WAIT + [
        "-y", "-q",
        "-o", "Dpkg::Options::=--force-confdef",
        "-o", "Dpkg::Options::=--force-confold",
        "-o", "Dpkg::Use-Pty=0",
        "-o", "APT::Keep-Downloaded-Packages=false",    # .deb-Dateien nach der Installation nicht liegen lassen
    ]

    def installed(self):
        rc, out, err = run(["dpkg-query", "-W", "-f",
                            "${Package}\t${Version}\t${Architecture}\t${db:Status-Abbrev}\t${Priority}\t"
                            "${source:Package}\t${source:Version}\n"])
        if rc != 0:
            log("dpkg-query fehlgeschlagen: %s" % err.strip())
            return []
        pkgs = parse_dpkg_query(out)
        rc, manual_out, _ = run(["apt-mark", "showmanual"])
        manual = set(manual_out.split()) if rc == 0 else set()
        initial = installer_package_set()
        history = None if initial else apt_history_explicit()
        for p in pkgs:
            p["manual"] = p["name"] in manual
            p["added"] = is_added_deb(p, manual, initial, history)
        return pkgs

    PHASED = ["-o", "APT::Get::Always-Include-Phased-Updates=true"]

    def upgradable(self):
        rc, out, _ = run(["apt", "list", "--upgradable"], timeout=300)
        if rc != 0:
            return []
        updates = parse_apt_upgradable(out)
        if updates:
            # Warum bleibt ein Update liegen? Simulation ohne Sperre, nur lesend
            rc, sim, _ = run(["apt-get", "-s", "-q", "-o", "Debug::NoLocking=1", "upgrade"], timeout=300, env=self.ENV)
            held = parse_apt_held_back(sim) if rc == 0 else {}
            for u in updates:
                if u["name"] in held:
                    u["held_back"] = held[u["name"]]
        return updates

    def held(self):
        rc, out, _ = run(["apt-mark", "showhold"])
        return [line.strip() for line in out.splitlines() if line.strip()] if rc == 0 else []

    LISTS_WAIT = 600                 # so lange warten, wenn gerade jemand anderes die Paketlisten holt

    def refresh(self, sleep=time.sleep, clock=time.time):
        """Paketlisten holen. DPkg::Lock::Timeout gilt nicht für die Sperre der Listen: läuft gerade ein anderes
        „apt update“ (frisch gestartete VM, tägliche Updates), bricht apt sofort ab – also selbst warten."""
        deadline = clock() + self.LISTS_WAIT
        while True:
            rc, out, err = run(["apt-get", "-q"] + self.LOCK_WAIT + ["update"], timeout=1500, env=self.ENV)
            if rc == 0 or "Could not get lock" not in err or clock() >= deadline:
                return rc, out, err
            sleep(5)

    def upgrade(self, security_only=False, packages=None, include_phased=False):
        opts = self.APT_OPTS + (self.PHASED if include_phased else [])
        if packages:
            return run(["apt-get"] + opts + ["install", "--only-upgrade"] + packages,
                       timeout=3600, env=self.ENV)
        if security_only:
            if shutil.which("unattended-upgrade"):
                return run(["unattended-upgrade", "-v"], timeout=3600, env=self.ENV)
            sec = [u["name"] for u in self.upgradable() if u["security"]]
            if not sec:
                return 0, "Keine Sicherheitsupdates verfügbar.\n", ""
            return run(["apt-get"] + self.APT_OPTS + ["install", "--only-upgrade"] + sec,
                       timeout=3600, env=self.ENV)
        return run(["apt-get"] + opts + ["upgrade"], timeout=3600, env=self.ENV)

    def full_upgrade(self, include_phased=False):
        return run(["apt-get"] + self.APT_OPTS + (self.PHASED if include_phased else []) + ["dist-upgrade"],
                   timeout=3600, env=self.ENV)

    def install(self, packages):
        return run(["apt-get"] + self.APT_OPTS + ["install"] + packages, timeout=3600, env=self.ENV)

    def remove(self, packages):
        return run(["apt-get"] + self.APT_OPTS + ["remove"] + packages, timeout=3600, env=self.ENV)

    def autoremove(self):
        rc, out, err = run(["apt-get"] + self.APT_OPTS + ["autoremove", "--purge"], timeout=3600, env=self.ENV)
        run(["apt-get", "-q"] + self.LOCK_WAIT + ["clean"], timeout=900, env=self.ENV)   # alte Installationsdateien
        return rc, out, err

    def remove_old_kernels(self):
        """Nach Update + Neustart: Pakete aller Kernel, die älter als der laufende sind, entfernen (apt autoremove
        behält den Vorgänger absichtlich), danach aufräumen. Läuft nicht der neueste installierte Kernel (Neustart
        steht noch aus), wird nichts entfernt."""
        running = kernel_abi(platform.release())
        if not running:
            return 0, "Laufender Kernel nicht erkennbar (%s) – nichts entfernt.\n" % platform.release(), ""
        rc, out, _ = run(["dpkg-query", "-W", "-f", "${Package}\t${db:Status-Abbrev}\n", "linux-*"])
        pkgs = [l.split("\t")[0] for l in (out or "").splitlines() if "\t" in l and l.split("\t")[1].startswith("ii")]
        versions = {p: kernel_abi(p) for p in pkgs}
        newer = sorted({v for v in versions.values() if v and _abi_key(v) > _abi_key(running)}, key=_abi_key)
        if newer:
            return 0, ("Laufender Kernel %s ist nicht der neueste (installiert: %s) – erst nach dem Neustart "
                       "aufräumen, nichts entfernt.\n" % (running, ", ".join(newer))), ""
        old = sorted(p for p, v in versions.items() if v and _abi_key(v) < _abi_key(running))
        text = ""
        if old:
            rc, o, e = run(["apt-get"] + self.APT_OPTS + ["purge"] + old, timeout=3600, env=self.ENV)
            text = "Alte Kernel entfernt (%s): %s\n%s%s" % (", ".join(sorted({versions[p] for p in old})),
                                                            " ".join(old), o, e)
            if rc != 0:
                return rc, text, ""
        else:
            text = "Keine älteren Kernel als %s installiert.\n" % running
        rc, o, e = self.autoremove()
        return rc, text + o, e

    def installed_kernels(self):
        kernels = []
        for p in self.installed():
            m = re.match(r"^linux-image-(\d.*)$", p["name"])
            if m:
                kernels.append(m.group(1))
        return kernels


def rpm_source_name(srpm: str) -> str:
    """openssl-3.0.7-27.el9.src.rpm -> openssl"""
    if not srpm.endswith(".src.rpm") and not srpm.endswith(".nosrc.rpm"):
        return ""
    parts = srpm.rsplit("-", 2)
    return parts[0] if len(parts) == 3 else ""


def parse_rpm_qa(text: str) -> list:
    pkgs = []
    for line in text.splitlines():
        parts = line.split("\t")
        if len(parts) not in (3, 4, 5):
            continue
        name, version, arch = parts[:3]
        if version.startswith("0:"):
            version = version[2:]
        pkg = {"name": name, "version": version, "arch": arch}
        if len(parts) >= 4 and parts[3].isdigit():
            pkg["installtime"] = int(parts[3])
        if len(parts) >= 5:
            src = rpm_source_name(parts[4].strip())
            if src and src != name:
                pkg["source"] = src
        pkgs.append(pkg)
    mark_added_rpm(pkgs)
    return pkgs


def mark_added_rpm(pkgs: list, grace: int = 3600) -> None:
    """Nachträglich installiert = mehr als `grace` Sekunden nach dem Basissystem installiert."""
    base = [p["installtime"] for p in pkgs if p["name"] in ("basesystem", "filesystem", "setup")
            and p.get("installtime")]
    if not base:
        return
    t0 = min(base)
    for p in pkgs:
        if p.get("installtime"):
            p["added"] = p["installtime"] > t0 + grace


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
        rc, out, err = run(["rpm", "-qa", "--qf",
                            "%{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\t%{ARCH}\t%{INSTALLTIME}\t%{SOURCERPM}\n"])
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


# -- SUSE (zypper) -------------------------------------------------------------

def _xml_root(text: str):
    """zypper --xmlout: XML ab dem ersten '<' parsen (davor können Fortschrittszeilen stehen)."""
    start = text.find("<")
    if start < 0:
        return None
    try:
        return ElementTree.fromstring(text[start:])
    except ElementTree.ParseError:
        return None


def parse_zypper_updates(text: str) -> list:
    """`zypper --xmlout list-updates`: <update kind="package" name= edition= edition-old= arch=>"""
    root = _xml_root(text)
    if root is None:
        return []
    out = []
    for u in root.iter("update"):
        if u.get("kind", "package") != "package" or not u.get("name"):
            continue
        src = u.find("source")
        out.append({"name": u.get("name"), "current_version": u.get("edition-old", ""),
                    "new_version": u.get("edition", ""), "arch": u.get("arch", ""),
                    "source": src.get("alias", "") if src is not None else "", "security": False})
    return out


def parse_zypper_patch_dryrun(text: str) -> set:
    """Pakete, die `zypper patch --category security --dry-run` aktualisieren würde (XML oder Text)."""
    root = _xml_root(text)
    names = set()
    if root is not None:
        for s in root.iter("solvable"):
            if s.get("type", "package") == "package" and s.get("name"):
                names.add(s.get("name"))
        if names:
            return names
    collecting = False
    for line in text.splitlines():
        if re.match(r"^The following (\d+ )?(NEW )?packages? (is|are) going to be (upgraded|installed)", line):
            collecting = True
        elif collecting and line.startswith(" ") and line.strip():
            names.update(line.split())
        else:
            collecting = False
    return names


def parse_zypper_table(text: str, name_col: str = "Name") -> list:
    """Tabellen von zypper (`zypper packages --unneeded`, `zypper locks`): Spalte `name_col`."""
    rows, header = [], None
    for line in text.splitlines():
        cells = [c.strip() for c in line.split("|")]
        if len(cells) < 2:
            continue
        if header is None:
            if name_col in cells:
                header = cells
            continue
        if set(line.strip()) <= set("-+"):
            continue
        row = dict(zip(header, cells))
        if row.get(name_col):
            rows.append(row[name_col])
    return rows


class ZypperBackend(PackageBackend):
    name = "zypper"
    BASE = ["zypper", "--non-interactive", "--no-color"]
    ENV = {"ZYPP_LOCK_TIMEOUT": "120"}

    def _run(self, args, timeout=3600):
        rc, out, err = run(self.BASE + args, timeout=timeout, env=self.ENV)
        if rc == 103:   # zypper hat sich selbst aktualisiert -> erneut ausführen
            rc, out2, err2 = run(self.BASE + args, timeout=timeout, env=self.ENV)
            out, err = out + out2, err + err2
        # 100-106 sind Hinweise (Neustart empfohlen, Patches installiert …), keine Fehler
        return (0 if 100 <= rc <= 106 else rc), out, err

    def installed(self):
        return DnfBackend.installed(self)

    def upgradable(self):
        rc, out, _ = run(self.BASE + ["--xmlout", "list-updates"], timeout=600, env=self.ENV)
        if rc not in (0, 100, 101):
            return []
        updates = parse_zypper_updates(out)
        rc, out, _ = run(self.BASE + ["--xmlout", "patch", "--category", "security", "--dry-run"],
                         timeout=600, env=self.ENV)
        sec = parse_zypper_patch_dryrun(out) if rc in (0, 100, 101, 102, 103) else set()
        for u in updates:
            u["security"] = u["name"] in sec
        return updates

    def held(self):
        rc, out, _ = run(self.BASE + ["locks"], env=self.ENV)
        return parse_zypper_table(out) if rc == 0 else []

    def refresh(self):
        return self._run(["--quiet", "refresh"], timeout=900)

    def upgrade(self, security_only=False, packages=None):
        if security_only:
            return self._run(["patch", "--category", "security", "--auto-agree-with-licenses"])
        return self._run(["update", "--auto-agree-with-licenses"] + (packages or []))

    def full_upgrade(self):
        return self._run(["dist-upgrade", "--auto-agree-with-licenses", "--no-allow-vendor-change"])

    def install(self, packages):
        return self._run(["install", "--auto-agree-with-licenses"] + packages)

    def remove(self, packages):
        return self._run(["remove"] + packages)

    def remove_old_kernels(self):
        """zypper purge-kernels: behält laufenden und neuesten Kernel (multiversion.kernels in zypp.conf)."""
        rc, out, err = self._run(["purge-kernels"])
        if rc != 0:
            return rc, out, err
        rc2, out2, err2 = self.autoremove()
        return rc2, out + out2, err + err2

    def autoremove(self):
        rc, out, err = run(self.BASE + ["packages", "--unneeded"], env=self.ENV)
        unneeded = sorted(set(parse_zypper_table(out))) if rc == 0 else []
        if not unneeded:
            return 0, "Keine unbenötigten Pakete.\n", ""
        return self._run(["remove", "--clean-deps"] + unneeded)

    def installed_kernels(self):
        return sorted({"%s-%s" % (p["version"].split(":", 1)[-1], p["name"].split("kernel-", 1)[1])
                       for p in self.installed() if p["name"] in ("kernel-default", "kernel-preempt")})


# -- Arch Linux (pacman) -------------------------------------------------------

PACMAN_DB = "/var/lib/pacman/local"
ARCH_KERNELS = ("linux", "linux-lts", "linux-zen", "linux-hardened", "linux-rt")


def parse_pacman_desc(text: str) -> dict:
    """Eintrag aus /var/lib/pacman/local/<paket>/desc."""
    out, key = {}, None
    for line in text.splitlines():
        if line.startswith("%") and line.endswith("%"):
            key = line.strip("%")
            out[key] = []
        elif key and line:
            out[key].append(line)
    return {k: v[0] if len(v) == 1 else v for k, v in out.items()}


def pacman_installed(db_dir: str = PACMAN_DB) -> list:
    try:
        entries = sorted(os.listdir(db_dir))
    except OSError:
        return []
    pkgs = []
    for e in entries:
        d = parse_pacman_desc(read_file(os.path.join(db_dir, e, "desc")))
        if not d.get("NAME") or not d.get("VERSION"):
            continue
        pkg = {"name": d["NAME"], "version": d["VERSION"], "arch": d.get("ARCH", ""),
               "manual": d.get("REASON", "0") != "1"}
        if d.get("BASE") and d["BASE"] != d["NAME"]:
            pkg["source"] = d["BASE"]
        if str(d.get("INSTALLDATE", "")).isdigit():
            pkg["installtime"] = int(d["INSTALLDATE"])
        pkgs.append(pkg)
    # nachträglich = explizit installiert und deutlich nach dem Basissystem
    base = [p["installtime"] for p in pkgs if p["name"] in ("filesystem", "base") and p.get("installtime")]
    for p in pkgs:
        p["added"] = bool(base and p["manual"] and p.get("installtime", 0) > min(base) + 3600)
    return pkgs


def parse_pacman_updates(text: str) -> list:
    """`checkupdates` / `pacman -Qu`: "name alt -> neu" (ggf. "[ignoriert]")."""
    out = []
    for line in text.splitlines():
        m = re.match(r"^(\S+)\s+(\S+)\s+->\s+(\S+)", line.strip())
        if m:
            out.append({"name": m.group(1), "current_version": m.group(2), "new_version": m.group(3),
                        "arch": "", "source": "", "security": False})
    return out


def parse_pacman_ignored(conf: str) -> list:
    held = []
    for line in conf.splitlines():
        m = re.match(r"^\s*IgnorePkg\s*=\s*(.+)$", line)
        if m:
            held += m.group(1).split()
    return held


class PacmanBackend(PackageBackend):
    name = "pacman"

    def installed(self):
        return pacman_installed()

    def upgradable(self):
        if shutil.which("checkupdates"):          # nutzt eine Kopie der Datenbank, kein Teil-Update-Risiko
            rc, out, _ = run(["checkupdates"], timeout=900)
            updates = parse_pacman_updates(out) if rc in (0, 2) else []
        else:
            rc, out, _ = run(["pacman", "-Qu"])
            updates = parse_pacman_updates(out) if rc in (0, 1) else []
        if updates and shutil.which("arch-audit"):
            rc, out, _ = run(["arch-audit", "-u", "-f", "%n"], timeout=300)
            sec = set(out.split()) if rc in (0, 1) else set()
            for u in updates:
                u["security"] = u["name"] in sec
        return updates

    def held(self):
        return parse_pacman_ignored(read_file("/etc/pacman.conf"))

    def refresh(self):
        if shutil.which("checkupdates"):
            return 0, "Paketlisten werden von checkupdates separat geladen.\n", ""
        return run(["pacman", "-Sy", "--noconfirm"], timeout=900)

    def upgrade(self, security_only=False, packages=None):
        # Arch kennt keine Teil-Updates: immer das ganze System aktualisieren
        rc, out, err = run(["pacman", "-Syu", "--noconfirm"], timeout=3600)
        if security_only:
            out = "Hinweis: Arch unterstützt keine reinen Sicherheitsupdates – es wurde alles aktualisiert.\n" + out
        return rc, out, err

    def full_upgrade(self):
        return run(["pacman", "-Syu", "--noconfirm"], timeout=3600)

    def install(self, packages):
        return run(["pacman", "-Syu", "--noconfirm", "--needed"] + packages, timeout=3600)

    def remove(self, packages):
        return run(["pacman", "-Rns", "--noconfirm"] + packages, timeout=3600)

    def autoremove(self):
        rc, out, _ = run(["pacman", "-Qdtq"])
        orphans = out.split() if rc == 0 else []
        if not orphans:
            return 0, "Keine verwaisten Pakete.\n", ""
        return run(["pacman", "-Rns", "--noconfirm"] + orphans, timeout=3600)

    def installed_kernels(self):
        return sorted("%s (%s)" % (p["version"], p["name"]) for p in self.installed() if p["name"] in ARCH_KERNELS)


def detect_backend() -> PackageBackend:
    if shutil.which("dpkg-query") and shutil.which("apt-get"):
        return AptBackend()
    if shutil.which("rpm") and shutil.which("zypper"):
        return ZypperBackend()
    if shutil.which("rpm") and (shutil.which("dnf") or shutil.which("yum")):
        return DnfBackend()
    if shutil.which("pacman") and os.path.isdir(PACMAN_DB):
        return PacmanBackend()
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


def _unescape_mount(path: str) -> str:
    """/proc/mounts schreibt Leerzeichen usw. oktal (\\040)."""
    return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), path)


def get_disks() -> list:
    disks = []
    seen = set()
    for line in read_file("/proc/mounts").splitlines():
        parts = line.split()
        if len(parts) < 3:
            continue
        dev, mnt, fstype = parts[0], _unescape_mount(parts[1]), parts[2]
        if not dev.startswith("/dev/") or dev in seen or fstype in ("squashfs", "iso9660"):
            continue
        seen.add(dev)
        try:
            usage = shutil.disk_usage(mnt)
        except OSError:
            continue
        disk = {"device": dev, "mount": mnt, "fstype": fstype,
                "total": usage.total, "used": usage.used, "free": usage.free}
        try:
            st = os.statvfs(mnt)
            if st.f_files:                    # btrfs/zfs melden 0 – dort gibt es keine feste Inode-Grenze
                disk["inodes_total"], disk["inodes_free"] = st.f_files, st.f_ffree
        except OSError:
            pass
        disks.append(disk)
    return disks


def cpu_percent(state: dict = None):
    """CPU-Auslastung in % seit dem letzten Bericht (Differenz der Zähler in /proc/stat, Stand im Zustand gemerkt)."""
    parts = (read_file("/proc/stat").splitlines() or [""])[0].split()
    if len(parts) < 5 or parts[0] != "cpu":
        return None
    try:
        nums = [int(x) for x in parts[1:9]]
    except ValueError:
        return None
    total, idle = sum(nums), nums[3] + (nums[4] if len(nums) > 4 else 0)   # idle + iowait
    if state is None:
        return None
    prev = state.get("cpu_stat")
    state["cpu_stat"] = [total, idle]
    if not (isinstance(prev, list) and len(prev) == 2) or total <= prev[0]:
        return None
    busy = 1 - (idle - prev[1]) / (total - prev[0])
    return round(max(0.0, min(100.0, 100 * busy)), 1)


def get_resources(state: dict = None) -> dict:
    mem = {}
    for line in read_file("/proc/meminfo").splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0].rstrip(":") in ("MemTotal", "MemAvailable", "SwapTotal", "SwapFree"):
            try:
                mem[parts[0].rstrip(":")] = int(parts[1])
            except ValueError:
                pass
    try:
        load = [round(x, 2) for x in os.getloadavg()]
    except OSError:
        load = []
    out = {"load": load, "cores": os.cpu_count() or 1, "mem_total_kb": mem.get("MemTotal", 0),
           "mem_available_kb": mem.get("MemAvailable"), "swap_total_kb": mem.get("SwapTotal", 0),
           "swap_free_kb": mem.get("SwapFree", 0)}
    cpu = cpu_percent(state)
    if cpu is not None:
        out["cpu_pct"] = cpu
    return out


class MetricSampler:
    """Auslastung alle ``interval`` Sekunden messen und je Minute Mittel und Spitze bilden (CPU, Arbeitsspeicher,
    Last je Kern). Der Bericht nimmt die fertigen Minuten mit (``take``/``ack``); was nicht ankam, bleibt bis zu 24 h
    im Puffer und geht mit dem nächsten Bericht mit. Nur lesen (``/proc``), eigener Thread – Jobs halten ihn nicht auf."""

    KEEP = 1440

    def __init__(self, interval: int = 10):
        import threading
        self.interval = max(5, int(interval))
        self.lock = threading.Lock()
        self.minutes: list = []
        self.cur = None                 # [Minute, {Kennzahl: [Summe, Spitze, Anzahl]}]
        self.prev_cpu = None
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self._loop, name="syschecker-metrics", daemon=True)

    def start(self):
        self.thread.start()
        return self

    def _loop(self):
        while not self.stop.wait(self.interval):
            try:
                self.sample()
            except Exception:  # noqa: BLE001 - eine fehlende Messung ist kein Grund, den Thread zu beenden
                pass

    def read(self) -> dict:
        vals = {}
        parts = (read_file("/proc/stat").splitlines() or [""])[0].split()
        if len(parts) >= 5 and parts[0] == "cpu":
            try:
                nums = [int(x) for x in parts[1:9]]
                total, idle = sum(nums), nums[3] + nums[4]
                if self.prev_cpu and total > self.prev_cpu[0]:
                    vals["cpu"] = max(0.0, min(100.0, 100 * (1 - (idle - self.prev_cpu[1]) / (total - self.prev_cpu[0]))))
                self.prev_cpu = (total, idle)
            except (ValueError, IndexError):
                pass
        mem = {}
        for line in read_file("/proc/meminfo").splitlines():
            p = line.split()
            if len(p) >= 2 and p[0] in ("MemTotal:", "MemAvailable:"):
                try:
                    mem[p[0]] = int(p[1])
                except ValueError:
                    pass
        if mem.get("MemTotal:") and "MemAvailable:" in mem:
            vals["mem"] = 100.0 * (mem["MemTotal:"] - mem["MemAvailable:"]) / mem["MemTotal:"]
        try:
            vals["load"] = os.getloadavg()[0] / (os.cpu_count() or 1)
        except OSError:
            pass
        return vals

    def sample(self, at: float = None, vals: dict = None):
        at = time.time() if at is None else at
        vals = self.read() if vals is None else vals
        minute = int(at) // 60 * 60
        with self.lock:
            if self.cur and self.cur[0] != minute:
                self._close()
            if not self.cur:
                self.cur = [minute, {}]
            for k, v in vals.items():
                acc = self.cur[1].setdefault(k, [0.0, v, 0])
                acc[0] += v
                acc[1] = max(acc[1], v)
                acc[2] += 1

    def _close(self):
        minute, acc = self.cur
        self.cur = None
        if not acc:
            return
        item = {"ts": minute}
        for k, (total, peak, n) in acc.items():
            item[k] = round(total / n, 2)
            if k in ("cpu", "mem"):
                item[k + "_max"] = round(peak, 2)
        self.minutes.append(item)
        del self.minutes[:-self.KEEP]

    def take(self) -> list:
        """Fertige Minuten (die laufende nicht)."""
        with self.lock:
            if self.cur and self.cur[0] < int(time.time()) // 60 * 60:
                self._close()
            return list(self.minutes)

    def ack(self, items: list):
        """Diese Minuten sind beim Server angekommen."""
        sent = {m["ts"] for m in items}
        with self.lock:
            self.minutes = [m for m in self.minutes if m["ts"] not in sent]

    def restore(self, items):
        if isinstance(items, list):
            with self.lock:
                self.minutes = [m for m in items if isinstance(m, dict) and m.get("ts")][-self.KEEP:] + self.minutes


METRICS = None              # MetricSampler im Dienst (bei --once nicht: dann nur der Wert seit dem letzten Bericht)


# -- TLS-Zertifikate ------------------------------------------------------------

CERT_GLOBS = ["/etc/letsencrypt/live/*/cert.pem", "/etc/nginx/**/*.crt", "/etc/nginx/**/*.pem",
              "/etc/apache2/**/*.crt", "/etc/apache2/**/*.pem", "/etc/httpd/**/*.crt", "/etc/httpd/**/*.pem",
              "/etc/haproxy/**/*.pem", "/etc/haproxy/**/*.crt", "/etc/pki/tls/certs/*.crt", "/etc/ssl/*.crt",
              "/etc/ssl/*.pem", "/etc/ssl/private/*.crt", "/etc/ssl/private/*.pem", "/etc/postfix/**/*.pem",
              "/etc/postfix/**/*.crt", "/etc/dovecot/**/*.pem", "/etc/dovecot/**/*.crt", "/etc/pve/local/*.pem",
              "/etc/syschecker/*.crt", "/etc/traefik/**/*.crt", "/etc/caddy/**/*.crt"]
CERT_SKIP_RE = re.compile(r"(chain|ca-bundle|ca-certificates|dhparam|options-ssl|(^|[._-])ca([._-]|$)|\.key$)",
                          re.IGNORECASE)
CERT_PORTS = "443,465,636,993,995,5986,6443,8006,8443,9443"
PEM_CERT_RE = re.compile(r"-----BEGIN CERTIFICATE-----([A-Za-z0-9+/=\s]+?)-----END CERTIFICATE-----")


def _der(data: bytes, pos: int):
    """Ein DER-Element lesen: (tag, Beginn des Inhalts, Ende)."""
    tag = data[pos]
    length = data[pos + 1]
    pos += 2
    if length & 0x80:
        n = length & 0x7F
        if not 0 < n <= 4:
            raise ValueError("DER-Länge")
        length = int.from_bytes(data[pos:pos + n], "big")
        pos += n
    if pos + length > len(data):
        raise ValueError("DER abgeschnitten")
    return tag, pos, pos + length


def _der_children(data: bytes, start: int, end: int) -> list:
    out, pos = [], start
    while pos < end:
        el = _der(data, pos)
        out.append(el)
        pos = el[2]
    return out


def _der_time(data: bytes, el) -> int:
    import calendar
    raw = data[el[1]:el[2]].decode("ascii").rstrip("Z")
    if el[0] == 0x17:                         # UTCTime JJMMTT…
        year = int(raw[:2])
        raw = ("19" if year >= 50 else "20") + raw
    return calendar.timegm(time.strptime(raw[:14], "%Y%m%d%H%M%S"))


def _der_name(data: bytes, el) -> str:
    """Common Name, sonst Organisation."""
    found = {}
    for rdn in _der_children(data, el[1], el[2]):
        for attr in _der_children(data, rdn[1], rdn[2]):
            kids = _der_children(data, attr[1], attr[2])
            if len(kids) == 2:
                found.setdefault(data[kids[0][1]:kids[0][2]], data[kids[1][1]:kids[1][2]].decode("utf-8", "replace"))
    return found.get(b"\x55\x04\x03") or found.get(b"\x55\x04\x0a") or ""


def parse_x509(der: bytes) -> dict:
    """Die nötigen Felder eines X.509-Zertifikats (DER) ohne externe Bibliothek."""
    _, start, end = _der(der, 0)
    _, ts, te = _der(der, start)              # tbsCertificate
    kids = _der_children(der, ts, te)
    i = 1 if kids[0][0] == 0xA0 else 0        # [0] Version
    serial, issuer, validity, subject = kids[i], kids[i + 2], kids[i + 3], kids[i + 4]
    times = _der_children(der, validity[1], validity[2])
    cert = {"serial": der[serial[1]:serial[2]].hex(), "issuer": _der_name(der, issuer),
            "subject": _der_name(der, subject), "not_before": _der_time(der, times[0]),
            "not_after": _der_time(der, times[1]), "names": [], "ca": False}
    bc_ca = cert_sign = False
    for el in kids[i + 5:]:
        if el[0] != 0xA3:                     # [3] Erweiterungen
            continue
        seq = _der(der, el[1])
        for ext in _der_children(der, seq[1], seq[2]):
            parts = _der_children(der, ext[1], ext[2])
            oid, value = der[parts[0][1]:parts[0][2]], parts[-1]
            if oid == b"\x55\x1d\x11":           # subjectAltName
                inner = _der(der, value[1])
                for gn in _der_children(der, inner[1], inner[2]):
                    if gn[0] == 0x82:
                        cert["names"].append(der[gn[1]:gn[2]].decode("ascii", "replace"))
                    elif gn[0] == 0x87 and gn[2] - gn[1] in (4, 16):
                        import ipaddress
                        cert["names"].append(str(ipaddress.ip_address(der[gn[1]:gn[2]])))
            elif oid == b"\x55\x1d\x13":         # basicConstraints
                inner = _der(der, value[1])
                bc = _der_children(der, inner[1], inner[2])
                bc_ca = bool(bc and bc[0][0] == 0x01 and der[bc[0][1]] != 0)
            elif oid == b"\x55\x1d\x0f":         # keyUsage: keyCertSign
                bits = _der(der, value[1])
                cert_sign = bits[2] - bits[1] >= 2 and bool(der[bits[1] + 1] & 0x04)
    # Zertifizierungsstelle (wird nicht überwacht): darf Zertifikate signieren oder ist eine Zwischen-CA.
    # Selbst signierte Serverzertifikate aus „openssl req -x509“ tragen zwar CA:TRUE, aber kein keyCertSign.
    cert["ca"] = bc_ca and (cert_sign or cert["subject"] != cert["issuer"])
    return cert


def _walk_glob(pattern: str, max_depth: int = 6, max_entries: int = 5000) -> list:
    """Wie glob(…, recursive=True), folgt aber keinen Verzeichnis-Symlinks (Schleifen!) und ist begrenzt."""
    import fnmatch
    import glob
    if "/**/" not in pattern:
        return sorted(glob.glob(pattern))
    base, _, name_pat = pattern.partition("/**/")
    out, seen = [], 0
    for top in sorted(glob.glob(base)):
        start = top.rstrip("/").count("/")
        for dirpath, dirnames, filenames in os.walk(top, followlinks=False):
            seen += len(filenames) + len(dirnames)
            if dirpath.count("/") - start >= max_depth or seen > max_entries:
                dirnames[:] = []
            out += [os.path.join(dirpath, f) for f in sorted(filenames) if fnmatch.fnmatch(f, name_pat)]
            if seen > max_entries:
                break
    return out


def cert_files(extra: str = "") -> list:
    patterns = CERT_GLOBS + [g.strip() for g in (extra or "").split(",") if g.strip()]
    seen, out = set(), []
    for pattern in patterns:
        for path in _walk_glob(pattern):
            real = os.path.realpath(path)
            if real in seen or (CERT_SKIP_RE.search(os.path.basename(path)) and pattern in CERT_GLOBS) \
                    or real.startswith("/etc/ssl/certs/") or not os.path.isfile(real):
                continue
            seen.add(real)
            out.append(path)
            if len(out) >= 300:
                return out
    return out


# --------------------------------------------------------------------------
# Überwachte Konfigurationsdateien
# --------------------------------------------------------------------------

WATCH_DEFAULT = [
    "/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d/*", "/etc/sudoers", "/etc/sudoers.d/*", "/etc/passwd",
    "/etc/group", "/etc/shadow", "/etc/gshadow", "/etc/hosts", "/etc/resolv.conf", "/etc/fstab", "/etc/crontab",
    "/etc/cron.d/*", "/etc/pam.d/sshd", "/etc/pam.d/sudo", "/etc/pam.d/common-auth", "/etc/pam.d/system-auth",
    "/etc/login.defs", "/etc/security/access.conf", "/etc/ssh/ssh_config", "/etc/ld.so.preload",
    "/etc/apt/sources.list", "/etc/apt/sources.list.d/*", "/etc/yum.repos.d/*",
]
# nur Prüfsumme, nie Inhalt: Passwort-Hashes, Schlüssel, Zertifikate mit Schlüsseln, „secret“/„password“ im Namen
WATCH_HASH_ONLY = ["/etc/shadow", "/etc/shadow-", "/etc/gshadow", "/etc/gshadow-", "*.key", "*.pem", "*.p12", "*.pfx",
                   "*/private/*", "/etc/ssh/ssh_host_*_key", "*secret*", "*password*", "*passwd*.db", "*.keytab",
                   "*credentials*", "*token*"]
WATCH_MAX_FILES = 300
WATCH_MAX_CONTENT = 128 * 1024


def watch_patterns(config: dict = None, state: dict = None) -> list:
    """Standardliste bzw. Liste vom Server (nur unter /etc) plus eigene Muster aus agent.conf (watch_files)."""
    server = (state or {}).get("watch_files")
    patterns = list(WATCH_DEFAULT)
    if isinstance(server, list):
        patterns = [p for p in server if isinstance(p, str) and p.startswith("/etc/") and ".." not in p]
    local = str((config or {}).get("watch_files", "") or "")
    return patterns + [p.strip() for p in local.split(",") if p.strip().startswith("/")]


def _hash_only(path: str) -> bool:
    import fnmatch
    low = path.lower()
    return any(fnmatch.fnmatch(low, p) for p in WATCH_HASH_ONLY)


def get_files(config: dict = None, state: dict = None) -> list:
    """Prüfsumme, Rechte und Besitzer der überwachten Dateien; Inhalt nur, wenn er sich seit dem letzten
    bestätigten Bericht geändert hat (und kein Geheimnis ist)."""
    import grp
    import pwd
    if str((config or {}).get("file_watch", "true")).strip().lower() in ("0", "false", "no", "off"):
        return None                                   # abgeschaltet: Server behält den letzten Stand
    known = (state or {}).get("file_hashes") or {}
    server_list = isinstance((state or {}).get("watch_files"), list)
    local = [p.strip() for p in str((config or {}).get("watch_files", "") or "").split(",") if p.strip()]
    out, seen = [], set()
    for pattern in watch_patterns(config, state):
        for path in _walk_glob(pattern):
            real = os.path.realpath(path)
            if path in seen or not os.path.isfile(real):
                continue
            # Muster vom Server dürfen nur Dateien unter /etc lesen – auch über Symlinks nicht hinaus
            if server_list and pattern not in local and not (real.startswith("/etc/") or real.startswith("/run/")):
                continue
            seen.add(path)
            try:
                st = os.stat(real)
                digest = hashlib.sha256()
                head = b""
                with open(real, "rb") as fh:
                    while True:
                        chunk = fh.read(65536)
                        if not chunk:
                            break
                        if len(head) <= WATCH_MAX_CONTENT:
                            head += chunk
                        digest.update(chunk)
            except OSError:
                continue
            try:
                owner = "%s:%s" % (pwd.getpwuid(st.st_uid).pw_name, grp.getgrgid(st.st_gid).gr_name)
            except KeyError:
                owner = "%d:%d" % (st.st_uid, st.st_gid)
            entry = {"path": path, "sha256": digest.hexdigest(), "size": st.st_size, "mode": "%04o" % (st.st_mode & 0o7777),
                     "owner": owner, "mtime": int(st.st_mtime)}
            secret = _hash_only(path) or _hash_only(real)
            if secret:
                entry["hash_only"] = True
            elif st.st_size <= WATCH_MAX_CONTENT and b"\0" not in head and known.get(path) != entry["sha256"]:
                entry["content"] = head.decode("utf-8", "replace")
            out.append(entry)
            if len(out) >= WATCH_MAX_FILES:
                return out
    return out


# --------------------------------------------------------------------------
# Härtung: effektive SSH-Einstellungen, Zeitsynchronisation (für den Sicherheits-Grundcheck)
# --------------------------------------------------------------------------

SSHD_KEYS = ("permitrootlogin", "passwordauthentication", "kbdinteractiveauthentication",
             "challengeresponseauthentication", "permitemptypasswords", "x11forwarding", "maxauthtries",
             "pubkeyauthentication", "port")
SSHD_DEFAULTS = {"permitrootlogin": "prohibit-password", "passwordauthentication": "yes",
                 "kbdinteractiveauthentication": "yes", "permitemptypasswords": "no", "x11forwarding": "no",
                 "maxauthtries": "6", "pubkeyauthentication": "yes", "port": "22"}


def _sshd_from_files(path: str = "/etc/ssh/sshd_config", seen=None, depth: int = 0) -> dict:
    """sshd_config lesen wie sshd: erster Wert gewinnt, Include folgen, Match-Blöcke ignorieren."""
    import glob
    seen = seen if seen is not None else {}
    in_match = False
    for raw in read_file(path).splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)
        key, value = parts[0].lower(), (parts[1].strip() if len(parts) > 1 else "")
        if key == "match":
            in_match = True
            continue
        if in_match:
            continue
        if key == "include" and depth < 4:
            for pattern in value.split():
                pattern = pattern if pattern.startswith("/") else "/etc/ssh/" + pattern
                for inc in sorted(glob.glob(pattern)):
                    _sshd_from_files(inc, seen, depth + 1)
            continue
        if key in SSHD_KEYS and key not in seen:
            seen[key] = value.lower()
    return seen


def get_hardening() -> dict:
    out = {}
    sshd = shutil.which("sshd") or ("/usr/sbin/sshd" if os.path.exists("/usr/sbin/sshd") else None)
    if sshd or os.path.exists("/etc/ssh/sshd_config"):
        conf = {}
        if sshd:
            ensure_sshd_privsep_dir()
            rc, text, _ = run([sshd, "-T"], timeout=20)      # effektive Werte (braucht root)
            if rc == 0:
                for line in text.splitlines():
                    parts = line.split(None, 1)
                    if len(parts) == 2 and parts[0] in SSHD_KEYS:
                        conf[parts[0]] = parts[1].strip().lower()
        if conf:
            out["sshd_source"] = "sshd -T"
        else:
            conf = _sshd_from_files()
            for k, v in SSHD_DEFAULTS.items():
                conf.setdefault(k, v)
            out["sshd_source"] = "sshd_config"
        out["sshd"] = conf
    if shutil.which("timedatectl"):
        rc, text, _ = run(["timedatectl", "show", "-p", "NTPSynchronized", "--value"], timeout=10)
        if rc == 0 and text.strip() in ("yes", "no"):
            out["ntp_synced"] = text.strip() == "yes"
    return out


def cert_from_file(path: str):
    try:
        if os.path.getsize(path) > 256 * 1024:
            return None
        with open(path, "r", errors="replace") as fh:
            m = PEM_CERT_RE.search(fh.read())
        return parse_x509(base64.b64decode("".join(m.group(1).split()))) if m else None
    except (OSError, ValueError, IndexError, UnicodeError):
        return None


def cert_from_port(address: str, port: int, server_name: str, timeout: float = 3.0):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT) if hasattr(ssl, "PROTOCOL_TLS_CLIENT") \
        else ssl.SSLContext(ssl.PROTOCOL_SSLv23)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((address, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=server_name or None) as tls:
                der = tls.getpeercert(binary_form=True)
        return parse_x509(der) if der else None
    except (OSError, ValueError, IndexError):
        return None


def get_certs(config: dict = None, state: dict = None, listening: list = None) -> list:
    """TLS-Zertifikate aus bekannten Verzeichnissen und von lokalen TLS-Ports (Ergebnis 1 h zwischengespeichert)."""
    config = config or {}
    cache = (state or {}).get("cert_cache") or {}
    try:
        interval = int(config.get("cert_check_interval", "3600"))
    except ValueError:
        interval = 3600
    if interval <= 0:
        return []
    if cache.get("at", 0) > time.time() - interval and isinstance(cache.get("certs"), list):
        return cache["certs"]
    certs = []
    for path in cert_files(config.get("cert_paths", "")):
        c = cert_from_file(path)
        if c and not c["ca"]:
            c["source"] = path
            certs.append(c)
    try:
        ports = {int(p) for p in str(config.get("cert_ports", CERT_PORTS)).split(",") if p.strip()}
    except ValueError:
        ports = set()
    fqdn = socket.getfqdn()
    done = set()
    for lp in listening if listening is not None else get_listening_ports():
        if lp.get("proto") != "tcp" or lp.get("port") not in ports or lp["port"] in done:
            continue
        addr = lp.get("address") or ""
        target = "127.0.0.1" if addr in ("0.0.0.0", "*", "") else "::1" if addr == "::" else addr
        c = cert_from_port(target, lp["port"], fqdn)
        if c:
            done.add(lp["port"])
            c["source"] = "Port %d" % lp["port"] + (" (%s)" % lp["process"] if lp.get("process") else "")
            certs.append(c)
    if state is not None:
        state["cert_cache"] = {"at": int(time.time()), "certs": certs}
    return certs


def get_failed_units() -> list:
    rc, out, _ = run(["systemctl", "--failed", "--plain", "--no-legend", "--no-pager"])
    if rc != 0:
        return []
    return [line.split()[0] for line in out.splitlines() if line.strip()]


# Proxmox-Node: hier laufen die VMs (womöglich auch der syschecker-Server). Der Agent führt dort nur lesende Aufträge
# aus, dazu – vom Admin für diesen Node ausgelöst – die Einrichtung eines Sicherungsziels und ein Agent-Update.
# Updates, Neustarts, Paket- und Systemänderungen lehnt er ab, egal was der Server schickt.
PVE_ALLOWED_JOBS = ("refresh", "verify", "diagnose", "pve_backup_setup", "pve_restore_fetch", "agent_update")


def is_proxmox_node() -> bool:
    return os.path.isdir("/etc/pve") or os.path.exists("/usr/bin/pveversion")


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
    # nur versionierte Images (Arch: vmlinuz-linux trägt keine Version -> eigene Prüfung)
    releases = [n[len("vmlinuz-"):] for n in names
                if n.startswith("vmlinuz-") and n[len("vmlinuz-"):][:1].isdigit() and "rescue" not in n
                and not n.endswith((".old", ".bak"))]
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
    if backend.name == "zypper":
        rc, _, _ = run(["zypper", "--non-interactive", "needs-rebooting"])
        if rc == 102:
            reasons.append("zypper needs-rebooting")
    if backend.name == "pacman" and running_kernel and os.path.isdir("/usr/lib/modules") and \
            not os.path.isdir(os.path.join("/usr/lib/modules", running_kernel)):
        # Arch entfernt die Module des laufenden Kernels beim Update
        reasons.append("Kernel aktualisiert (Module für %s fehlen)" % running_kernel)
    return bool(reasons), reasons


# --------------------------------------------------------------------------
# Sicherheitsprotokoll: ausgewählte Einträge seit dem letzten Bericht (nur wenn der Server es verlangt)
# --------------------------------------------------------------------------

SECLOG_IDENTS = ("sshd", "sshd-session", "sudo", "su", "useradd", "userdel", "usermod", "gpasswd", "passwd",
                 "chpasswd", "login", "unix_chkpwd")
_ADMIN = r"(?:sudo|wheel|admin)"
SECLOG_RULES = [  # (Programm oder "" für alle, Muster, Art, Gruppe Benutzer, Gruppe Quelle)
    ("sshd", re.compile(r"Failed (?:password|publickey|keyboard-interactive/pam|none) for (?:invalid user )?(\S+) "
                        r"from (\S+)"), "login_failed", 1, 2),
    ("sshd", re.compile(r"Accepted \S+ for (\S+) from (\S+)"), "login_remote", 1, 2),
    ("sudo", re.compile(r"^\s*(\S+) : (?:\d+ )?incorrect password attempts?"), "sudo_failed", 1, 0),
    ("su", re.compile(r"FAILED SU \(to \S+\) (\S+)"), "login_failed", 1, 0),
    ("", re.compile(r"Consecutive login failures for user (\S+) account temporarily locked"), "account_locked", 1, 0),
    ("useradd", re.compile(r"new user: name=([^,\s]+)"), "user_created", 1, 0),
    ("userdel", re.compile(r"(?:delete user|removed user) '?([^'\s]+)'?"), "user_deleted", 1, 0),
    ("usermod", re.compile(r"add '([^']+)' to group '" + _ADMIN + "'"), "admin_added", 1, 0),
    ("gpasswd", re.compile(r"user (\S+) added by \S+ to group " + _ADMIN + r"\b"), "admin_added", 1, 0),
    ("passwd", re.compile(r"password (?:for '?(\S+?)'? )?changed(?: for (\S+))?"), "password_changed", 1, 0),
]
_SYSLOG_LINE = re.compile(r"^(?:\w{3}\s+\d+\s+[\d:]+|\S+T\S+)\s+\S+\s+([\w.@-]+?)(?:\[\d+\])?:\s(.*)$")


def match_security_line(ident: str, message: str):
    """Ein Protokolleintrag -> {kind, user, source, message} oder None."""
    ident = (ident or "").split("[")[0]
    if ident == "sshd-session":
        ident = "sshd"
    for prog, rx, kind, ug, sg in SECLOG_RULES:
        if prog and prog != ident:
            continue
        m = rx.search(message or "")
        if m:
            user = (m.group(ug) if ug and m.lastindex and m.lastindex >= ug else "") or \
                (m.group(2) if kind == "password_changed" and m.lastindex and m.lastindex >= 2 else "") or ""
            src = m.group(sg) if sg and m.lastindex and m.lastindex >= sg else ""
            return {"kind": kind, "user": user, "source": src, "message": ("%s: %s" % (ident, message))[:500]}
    return None


def get_security_events(state: dict, now: float = None) -> list:
    """Seit dem letzten bestätigten Bericht (beim ersten Mal: letzte Stunde); höchstens 300 Einträge.
    journald, sonst /var/log/auth.log bzw. /var/log/secure (ab der gemerkten Stelle)."""
    now = now or time.time()
    since_us = int(state.get("seclog_since_us") or (now - 3600) * 1e6)
    events, last_us = [], since_us
    if shutil.which("journalctl"):
        cmd = ["journalctl", "-o", "json", "--no-pager", "--since", "@%d" % (since_us // 1000000)]
        for ident in SECLOG_IDENTS:
            cmd += ["-t", ident]
        rc, out, _ = run(cmd, timeout=60)
        for line in out.splitlines() if rc == 0 else []:
            try:
                e = json.loads(line)
                ts_us = int(e.get("__REALTIME_TIMESTAMP") or 0)
            except (ValueError, TypeError):
                continue
            if ts_us <= since_us:
                continue
            msg = e.get("MESSAGE")
            if isinstance(msg, list):            # binär gespeichert
                msg = bytes(msg).decode("utf-8", "replace")
            ev = match_security_line(e.get("SYSLOG_IDENTIFIER") or "", str(msg or ""))
            last_us = max(last_us, ts_us)
            if ev:
                ev["ts"] = ts_us // 1000000
                events.append(ev)
        state["seclog_pending"] = {"since_us": last_us}
    else:
        path = next((p for p in ("/var/log/auth.log", "/var/log/secure") if os.path.exists(p)), "")
        if path:
            pos = state.get("seclog_file") or {}
            st = os.stat(path)
            if pos.get("path") == path and pos.get("inode") == st.st_ino and pos.get("offset", 0) <= st.st_size:
                offset = pos["offset"]
            elif pos.get("path") == path:
                offset = 0                               # rotiert: neue Datei von vorn
            else:
                offset = st.st_size                      # erstes Mal: ab jetzt
            with open(path, "rb") as fh:
                fh.seek(offset)
                data = fh.read(4 * 1024 * 1024)
            for raw in data.decode("utf-8", "replace").splitlines():
                m = _SYSLOG_LINE.match(raw)
                ev = match_security_line(m.group(1), m.group(2)) if m else None
                if ev:
                    ev["ts"] = int(now)
                    events.append(ev)
            state["seclog_pending"] = {"since_us": int(now * 1e6),
                                       "file": {"path": path, "inode": st.st_ino, "offset": offset + len(data)}}
    return events[-300:]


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
    net = get_network()
    network = [{"iface": i["name"], "address": a["address"], "prefix": a.get("prefix"), "family": a["family"],
                "mac": i.get("mac", "")}
               for i in net["interfaces"] if i["name"] != "lo"
               for a in i["addresses"] if a.get("scope") == "global"]
    kernels = backend.installed_kernels()
    return {
        "agent_version": AGENT_VERSION,
        # Fingerprint des Schlüssels für Selbstupdates (leer = Updates nur per install.sh)
        "agent_update_key": hashlib.sha256((config.get("update_pubkey") or "").strip().encode()).hexdigest()[:16]
        if (config.get("update_pubkey") or "").strip() else "",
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
            # SMBIOS-UUID (nur für root lesbar): ordnet eine VM sicher ihrem Proxmox-Eintrag zu
            "uuid": read_file("/sys/class/dmi/id/product_uuid").strip().lower(),
            "product": read_file("/sys/class/dmi/id/product_name").strip(),
            "serial": read_file("/sys/class/dmi/id/product_serial").strip()[:64],
        },
        "console_user": safe("console_user", lambda: ", ".join(u for u, _ in graphical_sessions()), ""),
        "disks": get_disks(),
        "network": network,
        "net": net,
        "services": safe("services", lambda: get_services(), []),
        "cron": safe("cron", lambda: get_cron(), []),
        "autoupdate": safe("autoupdate", lambda: get_autoupdate(backend), {}),
        "cron_command_edit": str(config.get("allow_cron_command_edit", "false")).lower() in ("1", "true", "yes"),
        "users": safe("users", lambda: get_users(), []),
        "service_access": safe("service_access", lambda: get_service_access(), []),
        "service_scripts": str(config.get("allow_service_scripts", "true")).lower() in ("1", "true", "yes"),
        "failed_units": safe("failed_units", lambda: get_failed_units(), []),
        "resources": safe("resources", lambda: get_resources(state), {}),
        "certs": safe("certs", lambda: get_certs(config, state, (net or {}).get("listening")), []),
        "package_manager": backend.name,
        "proxmox_node": is_proxmox_node(),
        "packages": packages,
        "updates": updates,
        "held_packages": backend.held(),
        "docker": safe("docker", lambda: collect_docker(config, state), None),
        "files": safe("files", lambda: get_files(config, state), None),
        "hardening": safe("hardening", get_hardening, {}),
        "git": safe("git", lambda: get_git_repos(config), None),
        **({"security_events": safe("security_events", lambda: get_security_events(state), [])}
           if (state or {}).get("collect_seclog") else {}),
    }


# --------------------------------------------------------------------------
# Erweitertes Inventar: Dienste, Benutzer, Netzwerk, offene Ports
# --------------------------------------------------------------------------

def parse_systemctl_units(text: str) -> dict:
    """`systemctl list-units --type=service --all --no-legend --plain`"""
    units = {}
    for line in text.splitlines():
        parts = line.strip().lstrip("●* ").split(None, 4)
        if len(parts) < 4 or not parts[0].endswith(".service"):
            continue
        units[parts[0][:-len(".service")]] = {
            "load": parts[1], "active": parts[2], "sub": parts[3],
            "description": parts[4].strip() if len(parts) > 4 else "",
        }
    return units


def parse_systemctl_unit_files(text: str) -> dict:
    """`systemctl list-unit-files --type=service --no-legend` -> {name: (state, preset)}"""
    files = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 2 or not parts[0].endswith(".service"):
            continue
        files[parts[0][:-len(".service")]] = (parts[1], parts[2] if len(parts) > 2 else "")
    return files


def get_services() -> list:
    rc1, units_out, _ = run(["systemctl", "list-units", "--type=service", "--all", "--no-legend", "--plain",
                             "--no-pager"], timeout=60)
    rc2, files_out, _ = run(["systemctl", "list-unit-files", "--type=service", "--no-legend", "--no-pager"],
                            timeout=60)
    if rc1 != 0 and rc2 != 0:
        return []
    units = parse_systemctl_units(units_out)
    files = parse_systemctl_unit_files(files_out)
    # Socket-Aktivierung (Ubuntu 24.04+: ssh.socket): der Dienst startet erst bei der ersten Verbindung – bis dahin
    # „inactive“, aber trotzdem erreichbar. Solche Dienste mit sub = „socket“ melden.
    _, sock_out, _ = run(["systemctl", "list-units", "--type=socket", "--state=active", "--no-legend", "--plain",
                          "--no-pager"], timeout=60)
    sockets = {l.split()[0][:-len(".socket")] for l in (sock_out or "").splitlines()
               if l.split() and l.split()[0].endswith(".socket")}
    # Socket-Units, die beim Booten starten (ssh.socket „enabled“): der zugehörige Dienst ist dann absichtlich
    # „disabled“ und startet bei der ersten Verbindung – als enabled = „socket“ melden, nicht als „disabled“
    _, sfiles_out, _ = run(["systemctl", "list-unit-files", "--type=socket", "--no-legend", "--no-pager"], timeout=60)
    socket_files = {l.split()[0][:-len(".socket")] for l in (sfiles_out or "").splitlines()
                    if len(l.split()) > 1 and l.split()[0].endswith(".socket") and l.split()[1] == "enabled"}
    services = []
    for name in sorted(set(units) | set(files)):
        if name.endswith("@"):  # Template-Units, nur Instanzen sind interessant
            continue
        u = units.get(name, {})
        state, preset = files.get(name, ("", ""))
        if not state and "@" in name:
            state, preset = files.get(name.split("@", 1)[0] + "@", ("", ""))
        if u.get("load") == "not-found" and not state:
            continue
        active, sub = u.get("active", "inactive"), u.get("sub", "dead")
        if active == "inactive" and name in sockets:
            sub = "socket"
        if state == "disabled" and (name in socket_files or name in sockets):
            state = "socket"
        services.append({
            "name": name,
            "enabled": state or "",
            "preset": preset or "",
            "active": active,
            "sub": sub,
            "description": u.get("description", ""),
        })
    return services


# -- Benutzer -----------------------------------------------------------------

ADMIN_GROUPS = ("sudo", "wheel", "admin")


def ssh_key_fingerprint(key_b64: str) -> str:
    """SHA256-Fingerprint wie `ssh-keygen -lf` (ohne Padding)."""
    import base64
    import hashlib
    try:
        blob = base64.b64decode(key_b64.encode(), validate=True)
    except (ValueError, TypeError):
        return ""
    return "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")


def parse_authorized_keys(text: str) -> list:
    keys = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        # Optionen vor dem Schlüsseltyp überspringen (command="...",no-pty ssh-ed25519 AAAA...)
        for i, p in enumerate(parts):
            if p.startswith(("ssh-", "ecdsa-", "sk-")) and i + 1 < len(parts):
                fp = ssh_key_fingerprint(parts[i + 1])
                if fp:
                    keys.append({"type": p, "fingerprint": fp, "comment": " ".join(parts[i + 2:])[:200]})
                break
    return keys


def parse_sudoers_principals(text: str) -> tuple:
    """Benutzer und %Gruppen, die in sudoers Regeln haben."""
    users, groups = set(), set()
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip() if not line.strip().startswith("#include") else ""
        if not line or line.startswith(("Defaults", "Cmnd_Alias", "Host_Alias", "User_Alias", "Runas_Alias", "@")):
            continue
        who = line.split()[0]
        if who.startswith("%"):
            groups.add(who[1:])
        elif "=" not in who:
            users.add(who)
    return users, groups


def _login_uid_min() -> int:
    for line in read_file("/etc/login.defs").splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[0] == "UID_MIN" and parts[1].isdigit():
            return int(parts[1])
    return 1000


def _account_expired(shadow: list) -> bool:
    """Konto gesperrt: Ablaufdatum (Tage seit 1970) erreicht – dann geht auch der SSH-Schlüssel nicht mehr."""
    return len(shadow) > 7 and shadow[7].isdigit() and int(shadow[7]) * 86400 <= time.time()


def get_users(root: str = "/") -> list:
    def path(p):
        return os.path.join(root, p.lstrip("/"))

    uid_min = _login_uid_min() if root == "/" else 1000
    groups_of = {}
    for line in read_file(path("/etc/group")).splitlines():
        parts = line.split(":")
        if len(parts) >= 4:
            for member in filter(None, parts[3].split(",")):
                groups_of.setdefault(member, set()).add(parts[0])
    gid_name = {}
    for line in read_file(path("/etc/group")).splitlines():
        parts = line.split(":")
        if len(parts) >= 3 and parts[2].isdigit():
            gid_name[int(parts[2])] = parts[0]
    shadow, disabled = {}, {}
    for line in read_file(path("/etc/shadow")).splitlines():
        parts = line.split(":")
        if len(parts) >= 2:
            disabled[parts[0]] = _account_expired(parts)
            pw = parts[1]
            shadow[parts[0]] = "empty" if pw == "" else "locked" if pw.startswith(("!", "*")) else "set"
    sudo_users, sudo_groups = parse_sudoers_principals(read_file(path("/etc/sudoers")))
    # Unveränderte Regel eines Dienstzugangs: nur ein Befehl, also kein Administrator
    narrow = {ACCESS_SUDO_PREFIX + a["name"]: ACCESS_NOTE + access_sudo_rule(a) + "\n"
              for a in get_service_access(root) if a["sudo"]}
    try:
        for name in sorted(os.listdir(path("/etc/sudoers.d"))):
            if name in narrow and read_file(os.path.join(path("/etc/sudoers.d"), name)) == narrow[name]:
                continue
            u, g = parse_sudoers_principals(read_file(os.path.join(path("/etc/sudoers.d"), name)))
            sudo_users |= u
            sudo_groups |= g
    except OSError:
        pass
    admin_groups = set(ADMIN_GROUPS) | sudo_groups

    users = []
    for line in read_file(path("/etc/passwd")).splitlines():
        parts = line.split(":")
        if len(parts) < 7 or not parts[2].isdigit():
            continue
        name, uid, gid, home, shell = parts[0], int(parts[2]), int(parts[3] or 0), parts[5], parts[6]
        groups = set(groups_of.get(name, set()))
        if gid in gid_name:
            groups.add(gid_name[gid])
        system = not (uid == 0 or (uid >= uid_min and uid != 65534))
        login_shell = not shell.endswith(("nologin", "/false", "/sync", "/halt", "/shutdown"))
        # SSH-Keys bei allen Konten prüfen – ein Key bei einem Systemkonto wäre auffällig
        keys = []
        if home and home not in ("/", "/nonexistent"):
            for fname in (".ssh/authorized_keys", ".ssh/authorized_keys2"):
                keys += parse_authorized_keys(read_file(path(os.path.join(home, fname))))
        users.append({
            "name": name, "uid": uid, "gid": gid, "home": home, "shell": shell,
            "groups": sorted(groups),
            "system": system,
            "login": login_shell,
            "admin": uid == 0 or name in sudo_users or bool(groups & admin_groups),
            "password": shadow.get(name, "unknown"),
            "disabled": disabled.get(name),
            "ssh_keys": keys,
        })
    return users


# -- Netzwerk -----------------------------------------------------------------

def _iface_details(name: str) -> dict:
    base = "/sys/class/net/%s" % name
    info = {"physical": os.path.exists(base + "/device")}
    try:
        info["driver"] = os.path.basename(os.readlink(base + "/device/driver"))
    except OSError:
        info["driver"] = ""
    speed = read_file(base + "/speed").strip()
    info["speed_mbps"] = int(speed) if speed.lstrip("-").isdigit() and int(speed) > 0 else None
    return info


def _hex_ip4(h: str) -> str:
    return socket.inet_ntoa(bytes.fromhex(h)[::-1])


def _proc_ipv4_addrs() -> dict:
    """IPv4-Adressen ohne `ip`: über ioctl (SIOCGIFADDR/SIOCGIFNETMASK)."""
    import fcntl
    import struct
    result = {}
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        for _, name in socket.if_nameindex():
            req = struct.pack("256s", name.encode()[:15])
            try:
                addr = socket.inet_ntoa(fcntl.ioctl(s.fileno(), 0x8915, req)[20:24])
                mask = socket.inet_ntoa(fcntl.ioctl(s.fileno(), 0x891B, req)[20:24])
            except OSError:
                continue
            prefix = bin(struct.unpack("!I", socket.inet_aton(mask))[0]).count("1")
            result.setdefault(name, []).append({"family": "inet", "address": addr, "prefix": prefix,
                                                "scope": "host" if addr.startswith("127.") else "global"})
    finally:
        s.close()
    for line in read_file("/proc/net/if_inet6").splitlines():
        parts = line.split()
        if len(parts) == 6:
            raw = parts[0]
            addr = ":".join(raw[i:i + 4] for i in range(0, 32, 4))
            try:
                addr = socket.inet_ntop(socket.AF_INET6, socket.inet_pton(socket.AF_INET6, addr))
            except OSError:
                pass
            scope = {"00": "global", "20": "link", "10": "host"}.get(parts[3], parts[3])
            result.setdefault(parts[5], []).append({"family": "inet6", "address": addr,
                                                    "prefix": int(parts[2], 16), "scope": scope})
    return result


def parse_ip_link_addr(link_json: str, addr_json: str) -> list:
    links = {l.get("ifname"): l for l in json.loads(link_json or "[]")}
    addrs = {a.get("ifname"): a for a in json.loads(addr_json or "[]")}
    result = []
    for name, l in links.items():
        info = l.get("linkinfo") or {}
        a = addrs.get(name) or {}
        result.append({
            "name": name,
            "mac": l.get("address", ""),
            "state": (l.get("operstate") or "").lower(),
            "mtu": l.get("mtu"),
            "kind": info.get("info_kind") or ("loopback" if l.get("link_type") == "loopback" else ""),
            "master": l.get("master", ""),
            "addresses": [{"family": ai.get("family"), "address": ai.get("local"), "prefix": ai.get("prefixlen"),
                           "scope": ai.get("scope"), "dynamic": bool(ai.get("dynamic"))}
                          for ai in a.get("addr_info", []) if ai.get("local")],
        })
    return result


def parse_proc_routes(text: str) -> list:
    """/proc/net/route (IPv4)"""
    routes = []
    for line in text.splitlines()[1:]:
        p = line.split()
        if len(p) < 11:
            continue
        dst, gw, mask = _hex_ip4(p[1]), _hex_ip4(p[2]), _hex_ip4(p[7])
        prefix = bin(int.from_bytes(socket.inet_aton(mask), "big")).count("1")
        routes.append({"dst": "default" if dst == "0.0.0.0" and prefix == 0 else "%s/%d" % (dst, prefix),
                       "gateway": gw if gw != "0.0.0.0" else "", "dev": p[0], "metric": int(p[6]),
                       "family": "inet"})
    return routes


def parse_ip_routes(text: str, family: str) -> list:
    routes = []
    for r in json.loads(text or "[]"):
        if r.get("type", "unicast") not in ("unicast", ""):
            continue
        routes.append({"dst": r.get("dst", ""), "gateway": r.get("gateway", ""), "dev": r.get("dev", ""),
                       "metric": r.get("metric", 0), "protocol": r.get("protocol", ""),
                       "src": r.get("prefsrc", ""), "family": family})
    return routes


def parse_resolv_conf(text: str) -> dict:
    servers, search = [], []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0] == "nameserver":
            servers.append(parts[1])
        elif parts and parts[0] in ("search", "domain"):
            search.extend(parts[1:])
    return {"servers": servers, "search": search}


def get_dns() -> dict:
    main = parse_resolv_conf(read_file("/etc/resolv.conf"))
    dns = {"servers": main["servers"], "search": main["search"], "resolver": "resolv.conf"}
    if main["servers"] in (["127.0.0.53"], ["127.0.0.54"]):
        upstream = parse_resolv_conf(read_file("/run/systemd/resolve/resolv.conf"))
        if upstream["servers"]:
            dns = {"servers": upstream["servers"], "search": upstream["search"] or main["search"],
                   "resolver": "systemd-resolved"}
    return dns


DHCP_LEASES_KV = ("/run/systemd/netif/leases/*", "/var/lib/NetworkManager/internal-*.lease")
DHCP_LEASES_DHCLIENT = ("/var/lib/dhcp/dhclient*.lease*", "/var/lib/dhclient/*.lease*",
                        "/var/lib/NetworkManager/dhclient-*.lease")


def parse_dhcp_lease(text: str) -> dict:
    """DNS-Server und Suchdomänen aus einer DHCP-Lease: systemd-networkd/NetworkManager (``DNS=…``) oder dhclient
    (``option domain-name-servers …;`` – nur die letzte Lease der Datei)."""
    servers, search = [], []
    if "lease {" in text:
        last = text.rsplit("lease {", 1)[1]
        m = re.search(r"option domain-name-servers ([^;]+);", last)
        if m:
            servers += [x.strip() for x in m.group(1).split(",") if x.strip()]
        for key in ("domain-name", "domain-search"):
            m = re.search(r"option %s ([^;]+);" % key, last)
            if m:
                search += [x.strip().strip('"').rstrip(".") for x in m.group(1).split(",") if x.strip().strip('"')]
    else:
        for line in text.splitlines():
            key, _, value = line.partition("=")
            if key == "DNS":
                servers += value.split()
            elif key in ("DOMAINNAME", "DOMAIN_SEARCH_LIST"):
                search += [v.rstrip(".") for v in value.split()]
    return {"servers": servers, "search": search}


def dhcp_dns() -> dict:
    """Was die DHCP-Server vorgeben (alle Leases zusammen); ``found`` = mindestens eine Lease gelesen."""
    import glob
    out = {"servers": [], "search": [], "found": False}
    for pattern in DHCP_LEASES_KV + DHCP_LEASES_DHCLIENT:
        for path in glob.glob(pattern):
            text = read_file(path)
            if not text.strip():
                continue
            lease = parse_dhcp_lease(text)
            out["found"] = True
            out["servers"] += lease["servers"]
            out["search"] += lease["search"]
    return out


def static_dns() -> dict:
    """Fest eingetragene DNS-Server und Suchdomänen: netplan (nameservers), systemd-networkd (.network: DNS=,
    Domains=), NetworkManager (Keyfiles: dns=, dns-search=). Gelesen werden nur Dateien, nichts wird ausgeführt."""
    import glob
    servers, search = [], []
    for path in glob.glob("/etc/netplan/*.yaml") + glob.glob("/etc/netplan/*.yml"):
        text = read_file(path)
        for block in re.findall(r"nameservers:\s*\n((?:[ \t]+.*\n?)+)", text):
            m = re.search(r"addresses:\s*\[([^\]]*)\]", block)
            if m:
                servers += [x.strip().strip("'\"") for x in m.group(1).split(",") if x.strip()]
            else:
                m = re.search(r"addresses:\s*\n((?:[ \t]+-.*\n?)+)", block)
                if m:
                    servers += [x.strip()[1:].strip().strip("'\"") for x in m.group(1).splitlines() if x.strip()]
            m = re.search(r"search:\s*\[([^\]]*)\]", block)
            if m:
                search += [x.strip().strip("'\"") for x in m.group(1).split(",") if x.strip()]
    for path in glob.glob("/etc/systemd/network/*.network"):
        for line in read_file(path).splitlines():
            key, _, value = line.partition("=")
            if key.strip() == "DNS":
                servers += value.split()
            elif key.strip() == "Domains":
                search += [d.lstrip("~") for d in value.split() if d != "~."]
    for path in glob.glob("/etc/NetworkManager/system-connections/*.nmconnection"):
        for line in read_file(path).splitlines():
            key, _, value = line.partition("=")
            if key.strip() == "dns":
                servers += [x for x in re.split(r"[;,\s]+", value) if x]
            elif key.strip() == "dns-search":
                search += [x for x in re.split(r"[;,\s]+", value) if x]
    return {"servers": servers, "search": search}


def dns_source(values: list, from_dhcp) -> str:
    """dhcp (alle aus DHCP), static (keiner), mixed – leer, wenn es sich nicht sagen lässt."""
    if not values or from_dhcp is None:
        return ""
    n = sum(1 for v in values if str(v).rstrip(".") in from_dhcp)
    return "dhcp" if n == len(values) else "static" if n == 0 else "mixed"


def source_of(values: list, manual: list, from_dhcp) -> str:
    """Fest eingetragen hat Vorrang (ein Server kann zufällig auch in der DHCP-Vorgabe stehen), dann DHCP."""
    if not values:
        return ""
    if manual:
        n = sum(1 for v in values if v in manual)
        if n == len(values):
            return "static"
        rest = [v for v in values if v not in manual]
        if from_dhcp is not None and all(str(v).rstrip(".") in from_dhcp for v in rest):
            return "mixed" if n else "dhcp"
        return ""
    return dns_source(values, from_dhcp)


def dns_with_source(dns: dict, interfaces: list, lease: dict = None) -> dict:
    """Herkunft der DNS-Server und Suchdomänen ergänzen. Ohne Lease: kein DHCP-Interface -> statisch, sonst
    unbekannt (dann nicht raten)."""
    lease = dhcp_dns() if lease is None else lease
    dhcp_iface = any(a.get("dynamic") and a.get("family") == "inet"
                     for i in interfaces for a in i.get("addresses") or [])
    if lease["found"]:
        servers, search = lease["servers"], lease["search"]
    elif not dhcp_iface:
        servers, search = [], []
    else:
        servers = search = None
    out = dict(dns)
    try:
        manual = static_dns()
    except Exception:  # noqa: BLE001 - nur Zusatz
        manual = {"servers": [], "search": []}
    out["servers_source"] = source_of(dns.get("servers") or [], manual["servers"], servers)
    out["search_source"] = source_of(dns.get("search") or [], manual["search"], search)
    if manual["servers"]:
        out["servers_static"] = sorted(set(manual["servers"]))[:10]
    if servers is not None:
        out["servers_dhcp"] = sorted(set(servers))[:10]          # was der DHCP-Server vorgibt (zur Anzeige je Server)
    return out


TCP_STATES_LISTEN = "0A"


def _socket_owners() -> dict:
    """Socket-Inode -> Prozessname (best effort, braucht root)."""
    owners = {}
    try:
        pids = [p for p in os.listdir("/proc") if p.isdigit()]
    except OSError:
        return owners
    for pid in pids:
        try:
            fds = os.listdir("/proc/%s/fd" % pid)
        except OSError:
            continue
        name = read_file("/proc/%s/comm" % pid).strip()
        for fd in fds:
            try:
                target = os.readlink("/proc/%s/fd/%s" % (pid, fd))
            except OSError:
                continue
            if target.startswith("socket:["):
                owners.setdefault(target[8:-1], name)
    return owners


def parse_proc_net(text: str, proto: str, v6: bool) -> list:
    ports = []
    for line in text.splitlines()[1:]:
        p = line.split()
        if len(p) < 10:
            continue
        local, state, inode = p[1], p[3], p[9]
        if proto == "tcp" and state != TCP_STATES_LISTEN:
            continue
        if proto == "udp" and state != "07":  # UNCONN
            continue
        addr_hex, port_hex = local.split(":")
        if v6:
            raw = bytes.fromhex(addr_hex)
            raw = b"".join(raw[i:i + 4][::-1] for i in range(0, 16, 4))
            addr = socket.inet_ntop(socket.AF_INET6, raw)
        else:
            addr = _hex_ip4(addr_hex)
        ports.append({"proto": proto + ("6" if v6 else ""), "address": addr, "port": int(port_hex, 16),
                      "inode": inode})
    return ports


def get_listening_ports() -> list:
    owners = _socket_owners()
    ports, seen = [], set()
    for proto in ("tcp", "udp"):
        for v6 in (False, True):
            fname = "/proc/net/%s%s" % (proto, "6" if v6 else "")
            for p in parse_proc_net(read_file(fname), proto, v6):
                key = (p["proto"], p["address"], p["port"])
                if key in seen:
                    continue
                seen.add(key)
                p["process"] = owners.get(p.pop("inode"), "")
                p["loopback"] = p["address"].startswith("127.") or p["address"] == "::1"
                ports.append(p)
    return sorted(ports, key=lambda x: (x["port"], x["proto"]))


# -- Firewall (ufw / firewalld) -------------------------------------------------

_PORT_SPEC_RE = re.compile(r"^(\d+(?::\d+)?(?:,\d+(?::\d+)?)*)(?:/(tcp|udp))?$")


def parse_port_spec(spec: str):
    """'22/tcp' -> ([[22, 22]], 'tcp'); '60000:61000/udp' -> ([[60000, 61000]], 'udp'); sonst None."""
    m = _PORT_SPEC_RE.match(spec.strip())
    if not m:
        return None
    ranges = []
    for part in m.group(1).split(","):
        a, _, b = part.partition(":")
        ranges.append([int(a), int(b or a)])
    return ranges, m.group(2) or ""


def parse_ufw_app_ports(text: str) -> list:
    """`ufw app info <name>` -> [(ranges, proto), ...]"""
    result, in_ports = [], False
    for line in text.splitlines():
        if line.strip() == "Ports:":
            in_ports = True
            continue
        if in_ports and line.strip():
            for spec in line.split("|"):
                parsed = parse_port_spec(spec)
                if parsed:
                    result.append(parsed)
    return result


def parse_ufw_status(text: str, app_ports=None) -> dict:
    """Parst `ufw status verbose`. app_ports: Funktion name -> [(ranges, proto)] für App-Profile."""
    fw = {"type": "ufw", "active": False, "default_incoming": "", "default_outgoing": "", "default_routed": "",
          "logging": "", "rules": []}
    in_rules = False
    for line in text.splitlines():
        if line.startswith("Status:"):
            fw["active"] = line.split(":", 1)[1].strip() == "active"
        elif line.startswith("Logging:"):
            fw["logging"] = line.split(":", 1)[1].strip()
        elif line.startswith("Default:"):
            for part in line.split(":", 1)[1].split(","):
                m = re.match(r"\s*(\S+) \((\w+)\)", part)
                if m:
                    fw["default_" + m.group(2)] = m.group(1)
        elif line.startswith("--"):
            in_rules = True
        elif in_rules and line.strip():
            cols = re.split(r"\s{2,}", line.strip())
            if len(cols) < 3:
                continue
            to, action, src = cols[0], cols[1], "  ".join(cols[2:])
            comment = ""
            if " # " in " " + src:
                src, _, comment = (" " + src).partition(" # ")
                src = src.strip()
            v6 = "(v6)" in to or "(v6)" in src
            to = to.replace("(v6)", "").strip()
            src = src.replace("(v6)", "").strip()
            iface = ""
            if " on " in to:
                to, _, iface = to.partition(" on ")
            act = action.split()
            rule = {"action": act[0].lower(), "direction": (act[1].lower() if len(act) > 1 else "in"),
                    "source": src, "v6": v6, "iface": iface.strip(), "comment": comment.strip(), "raw": to,
                    "app": "", "dest": "", "ports": None, "proto": ""}
            # "Anywhere", "22/tcp", "10.0.0.5 22/tcp", "OpenSSH", "Nginx Full", "3000,3001/tcp (MyApp)"
            m_app = re.match(r"^(.*\S)\s+\(([^()]+)\)$", to)
            if m_app and parse_port_spec(m_app.group(1).split()[-1]):
                rule["app"] = m_app.group(2)
                to = m_app.group(1)
            tokens = to.split()
            spec = parse_port_spec(tokens[-1]) if tokens else None
            if spec:
                rule["ports"], rule["proto"] = spec
                if len(tokens) > 1:
                    rule["dest"] = " ".join(tokens[:-1])
            elif to not in ("Anywhere", ""):
                if re.match(r"^[0-9a-fA-F:.]+(/\d+)?$", to):
                    rule["dest"] = to
                else:
                    rule["app"] = to
                    apps = app_ports(to) if app_ports else []
                    if apps:
                        rule["ports"] = [r for ranges, _ in apps for r in ranges]
                        protos = {p for _, p in apps}
                        rule["proto"] = protos.pop() if len(protos) == 1 else ""
            fw["rules"].append(rule)
    return fw


def parse_firewalld_zone(text: str) -> dict:
    """`firewall-cmd --zone=X --list-all`"""
    zone, key = {"name": "", "rich_rules": []}, None
    lines = text.splitlines()
    if lines and lines[0].strip():
        zone["name"] = lines[0].split()[0]
    for line in lines[1:]:
        m = re.match(r"^  ([a-z][a-z -]*):(.*)$", line)
        if m:
            key = m.group(1).strip()
            zone[key] = m.group(2).strip()
        elif key == "rich rules" and line.strip():
            zone["rich_rules"].append(line.strip())
    return zone


def firewalld_rules(zone: dict, service_ports) -> list:
    rules = []
    sources = zone.get("sources", "").split() or ["Anywhere"]
    iface = zone.get("interfaces", "")
    target = zone.get("target", "default")
    for svc in zone.get("services", "").split():
        ports = service_ports(svc) if service_ports else []
        for src in sources:
            rules.append({"action": "allow", "direction": "in", "source": src, "v6": False, "iface": iface,
                          "comment": "Zone %s, Dienst %s" % (zone["name"], svc), "raw": svc, "app": svc,
                          "dest": "", "ports": [r for ranges, _ in ports for r in ranges] or None,
                          "proto": ports[0][1] if len({p for _, p in ports}) == 1 and ports else ""})
    for spec in zone.get("ports", "").split():
        parsed = parse_port_spec(spec.replace("-", ":"))
        if parsed:
            for src in sources:
                rules.append({"action": "allow", "direction": "in", "source": src, "v6": False, "iface": iface,
                              "comment": "Zone %s" % zone["name"], "raw": spec, "app": "", "dest": "",
                              "ports": parsed[0], "proto": parsed[1]})
    for rich in zone.get("rich_rules", []):
        m_port = re.search(r'port port="?(\d+(?:-\d+)?)"? protocol="?(\w+)"?', rich)
        m_src = re.search(r'source address="?([^"\s]+)"?', rich)
        m_act = re.search(r"\b(accept|reject|drop)\b", rich)
        ports = None
        if m_port:
            a, _, b = m_port.group(1).partition("-")
            ports = [[int(a), int(b or a)]]
        rules.append({"action": {"accept": "allow", "reject": "reject", "drop": "deny"}.get(
                          m_act.group(1) if m_act else "", "allow"),
                      "direction": "in", "source": m_src.group(1) if m_src else "Anywhere", "v6": "ipv6" in rich,
                      "iface": iface, "comment": "Zone %s (rich rule)" % zone["name"], "raw": rich, "app": "",
                      "dest": "", "ports": ports, "proto": m_port.group(2) if m_port else ""})
    if target in ("ACCEPT",):
        rules.append({"action": "allow", "direction": "in", "source": " ".join(sources), "v6": False, "iface": iface,
                      "comment": "Zone %s: target ACCEPT (alles erlaubt)" % zone["name"], "raw": "ACCEPT",
                      "app": "", "dest": "", "ports": None, "proto": ""})
    return rules


def get_firewall() -> dict:
    if shutil.which("ufw"):
        rc, out, _ = run(["ufw", "status", "verbose"], timeout=30)
        if rc == 0 and out.startswith("Status:"):
            cache = {}

            def app_ports(name):
                if name not in cache:
                    rc2, info, _ = run(["ufw", "app", "info", name], timeout=30)
                    cache[name] = parse_ufw_app_ports(info) if rc2 == 0 else []
                return cache[name]

            fw = parse_ufw_status(out, app_ports)
            if fw["active"] or not shutil.which("firewall-cmd"):
                return fw
    if shutil.which("firewall-cmd"):
        rc, state, _ = run(["firewall-cmd", "--state"], timeout=30)
        fw = {"type": "firewalld", "active": rc == 0 and state.strip() == "running", "default_incoming": "",
              "default_outgoing": "allow", "default_routed": "", "logging": "", "rules": [], "zones": []}
        if not fw["active"]:
            return fw
        _, zones_out, _ = run(["firewall-cmd", "--get-active-zones"], timeout=30)
        _, default_zone, _ = run(["firewall-cmd", "--get-default-zone"], timeout=30)
        zones = [l.strip() for l in zones_out.splitlines() if l.strip() and not l.startswith((" ", "\t"))]
        if default_zone.strip() and default_zone.strip() not in zones:
            zones.append(default_zone.strip())
        cache = {}

        def service_ports(svc):
            if svc not in cache:
                rc2, info, _ = run(["firewall-cmd", "--info-service=" + svc], timeout=30)
                ports = []
                for line in info.splitlines():
                    if line.strip().startswith("ports:"):
                        ports = [p for p in (parse_port_spec(s.replace("-", ":"))
                                             for s in line.split(":", 1)[1].split()) if p]
                cache[svc] = ports
            return cache[svc]

        for z in zones:
            rc2, out, _ = run(["firewall-cmd", "--zone=" + z, "--list-all"], timeout=30)
            if rc2 != 0:
                continue
            zone = parse_firewalld_zone(out)
            fw["zones"].append({k: zone.get(k, "") for k in ("name", "target", "interfaces", "sources",
                                                             "services", "ports")})
            fw["rules"] += firewalld_rules(zone, service_ports)
            if z == default_zone.strip():
                target = zone.get("target", "default")
                fw["default_incoming"] = "allow" if target == "ACCEPT" else "deny" if target in (
                    "default", "DROP", "%%REJECT%%", "REJECT") else target.lower()
        return fw
    return {"type": "none", "active": False, "rules": []}


def get_network() -> dict:
    interfaces = []
    rc1, link_out, _ = run(["ip", "-j", "-d", "link", "show"])
    rc2, addr_out, _ = run(["ip", "-j", "addr", "show"])
    if rc1 == 0 and rc2 == 0:
        try:
            interfaces = parse_ip_link_addr(link_out, addr_out)
        except ValueError:
            interfaces = []
    if not interfaces:  # Fallback ohne iproute2
        addrs = _proc_ipv4_addrs()
        for _, name in socket.if_nameindex():
            base = "/sys/class/net/%s" % name
            interfaces.append({
                "name": name, "mac": read_file(base + "/address").strip(),
                "state": read_file(base + "/operstate").strip(), "mtu": int(read_file(base + "/mtu", "0") or 0),
                "kind": "loopback" if name == "lo" else "", "master": "",
                "addresses": addrs.get(name, []),
            })
    for iface in interfaces:
        iface.update(_iface_details(iface["name"]))
        if not iface["kind"]:
            iface["kind"] = "physical" if iface["physical"] else "virtual"

    routes = []
    rc4, r4, _ = run(["ip", "-j", "route", "show", "table", "main"])
    rc6, r6, _ = run(["ip", "-j", "-6", "route", "show", "table", "main"])
    try:
        if rc4 == 0:
            routes += parse_ip_routes(r4, "inet")
        if rc6 == 0:
            routes += parse_ip_routes(r6, "inet6")
    except ValueError:
        routes = []
    if rc4 != 0:
        routes += parse_proc_routes(read_file("/proc/net/route"))
    try:
        dns = dns_with_source(get_dns(), interfaces)
    except Exception:  # noqa: BLE001 - Herkunft ist Zusatz, DNS selbst bleibt
        dns = get_dns()
    return {"interfaces": interfaces, "routes": routes, "dns": dns, "listening": get_listening_ports(),
            "firewall": get_firewall()}


# --------------------------------------------------------------------------
# Benutzer anlegen/aktualisieren (Job user_ensure)
# --------------------------------------------------------------------------

USERNAME_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")
SSH_KEY_RE = re.compile(r"^(ssh-(ed25519|rsa|dss)|ecdsa-sha2-nistp(256|384|521)|sk-(ssh-ed25519|ecdsa-sha2-nistp256)"
                        r"@openssh\.com)[ \t]+[A-Za-z0-9+/=]{20,}([ \t]+[^\r\n\x00]{0,200})?$")
CRYPT_RE = re.compile(r"^\$(1|5|6|y|2b|7)\$[^\s:]+$")
KEYS_BEGIN = "# >>> syschecker verwaltet (nicht von Hand ändern) >>>"
KEYS_END = "# <<< syschecker <<<"


def merge_authorized_keys(existing: str, keys: list) -> str:
    """Ersetzt nur den von syschecker verwalteten Block; andere Keys bleiben erhalten."""
    out, skip = [], False
    for line in existing.splitlines():
        if line.strip() == KEYS_BEGIN:
            skip = True
            continue
        if line.strip() == KEYS_END:
            skip = False
            continue
        if not skip:
            out.append(line)
    while out and not out[-1].strip():
        out.pop()
    if keys:
        if out:
            out.append("")
        out += [KEYS_BEGIN] + list(keys) + [KEYS_END]
    return "\n".join(out) + ("\n" if out else "")


def validate_user_params(p: dict) -> dict:
    name = p.get("name") or ""
    if not USERNAME_RE.match(name):
        raise ValueError("Ungültiger Benutzername: %r" % name)
    groups = p.get("groups") or []
    for g in groups:
        if not USERNAME_RE.match(g):
            raise ValueError("Ungültiger Gruppenname: %r" % g)
    keys = [k.strip() for k in p.get("ssh_keys") or [] if k.strip()]
    for k in keys:
        if not SSH_KEY_RE.match(k) or "\n" in k or "\r" in k:
            raise ValueError("Ungültiger SSH-Key: %s…" % k[:30])
    pw = p.get("password_hash") or ""
    if pw and not CRYPT_RE.fullmatch(pw):
        raise ValueError("Ungültiger Passwort-Hash")
    shell = p.get("shell") or "/bin/bash"
    if shell not in ("/usr/sbin/nologin", "/sbin/nologin", "/bin/false"):
        listed = [l.strip() for l in read_file("/etc/shells").splitlines() if l.strip().startswith("/")]
        if not os.path.isfile(shell) or (listed and shell not in listed):
            raise ValueError("Shell %s ist nicht installiert bzw. nicht in /etc/shells" % shell)
    locked = bool(p.get("locked"))
    if not pw and not keys and not locked:
        raise ValueError("Passwort-Hash oder SSH-Key erforderlich")
    return {"name": name, "groups": groups, "ssh_keys": keys, "password_hash": pw, "shell": shell,
            "sudo": bool(p.get("sudo")) and not locked, "locked": locked}


# --------------------------------------------------------------------------
# Diagnose: fest vorgegebene, nur lesende Befehle je Thema (keine freien Befehle vom Server)
# --------------------------------------------------------------------------

UNIT_RE = re.compile(r"^[A-Za-z0-9@._:-]{1,200}$")
DIAG = {
    "ntp": [["timedatectl", "status"], ["timedatectl", "timesync-status"], ["chronyc", "-n", "tracking"],
            ["chronyc", "-n", "sources"], "/etc/systemd/timesyncd.conf", "/etc/systemd/timesyncd.conf.d/*.conf",
            "/etc/chrony/chrony.conf", "/etc/chrony.conf", "/etc/chrony/conf.d/*.conf",
            ["journalctl", "-u", "systemd-timesyncd", "-u", "chrony", "-u", "chronyd", "-n", "60", "--no-pager"]],
    "ssh": [["systemctl", "status", "ssh", "sshd", "ssh.socket", "--no-pager"],
            ["sshd", "-T"], "/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d/*.conf",
            ["journalctl", "-u", "ssh", "-u", "sshd", "-n", "60", "--no-pager"]],
    "dns": [["resolvectl", "status"], "/etc/resolv.conf", "/etc/hosts", "/etc/nsswitch.conf"],
    "network": [["ip", "-br", "addr"], ["ip", "route"], ["ip", "-6", "route"], ["ss", "-tlnp"]],
    "cloud-init": [["cloud-init", "status", "--long"], "/var/log/cloud-init-output.log"],
    "agent": [["systemctl", "status", "syschecker-agent", "--no-pager"],
              ["journalctl", "-u", "syschecker-agent", "-n", "80", "--no-pager"]],
    "updates": ["/var/log/apt/history.log", "/var/log/unattended-upgrades/unattended-upgrades.log", "/var/log/dnf.log",
                ["journalctl", "-u", "unattended-upgrades", "-u", "dnf-automatic.service", "-n", "40", "--no-pager"]],
    "firewall": [["ufw", "status", "verbose"], ["firewall-cmd", "--list-all"], ["nft", "list", "ruleset"]],
    "errors": [["systemctl", "--failed", "--no-pager"], ["journalctl", "-p", "err", "-b", "-n", "60", "--no-pager"]],
    "disk": [["df", "-h"], ["df", "-i"], ["lsblk"]],
}
DIAG_MAX = 12000


def _tail(path: str, lines: int = 80) -> str:
    try:
        with open(path, "r", errors="replace") as fh:
            return "".join(fh.readlines()[-lines:])
    except OSError as e:
        return "(nicht lesbar: %s)\n" % e.strerror


def diagnose(params: dict) -> tuple:
    import glob
    topic = params.get("topic")
    if topic == "unit":
        unit = str(params.get("unit") or "")
        if not UNIT_RE.match(unit):
            raise ValueError("Ungültiger Dienstname")
        steps = [["systemctl", "status", unit, "--no-pager", "-l"],
                 ["journalctl", "-u", unit, "-n", "80", "--no-pager"]]
    elif topic in DIAG:
        steps = DIAG[topic]
    else:
        raise ValueError("Unbekanntes Thema: %s" % topic)
    out = []
    for step in steps:
        if isinstance(step, list):
            if not shutil.which(step[0]):
                continue
            rc, o, e = run(step, timeout=30)
            text = (o or "") + (e or "")
            out.append("### %s%s\n%s" % (" ".join(step), "" if rc == 0 else "  (Exit %d)" % rc,
                                          text[-DIAG_MAX // 3:].rstrip() or "(keine Ausgabe)"))
        else:
            for path in sorted(glob.glob(step)) if "*" in step else [step]:
                if os.path.isfile(path):
                    out.append("### %s\n%s" % (path, _tail(path).rstrip() or "(leer)"))
    text = "\n\n".join(out) or "Keine passenden Programme oder Dateien auf diesem System gefunden."
    if len(text) > DIAG_MAX * 3:
        text = "[… gekürzt …]\n" + text[-DIAG_MAX * 3:]
    return 0, text + "\n", ""


# --------------------------------------------------------------------------
# Paketquellen durchsuchen (nur lesen) – Vorschläge für den Paketkatalog des Servers
# --------------------------------------------------------------------------

SEARCH_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9+._-]{1,63}$")
SEARCH_MAX = 200
SEARCH_HEAD = "#syschecker-pkg-search 1"


def _search_regex(q: str) -> str:
    """Suchbegriff als Regex für apt-cache/pacman: Punkt und Plus wörtlich (sonst findet „g++“ nichts)."""
    return q.replace(".", "\\.").replace("+", "\\+")


def _search_apt(q: str) -> list:
    rc, out, err = run(["apt-cache", "search", "--names-only", _search_regex(q)], timeout=120)
    if rc != 0:
        raise RuntimeError("apt-cache search: %s" % (err or out).strip()[-300:])
    found = {}
    for line in out.splitlines():
        name, sep, summary = line.partition(" - ")
        if sep and PACKAGE_RE.match(name.strip()):
            found[name.strip()] = ["", summary.strip()]
    names = sorted(found, key=lambda n: _search_rank(n, q))[:SEARCH_MAX]
    if names:                                   # Kandidat-Version, eine Abfrage für alle
        rc, out, _ = run(["apt-cache", "policy"] + names, timeout=120)
        cur = None
        for line in out.splitlines():
            if line and not line.startswith(" ") and line.endswith(":"):
                cur = line[:-1].split(":")[0]
            elif cur in found and line.strip().startswith("Candidate:"):
                v = line.split(":", 1)[1].strip()
                found[cur][0] = "" if v == "(none)" else v
    return [(n, found[n][0], found[n][1]) for n in names]


def _search_dnf(q: str) -> list:
    exe = shutil.which("dnf") or shutil.which("dnf5")
    if not exe:
        raise RuntimeError("Suche braucht dnf (yum allein wird nicht unterstützt)")
    rc, out, err = run([exe, "-q", "repoquery", "--latest-limit", "1",
                        "--qf", "%{name}\t%{version}-%{release}\t%{summary}\n", "*%s*" % q], timeout=300)
    if rc != 0:
        raise RuntimeError("dnf repoquery: %s" % (err or out).strip()[-300:])
    found = {}
    for line in out.splitlines():
        parts = line.split("\t")
        if len(parts) >= 3 and PACKAGE_RE.match(parts[0]) and parts[0] not in found:
            found[parts[0]] = (parts[1], parts[2].strip())
    return [(n,) + found[n] for n in found]


def _search_zypper(q: str) -> list:
    rc, out, err = run(["zypper", "--non-interactive", "--xmlout", "search", "--details", "--type", "package", q],
                       timeout=300)
    if rc not in (0, 104):                      # 104 = nichts gefunden
        raise RuntimeError("zypper search: %s" % (err or out).strip()[-300:])
    found = {}
    try:
        root = ElementTree.fromstring(out[out.find("<"):] if "<" in out else "<x/>")
    except ElementTree.ParseError as e:
        raise RuntimeError("zypper search: Ausgabe nicht lesbar (%s)" % e)
    for sv in root.iter("solvable"):
        name = sv.get("name") or ""
        if PACKAGE_RE.match(name) and name not in found:
            found[name] = (sv.get("edition") or "", (sv.get("summary") or "").strip())
    return [(n,) + found[n] for n in found]


def _search_pacman(q: str) -> list:
    rc, out, err = run(["pacman", "-Ss", _search_regex(q)], timeout=120)
    if rc not in (0, 1):                        # 1 = nichts gefunden
        raise RuntimeError("pacman -Ss: %s" % (err or out).strip()[-300:])
    found, cur = {}, None
    for line in out.splitlines():
        if line.startswith((" ", "\t")):
            if cur:
                found[cur][1] = line.strip()
            continue
        head = line.split()
        name = head[0].split("/", 1)[-1] if head else ""
        cur = name if q.lower() in name.lower() and PACKAGE_RE.match(name) else None
        if cur and cur not in found:
            found[cur] = [head[1] if len(head) > 1 else "", ""]
    return [(n, v, d) for n, (v, d) in found.items()]


def _search_rank(name: str, q: str) -> tuple:
    n, ql = name.lower(), q.lower()
    return (0 if n == ql else 1 if n.startswith(ql) else 2, len(n), n)


def pkg_search(params: dict, backend: PackageBackend) -> tuple:
    """Paketquellen des Hosts nach einem Namen durchsuchen – ändert nichts, installiert nichts.
    Ausgabe: Kopfzeile, dann je Paket „Name<TAB>Version<TAB>Beschreibung“ (der Server liest das)."""
    q = str(params.get("query") or "").strip()
    if not SEARCH_RE.match(q):
        raise ValueError("Suchbegriff: 2 bis 64 Zeichen, nur Buchstaben, Ziffern und + . _ -")
    limit = max(1, min(int(params.get("limit") or SEARCH_MAX), SEARCH_MAX))
    search = {"apt": _search_apt, "dnf": _search_dnf, "zypper": _search_zypper, "pacman": _search_pacman}.get(backend.name)
    if not search:
        raise RuntimeError("Kein unterstützter Paketmanager (apt, dnf, zypper, pacman)")
    items = sorted(search(q), key=lambda it: _search_rank(it[0], q))
    lines = ["%s manager=%s query=%s" % (SEARCH_HEAD, backend.name, q),
             ("# %d Pakete gefunden – die ersten %d" % (len(items), limit) if len(items) > limit
              else "# %d Pakete gefunden" % len(items))]
    for name, version, summary in items[:limit]:
        lines.append("\t".join((name, version.replace("\t", " "), summary.replace("\t", " ")[:300])))
    return 0, "\n".join(lines) + "\n", ""


# --------------------------------------------------------------------------
# Zeit: NTP-Server und Zeitzone setzen (systemd-timesyncd oder chrony)
# --------------------------------------------------------------------------

NTP_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.:-]{0,252}$")
TZ_RE = re.compile(r"^[A-Za-z0-9_+-]+(/[A-Za-z0-9_+-]+){0,2}$")
NTP_BEGIN, NTP_END = "# BEGIN syschecker: NTP", "# END syschecker: NTP"


def _chrony_conf(root: str = "/"):
    for p in ("etc/chrony/chrony.conf", "etc/chrony.conf"):
        full = os.path.join(root, p)
        if os.path.isfile(full):
            return full
    return None


def _service_active(name: str) -> bool:
    rc, out, _ = run(["systemctl", "is-active", name], timeout=10)
    return out.strip() == "active"


def time_set(params: dict, root: str = "/") -> tuple:
    servers = [s for s in params.get("servers") or [] if isinstance(s, str) and NTP_RE.match(s)][:8]
    tz = str(params.get("timezone") or "")
    if not servers and not tz:
        raise ValueError("Keine NTP-Server und keine Zeitzone angegeben")
    if tz and not TZ_RE.match(tz):
        raise ValueError("Ungültige Zeitzone")
    log_lines = []
    if tz:
        rc, o, e = run(["timedatectl", "set-timezone", tz], timeout=30)
        if rc != 0:
            return rc, "", "Zeitzone nicht gesetzt: %s" % (e or o)
        log_lines.append("Zeitzone: %s" % tz)
    if servers:
        chrony = _chrony_conf(root)
        use_chrony = chrony and (_service_active("chrony") or _service_active("chronyd")
                                 or not shutil.which("systemd-timesyncd")
                                 and not os.path.exists(os.path.join(root, "lib/systemd/systemd-timesyncd"))
                                 and not os.path.exists(os.path.join(root, "usr/lib/systemd/systemd-timesyncd")))
        if use_chrony:
            # vorhandene pool/server/sourcedir-Zeilen auskommentieren (öffentliche Pools, NTP vom DHCP,
            # sources.d) – es gelten nur die gesetzten Server; eigene ergänzen
            lines = []
            for line in _strip_ntp_block(read_file(chrony)).splitlines():
                if re.match(r"^\s*(pool|server|peer|sourcedir)\s", line):
                    line = "#syschecker-off# " + line
                lines.append(line)
            block = [NTP_BEGIN] + ["server %s iburst" % s for s in servers] + [NTP_END]
            with open(chrony, "w") as fh:
                fh.write("\n".join(lines).rstrip("\n") + "\n\n" + "\n".join(block) + "\n")
            rc, o, e = run(["systemctl", "restart", "chrony"], timeout=60)
            if rc != 0:
                rc, o, e = run(["systemctl", "restart", "chronyd"], timeout=60)
            if rc != 0:
                return rc, "", "chrony neu starten fehlgeschlagen: %s" % (e or o)
            log_lines.append("chrony: nur NTP-Server %s (pool/server/sourcedir-Zeilen auskommentiert)" % ", ".join(servers))
        else:
            ddir = os.path.join(root, "etc/systemd/timesyncd.conf.d")
            if not os.path.isdir(os.path.join(root, "etc/systemd")):
                return 1, "", "Weder chrony noch systemd-timesyncd gefunden – bitte einen NTP-Dienst installieren"
            os.makedirs(ddir, exist_ok=True)
            with open(os.path.join(ddir, "50-syschecker.conf"), "w") as fh:
                fh.write("# von syschecker gesetzt\n[Time]\nNTP=%s\nFallbackNTP=\n" % " ".join(servers))
            run(["timedatectl", "set-ntp", "true"], timeout=30)
            rc, o, e = run(["systemctl", "restart", "systemd-timesyncd"], timeout=60)
            if rc != 0:
                return rc, "", ("systemd-timesyncd neu starten fehlgeschlagen (installiert? apt install "
                                "systemd-timesyncd): %s" % (e or o))
            log_lines.append("systemd-timesyncd: NTP-Server %s" % ", ".join(servers))
        time.sleep(params.get("_wait", 5))
        rc, o, _ = run(["timedatectl", "show", "-p", "NTPSynchronized", "--value"], timeout=10)
        log_lines.append("synchronisiert: %s" % ({"yes": "ja", "no": "noch nicht (kann ein paar Minuten dauern)"}
                                                .get(o.strip(), o.strip() or "unbekannt")))
    return 0, "\n".join(log_lines) + "\n", ""


def ntp_config_missing(root: str = "/") -> bool:
    """Gesetzte NTP-Server nicht (mehr) wirksam? Z. B. chrony nachträglich installiert: es löst timesyncd ab und
    bringt die Ubuntu-Pools mit."""
    chrony = _chrony_conf(root)
    if chrony and (_service_active("chrony") or _service_active("chronyd")):
        return NTP_BEGIN not in read_file(chrony)
    if _service_active("systemd-timesyncd"):
        return not os.path.exists(os.path.join(root, "etc/systemd/timesyncd.conf.d/50-syschecker.conf"))
    return False


def reapply_ntp(state: dict, root: str = "/") -> str:
    """Nach Paketänderungen: gesetzte NTP-Server erneut anwenden, falls der Zeitdienst gewechselt hat."""
    servers = (state or {}).get("ntp_servers") or []
    if not servers or not ntp_config_missing(root):
        return ""
    rc, out, err = time_set({"servers": servers, "_wait": 0}, root)
    return "\n--- NTP ---\nZeitdienst gewechselt – gesetzte NTP-Server erneut angewendet:\n%s%s" % (
        out, ("Fehler: %s\n" % err) if rc else "")


def _strip_ntp_block(text: str) -> str:
    out, skip = [], False
    for line in text.splitlines(True):
        if line.strip() == NTP_BEGIN:
            skip = True
            continue
        if line.strip() == NTP_END:
            skip = False
            continue
        if not skip:
            out.append(line.replace("#syschecker-off# ", "", 1) if line.startswith("#syschecker-off# ") else line)
    return "".join(out)


SSH_USER_RE = re.compile(r"^[a-z_][a-z0-9_.-]{0,31}$")
SSH_BEGIN, SSH_END = "# BEGIN syschecker: SSH-Passwort", "# END syschecker: SSH-Passwort"
SSH_DROPIN = "00-syschecker-password.conf"


def _strip_block(text: str) -> str:
    out, skip = [], False
    for line in text.splitlines(True):
        if line.strip() == SSH_BEGIN:
            skip = True
            continue
        if line.strip() == SSH_END:
            skip = False
            continue
        if not skip:
            out.append(line)
    text = "".join(out)
    return text.rstrip("\n") + "\n" if text.strip() else text     # Leerzeile vor dem Block mit entfernen


def _includes_dropins(main_text: str) -> bool:
    """Liest sshd_config die Dateien aus sshd_config.d ein, bevor eigene Einstellungen kommen?"""
    for line in main_text.splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        return s.lower().startswith("include") and "sshd_config.d" in s
    return False


def ensure_sshd_privsep_dir() -> None:
    """sshd -t / -T brauchen /run/sshd. Bei socket-aktiviertem SSH (Ubuntu 24.04: ssh.socket) legt es erst der
    Dienst beim ersten Verbindungsaufbau an – vorher scheitert die Prüfung mit „Missing privilege separation
    directory“. Wie systemd (RuntimeDirectory=sshd) mit 0755 anlegen."""
    try:
        if os.geteuid() == 0 and os.path.isdir("/run") and not os.path.isdir("/run/sshd"):
            os.makedirs("/run/sshd", 0o755)
    except OSError:
        pass


def _ssh_ports(run_cmd) -> list:
    ensure_sshd_privsep_dir()
    rc, out, _ = run_cmd([shutil.which("sshd") or "/usr/sbin/sshd", "-T"], timeout=30)
    ports = [int(l.split()[1]) for l in (out or "").splitlines() if l.startswith("port ") and l.split()[1].isdigit()]
    return ports or [22]


def firewall_enable(params: dict, run_cmd=None, which=None, confirm=None) -> tuple:
    """Firewall (ufw oder firewalld) einschalten. Vorher werden die SSH-Ports des Hosts und die angegebenen
    (bisher erreichbaren) Ports freigegeben – so sperrt man sich nicht aus und Dienste bleiben erreichbar.
    ``confirm()``: erreicht der Agent syschecker danach noch? Wenn nicht, wird die Firewall wieder in den vorherigen
    Zustand versetzt – der Agent darf sich nie selbst aussperren."""
    run_cmd = run_cmd or run
    which = which or shutil.which
    allow = []
    for p in params.get("ports") or []:
        port, proto = int(p.get("port") or 0), str(p.get("proto") or "tcp")
        if 0 < port < 65536 and proto in ("tcp", "udp") and (port, proto) not in allow:
            allow.append((port, proto))
    for port in _ssh_ports(run_cmd):
        if (port, "tcp") not in allow:
            allow.insert(0, (port, "tcp"))
    log_lines = []
    if which("ufw"):
        rc0, st, _ = run_cmd(["ufw", "status"], timeout=30)
        was_active = rc0 == 0 and "Status: active" in st
        for port, proto in allow:
            rc, out, err = run_cmd(["ufw", "allow", "%d/%s" % (port, proto)], timeout=60)
            if rc != 0:
                return rc, "\n".join(log_lines), "ufw allow %d/%s fehlgeschlagen: %s" % (port, proto, err or out)
            log_lines.append("erlaubt: %d/%s" % (port, proto))
        run_cmd(["ufw", "default", "deny", "incoming"], timeout=60)
        run_cmd(["ufw", "default", "allow", "outgoing"], timeout=60)
        rc, out, err = run_cmd(["ufw", "--force", "enable"], timeout=60)
        if rc != 0:
            return rc, "\n".join(log_lines), "ufw enable fehlgeschlagen: %s" % (err or out)
        log_lines.append("ufw eingeschaltet (eingehend: alles andere gesperrt, ausgehend: erlaubt)")
        if confirm and not confirm():
            if not was_active:
                run_cmd(["ufw", "--force", "disable"], timeout=60)
            return 1, "\n".join(log_lines), ("Nach dem Einschalten erreichte der Agent syschecker nicht mehr – ufw "
                                             "wieder %s. Firewall-Regeln prüfen (ufw status verbose)."
                                             % ("ausgeschaltet" if not was_active else "wie vorher"))
    elif which("firewall-cmd"):
        rc0, st, _ = run_cmd(["systemctl", "is-active", "firewalld"], timeout=15)
        was_active = rc0 == 0 and st.strip() == "active"
        rc, out, err = run_cmd(["systemctl", "enable", "--now", "firewalld"], timeout=120)
        if rc != 0:
            return rc, "", "firewalld starten fehlgeschlagen: %s" % (err or out)
        for port, proto in allow:
            run_cmd(["firewall-cmd", "--permanent", "--add-port=%d/%s" % (port, proto)], timeout=60)
            log_lines.append("erlaubt: %d/%s" % (port, proto))
        run_cmd(["firewall-cmd", "--reload"], timeout=60)
        log_lines.append("firewalld eingeschaltet")
        if confirm and not confirm():
            if not was_active:
                run_cmd(["systemctl", "disable", "--now", "firewalld"], timeout=120)
            return 1, "\n".join(log_lines), ("Nach dem Einschalten erreichte der Agent syschecker nicht mehr – "
                                             "firewalld wieder %s." % ("ausgeschaltet" if not was_active else "wie vorher"))
    else:
        return 1, "", "Keine Firewall installiert (ufw oder firewalld) – zuerst das Paket installieren"
    return 0, "\n".join(log_lines) + "\n", ""


def _reload_sshd(run_cmd) -> tuple:
    """sshd neu laden. Ubuntu 24.04 startet SSH über ssh.socket: läuft der Dienst gerade nicht, schlägt reload
    fehl – jede neue Verbindung liest die Konfiguration dann ohnehin neu ein (kein Fehler)."""
    rc, out, err = run_cmd(["systemctl", "reload", "ssh"], timeout=60)
    if rc != 0:
        rc, out, err = run_cmd(["systemctl", "reload", "sshd"], timeout=60)
    if rc != 0:
        rc2, sock, _ = run_cmd(["systemctl", "is-active", "ssh.socket"], timeout=15)
        if rc2 == 0 and sock.strip() == "active":
            return 0, ""
    return rc, err or out


def ssh_password(params: dict, root: str = "/", run_cmd=None) -> tuple:
    """SSH-Anmeldung mit Passwort: mode off (Schlüssel-Pflicht wie im Image) | users (nur diese Benutzer, per
    „Match User“) | all. Prüft mit sshd -t und stellt bei Fehlern den vorherigen Stand wieder her."""
    run_cmd = run_cmd or run
    mode = params.get("mode")
    users = [u for u in params.get("users") or [] if isinstance(u, str) and SSH_USER_RE.match(u)]
    if mode not in ("off", "users", "all"):
        raise ValueError("mode muss off, users oder all sein")
    if mode == "users" and not users:
        raise ValueError("Keine gültigen Benutzer angegeben")
    etc = os.path.join(root, "etc/ssh")
    main = os.path.join(etc, "sshd_config")
    dropin = os.path.join(etc, "sshd_config.d", SSH_DROPIN)
    if not os.path.isfile(main):
        raise RuntimeError("Kein SSH-Server gefunden (%s fehlt)" % main)
    old_main = read_file(main)
    old_dropin = read_file(dropin) if os.path.exists(dropin) else None
    new_main = _strip_block(old_main)
    new_dropin = None
    if mode == "all":
        if _includes_dropins(new_main):
            new_dropin = "# von syschecker gesetzt\nPasswordAuthentication yes\nKbdInteractiveAuthentication yes\n"
        else:      # ohne Include: ganz nach oben (bei sshd gilt der erste Wert)
            new_main = "%s\nPasswordAuthentication yes\n%s\n%s" % (SSH_BEGIN, SSH_END, new_main)
    elif mode == "users":
        # Match-Block ans Ende: gilt nur für diese Benutzer, alle anderen bleiben bei Schlüssel-Pflicht.
        # KbdInteractive: manche Clients fragen das Passwort per PAM-Tastaturabfrage ab.
        new_main = new_main.rstrip("\n") + "\n\n%s\nMatch User %s\n    PasswordAuthentication yes\n" \
            "    KbdInteractiveAuthentication yes\n%s\n" % (SSH_BEGIN, ",".join(users), SSH_END)

    def write(path, text, mode_bits=0o644):
        tmp = path + ".syschecker-tmp"
        with open(tmp, "w") as fh:
            fh.write(text)
        os.chmod(tmp, mode_bits)
        os.replace(tmp, path)

    def restore():
        write(main, old_main)
        if old_dropin is None:
            if os.path.exists(dropin):
                os.remove(dropin)
        else:
            write(dropin, old_dropin)

    write(main, new_main)
    if new_dropin is not None:
        os.makedirs(os.path.dirname(dropin), exist_ok=True)
        write(dropin, new_dropin)
    elif os.path.exists(dropin):
        os.remove(dropin)
    sshd = shutil.which("sshd") or "/usr/sbin/sshd"
    ensure_sshd_privsep_dir()
    rc, out, err = run_cmd([sshd, "-t", "-f", main], timeout=30)
    if rc != 0 and "KbdInteractiveAuthentication" in new_main and "KbdInteractive" in (err or out):
        # ältere sshd kennen die Zeile im Match-Block nicht: ohne sie erneut versuchen
        write(main, new_main.replace("    KbdInteractiveAuthentication yes\n", ""))
        rc, out, err = run_cmd([sshd, "-t", "-f", main], timeout=30)
    if rc != 0:
        restore()
        return 1, "", "SSH-Konfiguration ungültig – alter Stand wiederhergestellt:\n%s" % (err or out)
    rc, err = _reload_sshd(run_cmd)
    if rc != 0:
        return rc, "", "Konfiguration geschrieben, aber SSH-Dienst ließ sich nicht neu laden: %s" % err
    text = {"off": "SSH-Anmeldung mit Passwort: wie vom System vorgegeben (bei Cloud-Images aus, nur Schlüssel).",
            "all": "SSH-Anmeldung mit Passwort für alle Benutzer erlaubt.",
            "users": "SSH-Anmeldung mit Passwort erlaubt für: %s (alle anderen weiter nur mit Schlüssel)."
            % ", ".join(users)}[mode]
    return 0, text + "\n", ""


ROOT_BEGIN, ROOT_END = "# BEGIN syschecker: root", "# END syschecker: root"
ROOT_DROPIN = "00-syschecker-root.conf"
ROOT_SSH = {"no": "no", "keys": "prohibit-password", "password": "yes"}


def root_set(params: dict, root: str = "/", run_cmd=None) -> tuple:
    """root-Konto: Passwort (lock|set|keep) und SSH-Anmeldung für root (no|keys|password), optional SSH-Keys.
    Standard überall: Passwort gesperrt, keine SSH-Anmeldung. sshd -t prüft, bei Fehler alter Stand zurück."""
    run_cmd = run_cmd or run
    pw_mode = params.get("password_mode") or "keep"
    pw = params.get("password_hash") or ""
    ssh = params.get("ssh") or "no"
    if pw_mode not in ("lock", "set", "keep") or (pw_mode == "set" and not CRYPT_RE.fullmatch(pw)):
        raise ValueError("Ungültige Passwort-Angabe für root")
    if ssh not in ROOT_SSH:
        raise ValueError("SSH für root: no, keys oder password")
    keys = [k.strip() for k in params.get("ssh_keys") or [] if k.strip()]
    if any(not SSH_KEY_RE.match(k) or "\n" in k for k in keys):
        raise ValueError("Ungültiger SSH-Key")
    log_lines = []
    if pw_mode == "set":
        rc, _, err = run_cmd(["usermod", "-p", pw, "root"])
        if rc != 0:
            return rc, "", "root-Passwort setzen fehlgeschlagen: %s" % err
        log_lines.append("root-Passwort gesetzt (Anmeldung an der Konsole möglich)")
    elif pw_mode == "lock":
        run_cmd(["usermod", "-L", "root"])
        log_lines.append("root-Passwort gesperrt")
    if "ssh_keys" in params:
        ssh_dir = os.path.join(root, "root/.ssh")
        os.makedirs(ssh_dir, mode=0o700, exist_ok=True)
        ak = os.path.join(ssh_dir, "authorized_keys")
        content = merge_authorized_keys(read_file(ak), keys)
        fd = os.open(ak + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as fh:
            fh.write(content)
        os.replace(ak + ".tmp", ak)
        log_lines.append("SSH-Keys für root: %d" % len(keys))

    etc = os.path.join(root, "etc/ssh")
    main = os.path.join(etc, "sshd_config")
    dropin = os.path.join(etc, "sshd_config.d", ROOT_DROPIN)
    if not os.path.isfile(main):
        log_lines.append("kein SSH-Server installiert – SSH-Einstellung übersprungen")
        return 0, "\n".join(log_lines) + "\n", ""
    old_main = read_file(main)
    old_dropin = read_file(dropin) if os.path.exists(dropin) else None
    new_main = _strip_marked(old_main, ROOT_BEGIN, ROOT_END)
    setting = "PermitRootLogin %s" % ROOT_SSH[ssh]
    new_dropin = None
    if _includes_dropins(new_main):
        new_dropin = "# von syschecker gesetzt (root-Konto)\n%s\n" % setting
    else:                                   # erster Wert gilt: ganz nach oben
        new_main = "%s\n%s\n%s\n%s" % (ROOT_BEGIN, setting, ROOT_END, new_main)
    if ssh == "password":                   # Passwort-Anmeldung nur für root freigeben, andere bleiben wie sie sind
        new_main = new_main.rstrip("\n") + "\n\n%s\nMatch User root\n    PasswordAuthentication yes\n" \
            "    KbdInteractiveAuthentication yes\n%s\n" % (ROOT_BEGIN, ROOT_END)

    def write(path, text):
        tmp = path + ".syschecker-tmp"
        with open(tmp, "w") as fh:
            fh.write(text)
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)

    write(main, new_main)
    if new_dropin is not None:
        os.makedirs(os.path.dirname(dropin), exist_ok=True)
        write(dropin, new_dropin)
    elif os.path.exists(dropin):
        os.remove(dropin)
    sshd = shutil.which("sshd") or "/usr/sbin/sshd"
    ensure_sshd_privsep_dir()
    rc, out, err = run_cmd([sshd, "-t", "-f", main], timeout=30)
    if rc != 0:
        write(main, old_main)
        if old_dropin is None:
            if os.path.exists(dropin):
                os.remove(dropin)
        else:
            write(dropin, old_dropin)
        return 1, "\n".join(log_lines), "SSH-Konfiguration ungültig – alter Stand wiederhergestellt:\n%s" % (err or out)
    rc, err = _reload_sshd(run_cmd)
    if rc != 0:
        log_lines.append("Hinweis: SSH-Dienst ließ sich nicht neu laden (%s)" % err.strip())
    log_lines.append({"no": "SSH-Anmeldung als root: aus", "keys": "SSH-Anmeldung als root: nur mit Schlüssel",
                      "password": "SSH-Anmeldung als root: auch mit Passwort (nicht empfohlen)"}[ssh])
    return 0, "\n".join(log_lines) + "\n", ""


def _strip_marked(text: str, begin: str, end: str) -> str:
    out, skip = [], False
    for line in text.splitlines(True):
        if line.strip() == begin:
            skip = True
            continue
        if line.strip() == end:
            skip = False
            continue
        if not skip:
            out.append(line)
    text = "".join(out)
    return text.rstrip("\n") + "\n" if text.strip() else text


def ensure_user(params: dict, root: str = "/") -> tuple:
    """Legt einen Benutzer an bzw. passt ihn an. root != '/' nur für Tests (keine Systembefehle)."""
    u = validate_user_params(params)
    name = u["name"]
    log_lines = []
    test_mode = root != "/"
    entry = next((line.split(":") for line in read_file(os.path.join(root, "etc/passwd")).splitlines()
                  if line.split(":", 1)[0] == name), None)
    exists = entry is not None
    if u.get("locked") and exists:
        # Pflichtbenutzer laut Profil (ohne Zugangsdaten): nur dafür sorgen, dass es ihn gibt
        return 0, "Benutzer %s gibt es bereits – nichts zu tun\n" % name, ""
    # root und Systemkonten werden nie angefasst
    if name == "root" or (entry and len(entry) > 2 and entry[2].isdigit() and int(entry[2]) < 1000):
        return 2, "", "Konto %s ist root bzw. ein Systemkonto (UID < 1000) und wird nicht verändert" % name
    admin_group = "wheel" if any(l.startswith("wheel:") for l in read_file(os.path.join(root, "etc/group")).splitlines()) \
        else "sudo"
    groups = [g for g in u["groups"] if any(l.startswith(g + ":")
                                            for l in read_file(os.path.join(root, "etc/group")).splitlines())]
    missing_groups = set(u["groups"]) - set(groups)
    if missing_groups:
        log_lines.append("Gruppen existieren nicht und werden übersprungen: %s" % ", ".join(sorted(missing_groups)))
    if u["sudo"] and admin_group not in groups:
        groups.append(admin_group)
    if not test_mode:
        if not exists:
            cmd = ["useradd", "-m", "-s", u["shell"]]
            if groups:
                cmd += ["-G", ",".join(groups)]
            rc, out, err = run(cmd + [name])
            if rc != 0:
                return rc, "\n".join(log_lines), err
            log_lines.append("Benutzer %s angelegt" % name)
        else:
            cmd = ["usermod", "-s", u["shell"]]
            if groups:
                cmd += ["-a", "-G", ",".join(groups)]
            rc, out, err = run(cmd + [name])
            if rc != 0:
                return rc, "\n".join(log_lines), err
            log_lines.append("Benutzer %s aktualisiert" % name)
        if u["password_hash"]:
            rc, _, err = run(["usermod", "-p", u["password_hash"], name])
            log_lines.append("Passwort gesetzt" if rc == 0 else "Passwort setzen fehlgeschlagen: %s" % err)
        else:
            run(["usermod", "-L", name])
            log_lines.append("Passwort gesperrt – Anmeldung nur per SSH-Key")
    # sudo-Regel: ohne Passwort NOPASSWD, sonst mit Passwort
    sudo_file = os.path.join(root, "etc/sudoers.d", "90-syschecker-%s" % name)
    if u["sudo"]:
        rule = "%s ALL=(ALL) %sALL\n" % (name, "" if u["password_hash"] else "NOPASSWD: ")
        os.makedirs(os.path.dirname(sudo_file), exist_ok=True)
        fd = os.open(sudo_file + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o440)
        with os.fdopen(fd, "w") as fh:
            fh.write(rule)
        if not test_mode and shutil.which("visudo"):
            rc, _, err = run(["visudo", "-cf", sudo_file + ".tmp"])
            if rc != 0:
                os.unlink(sudo_file + ".tmp")
                return rc, "\n".join(log_lines), "sudoers-Prüfung fehlgeschlagen: %s" % err
        os.replace(sudo_file + ".tmp", sudo_file)
        log_lines.append("sudo-Regel gesetzt")
    elif os.path.exists(sudo_file):
        os.unlink(sudo_file)
        log_lines.append("sudo-Regel entfernt")
    # SSH-Keys
    home = None
    for line in read_file(os.path.join(root, "etc/passwd")).splitlines():
        parts = line.split(":")
        if parts[0] == name and len(parts) >= 6:
            home = parts[5]
    if home is None and test_mode:
        home = "/home/" + name
    if home:
        ssh_dir = os.path.join(root, home.lstrip("/"), ".ssh")

        def write_keys():
            os.makedirs(ssh_dir, mode=0o700, exist_ok=True)
            if os.path.islink(ssh_dir):
                raise OSError("%s ist ein symbolischer Link" % ssh_dir)
            ak = os.path.join(ssh_dir, "authorized_keys")
            content = merge_authorized_keys(read_file(ak), u["ssh_keys"])
            tmp = "%s.syschecker-%d" % (ak, os.getpid())
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
            with os.fdopen(fd, "w") as fh:
                fh.write(content)
            os.replace(tmp, ak)

        if test_mode:
            write_keys()
        else:
            # Dateien im Home gehören dem Benutzer: als dieser Benutzer schreiben (nicht als root). Sonst könnte er
            # über Symlinks (z. B. .ssh -> /root/.ssh) root beliebige Dateien schreiben oder lesen lassen.
            if not entry_ids(root, name) or not run_as_user(entry_ids(root, name), write_keys):
                return 1, "\n".join(log_lines), "SSH-Keys konnten nicht als %s geschrieben werden " \
                                                 "(Home-Verzeichnis prüfen)" % name
            if os.path.exists("/usr/sbin/restorecon"):
                run(["restorecon", "-R", ssh_dir])
        log_lines.append("%d SSH-Key(s) hinterlegt" % len(u["ssh_keys"]))
    return 0, "\n".join(log_lines) + "\n", ""


FP_RE = re.compile(r"^SHA256:[A-Za-z0-9+/]{43}$")
KEY_MODES = ("add", "replace", "exclusive")
GROUP_MODES = ("add", "remove", "exact")


def _passwd_entry(root: str, name: str):
    for line in read_file(os.path.join(root, "etc/passwd")).splitlines():
        parts = line.split(":")
        if parts[0] == name and len(parts) >= 7:
            return parts
    return None


def _protected_account(entry) -> bool:
    """root, Systemkonten (UID < 1000) und nobody (65534) werden nie angefasst."""
    return entry[0] == "root" or not entry[2].isdigit() or int(entry[2]) < 1000 or int(entry[2]) >= 60000


def _group_members(root: str) -> dict:
    out = {}
    for line in read_file(os.path.join(root, "etc/group")).splitlines():
        parts = line.split(":")
        if len(parts) >= 4:
            out[parts[0]] = [m for m in parts[3].split(",") if m]
    return out


def _admin_group(root: str) -> str:
    return "wheel" if "wheel" in _group_members(root) else "sudo"


def _shadow_fields(root: str, name: str):
    for line in read_file(os.path.join(root, "etc/shadow")).splitlines():
        parts = line.split(":")
        if parts[0] == name:
            return parts
    return None


def _edit_keys(text: str, add: list, mode: str, remove_fps: list) -> str:
    """authorized_keys anpassen: add = Keys dazu, replace = verwalteten Block ersetzen, exclusive = nur diese Keys.
    remove_fps entfernt Keys mit diesem Fingerprint überall in der Datei (auch fremd eingetragene)."""
    def fp_of(line):
        parts = line.split()
        for i, p in enumerate(parts):
            if p.startswith(("ssh-", "ecdsa-", "sk-")) and i + 1 < len(parts):
                return ssh_key_fingerprint(parts[i + 1])
        return ""

    managed, other, inside = [], [], False
    for line in text.splitlines():
        if line.strip() == KEYS_BEGIN:
            inside = True
            continue
        if line.strip() == KEYS_END:
            inside = False
            continue
        (managed if inside else other).append(line)
    if mode == "exclusive":
        other, managed = [], list(add)
    elif mode == "replace":
        managed = list(add)
    else:
        have = {fp_of(k) for k in managed + other}
        managed += [k for k in add if fp_of(k) not in have]
    if remove_fps:
        managed = [k for k in managed if fp_of(k) not in remove_fps]
        other = [k for k in other if fp_of(k) not in remove_fps]
    return merge_authorized_keys("\n".join(other), managed)


def edit_user(params: dict, root: str = "/", run_cmd=None) -> tuple:
    """Benutzer anlegen oder gezielt ändern (Job user_edit). Nur was angegeben ist, wird geändert:
    password_mode set|keep|lock, keys_mode add|replace|exclusive (+ keys_remove: Fingerprints),
    groups_mode add|remove|exact, sudo true|false|None (= unverändert), shell None (= unverändert)."""
    run_ = run_cmd or run
    name = str(params.get("name") or "")
    if not USERNAME_RE.match(name):
        raise ValueError("Ungültiger Benutzername: %r" % name)
    pw_mode = params.get("password_mode") or "keep"
    pw = params.get("password_hash") or ""
    if pw_mode not in ("set", "keep", "lock") or (pw_mode == "set" and not CRYPT_RE.fullmatch(pw)):
        raise ValueError("Ungültige Passwort-Angabe")
    keys = [k.strip() for k in params.get("ssh_keys") or [] if k.strip()]
    if any(not SSH_KEY_RE.match(k) or "\n" in k or "\r" in k for k in keys):
        raise ValueError("Ungültiger SSH-Key")
    keys_mode = params.get("keys_mode") or "add"
    remove_fps = [f for f in params.get("keys_remove") or [] if FP_RE.match(str(f))]
    groups = [g for g in params.get("groups") or [] if USERNAME_RE.match(str(g))]
    groups_mode = params.get("groups_mode") or "add"
    if keys_mode not in KEY_MODES or groups_mode not in GROUP_MODES:
        raise ValueError("Ungültiger Modus für Keys oder Gruppen")
    sudo = params.get("sudo")
    shell = params.get("shell") or None
    if shell and shell not in ("/usr/sbin/nologin", "/sbin/nologin", "/bin/false"):
        listed = [l.strip() for l in read_file(os.path.join(root, "etc/shells")).splitlines()
                  if l.strip().startswith("/")]
        if (listed and shell not in listed) or (root == "/" and not os.path.isfile(shell)):
            raise ValueError("Shell %s ist nicht installiert bzw. nicht in /etc/shells" % shell)

    entry = _passwd_entry(root, name)
    if entry and _protected_account(entry):
        return 2, "", "Konto %s ist root bzw. ein Systemkonto und wird nicht verändert" % name
    if not entry and pw_mode != "set" and not keys:
        return 2, "", "Neuer Benutzer %s braucht ein Passwort oder einen SSH-Key" % name
    members = _group_members(root)
    admin = _admin_group(root)
    current = {g for g, m in members.items() if name in m}
    missing = sorted(set(groups) - set(members))
    groups = [g for g in groups if g in members]
    log_lines = ["Gruppen gibt es nicht, übersprungen: %s" % ", ".join(missing)] if missing else []
    if groups_mode == "exact":
        target = set(groups)
    elif groups_mode == "remove":
        target = current - set(groups)
    else:
        target = current | set(groups)
    if sudo is True:
        target.add(admin)
    elif sudo is False:
        target.discard(admin)
    elif groups_mode == "exact" and admin in current:
        target.add(admin)                  # sudo unverändert: Admin-Gruppe bleibt
    if sudo is False and admin in current and not _other_admins(root, name):
        return 2, "", ("%s ist der letzte Admin-Benutzer – ohne anderen Admin wäre die Maschine nicht mehr "
                       "verwaltbar (root ist per SSH gesperrt)" % name)

    if not entry:
        cmd = ["useradd", "-m", "-s", shell or "/bin/bash"] + (["-G", ",".join(sorted(target))] if target else [])
        rc, out, err = run_(cmd + [name])
        if rc != 0:
            return rc, "\n".join(log_lines), err
        log_lines.append("Benutzer %s angelegt" % name)
    else:
        cmd = ["usermod"] + (["-s", shell] if shell else [])
        if target != current:
            cmd += ["-G", ",".join(sorted(target))]
        if len(cmd) > 1:
            rc, out, err = run_(cmd + [name])
            if rc != 0:
                return rc, "\n".join(log_lines), err
        if target != current:
            added, removed = sorted(target - current), sorted(current - target)
            log_lines.append("Gruppen: %s" % ", ".join(
                (["+" + g for g in added]) + (["-" + g for g in removed])))
        if shell:
            log_lines.append("Shell: %s" % shell)
        sh = _shadow_fields(root, name)
        only_unlock = pw_mode == "keep" and sudo is None and not (keys or remove_fps or shell or groups)
        # von syschecker gesperrt (Ablaufdatum 1970) oder ausdrücklich entsperrt (nichts anderes verlangt)
        if sh and ((len(sh) > 7 and sh[7] == "1") or (only_unlock and _account_expired(sh))):
            run_(["usermod", "-e", "", name])
            if pw_mode == "keep":
                run_(["usermod", "-U", name])
            log_lines.append("Sperre aufgehoben")
    if pw_mode == "set":
        rc, _, err = run_(["usermod", "-p", pw, name])
        log_lines.append("Passwort gesetzt" if rc == 0 else "Passwort setzen fehlgeschlagen: %s" % err)
    elif pw_mode == "lock" or not entry:
        run_(["usermod", "-L", name])
        log_lines.append("Passwort gesperrt – Anmeldung nur per SSH-Key")

    sudo_file = os.path.join(root, "etc/sudoers.d", "90-syschecker-%s" % name)
    if sudo is True:
        sh = _shadow_fields(root, name)
        has_pw = pw_mode == "set" or (pw_mode == "keep" and sh is not None and len(sh) > 1
                                      and sh[1] not in ("", "!", "*") and not sh[1].startswith(("!", "*")))
        rule = "%s ALL=(ALL) %sALL\n" % (name, "" if has_pw else "NOPASSWD: ")
        os.makedirs(os.path.dirname(sudo_file), exist_ok=True)
        fd = os.open(sudo_file + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o440)
        with os.fdopen(fd, "w") as fh:
            fh.write(rule)
        if root == "/" and shutil.which("visudo"):
            rc, _, err = run_(["visudo", "-cf", sudo_file + ".tmp"])
            if rc != 0:
                os.unlink(sudo_file + ".tmp")
                return rc, "\n".join(log_lines), "sudoers-Prüfung fehlgeschlagen: %s" % err
        os.replace(sudo_file + ".tmp", sudo_file)
        log_lines.append("sudo: an%s" % ("" if has_pw else " (ohne Passwort, da keins gesetzt)"))
    elif sudo is False:
        if os.path.exists(sudo_file):
            os.unlink(sudo_file)
        log_lines.append("sudo: aus")

    if keys or remove_fps or keys_mode in ("replace", "exclusive"):
        entry = _passwd_entry(root, name)
        home = entry[5] if entry else "/home/" + name
        ssh_dir = os.path.join(root, home.lstrip("/"), ".ssh")
        ak = os.path.join(ssh_dir, "authorized_keys")
        before = parse_authorized_keys(read_file(ak))

        def write_keys():
            os.makedirs(ssh_dir, mode=0o700, exist_ok=True)
            if os.path.islink(ssh_dir):
                raise OSError("%s ist ein symbolischer Link" % ssh_dir)
            content = _edit_keys(read_file(ak), keys, keys_mode, remove_fps)
            tmp = "%s.syschecker-%d" % (ak, os.getpid())
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
            with os.fdopen(fd, "w") as fh:
                fh.write(content)
            os.replace(tmp, ak)

        if root != "/":
            write_keys()
        elif not entry_ids(root, name) or not run_as_user(entry_ids(root, name), write_keys):
            return 1, "\n".join(log_lines), "SSH-Keys konnten nicht als %s geschrieben werden" % name
        after = parse_authorized_keys(read_file(ak)) if root != "/" else None
        what = []
        if keys or keys_mode != "add":
            what.append({"add": "%d hinzugefügt" % len(keys), "replace": "verwaltete Keys ersetzt (%d)" % len(keys),
                         "exclusive": "nur noch diese %d Key(s)" % len(keys)}[keys_mode])
        if remove_fps:
            what.append("%d per Fingerprint entfernt" % len(remove_fps))
        log_lines.append("SSH-Keys: " + ", ".join(what))
        if after is not None:
            log_lines.append("vorher %d, jetzt %d Key(s)" % (len(before), len(after)))
    return 0, "\n".join(log_lines) + "\n", ""


def _other_admins(root: str, name: str) -> list:
    """Andere anmeldefähige Benutzer mit Admin-Rechten (sudo/wheel/admin-Gruppe oder syschecker-sudo-Regel)."""
    members = _group_members(root)
    admins = set()
    for g in ADMIN_GROUPS:
        admins |= set(members.get(g, []))
    try:
        for f in os.listdir(os.path.join(root, "etc/sudoers.d")):
            if f.startswith("90-syschecker-"):
                admins.add(f[len("90-syschecker-"):])
    except OSError:
        pass
    out = []
    for a in sorted(admins - {name}):
        e = _passwd_entry(root, a)
        sh = _shadow_fields(root, a)
        if e and not _protected_account(e) and not e[6].endswith(("nologin", "/false")) \
                and not (sh and len(sh) > 7 and sh[7] == "1"):
            out.append(a)
    return out


def remove_user(params: dict, root: str = "/", run_cmd=None) -> tuple:
    """Benutzer sperren (Passwort und SSH-Login, umkehrbar) oder löschen (Job user_remove)."""
    run_ = run_cmd or run
    name = str(params.get("name") or "")
    mode = params.get("mode") or "lock"
    if not USERNAME_RE.match(name) or mode not in ("lock", "delete"):
        raise ValueError("Ungültiger Benutzername oder Modus")
    entry = _passwd_entry(root, name)
    if not entry:
        return 0, "Benutzer %s gibt es auf diesem Host nicht – nichts zu tun\n" % name, ""
    if _protected_account(entry):
        return 2, "", "Konto %s ist root bzw. ein Systemkonto und wird nicht verändert" % name
    members = _group_members(root)
    is_admin = any(name in members.get(g, []) for g in ADMIN_GROUPS) or \
        os.path.exists(os.path.join(root, "etc/sudoers.d", "90-syschecker-%s" % name))
    if is_admin and not _other_admins(root, name):
        return 2, "", ("%s ist der letzte Admin-Benutzer – erst einen anderen Admin anlegen, sonst ist die Maschine "
                       "nicht mehr verwaltbar (root ist per SSH gesperrt)" % name)
    sudo_file = os.path.join(root, "etc/sudoers.d", "90-syschecker-%s" % name)
    if mode == "lock":
        rc, out, err = run_(["usermod", "-L", "-e", "1", name])
        if rc != 0:
            return rc, "", err
        return 0, ("Benutzer %s gesperrt (Passwort und SSH-Key-Anmeldung). Wieder freigeben: Benutzer entsperren.\n"
                   % name), ""
    cmd = ["userdel"] + (["-r"] if params.get("remove_home") else []) + [name]
    rc, out, err = run_(cmd)
    if rc not in (0, 12):                           # 12 = Home-Verzeichnis konnte nicht entfernt werden
        hint = " – der Benutzer hat noch laufende Prozesse/Anmeldungen; erst sperren" if rc == 8 else ""
        return rc, "", (err or out).strip() + hint
    if os.path.exists(sudo_file):
        os.unlink(sudo_file)
    return 0, "Benutzer %s gelöscht%s\n" % (name, " (mit Home-Verzeichnis)" if params.get("remove_home")
                                              else " (Home-Verzeichnis bleibt)"), ""


# --------------------------------------------------------------------------
# Dienstzugang (Job service_access): ein Konto, das per SSH genau einen festgelegten Befehl ausführen darf
# --------------------------------------------------------------------------
# Der Server schickt nur einzelne Felder. Schlüsselzeile und sudo-Regel baut der Agent selbst, nachdem er jedes Feld
# noch einmal geprüft hat – es gibt kein Feld für SSH-Optionen oder sudo-Zeilen.

ACCESS_STATE = "var/lib/syschecker/service-access.json"       # was syschecker angelegt hat (nur root, 0600)
ACCESS_HEAD = "#syschecker-service-access 1 "                 # Ausgabezeile mit dem Ergebnis als JSON (liest der Server)
ACCESS_SUDO_PREFIX = "95-syschecker-dienst-"                  # nicht 90-syschecker-: das sind Admins
ACCESS_PATH_RE = re.compile(r"/usr/local/(sbin|bin)/[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
ACCESS_FROM_RE = re.compile(r"[0-9A-Fa-f:.]{2,45}(/[0-9]{1,3})?")
ACCESS_KEY_RE = re.compile(r"(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(?:256|384|521)|sk-ssh-ed25519@openssh\.com|"
                           r"sk-ecdsa-sha2-nistp256@openssh\.com)[ \t]+([A-Za-z0-9+/=]{20,12000})(?:[ \t]+(.*))?")
ACCESS_FIELDS = ("name", "comment", "ssh_keys", "from", "path", "sudo", "pass_original_command", "sha256", "script")
ACCESS_SCRIPT_MAX = 64 * 1024
ACCESS_KEY_FILES = ("authorized_keys", "authorized_keys2")    # beide liest sshd von sich aus
ACCESS_NOTE = "# syschecker: Dienstzugang, nicht von Hand aendern\n"


def _printable(value, label: str, limit: int) -> str:
    """Eine Zeile sichtbarer Text. isprintable() schließt auch U+2028, U+0085 und Richtungszeichen aus."""
    text = str(value or "").strip()
    if len(text) > limit or not text.isprintable():
        raise ValueError("%s: höchstens %d Zeichen, eine Zeile, keine Steuerzeichen" % (label, limit))
    return text


def access_spec(raw) -> dict:
    """Angaben eines Dienstzugangs prüfen und in eine feste Form bringen. Wirft ValueError."""
    import base64
    import hashlib
    import ipaddress
    if not isinstance(raw, dict):
        raise ValueError("Dienstzugang: Angaben fehlen")
    unknown = sorted(str(k) for k in raw if k not in ACCESS_FIELDS)
    if unknown:
        raise ValueError("Dienstzugang: unbekannte Felder: %s" % ", ".join(unknown)[:200])
    name = raw.get("name")
    if not isinstance(name, str) or not re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", name) or name == "root":
        raise ValueError("Ungültiger Kontoname: %r" % (name,))
    path = raw.get("path")
    if not isinstance(path, str) or not ACCESS_PATH_RE.fullmatch(path) or ".." in path:
        raise ValueError("Befehl: nur ein Pfad direkt unter /usr/local/sbin oder /usr/local/bin, ohne Argumente")
    if os.path.basename(path).startswith("syschecker"):
        raise ValueError("Befehl: Programme von syschecker selbst sind nicht erlaubt")
    for flag in ("sudo", "pass_original_command"):
        if not isinstance(raw.get(flag, False), bool):
            raise ValueError("%s: nur true oder false" % flag)
    keys, seen = [], set()
    if not isinstance(raw.get("ssh_keys"), list) or not 1 <= len(raw["ssh_keys"]) <= 10:
        raise ValueError("1 bis 10 SSH-Schlüssel angeben")
    for k in raw["ssh_keys"]:
        m = ACCESS_KEY_RE.fullmatch(k.strip(" \t")) if isinstance(k, str) else None
        try:
            blob = base64.b64decode(m.group(2), validate=True) if m else b""
        except ValueError:
            blob = b""
        kind = m.group(1).encode() if m else b""
        if not m or blob[:4 + len(kind)] != len(kind).to_bytes(4, "big") + kind:
            raise ValueError("Ungültiger SSH-Schlüssel (nur „Typ Schlüssel Kommentar“, ohne Optionen): %r" % str(k)[:40])
        note = _printable(m.group(3), "Kommentar am SSH-Schlüssel", 100)
        if blob not in seen:
            seen.add(blob)
            keys.append(" ".join(x for x in (m.group(1), base64.b64encode(blob).decode(), note) if x))
    senders = []
    if not isinstance(raw.get("from") or [], list) or len(raw.get("from") or []) > 20:
        raise ValueError("Absender: Liste mit höchstens 20 Einträgen")
    for f in raw.get("from") or []:
        if not isinstance(f, str) or not ACCESS_FROM_RE.fullmatch(f):
            raise ValueError("Ungültiger Absender: %r" % (f,))
        try:
            net = ipaddress.ip_network(f)
        except ValueError:
            raise ValueError("Ungültiger Absender: %s (Adresse oder Netz, z. B. 192.0.2.10 oder 192.0.2.0/24)" % f)
        if net.prefixlen == 0:
            raise ValueError("Absender %s erlaubt jede Adresse – dann das Feld leer lassen" % f)
        text = str(net.network_address) if net.num_addresses == 1 else str(net)
        if text not in senders:
            senders.append(text)
    sha = raw.get("sha256") or ""
    if not isinstance(sha, str) or (sha and not re.fullmatch(r"[0-9a-f]{64}", sha)):
        raise ValueError("SHA-256: 64 Zeichen 0-9 und a-f")
    script = raw.get("script") or ""
    if script:
        try:
            data = script.encode("utf-8") if isinstance(script, str) else b""
        except UnicodeEncodeError:
            data = b""
        if not data.startswith(b"#!/") or b"\0" in data or b"\r" in data or len(data) > ACCESS_SCRIPT_MAX:
            raise ValueError("Skript: Text mit „#!/…“ in der ersten Zeile, Zeilenenden wie unter Linux, höchstens %d KB"
                             % (ACCESS_SCRIPT_MAX // 1024))
        if not sha or hashlib.sha256(data).hexdigest() != sha:
            raise ValueError("Skript: SHA-256 fehlt oder passt nicht zum Inhalt")
    spec = {"name": name, "comment": _printable(raw.get("comment"), "Kommentar", 100), "ssh_keys": keys,
            "from": senders, "path": path, "sudo": raw.get("sudo", False),
            "pass_original_command": raw.get("pass_original_command", False), "sha256": sha, "script": script}
    if max(len(line) for line in access_key_lines(spec)) > 8000:
        raise ValueError("Schlüsselzeile zu lang für sshd – weniger Absender oder einen kürzeren Schlüssel verwenden")
    return spec


def access_key_lines(spec: dict) -> list:
    """Zeilen für authorized_keys. „restrict“ schaltet Terminal, Weiterleitungen und ~/.ssh/rc ab."""
    command = ("sudo " if spec["sudo"] else "") + spec["path"] + \
        (' \\"$SSH_ORIGINAL_COMMAND\\"' if spec["pass_original_command"] else "")
    options = "restrict" + (',from="%s"' % ",".join(spec["from"]) if spec["from"] else "") + ',command="%s"' % command
    return ["%s %s" % (options, k) for k in spec["ssh_keys"]]


def access_sudo_rule(spec: dict) -> str:
    """sudo nur für diesen Pfad; ohne weitergegebene Anfrage verbietet \"\" jedes Argument."""
    return "%s ALL=(root) NOPASSWD: %s%s" % (spec["name"], spec["path"],
                                             "" if spec["pass_original_command"] else ' ""')


def _access_sudo_file(root: str, name: str) -> str:
    return os.path.join(root, "etc/sudoers.d", ACCESS_SUDO_PREFIX + name)


def load_access(root: str = "/") -> dict:
    data = load_state(os.path.join(root, ACCESS_STATE))
    entries = data.get("access") if isinstance(data, dict) else None
    return entries if isinstance(entries, dict) else {}


def _save_access(root: str, entries: dict) -> None:
    save_state(os.path.join(root, ACCESS_STATE), {"version": 1, "access": entries})


def _sha(data) -> str:
    import hashlib
    return hashlib.sha256(data if isinstance(data, bytes) else data.encode("utf-8", "surrogateescape")).hexdigest()


def _read_plain(path: str, limit: int = 1024 * 1024):
    """Inhalt einer normalen Datei, ohne einem Link zu folgen. None = gibt es nicht; OSError bei Link, Gerät, Größe."""
    import stat
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    except FileNotFoundError:
        return None
    with os.fdopen(fd, "rb") as fh:
        st = os.fstat(fh.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_size > limit:
            raise OSError("%s ist keine normale Datei oder zu groß" % path)
        return fh.read()


def _key_line(line: str):
    """Zeile aus authorized_keys so zerlegen, wie sshd sie liest: (Optionen, Typ, Schlüssel, Kommentar).
    None bei leerer Zeile und Kommentar. Anführungszeichen in Optionen zählen, Leerzeichen darin trennen nicht."""
    text = line.strip(" \t\r")
    if not text or text.startswith("#"):
        return None
    key_re = re.compile(r"((?:ssh|ecdsa|sk)-[A-Za-z0-9@.-]+)[ \t]+(\S+)[ \t]*(.*)", re.S)
    m = key_re.fullmatch(text)
    if m:
        return ("",) + m.groups()
    quoted, i = False, 0
    while i < len(text) and (quoted or text[i] not in " \t"):
        if text[i] == "\\" and text[i + 1:i + 2] == '"':
            i += 1
        elif text[i] == '"':
            quoted = not quoted
        i += 1
    m = key_re.fullmatch(text[i:].strip(" \t"))
    return (text[:i],) + (m.groups() if m else ("", "", ""))


def _access_key_files(root: str, home: str) -> dict:
    """{Dateiname: Text} der Schlüsseldateien im Home. Wirft OSError, wenn dort ein Link liegt."""
    ssh_dir = os.path.join(root, home.lstrip("/"), ".ssh")
    if os.path.islink(ssh_dir):
        raise OSError("%s ist ein symbolischer Link" % ssh_dir)
    out = {}
    for fname in ACCESS_KEY_FILES:
        data = _read_plain(os.path.join(ssh_dir, fname))
        if data is not None:
            out[fname] = data.decode("utf-8", "surrogateescape")
    return out


def _foreign_keys(files: dict, own: list, wanted: set) -> list:
    """Schlüsselzeilen, die nicht von syschecker sind. sshd nimmt die erste passende Zeile: Steht derselbe Schlüssel
    noch einmal ohne Einschränkung da, wäre der Dienstzugang wirkungslos."""
    out = []
    for fname in ACCESS_KEY_FILES:
        for line in (files.get(fname) or "").split("\n"):
            parts = _key_line(line)
            if parts is None or (line in own and fname == ACCESS_KEY_FILES[0]):
                continue
            fp = ssh_key_fingerprint(parts[2])
            note = "".join(c for c in parts[3] if c.isprintable())[:80]
            out.append({"file": ".ssh/" + fname, "type": parts[1], "fingerprint": fp, "comment": note,
                        "options": bool(parts[0]), "same": bool(fp) and fp in wanted})
    return out


def _access_owner(root: str) -> int:
    return 0 if root == "/" else os.geteuid()                 # Tests laufen in einem eigenen Verzeichnis


def access_dir(path: str, root: str = "/") -> tuple:
    """Ordner des Skripts prüfen: (echter Ordner, Problem, Befehl zum Beheben). Kein Teil des Wegs darf anderen
    gehören oder für sie schreibbar sein (das gilt auch für eine Gruppe wie „staff“ unter Debian)."""
    owner, here = _access_owner(root), root
    for part in os.path.dirname(path).strip("/").split("/"):
        here = os.path.join(here, part)
        shown = "/" + os.path.relpath(here, root)
        try:
            st = os.lstat(here)
        except OSError:
            return here, "Ordner %s fehlt" % shown, "install -d -o root -g root -m 0755 %s" % shown
        if os.path.islink(here):                              # Fedora: /usr/local/sbin -> bin
            target = os.path.realpath(here)
            if st.st_uid != owner or target not in [os.path.join(os.path.realpath(root), "usr/local", d)
                                                    for d in ("bin", "sbin")]:
                return here, "%s ist ein Link an eine andere Stelle" % shown, ""
            here = target
            st = os.stat(here)
        if st.st_uid != owner or st.st_mode & 0o022:
            return here, "%s gehört nicht root oder ist für andere schreibbar" % shown, \
                "chown root %s && chmod go-w %s" % (shown, shown)
    return here, "", ""


def access_script(path: str, sudo: bool, root: str = "/") -> dict:
    """Zustand des Skripts: {exists, sha256, problem, fix}. problem ist leer, wenn nur root es ändern kann."""
    import stat
    folder, problem, fix = access_dir(path, root)
    out = {"exists": False, "sha256": "", "problem": problem, "fix": fix, "dir": folder,
           "no_dir": bool(problem) and not os.path.lexists(folder)}
    full = os.path.join(folder, os.path.basename(path))
    try:
        st = os.lstat(full)
    except OSError:
        return out
    out["exists"] = True
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        out["problem"] = out["problem"] or "%s ist ein Link oder keine normale Datei" % path
        return out
    try:
        out["sha256"] = _sha(_read_plain(full, 20 * 1024 * 1024) or b"")
    except OSError as e:
        out["problem"] = out["problem"] or str(e)
        return out
    if not out["problem"] and (st.st_uid != _access_owner(root) or st.st_mode & 0o6022):
        out["problem"] = "%s gehört nicht root oder ist für andere schreibbar" % path
        out["fix"] = "chown root:root %s && chmod 0755 %s" % (path, path)
    need = 0o100 if sudo else 0o005
    if not out["problem"] and st.st_mode & need != need:
        out["problem"] = "%s ist nicht ausführbar" % path
        out["fix"] = "chmod 0755 %s" % path
    return out


def _access_sshd(name: str, run_cmd) -> tuple:
    """Wirksame Einstellungen von sshd für dieses Konto -> (Hindernisse, Hinweise)."""
    import fnmatch
    sshd = shutil.which("sshd") or "/usr/sbin/sshd"
    ensure_sshd_privsep_dir()
    rc, out, err = run_cmd([sshd, "-T", "-C", "user=%s,host=localhost,addr=127.0.0.1" % name], timeout=30)
    if rc != 0:
        return ["Die Einstellungen von sshd lassen sich nicht lesen: %s" % ((err or out).strip()[-200:] or rc)], []
    conf = {}
    for line in out.splitlines():
        key, _, value = line.partition(" ")
        conf.setdefault(key.lower(), []).extend(value.split())
    bad, notes = [], []
    files = [f[3:] if f.startswith("%h/") else f for f in conf.get("authorizedkeysfile", [])]
    if ".ssh/authorized_keys" not in files or any(f not in (".ssh/authorized_keys", ".ssh/authorized_keys2")
                                                  for f in files):
        bad.append("sshd liest Schlüssel hier aus %s statt aus ~/.ssh/authorized_keys" % (" ".join(files) or "keiner Datei"))
    if conf.get("pubkeyauthentication") == ["no"]:
        bad.append("sshd erlaubt hier keine Anmeldung mit Schlüssel (PubkeyAuthentication no)")
    if conf.get("forcecommand", ["none"]) != ["none"]:
        bad.append("sshd erzwingt für dieses Konto einen anderen Befehl (ForceCommand)")
    users = [u.split("@", 1)[0] for u in conf.get("allowusers", [])]
    if users and not any(fnmatch.fnmatchcase(name, u) for u in users):
        notes.append("sshd lässt nur bestimmte Benutzer zu (AllowUsers) – %s dort eintragen" % name)
    groups = conf.get("allowgroups", [])
    if groups and not any(fnmatch.fnmatchcase(name, g) for g in groups):
        notes.append("sshd lässt nur bestimmte Gruppen zu (AllowGroups) – Gruppe %s dort eintragen" % name)
    if conf.get("authorizedkeyscommand", ["none"]) != ["none"]:
        notes.append("sshd fragt zusätzlich ein Programm nach Schlüsseln (AuthorizedKeysCommand) – was es liefert, "
                     "prüft syschecker nicht")
    if conf.get("trustedusercakeys", ["none"]) != ["none"]:
        notes.append("sshd vertraut SSH-Zertifikaten (TrustedUserCAKeys) – damit ist eine Anmeldung ohne diese "
                     "Einschränkung möglich")
    return bad, notes


def _access_sudo_check(spec: dict, run_cmd) -> tuple:
    """Was darf das Konto laut sudo wirklich? -> (Fehler, Hinweis). Zusätzliche Regeln ohne Passwort sind ein Fehler;
    solche mit Passwort kann das Konto nicht nutzen, denn es hat keines."""
    rc, out, err = run_cmd(["sudo", "-n", "-l", "-U", spec["name"]], timeout=30, env={"LC_ALL": "C", "LANGUAGE": "C"})
    if rc == 127:
        return ("sudo ist nicht installiert" if spec["sudo"] else ""), ""
    head, _, body = out.partition("may run the following commands on ")
    rules = [" ".join(r.split()) for r in re.split(r"\n[ \t]+(?=\()", body)[1:]]
    want = access_sudo_rule(spec).split("ALL=", 1)[1]
    if spec["sudo"] and want not in rules:
        return "Die sudo-Regel wirkt nicht (wird /etc/sudoers.d eingebunden?) %s" % err.strip()[-200:], ""
    extra = [r for r in rules if not (spec["sudo"] and r == want)]
    free = [r for r in extra if "NOPASSWD" in r or re.search(r"!authenticate\b", head)]
    if free:
        return "Eine andere sudo-Regel erlaubt dem Konto mehr als diesen Befehl: %s" % free[0][:200], ""
    return "", ("sudo kennt für dieses Konto weitere Regeln, die ein Passwort verlangen: %s" % extra[0][:200]
                if extra else "")


def _access_gecos(comment: str) -> str:
    """Kommentar für /etc/passwd: ohne Doppelpunkt (trennt dort die Felder) und ohne Umlaute."""
    for a, b in (("ä", "ae"), ("ö", "oe"), ("ü", "ue"), ("Ä", "Ae"), ("Ö", "Oe"), ("Ü", "Ue"), ("ß", "ss")):
        comment = comment.replace(a, b)
    return re.sub(r"\s*:\s*", " - ", comment).encode("ascii", "replace").decode().strip()


def _text_diff(old: bytes, new: str, path: str) -> str:
    import difflib
    a, b = old.decode("utf-8", "replace").splitlines(), new.splitlines()
    text = "\n".join(difflib.unified_diff(a, b, path + " (jetzt)", path + " (neu)", lineterm=""))
    return text[:20000] + ("\n[… gekürzt …]" if len(text) > 20000 else "")


def access_plan(spec: dict, config: dict, root: str = "/", run_cmd=None) -> dict:
    """Ist-Stand lesen und sagen, was „anwenden“ tun würde. Ändert nichts.
    blockers = geht nicht, waiting = nur das Skript fehlt, confirm = ersetzt Fremdes und braucht die Vorschau."""
    run_ = run_cmd or run
    name, known = spec["name"], load_access(root).get(spec["name"]) or {}
    entry = _passwd_entry(root, name)
    blockers, confirm, changes, waiting = [], [], [], ""
    managed = bool(entry and known and str(known.get("uid")) == entry[2])
    home = entry[5] if managed else "/home/" + name
    allow = str((config or {}).get("allow_service_scripts", "true")).lower() in ("1", "true", "yes")
    lines, files, foreign, account_state = access_key_lines(spec), {}, [], None
    if entry and not managed:
        blockers.append("Das Konto %s gibt es hier schon und es wurde nicht als Dienstzugang angelegt – anderen Namen "
                        "wählen" % name)
    elif not entry:
        if name in _group_members(root):
            blockers.append("Eine Gruppe %s gibt es hier schon – anderen Namen wählen" % name)
        if os.path.lexists(os.path.join(root, home.lstrip("/"))):
            blockers.append("Den Ordner %s gibt es schon – erst ansehen und entfernen oder anderen Namen wählen" % home)
        changes.append("Konto anlegen")
    else:
        shadow = _shadow_fields(root, name) or []
        groups = sorted(g for g, m in _group_members(root).items() if name in m)
        account_state = [entry[2:], shadow[1:8], groups]
        if entry[6] != "/bin/sh" or entry[4] != _access_gecos(spec["comment"]) or groups or \
                shadow[1:2] != ["*"] or any(x not in ("", "-1") for x in shadow[4:5] + shadow[6:8]):
            changes.append("Konto anpassen")
        try:
            files = _access_key_files(root, home)
        except OSError as e:
            blockers.append(str(e))
        try:
            old_lines = access_key_lines(known)
        except (KeyError, TypeError):
            old_lines = []
        foreign = _foreign_keys(files, lines + old_lines, {ssh_key_fingerprint(k.split()[1]) for k in spec["ssh_keys"]})
        if foreign:
            confirm.append("Andere Schlüssel dieses Kontos werden entfernt (%d)" % len(foreign))
    if files.get(ACCESS_KEY_FILES[0]) != "\n".join([KEYS_BEGIN] + lines + [KEYS_END]) + "\n" or foreign:
        changes.append("SSH-Schlüssel schreiben")
    sudo_file = _access_sudo_file(root, name)
    try:
        sudo_now = _read_plain(sudo_file)
    except OSError as e:
        sudo_now = b""
        blockers.append(str(e))
    sudo_want = (ACCESS_NOTE + access_sudo_rule(spec) + "\n").encode() if spec["sudo"] else None
    if sudo_now != sudo_want:
        changes.append("sudo-Regel schreiben" if spec["sudo"] else "sudo-Regel entfernen")
    if spec["sudo"] and root == "/" and not (shutil.which("sudo") and shutil.which("visudo")):
        blockers.append("sudo ist nicht installiert")
    bad, notes = _access_sshd(name, run_)
    blockers += bad

    script = access_script(spec["path"], spec["sudo"], root)
    script.update(action="", diff="", allowed=allow)
    install = bool(spec["script"]) and allow
    if script["problem"] and (install or not script["no_dir"]):
        blockers.append("Skript: " + script["problem"])
    elif not script["exists"]:
        if install:
            script["action"] = "install"
        else:
            waiting = "%s fehlt auf diesem Host" % spec["path"]
    elif spec["sha256"] and script["sha256"] != spec["sha256"]:
        if install:
            script["action"] = "replace"
            if known.get("script_installed") != script["sha256"]:
                confirm.append("%s wird ersetzt – die Datei stammt nicht von syschecker oder wurde geändert" % spec["path"])
        else:
            blockers.append("Skript: %s hat einen anderen Inhalt als angegeben (SHA-256)" % spec["path"])
    elif known.get("sha256") and known.get("path") == spec["path"] and known["sha256"] != script["sha256"]:
        notes.append("Das Skript wurde seit der letzten Bestätigung geändert – mit dem Anwenden gilt der jetzige Stand")
    if script["action"]:
        base = os.path.basename(spec["path"])
        taken = [d for d in ("usr/bin", "usr/sbin", "bin", "sbin") if os.path.lexists(os.path.join(root, d, base))]
        if taken:
            blockers.append("Skript: %s gibt es schon als Programm des Systems (/%s/%s) – anderen Namen wählen"
                            % (base, taken[0], base))
        changes.append("Skript installieren" if script["action"] == "install" else "Skript ersetzen")
        old = b"" if script["action"] == "install" else \
            _read_plain(os.path.join(script["dir"], base), 20 * 1024 * 1024) or b""
        script["diff"] = _text_diff(old, spec["script"], spec["path"])
    public = {k: v for k, v in spec.items() if k != "script"}
    stand = [public, known, entry is not None, account_state, {k: _sha(v) for k, v in files.items()},
             _sha(sudo_now) if sudo_now is not None else None, [script[k] for k in ("exists", "sha256", "problem")],
             bool(spec["script"]), allow]
    script.pop("dir")
    script.pop("no_dir")
    return {"name": name, "managed": managed, "uid": int(entry[2]) if managed else None, "home": home,
            "gecos": _access_gecos(spec["comment"]), "key_lines": lines, "remove_keys": foreign[:50],
            "sudo_file": "/etc/sudoers.d/" + ACCESS_SUDO_PREFIX + name if spec["sudo"] else "",
            "sudo_rule": access_sudo_rule(spec) if spec["sudo"] else "", "script": script, "blockers": blockers,
            "waiting": waiting if not blockers else "", "confirm": confirm, "warnings": notes, "changes": changes,
            "expect": _sha(json.dumps(stand, sort_keys=True))}


def _access_result(action: str, plan: dict, text: str, ok: bool) -> str:
    return "%s\n%s%s\n" % (text.rstrip("\n"), ACCESS_HEAD,
                           json.dumps(dict(plan, action=action, ok=ok), ensure_ascii=False))


def _write_root_file(path: str, data: bytes, mode: int, check=None) -> None:
    """Datei atomar schreiben (root:root). check(tmp) -> Fehlertext verwirft sie, der alte Stand bleibt."""
    tmp = "%s.syschecker-%d.tmp" % (path, os.getpid())        # sudo überliest Dateien mit Punkt im Namen
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            if os.geteuid() == 0:
                os.fchown(fh.fileno(), 0, 0)
            os.fchmod(fh.fileno(), mode)
            os.fsync(fh.fileno())
        problem = check(tmp) if check else ""
        if problem:
            raise RuntimeError(problem)
        os.replace(tmp, path)
    except BaseException:
        if os.path.lexists(tmp):
            os.unlink(tmp)
        raise


def _as_account(root: str, name: str, func) -> bool:
    """Im Home des Kontos nur mit dessen Rechten schreiben – sonst könnte ein Link root an andere Stellen führen."""
    if root != "/":
        func()
        return True
    ids = entry_ids(root, name)
    return bool(ids) and run_as_user(ids, func)


def _restorecon(path: str, root: str, run_cmd) -> None:
    if root == "/" and shutil.which("restorecon"):
        run_cmd(["restorecon", "-R", path])


def _write_access_keys(root: str, name: str, home: str, lines: list, run_cmd) -> None:
    ssh_dir = os.path.join(root, home.lstrip("/"), ".ssh")
    content = "\n".join([KEYS_BEGIN] + lines + [KEYS_END]) + "\n" if lines else ""

    def write():
        os.makedirs(ssh_dir, mode=0o700, exist_ok=True)
        if os.path.islink(ssh_dir):
            raise OSError("%s ist ein symbolischer Link" % ssh_dir)
        os.chmod(ssh_dir, 0o700)
        ak = os.path.join(ssh_dir, ACCESS_KEY_FILES[0])
        tmp = "%s.syschecker-%d" % (ak, os.getpid())
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
        second = os.path.join(ssh_dir, ACCESS_KEY_FILES[1])
        if os.path.lexists(second):
            os.unlink(second)
        os.replace(tmp, ak)

    if not _as_account(root, name, write) or _access_key_files(root, home) != {ACCESS_KEY_FILES[0]: content}:
        raise RuntimeError("SSH-Schlüssel konnten nicht als %s geschrieben werden (Home-Verzeichnis prüfen)" % name)
    _restorecon(ssh_dir, root, run_cmd)


def access_apply(spec: dict, config: dict, expect: str = "", wait: bool = False, root: str = "/", run_cmd=None) -> tuple:
    """Dienstzugang anlegen oder ändern. Ohne ``expect`` (Profil, Bauplan) wird nichts Fremdes ersetzt; mit ``expect``
    (Wert aus der Vorschau) nur, wenn der Stand noch derselbe ist. Schlägt etwas fehl, gilt wieder der alte Stand."""
    run_ = run_cmd or run
    name = spec["name"]
    plan = access_plan(spec, config, root, run_)

    def refuse(rc, text):
        return rc, _access_result("apply", plan, text, False), ""
    if plan["blockers"]:
        return refuse(3, "Dienstzugang %s nicht angelegt:\n- %s" % (name, "\n- ".join(plan["blockers"])))
    if plan["waiting"]:
        text = "Dienstzugang %s wartet auf das Skript: %s. Es wurde nichts angelegt." % (name, plan["waiting"])
        return (0 if wait else 3), _access_result("apply", plan, text, False), ""
    if expect and expect != plan["expect"]:
        return refuse(4, "Der Stand hat sich seit der Vorschau geändert – bitte neu prüfen. Es wurde nichts geändert.")
    if plan["confirm"] and not expect:
        return refuse(4, "Dienstzugang %s braucht eine Bestätigung auf der Host-Seite:\n- %s"
                      % (name, "\n- ".join(plan["confirm"])))
    entries = load_access(root)
    script = access_script(spec["path"], spec["sudo"], root)
    if not plan["changes"] and (entries.get(name) or {}).get("sha256") == script["sha256"] and \
            all((entries.get(name) or {}).get(k) == spec[k] for k in ("comment", "from", "ssh_keys")):
        error, note = _access_sudo_check(spec, run_)
        if error:
            return refuse(1, error)
        return 0, _access_result("apply", plan, "Dienstzugang %s ist bereits so eingerichtet – nichts geändert." % name,
                                 True), ""
    undo, log_lines = [], []

    def call(cmd, what, fine=(0,)):
        rc, out, err = run_(cmd)
        if rc not in fine:
            raise RuntimeError("%s: %s" % (what, (err or out).strip()[-300:] or "Fehler %s" % rc))
    try:
        target = os.path.join(script["dir"], os.path.basename(spec["path"]))
        if plan["script"]["action"]:
            old = _read_plain(target, 20 * 1024 * 1024)
            _write_root_file(target, spec["script"].encode("utf-8"), 0o755)
            undo.append((lambda: os.unlink(target)) if old is None else (lambda: _write_root_file(target, old, 0o755)))
            _restorecon(target, root, run_)
            log_lines.append("Skript %s %s (SHA-256 %s)" % (
                spec["path"], "installiert" if old is None else "ersetzt", spec["sha256"]))
        home = plan["home"]
        if not plan["managed"]:
            call(["useradd", "--system", "--create-home", "--home-dir", home, "--shell", "/bin/sh", "--user-group",
                  "--comment", plan["gecos"], "--password", "*", name], "Konto anlegen")
            undo.append(lambda: call(["userdel", "-r", name], "Konto löschen", (0, 12)))
            log_lines.append("Konto %s angelegt (ohne Passwort)" % name)
        elif "Konto anpassen" in plan["changes"]:
            call(["usermod", "--shell", "/bin/sh", "--comment", plan["gecos"], "--password", "*", "--groups", "", name],
                 "Konto anpassen")
            log_lines.append("Konto %s angepasst" % name)
        if not plan["managed"] or "Konto anpassen" in plan["changes"]:
            # kein Ablauf: Mit PAM lehnt sshd sonst auch den Schlüssel ab, sobald das (leere) Passwort „abläuft“
            call(["chage", "--maxdays", "-1", "--inactive", "-1", "--expiredate", "-1", name], "Ablauf abschalten")
        sudo_file = _access_sudo_file(root, name)
        old_sudo = _read_plain(sudo_file)

        def put_sudo(data):
            if data is None:
                if os.path.lexists(sudo_file):
                    os.unlink(sudo_file)
                return
            os.makedirs(os.path.dirname(sudo_file), exist_ok=True)

            def check(tmp):
                rc, out, err = run_(["visudo", "-cf", tmp])
                return "" if rc == 0 else "sudo-Regel ungültig, alter Stand bleibt: %s" % (err or out).strip()[-300:]
            _write_root_file(sudo_file, data, 0o440, check)
        want = (ACCESS_NOTE + access_sudo_rule(spec) + "\n").encode() if spec["sudo"] else None
        if old_sudo != want:
            put_sudo(want)
            undo.append(lambda: put_sudo(old_sudo))
            _restorecon(sudo_file, root, run_)
            log_lines.append("sudo-Regel gesetzt: %s" % access_sudo_rule(spec) if want else "sudo-Regel entfernt")
        error, note = _access_sudo_check(spec, run_)
        if error:
            raise RuntimeError(error)
        if note:
            plan["warnings"].append(note)
        # Der Schlüssel kommt zuletzt: Erst wenn alles andere stimmt, kann sich jemand anmelden
        if "SSH-Schlüssel schreiben" in plan["changes"]:
            if plan["managed"]:
                before = access_key_lines(entries[name])
                undo.append(lambda: _write_access_keys(root, name, home, before, run_))
            _write_access_keys(root, name, home, access_key_lines(spec), run_)
            log_lines.append("SSH-Schlüssel hinterlegt (%d)%s" % (len(spec["ssh_keys"]), (
                ", andere entfernt (%d)" % len(plan["remove_keys"])) if plan["remove_keys"] else ""))
        old_entry = entries.get(name) or {}
        ours = spec["sha256"] if plan["script"]["action"] else \
            old_entry.get("script_installed", "") if old_entry.get("path") == spec["path"] else ""
        entries[name] = dict({k: v for k, v in spec.items() if k != "script"}, script_installed=ours,
                             uid=int(_passwd_entry(root, name)[2]),
                             sha256=access_script(spec["path"], spec["sudo"], root)["sha256"])
        _save_access(root, entries)
    except (OSError, RuntimeError, ValueError, TypeError) as e:
        failed = []
        for step in reversed(undo):
            try:
                step()
            except (OSError, RuntimeError) as again:
                failed.append(str(again))
        text = "Dienstzugang %s nicht eingerichtet: %s\n%s" % (
            name, e, "Nicht alles ließ sich zurücknehmen: %s" % "; ".join(failed) if failed else "Der alte Stand gilt wieder.")
        return 1, _access_result("apply", plan, text, False), ""
    log_lines += ["Hinweis: " + w for w in plan["warnings"]]
    return 0, _access_result("apply", plan, "Dienstzugang %s eingerichtet, nur %s\n%s" % (
        name, spec["path"], "\n".join(log_lines)), True), ""


def _home_untouched(root: str, home: str) -> bool:
    """Liegt im Home nur, was beim Anlegen entstanden ist? Sonst bleibt es beim Entfernen stehen."""
    base = os.path.join(root, home.lstrip("/"))
    for folder, dirs, names in os.walk(base):
        rel = os.path.relpath(folder, base)
        for n in names + [d for d in dirs if os.path.islink(os.path.join(folder, d))]:
            part = os.path.normpath(os.path.join(rel, n))
            if part in (".ssh/authorized_keys", ".ssh/authorized_keys2", ".cache/motd.legal-displayed"):
                continue
            try:
                if _read_plain(os.path.join(folder, n)) != _read_plain(os.path.join(root, "etc/skel", part)):
                    return False
            except OSError:
                return False
    return True


def access_remove(name, remove_script: bool = False, root: str = "/", run_cmd=None) -> tuple:
    """Dienstzugang entfernen: nur, was syschecker selbst angelegt hat. Das Skript nur auf Wunsch."""
    run_ = run_cmd or run
    if not isinstance(name, str) or not USERNAME_RE.fullmatch(name):
        raise ValueError("Ungültiger Kontoname: %r" % (name,))
    entries = load_access(root)
    known = entries.get(name)
    if not known:
        if _passwd_entry(root, name):
            return 2, "", "%s wurde nicht als Dienstzugang angelegt und bleibt unverändert" % name
        return 0, "Dienstzugang %s gibt es auf diesem Host nicht – nichts zu tun\n" % name, ""
    entry, log_lines = _passwd_entry(root, name), []
    ours = bool(entry) and str(known.get("uid")) == entry[2]
    if ours and os.path.isdir(os.path.join(root, entry[5].lstrip("/"))):
        try:
            _write_access_keys(root, name, entry[5], [], run_)    # zuerst die Anmeldung sperren
            log_lines.append("SSH-Schlüssel entfernt")
        except (OSError, RuntimeError) as e:                      # das Konto verschwindet trotzdem
            log_lines.append("SSH-Schlüssel nicht entfernt: %s" % e)
    sudo_file = _access_sudo_file(root, name)
    if os.path.lexists(sudo_file):
        os.unlink(sudo_file)
        log_lines.append("sudo-Regel entfernt")
    if ours:
        clean = _home_untouched(root, entry[5])
        rc, out, err = run_(["userdel"] + (["-r"] if clean else []) + [name])
        if rc not in (0, 12):
            hint = " – es läuft noch ein Programm des Kontos, gleich noch einmal versuchen" if rc == 8 else ""
            return rc, "\n".join(log_lines) + "\n", "Konto %s nicht gelöscht: %s%s" % (name, (err or out).strip(), hint)
        log_lines.append("Konto %s gelöscht" % name)
        if not clean:
            log_lines.append("%s bleibt, weil dort weitere Dateien liegen" % entry[5])
    elif entry:
        log_lines.append("Das Konto %s wurde inzwischen neu angelegt und bleibt" % name)
    path, sha = known.get("path") or "", known.get("script_installed") or ""
    if remove_script:
        used = [n for n, e in entries.items() if n != name and e.get("path") == path]
        now = access_script(path, False, root) if ACCESS_PATH_RE.fullmatch(path) else {}
        if not sha:
            log_lines.append("%s bleibt: nicht von syschecker installiert" % path)
        elif used:
            log_lines.append("%s bleibt: wird auch von %s verwendet" % (path, ", ".join(used)))
        elif now.get("exists") and now.get("sha256") != sha:
            log_lines.append("%s bleibt: seit der Installation geändert" % path)
        elif now.get("exists"):
            os.unlink(os.path.join(now["dir"], os.path.basename(path)))
            log_lines.append("Skript %s gelöscht" % path)
    entries.pop(name)
    _save_access(root, entries)
    return 0, "Dienstzugang %s entfernt\n%s\n" % (name, "\n".join(log_lines)), ""


def service_access_job(params: dict, config: dict, root: str = "/", run_cmd=None) -> tuple:
    action = params.get("action")
    if action == "remove":
        return access_remove(params.get("name"), params.get("remove_script") is True, root, run_cmd)
    if action not in ("check", "apply"):
        raise ValueError("Dienstzugang: unbekannte Aktion")
    spec = access_spec(params.get("spec"))
    if action == "apply":
        return access_apply(spec, config, str(params.get("expect") or ""), params.get("wait") is True, root, run_cmd)
    plan = access_plan(spec, config, root, run_cmd)
    text = "Dienstzugang %s geprüft, nichts geändert" % spec["name"]
    for label, items in (("Geht nicht", plan["blockers"]), ("Wartet", [plan["waiting"]] if plan["waiting"] else []),
                         ("Braucht Bestätigung", plan["confirm"]), ("Hinweis", plan["warnings"]), ("Ändert", plan["changes"])):
        text += "".join("\n%s: %s" % (label, i) for i in items)
    return 0, _access_result("check", plan, text, True), ""


def get_service_access(root: str = "/") -> list:
    """Dienstzugänge dieses Hosts mit Abweichungen vom bestätigten Stand (für Inventar und Grundcheck)."""
    out, entries = [], load_access(root)
    for name, known in sorted(entries.items()):
        try:
            lines, rule = access_key_lines(known), access_sudo_rule(known)
            fps = {ssh_key_fingerprint(k.split()[1]) for k in known["ssh_keys"]}
        except (KeyError, TypeError, IndexError, AttributeError):
            continue
        entry, problems = _passwd_entry(root, name), []

        def add(code, text):
            problems.append({"code": code, "text": text})
        script = access_script(known["path"], known["sudo"], root)
        if not entry or entry[2] != str(known.get("uid")):
            add("account", "Das Konto fehlt" if not entry else "Das Konto wurde neu angelegt")
        else:
            try:
                files = _access_key_files(root, entry[5])
            except OSError as e:
                files = {}
                add("keys", str(e))
            have = (files.get(ACCESS_KEY_FILES[0]) or "").split("\n")
            if any(line not in have for line in lines):
                add("keys", "Schlüsselzeile fehlt oder wurde geändert")
            foreign = _foreign_keys(files, lines, fps)
            if any(f["same"] for f in foreign):
                add("key_open", "Derselbe Schlüssel steht noch einmal ohne diese Einschränkung in der Datei")
            elif foreign:
                add("key_foreign", "Das Konto hat weitere Schlüssel (%d)" % len(foreign))
            if any(name in m for g, m in _group_members(root).items() if g in ADMIN_GROUPS):
                add("group", "Das Konto ist in einer Administrator-Gruppe")
        others = []
        for line in read_file(os.path.join(root, "etc/passwd")).splitlines():
            parts = line.split(":")
            if len(parts) < 7 or parts[0] == name or parts[5] in ("", "/", "/nonexistent") or parts[0] in others:
                continue
            for fname in ACCESS_KEY_FILES:
                text = read_file(os.path.join(root, parts[5].lstrip("/"), ".ssh", fname))
                if any(k and ssh_key_fingerprint(k[2]) in fps and "command=" not in k[0]
                       for k in map(_key_line, text.split("\n"))) and parts[0] not in others:
                    others.append(parts[0])
        if others:
            add("key_open", "Derselbe Schlüssel gilt ohne Einschränkung auch für: %s" % ", ".join(others[:10]))
        try:
            sudo_now = _read_plain(_access_sudo_file(root, name))
        except OSError:
            sudo_now = b""
        if sudo_now != ((ACCESS_NOTE + rule + "\n").encode() if known["sudo"] else None):
            add("sudo", "Die sudo-Regel fehlt oder wurde geändert")
        if not script["exists"]:
            add("script_missing", "%s fehlt" % known["path"])
        elif script["problem"]:
            add("script_open", script["problem"])
        elif script["sha256"] != known.get("sha256"):
            add("script_changed", "%s wurde seit der Bestätigung geändert" % known["path"])
        out.append({"name": name, "comment": known.get("comment") or "", "path": known["path"], "sudo": known["sudo"],
                    "pass_original_command": known["pass_original_command"], "from": known.get("from") or [],
                    "ssh_keys": known["ssh_keys"], "fingerprints": sorted(fps), "sha256": script["sha256"],
                    "confirmed_sha256": known.get("sha256") or "", "script_installed": bool(known.get("script_installed")),
                    "fix": script["fix"], "problems": problems})
    return out


SERVICE_RE = re.compile(r"^[A-Za-z0-9@._:-]{1,120}$")
PROTECTED_UNITS = ("syschecker-agent",)


def _unit(name: str) -> str:
    return name if name.endswith((".service", ".socket", ".timer")) else name + ".service"


def service_set(params: dict, run_cmd=None) -> tuple:
    """Pflichtdienste einschalten und starten, verbotene Dienste abschalten und stoppen (Job service_set).
    Socket-aktivierte Dienste (ssh.socket) gelten als eingeschaltet, solange ihr Socket läuft."""
    run_ = run_cmd or run
    enable = [n for n in params.get("enable") or [] if isinstance(n, str) and SERVICE_RE.match(n)]
    disable = [n for n in params.get("disable") or [] if isinstance(n, str) and SERVICE_RE.match(n)]
    if not enable and not disable:
        raise ValueError("Keine gültigen Dienste angegeben")
    log, failed = [], []
    for name in enable:
        unit = _unit(name)
        base = unit.rsplit(".", 1)[0]
        rc, out, _ = run_(["systemctl", "is-active", base + ".socket"], timeout=15)
        if not unit.endswith(".socket") and rc == 0 and out.strip() == "active":
            run_(["systemctl", "enable", base + ".socket"], timeout=60)
            log.append("%s: startet über %s.socket bei der ersten Verbindung – eingeschaltet" % (name, base))
            continue
        rc, out, err = run_(["systemctl", "enable", "--now", unit], timeout=180)
        if rc == 0:
            log.append("%s: eingeschaltet und gestartet" % name)
        else:
            failed.append(name)
            log.append("%s: FEHLER – %s" % (name, (err or out).strip()[-300:] or "systemctl enable --now fehlgeschlagen"))
    for name in disable:
        unit = _unit(name)
        if unit.rsplit(".", 1)[0] in PROTECTED_UNITS:
            log.append("%s: wird nie abgeschaltet (syschecker-Agent)" % name)
            continue
        rc, out, err = run_(["systemctl", "disable", "--now", unit], timeout=180)
        base = unit.rsplit(".", 1)[0]
        run_(["systemctl", "disable", "--now", base + ".socket"], timeout=60)
        if rc == 0 or "not loaded" in (err or "") or "does not exist" in (err or "") or "No such file" in (err or ""):
            log.append("%s: abgeschaltet und gestoppt" % name if rc == 0 else "%s: gibt es nicht – nichts zu tun" % name)
        else:
            failed.append(name)
            log.append("%s: FEHLER – %s" % (name, (err or out).strip()[-300:]))
    return (1 if failed else 0), "\n".join(log) + "\n", ""


LOCALE_RE = re.compile(r"^[A-Za-z]{2,3}(_[A-Z]{2})?(\.[A-Za-z0-9-]{1,20})?(@[a-z]{1,20})?$")
KEYBOARD_RE = re.compile(r"^[a-z]{2,8}([-_][a-z0-9]{1,20})?$")


def _write_keyboard(path: str, layout: str, variant: str) -> None:
    """/etc/default/keyboard (Debian/Ubuntu) setzen – vorhandene weitere Einstellungen bleiben."""
    want = {"XKBMODEL": "pc105", "XKBLAYOUT": layout, "XKBVARIANT": variant, "XKBOPTIONS": "", "BACKSPACE": "guess"}
    lines, seen = [], set()
    for line in (read_file(path) or "").splitlines():
        key = line.split("=", 1)[0].strip()
        if key in ("XKBLAYOUT", "XKBVARIANT"):
            lines.append('%s="%s"' % (key, want[key]))
        else:
            lines.append(line)
        seen.add(key)
    if not lines:
        lines = ["# KEYBOARD CONFIGURATION FILE", "# gesetzt von syschecker (Profil: Tastatur)", ""]
    lines += ['%s="%s"' % (k, v) for k, v in want.items() if k not in seen]
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".syschecker"
    with open(tmp, "w") as f:
        f.write("\n".join(lines) + "\n")
    os.chmod(tmp, 0o644)
    os.replace(tmp, path)


def _debian_keyboard(layout: str, variant: str, run_, root: str = "/") -> tuple:
    """Tastatur auf Debian/Ubuntu: die Konsole liest /etc/default/keyboard (console-setup). Cloud-Images haben
    console-setup oft nicht – dann ist die Datei nicht da und „localectl set-keymap“ scheitert („Access denied“).
    Deshalb: Datei selbst schreiben, console-setup bei Bedarf nachinstallieren, Belegung sofort anwenden."""
    path = os.path.join(root, "etc/default/keyboard")
    notes = []
    _write_keyboard(path, layout, variant)
    rc, out, err = run_(["localectl", "set-x11-keymap", layout, "pc105"] + ([variant] if variant else []), timeout=60)
    if rc != 0:
        notes.append("localectl: %s" % (err or out).strip()[:120])
    if root == "/" and not shutil.which("setupcon") and shutil.which("apt-get"):
        rc, out, err = run_(["env", "DEBIAN_FRONTEND=noninteractive", "apt-get", "install", "-y", "-q",
                             "-o", "DPkg::Lock::Timeout=600",
                             "-o", "Dpkg::Options::=--force-confold", "console-setup"], timeout=900)
        if rc == 0:
            notes.append("console-setup installiert")
            _write_keyboard(path, layout, variant)     # Paket-Einrichtung könnte die Datei neu geschrieben haben
        else:
            notes.append("console-setup nicht installiert: %s" % (err or out).strip()[-160:])
    if shutil.which("setupcon"):
        run_(["setupcon", "--force", "--save"], timeout=120)
    elif shutil.which("loadkeys"):
        run_(["loadkeys", layout + ("-" + variant if variant else "")], timeout=60)
    return 0, "Tastatur %s gesetzt (/etc/default/keyboard%s)" % (
        layout + ("-" + variant if variant else ""), ("; " + "; ".join(notes)) if notes else "")


def locale_set(params: dict, run_cmd=None, root: str = "/") -> tuple:
    """Sprache (LANG) und Tastaturbelegung aus dem Profil setzen (Job locale_set) – wichtig z. B. für die
    Anmeldung an der Proxmox-Konsole mit deutscher Tastatur."""
    run_ = run_cmd or run
    loc, kb = str(params.get("locale") or ""), str(params.get("keyboard") or "")
    if (loc and not LOCALE_RE.match(loc)) or (kb and not KEYBOARD_RE.match(kb)) or not (loc or kb):
        raise ValueError("Ungültige Sprache oder Tastatur")
    log, ok = [], True
    if loc:
        if shutil.which("locale-gen"):
            run_(["locale-gen", loc], timeout=300)
        rc, out, err = run_(["localectl", "set-locale", "LANG=%s" % loc], timeout=60)
        if rc != 0 and shutil.which("update-locale"):
            rc, out, err = run_(["update-locale", "LANG=%s" % loc], timeout=60)
        ok = ok and rc == 0
        log.append("Sprache %s gesetzt" % loc if rc == 0 else "Sprache %s: FEHLER – %s" % (loc, (err or out).strip()))
    if kb:
        layout, _, variant = kb.replace("_", "-").partition("-")
        debian = any(os.path.exists(os.path.join(root, p)) for p in ("etc/default/keyboard", "etc/debian_version"))
        if debian:                                      # Debian/Ubuntu: Konsole liest /etc/default/keyboard
            try:
                rc, text = _debian_keyboard(layout, variant, run_, root)
            except OSError as e:
                rc, text = 1, "Tastatur %s: FEHLER – %s" % (kb, e)
            log.append(text)
        else:
            rc, out, err = run_(["localectl", "set-keymap", kb], timeout=60)
            log.append("Tastatur %s gesetzt" % kb if rc == 0 else "Tastatur %s: FEHLER – %s" % (kb, (err or out).strip()))
        ok = ok and rc == 0
    return (0 if ok else 1), "\n".join(log) + "\n", ""


CLOUD_SUDOERS = "90-cloud-init-users"
HARDEN_ACTIONS = ("cloud_users", "cloud_sudo", "x11_off", "fwupd_off")
X11_DROPIN = "05-syschecker-hardening.conf"


def _usable_password(root: str, name: str) -> bool:
    sh = _shadow_fields(root, name)
    return bool(sh and len(sh) > 1 and sh[1] and not sh[1].startswith(("!", "*")))


def _cloud_sudo_cleanup(root: str, run_cmd) -> list:
    """/etc/sudoers.d/90-cloud-init-users: Cloud-Init gibt dem Standardbenutzer „sudo ohne Passwort für alles“.
    Eine Zeile fällt nur weg, wenn der Benutzer danach weiter Admin bleibt (syschecker-Regel oder Passwort +
    Admin-Gruppe) oder es ihn nicht mehr gibt – niemand verliert seinen Admin-Zugang."""
    path = os.path.join(root, "etc/sudoers.d", CLOUD_SUDOERS)
    if not os.path.exists(path):
        return ["%s gibt es nicht – nichts zu tun" % path]
    members = _group_members(root)
    keep, log = [], []
    for line in read_file(path).splitlines():
        rule = line.split("#", 1)[0].strip()
        if not rule:
            keep.append(line)
            continue
        name = rule.split()[0]
        if not _passwd_entry(root, name):
            log.append("Regel für %s entfernt (Benutzer gibt es nicht mehr)" % name)
        elif os.path.exists(os.path.join(root, "etc/sudoers.d", "90-syschecker-%s" % name)):
            log.append("Regel für %s entfernt (es gilt die syschecker-Regel)" % name)
        elif _usable_password(root, name) and any(name in members.get(g, []) for g in ADMIN_GROUPS):
            log.append("Regel für %s entfernt (sudo jetzt mit Passwort)" % name)
        else:
            keep.append(line)
            log.append("Regel für %s bleibt: der Benutzer hat kein Passwort – sonst wäre er kein Admin mehr. "
                       "Passwort setzen und erneut ausführen." % name)
    if any(l.split("#", 1)[0].strip() for l in keep):
        tmp = path + ".syschecker-tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o440)
        with os.fdopen(fd, "w") as fh:
            fh.write("\n".join(keep) + "\n")
        if root == "/" and shutil.which("visudo"):
            rc, _, err = run_cmd(["visudo", "-cf", tmp])
            if rc != 0:
                os.unlink(tmp)
                raise RuntimeError("sudoers-Prüfung fehlgeschlagen: %s" % err)
        os.replace(tmp, path)
    else:
        os.unlink(path)
        log.append("%s entfernt" % path)
    return log


def _x11_off(root: str, run_cmd) -> list:
    """X11Forwarding no – per Drop-in, wenn sshd_config die Dateien aus sshd_config.d zuerst einliest (Ubuntu,
    Debian 12+), sonst direkt in sshd_config. Mit sshd -t geprüft, bei Fehler alter Stand."""
    main = os.path.join(root, "etc/ssh/sshd_config")
    if not os.path.isfile(main):
        return ["kein SSH-Server – X11 nichts zu tun"]
    old = read_file(main)
    dropin = os.path.join(root, "etc/ssh/sshd_config.d", X11_DROPIN)
    old_dropin = read_file(dropin) if os.path.exists(dropin) else None
    if _includes_dropins(old):
        os.makedirs(os.path.dirname(dropin), exist_ok=True)
        with open(dropin, "w") as fh:
            fh.write("# von syschecker gesetzt (Grundschutz)\nX11Forwarding no\n")
        os.chmod(dropin, 0o644)
    else:
        new = re.sub(r"(?im)^\s*X11Forwarding\s+\S+\s*$", "X11Forwarding no", old)
        if not re.search(r"(?im)^X11Forwarding no$", new):
            new = "X11Forwarding no\n" + new
        with open(main, "w") as fh:
            fh.write(new)
    if root != "/":
        return ["X11Forwarding no gesetzt"]
    ensure_sshd_privsep_dir()
    rc, out, err = run_cmd([shutil.which("sshd") or "/usr/sbin/sshd", "-t", "-f", main], timeout=30)
    if rc != 0:
        with open(main, "w") as fh:
            fh.write(old)
        if old_dropin is None and os.path.exists(dropin):
            os.remove(dropin)
        elif old_dropin is not None:
            with open(dropin, "w") as fh:
                fh.write(old_dropin)
        raise RuntimeError("SSH-Konfiguration ungültig – alter Stand wiederhergestellt: %s" % (err or out))
    rc, msg = _reload_sshd(run_cmd)
    return ["X11Forwarding no gesetzt" + ("" if rc == 0 else " (sshd neu laden fehlgeschlagen: %s)" % msg)]


def _fwupd_off(run_cmd) -> list:
    """Firmware-Abgleich (fwupd-refresh.timer) auf VMs abschalten: eine VM hat keine Firmware zum Aktualisieren,
    der tägliche Abruf von LVFS scheitert dort oft (kein Internet, Proxy) und hinterlässt eine fehlgeschlagene Unit.
    Auf echter Hardware bleibt alles, wie es ist."""
    rc, out, _ = run_cmd(["systemd-detect-virt", "--vm"], timeout=30)
    virt = (out or "").strip()
    if rc != 0 or not virt or virt == "none":
        return ["Firmware-Abgleich (fwupd): echte Hardware – bleibt eingeschaltet"]
    rc, out, _ = run_cmd(["systemctl", "list-unit-files", "fwupd-refresh.timer", "--no-legend"], timeout=30)
    if "fwupd-refresh.timer" not in (out or ""):
        return ["Firmware-Abgleich (fwupd): nicht installiert – nichts zu tun"]
    run_cmd(["systemctl", "disable", "--now", "fwupd-refresh.timer"], timeout=60)
    run_cmd(["systemctl", "reset-failed", "fwupd-refresh.service"], timeout=30)
    return ["Firmware-Abgleich (fwupd-refresh) auf der VM (%s) abgeschaltet – VMs haben keine Firmware zum "
            "Aktualisieren" % virt]


# --------------------------------------------------------------------------
# CIS-Abgleich (OpenSCAP mit den CIS-Profilen von ComplianceAsCode) – nur lesend
# --------------------------------------------------------------------------

CIS_DIR = "/var/lib/syschecker/cis"
CIS_PACKAGES = {"apt": ["openscap-scanner"], "dnf": ["openscap-scanner"], "yum": ["openscap-scanner"],
                "zypper": ["openscap-utils"]}
CIS_RULE_PREFIX = "xccdf_org.ssgproject.content_rule_"
CIS_PROFILE_PREFIX = "xccdf_org.ssgproject.content_profile_"
_XCCDF = "{http://checklists.nist.gov/xccdf/1.2}"


def cis_parse(path: str) -> dict:
    """Ergebnis von `oscap xccdf eval --results` lesen: je Regel Titel, Ergebnis, Schwere und die Nummer(n) im
    CIS-Benchmark (Verweise auf cisecurity.org/benchmark). Speicherschonend per iterparse."""
    rules, results = {}, []
    out = {"score": None, "version": "", "profile": ""}
    for _ev, el in ElementTree.iterparse(path, events=("end",)):
        tag = el.tag
        if tag == _XCCDF + "Rule":
            refs = [r.text.strip() for r in el.findall(_XCCDF + "reference")
                    if r.text and "cisecurity.org/benchmark" in (r.get("href") or "")]
            title = el.find(_XCCDF + "title")
            rules[el.get("id")] = (" ".join((title.text or "").split()) if title is not None else "", refs)
            el.clear()
        elif tag == _XCCDF + "rule-result":
            res = el.find(_XCCDF + "result")
            results.append((el.get("idref") or "", (res.text or "").strip() if res is not None else "",
                            el.get("severity") or ""))
            el.clear()
        elif tag == _XCCDF + "score" and out["score"] is None:
            try:
                out["score"] = round(float(el.text), 1)
            except (TypeError, ValueError):
                pass
        elif tag == _XCCDF + "profile" and el.get("idref"):
            out["profile"] = el.get("idref").replace(CIS_PROFILE_PREFIX, "")
        elif tag == _XCCDF + "version" and not out["version"]:
            out["version"] = (el.text or "").strip()[:30]
        elif tag == _XCCDF + "Group":
            el.clear()
    items, counts = [], {}
    for rid, res, sev in results:
        if res == "notselected":
            continue
        counts[res] = counts.get(res, 0) + 1
        title, refs = rules.get(rid, ("", []))
        items.append({"id": rid.replace(CIS_RULE_PREFIX, "")[:120], "t": title[:200], "r": res[:20],
                      "s": sev[:10], "c": refs[:4]})
    out["counts"] = counts
    out["rules"] = items
    return out


def _cis_content(params: dict, client) -> tuple:
    """Datastream des Servers (gzip) holen bzw. aus dem Zwischenspeicher nehmen; Prüfsumme muss passen.
    -> (Pfad, Meldung) oder (None, Fehler)"""
    product, sha = params["product"], params["sha256"]
    path = os.path.join(CIS_DIR, "ssg-%s-%s-ds.xml" % (product, sha[:16]))
    if os.path.exists(path):
        with open(path, "rb") as f:
            if hashlib.sha256(f.read()).hexdigest() == sha:
                return path, "Prüfinhalt aus dem Zwischenspeicher (%s)\n" % os.path.basename(path)
    if client is None:
        return None, "kein Server für den Prüfinhalt"
    import gzip
    data = client.fetch("/api/v1/agent/cis/content/%s" % product, limit=80 * 1024 * 1024, auth=True)
    raw = gzip.decompress(data) if data[:2] == b"\x1f\x8b" else data
    if hashlib.sha256(raw).hexdigest() != sha:
        return None, "Prüfinhalt vom Server passt nicht zur Prüfsumme – abgebrochen"
    for name in listdir(CIS_DIR):              # ältere Stände dieses Produkts entfernen
        if name.startswith("ssg-%s-" % product) and name.endswith("-ds.xml"):
            try:
                os.remove(os.path.join(CIS_DIR, name))
            except OSError:
                pass
    tmp = path + ".tmp"
    with open(tmp, "wb") as f:
        f.write(raw)
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)
    return path, "Prüfinhalt geladen: %s (%d MB)\n" % (product, len(raw) // (1024 * 1024))


def cis_scan(params: dict, backend, client=None, job_id=None) -> tuple:
    """CIS-Abgleich: OpenSCAP (falls nötig installieren), Prüfinhalt vom Server, `oscap xccdf eval` mit niedriger
    Priorität, Ergebnis an den Server. Ändert am System nichts außer dem Paket openscap-scanner."""
    product, profile, sha = str(params.get("product") or ""), str(params.get("profile") or ""), \
        str(params.get("sha256") or "")
    if not re.match(r"^[a-z0-9]{3,20}$", product) or not re.match(r"^[a-z0-9_]{2,40}$", profile) or \
            not re.match(r"^[0-9a-f]{64}$", sha):
        return 2, "", "Ungültige Parameter für den CIS-Abgleich"
    out = ""
    oscap = shutil.which("oscap")
    if not oscap:
        pkgs = CIS_PACKAGES.get(backend.name)
        if not pkgs:
            return 1, out, "OpenSCAP fehlt und kann mit %s nicht installiert werden" % backend.name
        out += "OpenSCAP fehlt – installiere %s …\n" % " ".join(pkgs)
        backend.refresh()
        rc, o, e = backend.install(pkgs)
        out += o[-2000:]
        oscap = shutil.which("oscap")
        if not oscap:
            return rc or 1, out, (e or "")[-2000:] + "\nOpenSCAP konnte nicht installiert werden"
    try:
        os.makedirs(CIS_DIR, mode=0o700, exist_ok=True)
        path, msg = _cis_content(params, client)
    except (ApiError, OSError, ValueError, EOFError) as e:
        return 1, out, "Prüfinhalt nicht geladen: %s" % e
    out += msg
    if not path:
        return 1, out, msg
    results = os.path.join(CIS_DIR, "results.xml")
    cmd = ["nice", "-n", "19"] + (["ionice", "-c3"] if shutil.which("ionice") else []) + \
        [oscap, "xccdf", "eval", "--profile", CIS_PROFILE_PREFIX + profile, "--results", results, path]
    started = time.time()
    rc, o, e = run(cmd, timeout=max(600, min(int(params.get("timeout") or 5400), 14400)))
    if rc not in (0, 2) or not os.path.exists(results):    # 0 = alles erfüllt, 2 = mindestens eine Regel nicht
        return rc or 1, out + o[-3000:], (e or "")[-3000:] or "oscap ohne Ergebnis"
    try:
        data = cis_parse(results)
    finally:
        try:
            os.remove(results)
        except OSError:
            pass
    data.update(product=product, content_sha256=sha, duration=int(time.time() - started), job_id=job_id,
                scanner=(run([oscap, "--version"], timeout=30)[1].splitlines() or [""])[0][:80])
    c = data["counts"]
    out += "CIS-Abgleich %s (%s, Inhalt %s) in %d s: %d erfüllt, %d nicht erfüllt, %d nicht anwendbar, " \
           "%d nicht prüfbar, %d Fehler\n" % (profile, product, data["version"] or "?", data["duration"],
                                             c.get("pass", 0), c.get("fail", 0), c.get("notapplicable", 0),
                                             c.get("notchecked", 0), c.get("error", 0) + c.get("unknown", 0))
    if client is None:
        return 0, out, ""
    try:
        client.request("POST", "/api/v1/agent/cis", data)
    except (ApiError, OSError, ValueError) as ex:
        return 1, out, "Ergebnis nicht an den Server übertragen: %s" % ex
    return 0, out + "Ergebnis an syschecker übertragen.\n", ""


def linux_harden(params: dict, root: str = "/", run_cmd=None) -> tuple:
    """Grundschutz herstellen (Job linux_harden): cloud_users = Standardkonten des Cloud-Images löschen (ubuntu,
    debian …, nie die in keep genannten, nie den letzten Admin), cloud_sudo = NOPASSWD-Regel von Cloud-Init
    entfernen, x11_off = X11-Weiterleitung im SSH-Server aus, fwupd_off = Firmware-Abgleich auf VMs aus."""
    run_ = run_cmd or run
    actions = [a for a in params.get("actions") or [] if a in HARDEN_ACTIONS]
    if not actions:
        raise ValueError("Keine gültige Aktion (%s)" % ", ".join(HARDEN_ACTIONS))
    keep = {u for u in params.get("keep") or [] if isinstance(u, str)}
    log = []
    if "cloud_users" in actions:
        for name in params.get("users") or []:
            if not isinstance(name, str) or not USERNAME_RE.match(name) or name in keep:
                continue
            if not _passwd_entry(root, name):
                continue
            rc, out, err = remove_user({"name": name, "mode": "delete", "remove_home": True}, root, run_)
            if rc == 8:
                rc, out, err = remove_user({"name": name, "mode": "lock"}, root, run_)
            log.append((out or err or "").strip() or "%s: nichts zu tun" % name)
    if "cloud_sudo" in actions:
        log += _cloud_sudo_cleanup(root, run_)
    if "x11_off" in actions:
        log += _x11_off(root, run_)
    if "fwupd_off" in actions and root == "/":
        log += _fwupd_off(run_)
    return 0, "\n".join(log) + "\n", ""


def entry_ids(root: str, name: str):
    """(uid, gid) eines Benutzers aus /etc/passwd oder None."""
    for line in read_file(os.path.join(root, "etc/passwd")).splitlines():
        parts = line.split(":")
        if parts[0] == name and len(parts) >= 4 and parts[2].isdigit() and parts[3].isdigit():
            return int(parts[2]), int(parts[3])
    return None


def run_as_user(ids, func) -> bool:
    """func() in einem Kindprozess mit den Rechten des Benutzers ausführen (uid/gid, ohne Zusatzgruppen)."""
    uid, gid = ids
    pid = os.fork()
    if pid == 0:                                     # Kindprozess
        code = 1
        try:
            os.setgroups([])
            os.setgid(gid)
            os.setuid(uid)
            os.umask(0o077)
            func()
            code = 0
        except BaseException as e:                   # noqa: B036 – im Kind alles abfangen, nie zurückkehren
            try:
                sys.stderr.write("[syschecker-agent] %s\n" % e)
            except Exception:
                pass
        finally:
            os._exit(code)
    _, status = os.waitpid(pid, 0)
    return os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0


# --------------------------------------------------------------------------
# Netzwerk anwenden mit automatischer Rückabwicklung (Job network_apply)
# --------------------------------------------------------------------------

NET_BACKUP_DIR = "/var/lib/syschecker/net-backup"
NET_PENDING = "/var/lib/syschecker/net-pending.json"
NET_CONFIRM_TIMEOUT = 90


def default_interface() -> str:
    for r in parse_proc_routes(read_file("/proc/net/route")):
        if r["dst"] == "default":
            return r["dev"]
    for _, name in socket.if_nameindex():
        if name != "lo" and os.path.exists("/sys/class/net/%s/device" % name):
            return name
    return ""


def detect_net_backend() -> str:
    if os.path.isdir("/etc/netplan") and shutil.which("netplan"):
        return "netplan"
    if shutil.which("nmcli"):
        rc, out, _ = run(["nmcli", "-t", "-f", "RUNNING", "general"], timeout=15)
        if rc == 0 and out.strip() == "running":
            return "networkmanager"
    if os.path.isfile("/etc/network/interfaces") and shutil.which("ifup"):
        return "ifupdown"
    if os.path.isdir("/etc/systemd/network") and shutil.which("networkctl") and \
            run(["systemctl", "is-active", "systemd-networkd"], timeout=15)[0] == 0:
        return "networkd"
    return ""


def render_networkd(net: dict, iface: str) -> dict:
    """systemd-networkd: .network/.netdev-Dateien (Arch Linux u. a.)."""
    v4, v6 = net["ipv4"], net["ipv6"]
    files = {}
    target = iface
    if net.get("vlan"):
        target = "%s.%d" % (iface, net["vlan"])
        files["60-syschecker-%s.netdev" % target] = (
            "# von syschecker erzeugt\n[NetDev]\nName=%s\nKind=vlan\n\n[VLAN]\nId=%d\n" % (target, net["vlan"]))
        base = ["# von syschecker erzeugt", "[Match]", "Name=%s" % iface, "", "[Network]", "VLAN=%s" % target,
                "LinkLocalAddressing=no", "IPv6AcceptRA=no"]
        if net.get("mtu"):
            base += ["", "[Link]", "MTUBytes=%d" % net["mtu"]]
        files["60-syschecker-%s.network" % iface] = "\n".join(base) + "\n"
    dhcp = {(True, True): "yes", (True, False): "ipv4", (False, True): "ipv6"}.get(
        (v4["mode"] == "dhcp", v6["mode"] == "dhcp"), "no")
    lines = ["# von syschecker erzeugt", "[Match]", "Name=%s" % target, "", "[Network]", "DHCP=%s" % dhcp]
    if v6["mode"] == "off":
        lines += ["LinkLocalAddressing=no", "IPv6AcceptRA=no"]
    else:
        lines.append("IPv6AcceptRA=yes")
    if v4["mode"] == "static":
        lines.append("Address=%s" % v4["address"])
        if v4.get("gateway"):
            lines.append("Gateway=%s" % v4["gateway"])
    if v6["mode"] == "static":
        lines.append("Address=%s" % v6["address"])
        if v6.get("gateway"):
            lines.append("Gateway=%s" % v6["gateway"])
    for d in net.get("dns") or []:
        lines.append("DNS=%s" % d)
    if net.get("search"):
        lines.append("Domains=%s" % " ".join(net["search"]))
    if net.get("dns") and dhcp in ("yes", "ipv4"):
        lines += ["", "[DHCPv4]", "UseDNS=no"]          # eigene DNS-Server statt der per DHCP verteilten
    if net.get("dns") and dhcp in ("yes", "ipv6"):
        lines += ["", "[DHCPv6]", "UseDNS=no"]
    if net.get("mtu") and not net.get("vlan"):
        lines += ["", "[Link]", "MTUBytes=%d" % net["mtu"]]
    files["61-syschecker-%s.network" % target] = "\n".join(lines) + "\n"
    return files


def _yaml_scalar(v) -> str:
    if v is None:
        return "null"
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (int, float)):
        return str(v)
    s = str(v)
    return '"%s"' % s.replace("\\", "\\\\").replace('"', '\\"')


def to_yaml(data, indent: int = 0) -> str:
    """Minimaler YAML-Emitter (nur dict/list/Skalare) – der Agent hat keine Abhängigkeiten."""
    pad = "  " * indent
    out = []
    if isinstance(data, dict):
        for k, v in data.items():
            if isinstance(v, (dict, list)) and v:
                out.append("%s%s:" % (pad, k))
                out.append(to_yaml(v, indent + 1))
            elif isinstance(v, list):
                out.append("%s%s: []" % (pad, k))
            elif isinstance(v, dict):
                out.append("%s%s: {}" % (pad, k))
            else:
                out.append("%s%s: %s" % (pad, k, _yaml_scalar(v)))
    elif isinstance(data, list):
        for item in data:
            if isinstance(item, dict):
                first = True
                for k, v in item.items():
                    prefix = pad + ("- " if first else "  ")
                    first = False
                    if isinstance(v, (dict, list)) and v:
                        out.append("%s%s:" % (prefix, k))
                        out.append(to_yaml(v, indent + 2))
                    else:
                        out.append("%s%s: %s" % (prefix, k, "[]" if isinstance(v, list) else
                                                 "{}" if isinstance(v, dict) else _yaml_scalar(v)))
            else:
                out.append("%s- %s" % (pad, _yaml_scalar(item)))
    return "\n".join(out)


def render_netplan(net: dict, iface: str, renderer: str = "networkd", mac: str = "", keep: dict = None) -> str:
    """``mac``: Karte über die MAC binden und den Namen festschreiben (match + set-name). Ubuntu-Cloud-Images
    benennen die Karte über 50-cloud-init.yaml um (ens18 -> eth0) – ohne diese Angabe hieße sie nach dem
    Abschalten der cloud-init-Datei beim nächsten Boot wieder ens18 und bekäme keine IP.
    ``keep``: Einträge anderer Karten aus den bisherigen Dateien ({Abschnitt: {ID: Konfiguration}}), die
    unverändert weiter gelten."""
    eth = {}
    if mac:
        eth["match"] = {"macaddress": mac}
        eth["set-name"] = iface
    if net.get("mtu"):
        eth["mtu"] = net["mtu"]
    cfg = {"network": {"version": 2, "renderer": renderer, "ethernets": {iface: eth}}}
    for section, entries in (keep or {}).items():
        cfg["network"].setdefault(section, {}).update(entries)
    target = eth
    if net.get("vlan"):
        eth.update({"dhcp4": False, "dhcp6": False, "link-local": []})
        vlan = {"id": net["vlan"], "link": iface}
        cfg["network"].setdefault("vlans", {})["%s.%d" % (iface, net["vlan"])] = vlan
        target = vlan
    v4, v6 = net["ipv4"], net["ipv6"]
    target["dhcp4"] = v4["mode"] == "dhcp"
    target["dhcp6"] = v6["mode"] == "dhcp"
    if v6["mode"] == "off":
        target["link-local"] = []
        target["accept-ra"] = False
    else:
        target["accept-ra"] = True
    addresses, routes = [], []
    if v4["mode"] == "static":
        addresses.append(v4["address"])
        if v4.get("gateway"):
            routes.append({"to": "default", "via": v4["gateway"]})
    if v6["mode"] == "static":
        addresses.append(v6["address"])
        if v6.get("gateway"):
            routes.append({"to": "default", "via": v6["gateway"]})
    if addresses:
        target["addresses"] = addresses
    if routes:
        target["routes"] = routes
    ns = {}
    if net.get("dns"):
        ns["addresses"] = net["dns"]
    if net.get("search"):
        ns["search"] = net["search"]
    if ns:
        target["nameservers"] = ns
    if net.get("dns"):
        # eigene DNS-Server statt der per DHCP verteilten (sonst fragt das System beide)
        if target["dhcp4"]:
            target["dhcp4-overrides"] = {"use-dns": False}
        if target["dhcp6"]:
            target["dhcp6-overrides"] = {"use-dns": False}
    return "# von syschecker erzeugt\n" + to_yaml(cfg) + "\n"


def render_nm_keyfiles(net: dict, iface: str) -> dict:
    """NetworkManager-Keyfiles: {Dateiname: Inhalt}."""
    files = {}
    v4, v6 = net["ipv4"], net["ipv6"]

    def ip_sections():
        s = "[ipv4]\n"
        if v4["mode"] == "static":
            s += "method=manual\naddress1=%s%s\n" % (v4["address"], ("," + v4["gateway"]) if v4.get("gateway") else "")
        else:
            s += "method=auto\n"
        if net.get("dns"):
            s += "dns=%s;\nignore-auto-dns=true\n" % ";".join(d for d in net["dns"] if ":" not in d)
        if net.get("search"):
            s += "dns-search=%s;\n" % ";".join(net["search"])
        s += "\n[ipv6]\n"
        s += {"off": "method=disabled\n", "auto": "method=auto\n", "dhcp": "method=dhcp\n"}.get(v6["mode"], "")
        if v6["mode"] == "static":
            s += "method=manual\naddress1=%s%s\n" % (v6["address"], ("," + v6["gateway"]) if v6.get("gateway") else "")
        dns6 = [d for d in net.get("dns") or [] if ":" in d]
        if dns6:
            s += "dns=%s;\n" % ";".join(dns6)
        return s

    mtu = "mtu=%d\n" % net["mtu"] if net.get("mtu") else ""
    if net.get("vlan"):
        files["syschecker-%s.nmconnection" % iface] = (
            "[connection]\nid=syschecker-%s\ntype=ethernet\ninterface-name=%s\nautoconnect=true\n"
            "autoconnect-priority=100\n\n[ethernet]\n%s\n[ipv4]\nmethod=disabled\n\n[ipv6]\nmethod=disabled\n"
            % (iface, iface, mtu))
        vname = "%s.%d" % (iface, net["vlan"])
        files["syschecker-%s.nmconnection" % vname] = (
            "[connection]\nid=syschecker-%s\ntype=vlan\ninterface-name=%s\nautoconnect=true\n"
            "autoconnect-priority=100\n\n[vlan]\nid=%d\nparent=%s\n\n%s"
            % (vname, vname, net["vlan"], iface, ip_sections()))
    else:
        files["syschecker-%s.nmconnection" % iface] = (
            "[connection]\nid=syschecker-%s\ntype=ethernet\ninterface-name=%s\nautoconnect=true\n"
            "autoconnect-priority=100\n\n[ethernet]\n%s\n%s" % (iface, iface, mtu, ip_sections()))
    return files


def render_ifupdown(net: dict, iface: str) -> str:
    v4, v6 = net["ipv4"], net["ipv6"]
    name = "%s.%d" % (iface, net["vlan"]) if net.get("vlan") else iface
    lines = ["# von syschecker erzeugt", "source /etc/network/interfaces.d/*", "", "auto lo", "iface lo inet loopback", ""]
    if net.get("vlan"):
        lines += ["auto %s" % iface, "iface %s inet manual" % iface, ""]
    lines.append("auto %s" % name)
    if v4["mode"] == "static":
        lines.append("iface %s inet static" % name)
        lines.append("    address %s" % v4["address"])
        if v4.get("gateway"):
            lines.append("    gateway %s" % v4["gateway"])
    else:
        lines.append("iface %s inet dhcp" % name)
    if net.get("vlan"):
        lines.append("    vlan-raw-device %s" % iface)
    if net.get("mtu"):
        lines.append("    mtu %d" % net["mtu"])
    if net.get("dns"):
        lines.append("    dns-nameservers %s" % " ".join(net["dns"]))
    if net.get("search"):
        lines.append("    dns-search %s" % " ".join(net["search"]))
    if v6["mode"] == "static":
        lines += ["", "iface %s inet6 static" % name, "    address %s" % v6["address"]]
        if v6.get("gateway"):
            lines.append("    gateway %s" % v6["gateway"])
    elif v6["mode"] == "dhcp":
        lines += ["", "iface %s inet6 dhcp" % name]
    elif v6["mode"] == "auto":
        lines += ["", "iface %s inet6 auto" % name]
    return "\n".join(lines) + "\n"


def _net_files(backend: str) -> list:
    if backend == "netplan":
        d = "/etc/netplan"
        return [os.path.join(d, f) for f in sorted(os.listdir(d)) if f.endswith(".yaml")] if os.path.isdir(d) else []
    if backend == "ifupdown":
        return ["/etc/network/interfaces"]
    if backend == "networkmanager":
        d = "/etc/NetworkManager/system-connections"
        return [os.path.join(d, f) for f in sorted(os.listdir(d))] if os.path.isdir(d) else []
    if backend == "networkd":
        d = "/etc/systemd/network"
        return [os.path.join(d, f) for f in sorted(os.listdir(d)) if f.endswith((".network", ".netdev"))]
    return []


def _backup_net(backend: str) -> dict:
    if os.path.isdir(NET_BACKUP_DIR):
        shutil.rmtree(NET_BACKUP_DIR)
    os.makedirs(NET_BACKUP_DIR, mode=0o700)
    saved = {}
    for path in _net_files(backend):
        dest = os.path.join(NET_BACKUP_DIR, path.strip("/").replace("/", "__"))
        shutil.copy2(path, dest)
        saved[path] = dest
    active = ""
    if backend == "networkmanager":
        rc, out, _ = run(["nmcli", "-t", "-f", "NAME", "connection", "show", "--active"], timeout=15)
        active = out.split("\n")[0].strip() if rc == 0 else ""
    return {"files": saved, "nm_active": active}


def _apply(backend: str) -> tuple:
    if backend == "netplan":
        return run(["netplan", "apply"], timeout=120)
    if backend == "networkmanager":
        run(["nmcli", "connection", "reload"], timeout=60)
        rc, out, err = run(["nmcli", "-t", "-f", "NAME", "connection", "show"], timeout=30)
        names = [n for n in out.split("\n") if n.startswith("syschecker-")]
        result = (0, "", "")
        for n in sorted(names, key=len):  # erst Ethernet, dann VLAN
            result = run(["nmcli", "connection", "up", n], timeout=90)
        return result
    if backend == "ifupdown":
        return run(["systemctl", "restart", "networking"], timeout=120)
    if backend == "networkd":
        # Neustart statt reload: entfernt auch nicht mehr konfigurierte VLAN-Geräte zuverlässig
        return run(["systemctl", "restart", "systemd-networkd"], timeout=120)
    return 1, "", "kein unterstütztes Netzwerk-Backend"


# --------------------------------------------------------------------------
# Zusätzliche Netzwerkkarten: eigene Datei je Karte, die Hauptkarte bleibt unberührt
# --------------------------------------------------------------------------

MAC_RE = re.compile(r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$")


def iface_for_mac(mac: str, sysfs: str = "/sys/class/net") -> str:
    try:
        names = sorted(os.listdir(sysfs))
    except OSError:
        return ""
    for name in names:
        if read_file(os.path.join(sysfs, name, "address")).strip().lower() == mac.lower():
            return name
    return ""


def render_extra_nic(backend: str, net: dict, iface: str) -> dict:
    """Pfad -> Inhalt nur für diese Karte (keine anderen Dateien deaktivieren)."""
    if backend == "netplan":
        nm = shutil.which("nmcli") and run(["systemctl", "is-active", "NetworkManager"], timeout=15)[0] == 0
        return {"/etc/netplan/61-syschecker-%s.yaml" % iface: render_netplan(net, iface,
                                                                           "NetworkManager" if nm else "networkd",
                                                                           nic_mac(iface))}
    if backend == "networkmanager":
        return {os.path.join("/etc/NetworkManager/system-connections", n): c
                for n, c in render_nm_keyfiles(net, iface).items()}
    if backend == "networkd":
        return {os.path.join("/etc/systemd/network", n): c for n, c in render_networkd(net, iface).items()}
    if backend == "ifupdown":
        body = render_ifupdown(net, iface).split("iface lo inet loopback\n", 1)[-1].lstrip("\n")
        return {"/etc/network/interfaces.d/syschecker-%s" % iface: "# von syschecker erzeugt\n" + body}
    raise ValueError("Unbekanntes Backend %s" % backend)


def _apply_extra(backend: str, iface: str, net: dict, down: bool = False) -> tuple:
    name = "%s.%d" % (iface, net["vlan"]) if net.get("vlan") else iface
    if backend == "netplan":
        return run(["netplan", "apply"], timeout=120)
    if backend == "networkmanager":
        run(["nmcli", "connection", "reload"], timeout=60)
        if down:
            return 0, "", ""
        result = run(["nmcli", "connection", "up", "syschecker-%s" % iface], timeout=90)
        if net.get("vlan"):
            result = run(["nmcli", "connection", "up", "syschecker-%s" % name], timeout=90)
        return result
    if backend == "networkd":
        return run(["networkctl", "reload"], timeout=60)
    if backend == "ifupdown":
        return run(["ifdown" if down else "ifup", name], timeout=120)
    return 1, "", "kein unterstütztes Netzwerk-Backend"


def nic_apply(params: dict, cfg: dict, state: dict, backend: str = None, confirm=None, wait: int = 60) -> tuple:
    """Zusätzliche Karte (per MAC oder Name) konfigurieren. Ist der Server danach nicht erreichbar, wird die
    Datei wieder entfernt. Neue (gerade eingesteckte) Karten: bis zu 60 s warten, bis sie auftauchen."""
    backend = backend or detect_net_backend()
    if not backend:
        return 1, "", "Kein unterstütztes Netzwerk-Backend gefunden"
    net = validate_net(params.get("network") or {})
    mac = str(params.get("mac") or "").lower()
    iface = str(params.get("interface") or "")
    deadline = time.time() + wait
    while mac and not iface:
        if not MAC_RE.match(mac):
            return 2, "", "Ungültige MAC-Adresse"
        iface = iface_for_mac(mac)
        if iface or time.time() > deadline:
            break
        time.sleep(3)
    if not iface or not IFACE_RE.match(iface):
        return 1, "", "Netzwerkkarte %s nicht gefunden" % (mac or iface or "?")
    if iface == default_interface():
        return 2, "", "%s ist die Hauptkarte – die ändert „Netzwerk anwenden“ (Soll-Zustand)" % iface
    files = render_extra_nic(backend, net, iface)
    old = {p: read_file(p) if os.path.exists(p) else None for p in files}
    for path, content in files.items():
        os.makedirs(os.path.dirname(path), exist_ok=True)
        fd = os.open(path + ".syschecker-tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC,
                     0o644 if backend == "ifupdown" else 0o600)
        with os.fdopen(fd, "w") as fh:
            fh.write(content)
        os.replace(path + ".syschecker-tmp", path)
    rc, out, err = _apply_extra(backend, iface, net)
    log_lines = ["Backend: %s, Karte: %s%s" % (backend, iface, " (MAC %s)" % mac if mac else ""),
                 "Konfiguration angewendet (rc=%s)" % rc]
    if (confirm or (lambda: wait_for_server(cfg, state)))():
        return 0, "\n".join(log_lines) + "\nServer weiter erreichbar – Konfiguration bleibt\n", err if rc else ""
    for path, content in old.items():
        if content is None:
            if os.path.exists(path):
                os.unlink(path)
        else:
            with open(path, "w") as fh:
                fh.write(content)
    _apply_extra(backend, iface, net)
    return 1, "\n".join(log_lines) + "\n", "Server danach nicht erreichbar – Änderung zurückgenommen"


def nic_remove(params: dict, backend: str = None) -> tuple:
    """Von syschecker angelegte Konfiguration einer zusätzlichen Karte entfernen."""
    backend = backend or detect_net_backend()
    iface = str(params.get("interface") or "") or iface_for_mac(str(params.get("mac") or "").lower())
    if not iface or not IFACE_RE.match(iface):
        return 0, "Karte nicht (mehr) vorhanden – nichts zu tun\n", ""
    patterns = ["/etc/netplan/61-syschecker-%s.yaml" % iface,
                "/etc/NetworkManager/system-connections/syschecker-%s*.nmconnection" % iface,
                "/etc/systemd/network/6[01]-syschecker-%s*" % iface,
                "/etc/network/interfaces.d/syschecker-%s" % iface]
    import glob
    removed = [p for pat in patterns for p in glob.glob(pat)]
    if backend == "ifupdown":
        _apply_extra(backend, iface, {}, down=True)
    for p in removed:
        os.unlink(p)
    if backend and backend != "ifupdown":
        _apply_extra(backend, iface, {}, down=True)
    return 0, "Konfiguration für %s entfernt (%d Datei(en))\n" % (iface, len(removed)), ""


NET_HOST_RE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9-]{0,62})(\.[A-Za-z0-9]([A-Za-z0-9-]{0,62}))*\.?$")


def validate_net(net: dict) -> dict:
    """Netzwerk-Parameter prüfen, BEVOR irgendeine Datei angefasst wird (der Server prüft ebenfalls – der Agent
    läuft als root und vertraut ihm nicht blind). Wirft ValueError."""
    import ipaddress
    if not isinstance(net, dict):
        raise ValueError("Netzwerk-Parameter fehlen")
    out = {"interface": str(net.get("interface") or ""), "vlan": None, "mtu": None, "dns": [], "search": []}
    if out["interface"] and not IFACE_RE.match(out["interface"]):
        raise ValueError("Ungültiger Schnittstellenname")
    for key, lo, hi in (("vlan", 1, 4094), ("mtu", 576, 9216)):
        val = net.get(key)
        if val not in (None, "", 0):
            if not isinstance(val, int) or isinstance(val, bool) or not lo <= val <= hi:
                raise ValueError("%s muss eine Zahl zwischen %d und %d sein" % (key, lo, hi))
            out[key] = val
    for fam, modes, cls in (("ipv4", ("dhcp", "static"), ipaddress.IPv4Interface),
                            ("ipv6", ("off", "auto", "dhcp", "static"), ipaddress.IPv6Interface)):
        v = net.get(fam) or {}
        if not isinstance(v, dict):
            raise ValueError("%s: ungültig" % fam)
        mode = v.get("mode") or ("dhcp" if fam == "ipv4" else "auto")
        if mode not in modes:
            raise ValueError("%s: Modus %s unbekannt" % (fam, mode))
        entry = {"mode": mode, "address": "", "gateway": ""}
        if mode == "static":
            addr = str(v.get("address") or "")
            if "/" not in addr:
                raise ValueError("%s: Adresse mit Präfix angeben" % fam)
            entry["address"] = str(cls(addr).with_prefixlen)          # ValueError bei Unsinn/Zeilenumbruch
            if v.get("gateway"):
                entry["gateway"] = str(cls(str(v["gateway"]) + ("/32" if fam == "ipv4" else "/128")).ip)
        out[fam] = entry
    for d in net.get("dns") or []:
        out["dns"].append(str(ipaddress.ip_address(str(d))))
    for d in net.get("search") or []:
        if not NET_HOST_RE.match(str(d)) or len(str(d)) > 253:
            raise ValueError("Ungültige Suchdomain: %r" % d)
        out["search"].append(str(d))
    return out


NETPLAN_MAIN = "/etc/netplan/60-syschecker.yaml"
NETPLAN_SECTIONS = ("ethernets", "vlans", "bonds", "bridges", "wifis", "tunnels", "vrfs", "modems",
                    "nm-devices", "dummy-devices", "virtual-ethernets")


def nic_mac(iface: str, sysfs: str = "/sys/class/net") -> str:
    """MAC einer echten (bzw. virtuellen VM-)Netzwerkkarte; leer für Bridges, Bonds, VLANs usw."""
    if not os.path.exists(os.path.join(sysfs, iface, "device")):
        return ""
    mac = read_file(os.path.join(sysfs, iface, "address")).strip().lower()
    return mac if MAC_RE.match(mac) and mac != "00:00:00:00:00:00" else ""


def netplan_keep(iface: str, paths: list) -> dict:
    """Aus den bisherigen netplan-Dateien alles übernehmen, was nicht die Hauptkarte ist (weitere Karten, die
    cloud-init oder jemand anderes eingerichtet hat) – die Dateien werden danach abgeschaltet.
    Ohne python3-yaml (auf Ubuntu immer da, netplan braucht es): {}."""
    try:
        import yaml
    except ImportError:
        return {}
    keep, main_ids = {}, {iface}
    docs = []
    for path in paths:
        try:
            with open(path) as fh:
                docs.append((yaml.safe_load(fh) or {}).get("network") or {})
        except (OSError, ValueError, AttributeError, yaml.YAMLError):
            continue
    for netw in docs:
        for nid, conf in (netw.get("ethernets") or {}).items():
            if (conf or {}).get("set-name") == iface or nid == iface:
                main_ids.add(nid)
    for netw in docs:
        for section in NETPLAN_SECTIONS:
            for nid, conf in (netw.get(section) or {}).items():
                conf = conf or {}
                if nid in main_ids or conf.get("set-name") in main_ids:
                    continue
                if section == "vlans" and conf.get("link") in main_ids:
                    continue                      # VLANs der Hauptkarte legt der Bauplan fest
                keep.setdefault(section, {})[nid] = conf
    return keep


def render_net_config(backend: str, net: dict, iface: str) -> dict:
    """Pfad -> Inhalt der neuen Konfiguration (ohne etwas zu schreiben)."""
    if backend == "netplan":
        nm = shutil.which("nmcli") and run(["systemctl", "is-active", "NetworkManager"], timeout=15)[0] == 0
        keep = netplan_keep(iface, [p for p in _net_files("netplan") if p != NETPLAN_MAIN
                                    and not os.path.basename(p).startswith("61-syschecker-")])
        return {NETPLAN_MAIN: render_netplan(net, iface, "NetworkManager" if nm else "networkd", nic_mac(iface),
                                             keep)}
    if backend == "networkmanager":
        return {os.path.join("/etc/NetworkManager/system-connections", name): content
                for name, content in render_nm_keyfiles(net, iface).items()}
    if backend == "ifupdown":
        return {"/etc/network/interfaces": render_ifupdown(net, iface)}
    if backend == "networkd":
        return {os.path.join("/etc/systemd/network", name): content
                for name, content in render_networkd(net, iface).items()}
    raise ValueError("Unbekanntes Backend %s" % backend)


def write_net_config(backend: str, files: dict, pending: dict) -> None:
    """Schreibt die vorbereiteten Dateien; merkt in pending, was umbenannt/angelegt wurde (für restore_net)."""
    pending.setdefault("written", [])
    pending.setdefault("disabled", [])
    if backend in ("netplan", "networkd"):
        for path in _net_files(backend):
            if path in files:
                continue                     # eigene Datei aus einem früheren Lauf wird einfach überschrieben
            if backend == "netplan" and os.path.basename(path).startswith("61-syschecker-"):
                continue                     # Zusatzkarten von syschecker bleiben (eigene Datei je Karte)
            os.rename(path, path + ".syschecker-disabled")
            pending["disabled"].append(path)
            save_state(NET_PENDING, pending)
    if backend == "networkmanager":
        os.makedirs("/etc/NetworkManager/system-connections", exist_ok=True)
    for path, content in files.items():
        tmp = path + ".syschecker-tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600 if backend != "ifupdown" else 0o644)
        with os.fdopen(fd, "w") as fh:
            fh.write(content)
        os.replace(tmp, path)
        if path not in (pending.get("files") or {}):
            pending["written"].append(path)
    if os.path.isdir("/etc/cloud/cloud.cfg.d"):
        # cloud-init soll das Netz nicht neu schreiben (z. B. wenn sich die Instanz-ID der VM ändert)
        cloud_cfg = "/etc/cloud/cloud.cfg.d/99-syschecker-network.cfg"
        if not os.path.exists(cloud_cfg):
            with open(cloud_cfg, "w") as fh:
                fh.write("network: {config: disabled}\n")
            pending["written"].append(cloud_cfg)
    save_state(NET_PENDING, pending)


def restore_net(pending: dict) -> tuple:
    """Genau das zurücknehmen, was diese Änderung gemacht hat: angelegte Dateien löschen, umbenannte
    zurückbenennen, überschriebene aus der Sicherung holen."""
    backend = pending["backend"]
    for path in pending.get("written") or []:
        if os.path.exists(path):
            os.unlink(path)
    for path in pending.get("disabled") or []:
        if os.path.exists(path + ".syschecker-disabled"):
            os.rename(path + ".syschecker-disabled", path)
    for orig, backup in (pending.get("files") or {}).items():
        if os.path.exists(backup):
            shutil.copy2(backup, orig)
    rc = _apply(backend)
    if backend == "networkmanager" and pending.get("nm_active"):
        rc = run(["nmcli", "connection", "up", pending["nm_active"]], timeout=90)
    return rc


def wait_for_server(cfg: dict, state: dict, timeout: int = NET_CONFIRM_TIMEOUT) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            Client(cfg, state).request("GET", "/api/v1/agent/ping")
            return True
        except (ApiError, urllib.error.URLError, OSError):
            time.sleep(5)
    return False


def apply_network(net: dict, cfg: dict, state: dict, backend: str = None, confirm=None) -> tuple:
    """Schreibt die Netzwerkkonfiguration, wendet sie an und rollt zurück, wenn der Server danach nicht
    innerhalb von 90 s erreichbar ist. Liefert (rc, ausgabe, fehler)."""
    backend = backend or detect_net_backend()
    if not backend:
        if run(["systemctl", "is-active", "wicked"], timeout=15)[0] == 0:
            return 1, "", ("wicked (SLES/openSUSE Leap 15) wird nicht unterstützt – NetworkManager verwenden "
                           "oder das Netzwerk dort manuell setzen")
        return 1, "", "Kein unterstütztes Netzwerk-Backend gefunden (netplan, NetworkManager, ifupdown, networkd)"
    try:
        net = validate_net(net)
    except ValueError as e:
        return 2, "", "Ungültige Netzwerk-Parameter: %s" % e
    iface = net.get("interface") or default_interface()
    if not iface or not IFACE_RE.match(iface):
        return 1, "", "Netzwerkkarte konnte nicht bestimmt werden"
    try:
        files = render_net_config(backend, net, iface)     # erst alles vorbereiten, dann Dateien anfassen
    except (ValueError, KeyError, TypeError) as e:
        return 2, "", "Konfiguration konnte nicht erzeugt werden: %s" % e
    pending = _backup_net(backend)
    pending.update({"backend": backend, "deadline": time.time() + NET_CONFIRM_TIMEOUT + 60, "iface": iface,
                    "written": [], "disabled": []})
    save_state(NET_PENDING, pending)  # falls der Agent abstürzt/neu startet: Rückabwicklung beim Start
    try:
        write_net_config(backend, files, pending)
    except OSError as e:
        restore_net(pending)
        os.unlink(NET_PENDING)
        return 1, "", "Schreiben fehlgeschlagen, vorherige Konfiguration wiederhergestellt: %s" % e
    rc, out, err = _apply(backend)
    log = ["Backend: %s, Schnittstelle: %s" % (backend, iface), "Konfiguration angewendet (rc=%s)" % rc]
    ok = (confirm or (lambda: wait_for_server(cfg, state)))()
    if ok:
        os.unlink(NET_PENDING)
        log.append("Server nach Änderung erreichbar – Konfiguration bleibt aktiv")
        return 0, "\n".join(log) + "\n" + out, err
    log.append("Server nach %d s nicht erreichbar – stelle vorherige Konfiguration wieder her" % NET_CONFIRM_TIMEOUT)
    restore_net(pending)
    os.unlink(NET_PENDING)
    return 1, "\n".join(log) + "\n", "Netzwerkänderung zurückgerollt"


def recover_pending_network(cfg: dict, state: dict) -> None:
    """Beim Agent-Start: unbestätigte Netzwerkänderung prüfen und ggf. zurückrollen."""
    pending = load_state(NET_PENDING)
    if not pending:
        return
    if wait_for_server(cfg, state, timeout=60):
        log("Netzwerkänderung nach Neustart bestätigt")
    else:
        log("Netzwerkänderung nicht bestätigt – rolle zurück")
        restore_net(pending)
    try:
        os.unlink(NET_PENDING)
    except OSError:
        pass


IFACE_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,15}$")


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


def drop_old_images(client, before: set) -> str:
    """Nach einem Compose-Update die abgelösten Images dieses Projekts löschen – sonst wächst die Platte mit jedem
    Update. Nur solche ohne Namen, die kein Container mehr nutzt (sonst lehnt Docker das Löschen ab)."""
    out = ""
    try:
        used = {c.get("ImageID") for c in client.get("/containers/json?all=1") or []}
        for img in client.get("/images/json") or []:
            tags = [t for t in img.get("RepoTags") or [] if t != "<none>:<none>"]
            if img.get("Id") in before and img.get("Id") not in used and not tags:
                status, _ = client.request("DELETE", "/images/" + img["Id"], timeout=300)
                if status == 200:
                    out += "Altes Image %s entfernt (%d MB)\n" % (img["Id"][7:19], (img.get("Size") or 0) // 1048576)
    except (OSError, RuntimeError, http.client.HTTPException) as e:
        log("Alte Images nicht entfernt: %s" % e)
    return out


def docker_job(jtype: str, params: dict, config: dict) -> tuple:
    path = find_docker_socket(config)
    if not path and jtype == "image_prune":
        return 0, "Kein Docker/Podman auf diesem Host – nichts zu entfernen.\n", ""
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
        if rc2 == 0:
            out2 += drop_old_images(client, {c.get("ImageID") for c in containers})
        return rc2, out1 + out2, err1 + err2
    raise ValueError("Unbekannter Docker-Job: %s" % jtype)


# --------------------------------------------------------------------------
# Automatische Updates des Betriebssystems (unattended-upgrades, dnf-automatic)
# --------------------------------------------------------------------------

APT_AUTO_FILE = "/etc/apt/apt.conf.d/52syschecker-auto-upgrades"
DNF_TIMERS = ("dnf-automatic.timer", "dnf-automatic-install.timer", "dnf5-automatic.timer")


def get_autoupdate(backend: PackageBackend) -> dict:
    """{"tool": "unattended-upgrades"|"dnf-automatic"|"", "enabled": bool|None, "detail": str}"""
    if backend.name == "apt":
        if not os.path.exists("/usr/bin/unattended-upgrade"):
            return {"tool": "", "enabled": False, "detail": "unattended-upgrades nicht installiert"}
        rc, out, _ = run(["apt-config", "dump", "APT::Periodic::Unattended-Upgrade"], timeout=30)
        m = re.search(r'APT::Periodic::Unattended-Upgrade\s+"(\d+)"', out)
        enabled = bool(m and m.group(1) != "0")
        return {"tool": "unattended-upgrades", "enabled": enabled,
                "detail": "APT::Periodic::Unattended-Upgrade = %s" % (m.group(1) if m else "nicht gesetzt")}
    if backend.name == "dnf":
        units = [t for t in DNF_TIMERS if run(["systemctl", "cat", t], timeout=15)[0] == 0]
        if not units:
            return {"tool": "", "enabled": False, "detail": "dnf-automatic nicht installiert"}
        active = [t for t in units if run(["systemctl", "is-enabled", t], timeout=15)[1].strip() == "enabled"]
        apply_conf = re.search(r"^\s*apply_updates\s*=\s*(\S+)", read_file("/etc/dnf/automatic.conf"), re.M)
        installs = "dnf-automatic-install.timer" in active or (apply_conf and apply_conf.group(1).lower() in
                                                                ("yes", "true", "1"))
        return {"tool": "dnf-automatic", "enabled": bool(active) and bool(installs),
                "detail": ("aktiv: %s" % ", ".join(active)) if active else "Timer deaktiviert"}
    return {"tool": "", "enabled": None, "detail": "keine bekannte automatische Aktualisierung"}


def autoupdate_set(params: dict, backend: PackageBackend) -> tuple:
    enabled = bool(params.get("enabled"))
    if backend.name == "apt":
        if not os.path.exists("/usr/bin/unattended-upgrade"):
            if not enabled:
                return 0, "unattended-upgrades ist nicht installiert – nichts zu tun\n", ""
            rc, out, err = backend.install(["unattended-upgrades"])
            if rc != 0:
                return rc, out, err
        # eigene Datei mit höherer Nummer überstimmt 20auto-upgrades, ohne Paketdateien zu ändern
        with open(APT_AUTO_FILE, "w") as fh:
            fh.write("// von syschecker gesetzt\nAPT::Periodic::Update-Package-Lists \"1\";\n"
                     "APT::Periodic::Unattended-Upgrade \"%d\";\n" % (1 if enabled else 0))
        return 0, "unattended-upgrades %s (%s)\n" % ("eingeschaltet" if enabled else "ausgeschaltet",
                                                     APT_AUTO_FILE), ""
    if backend.name == "dnf":
        if enabled:
            if run(["systemctl", "cat", "dnf-automatic-install.timer"], timeout=15)[0] != 0:
                rc, out, err = backend.install(["dnf-automatic"])
                if rc != 0:
                    return rc, out, err
            return run(["systemctl", "enable", "--now", "dnf-automatic-install.timer"], timeout=60)
        out = []
        for t in DNF_TIMERS:
            if run(["systemctl", "cat", t], timeout=15)[0] == 0:
                run(["systemctl", "disable", "--now", t], timeout=60)
                out.append(t)
        return 0, "deaktiviert: %s\n" % (", ".join(out) or "nichts (nicht installiert)"), ""
    raise RuntimeError("Für %s wird das Ein-/Ausschalten automatischer Updates nicht unterstützt" % backend.name)


# --------------------------------------------------------------------------
# Cronjobs und systemd-Timer
# --------------------------------------------------------------------------

CRON_OFF = "#syschecker-off# "
CRON_SPECIAL = ("@reboot", "@yearly", "@annually", "@monthly", "@weekly", "@daily", "@midnight", "@hourly")
CRON_FIELD_RE = re.compile(r"^[0-9A-Za-z*/,\-]+$")
CRON_USER_DIRS = ("/var/spool/cron/crontabs", "/var/spool/cron/tabs", "/var/spool/cron")
CRON_PERIODIC = (("/etc/cron.hourly", "@hourly"), ("/etc/cron.daily", "@daily"), ("/etc/cron.weekly", "@weekly"),
                 ("/etc/cron.monthly", "@monthly"))
CRON_ENV_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*\s*=")


def cron_id(source: str, raw: str) -> str:
    return hashlib.sha1((source + "\n" + raw).encode("utf-8", "replace")).hexdigest()[:12]


def valid_cron_schedule(schedule: str) -> bool:
    schedule = (schedule or "").strip()
    if schedule in CRON_SPECIAL:
        return True
    parts = schedule.split()
    return len(parts) == 5 and all(CRON_FIELD_RE.match(p) for p in parts)


def parse_cron_line(raw: str, with_user: bool):
    """Eine crontab-Zeile -> (schedule, user, command, enabled) oder None (Kommentar/Variable)."""
    enabled = True
    line = raw.strip()
    if line.startswith(CRON_OFF.strip()):
        enabled = False
        line = line[len(CRON_OFF.strip()):].strip()
    if not line or line.startswith("#") or CRON_ENV_RE.match(line):
        return None
    parts = line.split()
    if parts[0].startswith("@"):
        if parts[0] not in CRON_SPECIAL:
            return None
        n = 1
    else:
        n = 5
    need = n + (2 if with_user else 1)
    if len(parts) < need or not valid_cron_schedule(" ".join(parts[:n])):
        return None
    user = parts[n] if with_user else ""
    # Befehl unverändert übernehmen (inkl. Leerzeichen)
    rest = line
    for _ in range(n + (1 if with_user else 0)):
        rest = rest.split(None, 1)[1] if len(rest.split(None, 1)) > 1 else ""
    return " ".join(parts[:n]), user, rest, enabled


def _cron_files(root: str = "/") -> list:
    """(pfad, mit_benutzerspalte, besitzer) aller crontabs."""
    def p(x):
        return os.path.join(root, x.lstrip("/"))
    files = []
    if os.path.isfile(p("/etc/crontab")):
        files.append(("/etc/crontab", True, ""))
    if os.path.isdir(p("/etc/cron.d")):
        for name in listdir(p("/etc/cron.d")):
            if name.startswith(".") or name.endswith(("~", ".dpkg-old", ".dpkg-dist", ".rpmsave", ".rpmnew")):
                continue
            if os.path.isfile(p("/etc/cron.d/" + name)):
                files.append(("/etc/cron.d/" + name, True, ""))
    seen = set()
    for d in CRON_USER_DIRS:
        if not os.path.isdir(p(d)):
            continue
        for name in listdir(p(d)):
            full = d + "/" + name
            if name.startswith(".") or not os.path.isfile(p(full)) or name in seen:
                continue
            seen.add(name)
            files.append((full, False, name))
    return files


def get_cron(root: str = "/") -> list:
    entries = []
    for path, with_user, owner in _cron_files(root):
        text = read_file(os.path.join(root, path.lstrip("/")))
        for no, raw in enumerate(text.splitlines(), 1):
            parsed = parse_cron_line(raw, with_user)
            if not parsed:
                continue
            schedule, user, command, enabled = parsed
            entries.append({"id": cron_id(path, raw), "kind": "crontab", "source": path, "line": no,
                            "user": user or owner, "schedule": schedule, "command": command[:500],
                            "enabled": enabled})
    for d, schedule in CRON_PERIODIC:
        full = os.path.join(root, d.lstrip("/"))
        if not os.path.isdir(full):
            continue
        for name in listdir(full):
            path = os.path.join(full, name)
            if name.startswith(".") or name == "0anacron" or not os.path.isfile(path):
                continue
            entries.append({"id": cron_id(d + "/" + name, "script"), "kind": "script", "source": d + "/" + name,
                            "line": 0, "user": "root", "schedule": schedule, "command": d + "/" + name,
                            "enabled": os.access(path, os.X_OK)})
    if root == "/" and shutil.which("systemctl"):
        entries += get_timers()
    return entries


def parse_list_timers(text: str) -> list:
    """`systemctl list-timers --all --no-legend --no-pager --output=json` (neu) oder Text (alt)."""
    out = []
    try:
        data = json.loads(text)
        for t in data:
            out.append({"unit": t.get("unit", ""), "activates": t.get("activates", ""),
                        "next": int(t["next"]) // 1000000 if t.get("next") else 0,
                        "last": int(t["last"]) // 1000000 if t.get("last") else 0})
        return out
    except (ValueError, TypeError, KeyError):
        pass
    for line in text.splitlines():
        m = re.search(r"(\S+\.timer)\s+(\S+\.service)\s*$", line.strip())
        if m:
            out.append({"unit": m.group(1), "activates": m.group(2), "next": 0, "last": 0})
    return out


def get_timers() -> list:
    rc, out, _ = run(["systemctl", "list-timers", "--all", "--no-legend", "--no-pager", "--output=json"], timeout=30)
    if rc != 0 or not out.strip().startswith("["):
        rc, out, _ = run(["systemctl", "list-timers", "--all", "--no-legend", "--no-pager"], timeout=30)
    timers = parse_list_timers(out) if rc == 0 else []
    rc, files, _ = run(["systemctl", "list-unit-files", "--type=timer", "--no-legend", "--no-pager"], timeout=30)
    state = {}
    for line in files.splitlines():
        parts = line.split()
        if len(parts) >= 2:
            state[parts[0]] = parts[1]
    entries = []
    for t in timers:
        unit = t["unit"]
        entries.append({"id": cron_id("timer", unit), "kind": "timer", "source": unit, "line": 0, "user": "root",
                        "schedule": "", "command": t["activates"], "next_run": t["next"], "last_run": t["last"],
                        "enabled": state.get(unit, "enabled") not in ("disabled", "masked"),
                        "unit_state": state.get(unit, "")})
    return entries


def _write_crontab(path: str, lines: list, root: str = "/") -> None:
    content = "\n".join(lines) + "\n"
    full = os.path.join(root, path.lstrip("/"))
    if root == "/" and any(path.startswith(d + "/") for d in CRON_USER_DIRS) and shutil.which("crontab"):
        # Benutzer-crontabs über das crontab-Programm setzen, damit cron die Änderung sicher bemerkt
        user = os.path.basename(path)
        # Kopfzeilen, die Debians crontab beim Installieren selbst voranstellt, nicht verdoppeln
        while lines and re.match(r"^# (DO NOT EDIT THIS FILE|\(.* installed on |\(Cron version)", lines[0]):
            lines = lines[1:]
        content = "\n".join(lines) + "\n"
        tmp = "/run/syschecker-crontab.tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as fh:
            fh.write(content)
        try:
            rc, _, err = run(["crontab", "-u", user, tmp])
        finally:
            os.unlink(tmp)
        if rc != 0:
            raise RuntimeError("crontab -u %s fehlgeschlagen: %s" % (user, err.strip()))
        return
    st = os.stat(full)
    tmp = full + ".syschecker-tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, st.st_mode & 0o7777)
    with os.fdopen(fd, "w") as fh:
        fh.write(content)
    os.chown(tmp, st.st_uid, st.st_gid)
    os.replace(tmp, full)
    try:
        os.utime(os.path.dirname(full))   # manche cron-Varianten prüfen die Verzeichniszeit
    except OSError:
        pass


def cron_set(params: dict, config: dict = None, root: str = "/") -> tuple:
    """Cronjob/Timer ändern: action = disable | enable | schedule | command."""
    action = params.get("action")
    source = params.get("source") or ""
    entry_id = params.get("id") or ""
    if action not in ("disable", "enable", "schedule", "command"):
        raise ValueError("Unbekannte Aktion")
    entry = {e["id"]: e for e in get_cron(root)}.get(entry_id)
    if not entry or entry["source"] != source:
        raise RuntimeError("Eintrag wurde seit der letzten Meldung verändert oder entfernt – bitte Inventar "
                           "aktualisieren und erneut versuchen")
    if entry["kind"] == "timer":
        if action not in ("disable", "enable"):
            raise ValueError("systemd-Timer können nur aktiviert oder deaktiviert werden")
        return run(["systemctl", "disable" if action == "disable" else "enable", "--now", source], timeout=60)
    if entry["kind"] == "script":
        if action not in ("disable", "enable"):
            raise ValueError("Skripte in cron.daily usw. können nur aktiviert oder deaktiviert werden")
        full = os.path.join(root, source.lstrip("/"))
        mode = os.stat(full).st_mode
        os.chmod(full, (mode & ~0o111) if action == "disable" else (mode | ((mode & 0o444) >> 2) | 0o100))
        return 0, "%s %s\n" % (source, "deaktiviert (nicht mehr ausführbar)" if action == "disable" else "aktiviert"), ""
    full = os.path.join(root, source.lstrip("/"))
    lines = read_file(full).splitlines()
    idx = entry["line"] - 1
    raw = lines[idx]
    with_user = not any(source.startswith(d + "/") for d in CRON_USER_DIRS)
    schedule, user, command, enabled = parse_cron_line(raw, with_user)
    if action == "disable":
        if not enabled:
            return 0, "bereits deaktiviert\n", ""
        lines[idx] = CRON_OFF + raw
    elif action == "enable":
        if enabled:
            return 0, "bereits aktiv\n", ""
        lines[idx] = raw.strip()[len(CRON_OFF.strip()):].strip()
    else:
        if action == "schedule":
            schedule = " ".join(str(params.get("schedule") or "").split())    # keine Zeilenumbrüche/Tabs
            if not valid_cron_schedule(schedule):
                raise ValueError("Ungültiger Zeitplan (5 Felder wie '0 3 * * *' oder @daily)")
        else:
            if str((config or {}).get("allow_cron_command_edit", "false")).lower() not in ("1", "true", "yes"):
                raise RuntimeError("Befehle ändern ist auf diesem Host nicht erlaubt (allow_cron_command_edit = true "
                                   "in agent.conf setzen)")
            command = (params.get("command") or "").strip()
            if not command or "\n" in command or "\r" in command or len(command) > 1000:
                raise ValueError("Ungültiger Befehl (eine Zeile, max. 1000 Zeichen)")
        new = " ".join([schedule] + ([user] if with_user else []) + [command])
        lines[idx] = (CRON_OFF + new) if not enabled else new
    _write_crontab(source, lines, root)
    return 0, "%s, Zeile %d: %s\n" % (source, entry["line"], {"disable": "deaktiviert", "enable": "aktiviert",
                                                              "schedule": "Zeitplan geändert",
                                                              "command": "Befehl geändert"}[action]), ""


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
    cfg.setdefault("report_interval", "300")
    cfg.setdefault("job_poll_interval", "10")
    cfg.setdefault("refresh_interval", "21600")
    cfg.setdefault("metrics_interval", "10")
    cfg.setdefault("state_file", DEFAULT_STATE)
    cfg.setdefault("allowed_jobs", "all")
    cfg.setdefault("allow_http", "false")
    cfg.setdefault("keep_enroll_token", "false")
    cfg.setdefault("docker", "auto")
    cfg.setdefault("docker_socket", "")
    cfg.setdefault("image_check_interval", "21600")
    cfg.setdefault("update_pubkey", "")
    cfg.setdefault("allow_cron_command_edit", "false")
    cfg.setdefault("allow_service_scripts", "true")
    cfg.setdefault("git_roots", "")
    cfg.setdefault("cert_paths", "")
    cfg.setdefault("cert_ports", CERT_PORTS)
    cfg.setdefault("cert_check_interval", "3600")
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
        if cfg["server_url"].startswith("http://") and \
                cfg.get("allow_http", "false").lower() not in ("1", "true", "yes"):
            raise SystemExit("Unverschlüsselte Server-URL %s abgelehnt – https:// verwenden oder bewusst "
                             "allow_http = true in %s setzen" % (cfg["server_url"], cfg.get("_path", DEFAULT_CONFIG)))
        if any(u.startswith("https://") for u in self.urls()):
            if cfg["verify_tls"].lower() in ("0", "false", "no"):
                self.ctx = ssl._create_unverified_context()
            else:
                self.ctx = ssl.create_default_context(cafile=cfg["ca_file"] or None)
                if cfg["ca_file"] and hasattr(ssl, "VERIFY_X509_STRICT"):
                    # Eigene (interne) CAs haben oft keine Key-Usage-Erweiterung; Python 3.13 lehnt sie sonst ab.
                    # Die Prüfung der Zertifikatskette gegen genau diese CA bleibt bestehen.
                    self.ctx.verify_flags &= ~ssl.VERIFY_X509_STRICT
        else:
            self.ctx = None

    def urls(self) -> list:
        """Server-Adressen in Reihenfolge: übernommene neue Adresse (Server-Umzug), agent.conf, vorherige."""
        out = []
        for u in (self.state.get("server_url"), self.cfg["server_url"], self.state.get("server_url_previous")):
            if u and u not in out:
                out.append(u)
        return out

    def _send(self, method: str, url: str, data, headers: dict, limit: int = 0) -> bytes:
        req = urllib.request.Request(url, data=data, method=method)
        for k, v in headers.items():
            req.add_header(k, v)
        try:
            with urllib.request.urlopen(req, timeout=60, context=self.ctx if url.startswith("https") else None) as r:
                return r.read(limit + 1) if limit else r.read()
        except urllib.error.HTTPError as e:
            raise ApiError(e.code, e.read().decode("utf-8", "replace")[:500])

    def _send_pinned(self, method: str, url: str, data, headers: dict, ip: str) -> bytes:
        """Wie _send, aber direkt an die zuletzt bekannte IP – Zertifikat und Host-Header weiter mit dem Namen."""
        parts = urllib.parse.urlsplit(url)
        path = parts.path + ("?" + parts.query if parts.query else "")
        if parts.scheme == "https":
            conn = _PinnedHTTPS(parts.hostname, ip, port=parts.port or 443, timeout=60, context=self.ctx)
        else:
            conn = _PinnedHTTP(parts.hostname, ip, port=parts.port or 80, timeout=60)
        try:
            conn.request(method, path, body=data, headers=headers)
            resp = conn.getresponse()
            body = resp.read()
        finally:
            conn.close()
        if resp.status >= 400:
            raise ApiError(resp.status, body.decode("utf-8", "replace")[:500])
        return body

    def _remember_ip(self, base: str) -> None:
        """IP des Server-Namens merken (höchstens alle 10 min nachschlagen) – Rückfall, falls DNS ausfällt."""
        host = urllib.parse.urlsplit(base).hostname or ""
        if not host or re.match(r"^[0-9.]+$|:", host) or time.time() - _IP_CHECKED.get(host, 0) < 600:
            return
        _IP_CHECKED[host] = time.time()
        try:
            ip = socket.gethostbyname(host)
        except OSError:
            return
        ips = self.state.setdefault("server_ips", {})
        if ips.get(host) != ip:
            ips[host] = ip
            self._save()

    def _save(self) -> None:
        if self.cfg.get("state_file"):
            try:
                save_state(self.cfg["state_file"], self.state)
            except OSError:
                pass

    def _exchange(self, method: str, path: str, data, headers: dict, limit: int = 0) -> bytes:
        last = None
        for i, base in enumerate(self.urls()):
            try:
                body = self._send(method, base + path, data, headers, limit)
                self._remember_ip(base)
                return body
            except ApiError:
                raise
            except (urllib.error.URLError, OSError, http.client.HTTPException) as e:
                last = e
                reason = getattr(e, "reason", e)
                host = urllib.parse.urlsplit(base).hostname or ""
                ip = (self.state.get("server_ips") or {}).get(host)
                if ip and isinstance(reason, socket.gaierror):        # nur bei DNS-Ausfall
                    try:
                        body = self._send_pinned(method, base + path, data, headers, ip)
                        log("DNS für %s nicht auflösbar – zuletzt bekannte IP %s verwendet" % (host, ip))
                        return body
                    except ApiError:
                        raise
                    except (OSError, http.client.HTTPException) as e2:
                        last = e2
                if i + 1 < len(self.urls()):
                    log("Server %s nicht erreichbar (%s) – versuche %s" % (base, reason, self.urls()[i + 1]))
        raise last

    def request(self, method: str, path: str, payload=None, auth=True):
        data = json.dumps(payload).encode("utf-8") if payload is not None else None
        headers = {"Content-Type": "application/json", "User-Agent": "syschecker-agent/%s" % AGENT_VERSION}
        if auth and self.state.get("agent_token"):
            headers["Authorization"] = "Bearer %s" % self.state["agent_token"]
        body = self._exchange(method, path, data, headers).decode("utf-8")
        return json.loads(body) if body else {}

    def fetch(self, path: str, limit: int = 10 * 1024 * 1024, auth: bool = False) -> bytes:
        headers = {"User-Agent": "syschecker-agent/%s" % AGENT_VERSION}
        if auth and self.state.get("agent_token"):
            headers["Authorization"] = "Bearer %s" % self.state["agent_token"]
        data = self._exchange("GET", path, None, headers, limit)
        if len(data) > limit:
            raise ValueError("Datei zu groß")
        return data

    def adopt_server_url(self, url: str) -> str:
        """Server-Umzug: neue Adresse erst nach erfolgreichem Test übernehmen, die bisherige bleibt Rückfall."""
        url = str(url or "").rstrip("/")
        current = self.urls()[0]
        if not url or url == current or not re.match(r"^https?://[A-Za-z0-9.:\[\]-]+(:\d+)?(/[\w./-]*)?$", url):
            return ""
        if url.startswith("http://") and self.cfg.get("allow_http", "false").lower() not in ("1", "true", "yes"):
            return "neue Server-Adresse %s abgelehnt (unverschlüsselt)" % url
        try:
            self._send("GET", url + "/healthz", None, {"User-Agent": "syschecker-agent/%s" % AGENT_VERSION})
        except (ApiError, urllib.error.URLError, OSError, http.client.HTTPException) as e:
            return "neue Server-Adresse %s noch nicht erreichbar: %s" % (url, getattr(e, "reason", e))
        if url == self.cfg["server_url"]:
            self.state.pop("server_url", None)
        else:
            self.state["server_url"] = url
        self.state["server_url_previous"] = current
        self._save()
        return "Server-Adresse umgestellt: %s -> %s (alte Adresse bleibt Rückfall)" % (current, url)


_IP_CHECKED = {}


class _PinnedHTTP(http.client.HTTPConnection):
    def __init__(self, host, ip, **kw):
        super().__init__(host, **kw)
        self._ip = ip

    def connect(self):
        self.sock = socket.create_connection((self._ip, self.port), self.timeout)


class _PinnedHTTPS(http.client.HTTPSConnection):
    def __init__(self, host, ip, **kw):
        super().__init__(host, **kw)
        self._ip = ip

    def connect(self):
        sock = socket.create_connection((self._ip, self.port), self.timeout)
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)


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
        # bisheriges Token: belegt, dass dies wirklich der schon bekannte Host ist (sonst Freigabe nötig)
        "previous_token": state.get("agent_token") or "",
    }, auth=False)
    state["host_id"] = resp["host_id"]
    state["agent_token"] = resp["agent_token"]
    save_state(cfg["state_file"], state)
    log("Registriert als %s" % resp["host_id"])
    if cfg.get("keep_enroll_token", "false").lower() not in ("1", "true", "yes"):
        forget_enroll_token(cfg.get("_path", ""))
    return state


def forget_enroll_token(path: str) -> bool:
    """Entfernt das Registrierungs-Token aus der Konfiguration – nach dem Onboarding nutzt der Host
    nur noch sein eigenes Token. So bleibt das gemeinsame Token nicht auf jedem Host liegen."""
    try:
        with open(path, "r") as fh:
            lines = fh.readlines()
    except OSError:
        return False
    note = "# Registrierungs-Token nach erfolgreicher Anmeldung entfernt (keep_enroll_token = true behält es)\n"
    changed = False
    out = []
    for line in lines:
        if re.match(r"^\s*enroll_token\s*=\s*\S", line):
            out.append(note + "enroll_token =\n")
            changed = True
        else:
            out.append(line)
    if changed:   # ältere Agents haben den Hinweis bei jeder Neuanmeldung erneut eingefügt – nur einen behalten
        out = [line for line in out if line != note]
        out = [note + line if line.startswith("enroll_token =") and line.strip() == "enroll_token =" else line
               for line in out]
    if changed:
        tmp = path + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as fh:
            fh.writelines(out)
        os.replace(tmp, path)
    return changed


def set_conf_value(path: str, key: str, value: str) -> None:
    """Setzt genau einen Schlüssel in agent.conf (Zeile ersetzen oder anhängen); alles andere bleibt, wie es ist."""
    if not re.match(r"^[a-z_]+$", key) or "\n" in value or "\r" in value:
        raise ValueError("Ungültiger Konfigurationswert")
    try:
        with open(path, "r") as fh:
            lines = fh.readlines()
    except OSError:
        lines = ["[agent]\n"]
    out, done = [], False
    for line in lines:
        if re.match(r"^\s*%s\s*=" % key, line):
            if not done:
                out.append("%s = %s\n" % (key, value))
                done = True
            continue
        out.append(line)
    if not done:
        if out and not out[-1].endswith("\n"):
            out[-1] += "\n"
        out.append("%s = %s\n" % (key, value))
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.writelines(out)
    os.replace(tmp, path)


GIT_ROOT_FORBIDDEN = ("/", "/bin", "/boot", "/dev", "/etc", "/lib", "/lib64", "/proc", "/root", "/run", "/sbin",
                      "/sys", "/usr")
# Beim Suchen nach Repositories überspringen (große Systemdaten, z. B. wenn /var freigegeben ist)
GIT_SCAN_SKIP = ("/var/lib/docker", "/var/lib/containers", "/var/lib/apt", "/var/lib/dpkg", "/var/lib/snapd",
                 "/var/lib/lxcfs", "/var/cache", "/var/log", "/var/tmp", "/var/spool", "/var/crash")


def git_roots_set_job(params: dict, config: dict) -> tuple:
    """git_roots in agent.conf setzen (vom Server, Job-Typ git_roots_set). Wer das auf einem Host nicht will,
    lässt git_roots_set in allowed_jobs weg."""
    roots = []
    for r in params.get("roots") or []:
        r = str(r)
        if not re.match(r"^/[A-Za-z0-9._@+/-]*$", r) or "/.." in r or "/./" in r:
            return 2, "", "Ungültiges Verzeichnis: %s" % r
        r = r.rstrip("/") or "/"
        if r in GIT_ROOT_FORBIDDEN or any(r.startswith(f + "/") for f in ("/proc", "/sys", "/dev", "/boot")):
            return 2, "", "%s darf nicht freigegeben werden" % r
        if r not in roots:
            roots.append(r)
    value = " ".join(roots)
    path = (config or {}).get("_path") or DEFAULT_CONFIG
    set_conf_value(path, "git_roots", value)
    config["git_roots"] = value
    if not roots:
        return 0, "Git-Projekte auf diesem Host gesperrt (git_roots leer).", ""
    missing = [r for r in roots if not os.path.isdir(r)]
    return 0, "git_roots = %s%s" % (value, (" – gibt es (noch) nicht: %s" % ", ".join(missing)) if missing else ""), ""


def report(cfg: dict, state: dict, inventory: dict = None) -> dict:
    if inventory is None:
        inventory = collect(config=cfg, state=state)
        try:
            save_state(cfg["state_file"], state)  # Cache der Image-Prüfungen
        except OSError:
            pass
    client = Client(cfg, state)
    inventory["agent_server_url"] = client.urls()[0]
    if METRICS is not None:
        inventory["metrics"] = METRICS.take()
    try:
        resp = client.request("POST", "/api/v1/agent/report", inventory)
    except ApiError as e:
        if e.status != 401:
            raise
        if not cfg.get("enroll_token"):
            raise SystemExit("Host-Token wurde vom Server abgelehnt (Host gelöscht?). Zum erneuten Anbinden "
                             "ein Registrierungs-Token in %s eintragen." % cfg.get("_path", DEFAULT_CONFIG))
        log("Token abgelehnt – registriere neu")
        enroll(cfg, state, inventory)
        resp = Client(cfg, state).request("POST", "/api/v1/agent/report", inventory)
    _after_report(cfg, state, inventory, resp or {})
    if METRICS is not None and inventory.get("metrics"):
        METRICS.ack(inventory["metrics"])
        if state.pop("metrics_buffer", None) is not None:
            save_state(cfg["state_file"], state)
    return resp


def _after_report(cfg: dict, state: dict, inventory: dict, resp: dict) -> None:
    """Nach bestätigtem Bericht: Dateistände merken (Inhalt geht nur bei Änderung mit) und Liste vom Server."""
    changed = False
    if isinstance(inventory.get("files"), list):
        state["file_hashes"] = {f["path"]: f["sha256"] for f in inventory["files"]}
        changed = True
    if resp.get("server_url"):
        msg = Client(cfg, state).adopt_server_url(resp["server_url"])
        if msg:
            log(msg)
    if isinstance(inventory.get("security_events"), list) and state.get("seclog_pending"):
        pending = state.pop("seclog_pending")          # erst nach bestätigtem Bericht weiterlesen
        state["seclog_since_us"] = pending["since_us"]
        if pending.get("file"):
            state["seclog_file"] = pending["file"]
        changed = True
    if bool(resp.get("collect_seclog")) != bool(state.get("collect_seclog")):
        state["collect_seclog"] = bool(resp.get("collect_seclog"))
        changed = True
    if "watch_files" in resp:
        wf = resp.get("watch_files")
        state["watch_files"] = [p for p in wf if isinstance(p, str)][:200] if isinstance(wf, list) else None
        changed = True
    if changed and cfg.get("state_file"):
        try:
            save_state(cfg["state_file"], state)
        except OSError:
            pass


# --------------------------------------------------------------------------
# Selbstupdate: nur mit gültiger Ed25519-Signatur (RFC 8032, reines Python)
# --------------------------------------------------------------------------

_EP = 2 ** 255 - 19
_EL = 2 ** 252 + 27742317777372353535851937790883648493
_ED = -121665 * pow(121666, _EP - 2, _EP) % _EP
_ESQRT = pow(2, (_EP - 1) // 4, _EP)


def _ed_add(p, q):
    a = (p[1] - p[0]) * (q[1] - q[0]) % _EP
    b = (p[1] + p[0]) * (q[1] + q[0]) % _EP
    c = 2 * p[3] * q[3] * _ED % _EP
    d = 2 * p[2] * q[2] % _EP
    e, f, g, h = b - a, d - c, d + c, b + a
    return (e * f % _EP, g * h % _EP, f * g % _EP, e * h % _EP)


def _ed_mul(s, p):
    q = (0, 1, 1, 0)
    while s > 0:
        if s & 1:
            q = _ed_add(q, p)
        p = _ed_add(p, p)
        s >>= 1
    return q


def _ed_point(raw: bytes):
    if len(raw) != 32:
        return None
    y = int.from_bytes(raw, "little")
    sign = y >> 255
    y &= (1 << 255) - 1
    if y >= _EP:
        return None
    x2 = (y * y - 1) * pow(_ED * y * y + 1, _EP - 2, _EP)
    if x2 % _EP == 0:
        if sign:
            return None
        x = 0
    else:
        x = pow(x2, (_EP + 3) // 8, _EP)
        if (x * x - x2) % _EP != 0:
            x = x * _ESQRT % _EP
        if (x * x - x2) % _EP != 0:
            return None
        if (x & 1) != sign:
            x = _EP - x
    return (x, y, 1, x * y % _EP)


_EG = _ed_point(int.to_bytes(4 * pow(5, _EP - 2, _EP) % _EP, 32, "little"))


def ed25519_verify(pub: bytes, msg: bytes, sig: bytes) -> bool:
    if len(pub) != 32 or len(sig) != 64:
        return False
    a, r = _ed_point(pub), _ed_point(sig[:32])
    if a is None or r is None:
        return False
    s = int.from_bytes(sig[32:], "little")
    if s >= _EL:
        return False
    h = int.from_bytes(hashlib.sha512(sig[:32] + pub + msg).digest(), "little") % _EL
    left, right = _ed_mul(s, _EG), _ed_add(r, _ed_mul(h, a))
    return (left[0] * right[2] - right[0] * left[2]) % _EP == 0 and \
        (left[1] * right[2] - right[1] * left[2]) % _EP == 0


def _version_tuple(v: str) -> tuple:
    return tuple(int(x) if x.isdigit() else 0 for x in re.split(r"[.\-+]", v or "0"))


# ---------------------------------------------------------------------------------------------------------------
# Sicherungsziel auf einem Proxmox-Node einrichten (Job pve_backup_setup)
#
# Der Server schickt nur Daten (Ziel, Zwischenablage, Zugangsdaten) – keine Befehle. Was ausgeführt wird, steht hier
# im signierten Agent: Programme aus einer festen Liste installieren (nie Updates), Proxmox-Storage anlegen, Dateien
# schreiben, Upload-Hook für vzdump ablegen, Verbindung prüfen. Gleicher Ablauf wie der Befehl zum Kopieren.
# ---------------------------------------------------------------------------------------------------------------

PVE_HOOK_PATH = "/usr/local/lib/syschecker/vzdump-upload.sh"
PVE_CONF_DIR = "/etc/syschecker/vzdump-upload.d"
PVE_RCLONE_CONF = "/etc/syschecker/rclone.conf"
PVE_VZDUMP_CONF = "/etc/vzdump.conf"
PVE_VZ_DIR = "/var/lib/vz"
PVE_PACKAGES = {"rclone": "rclone", "restic": "restic", "borgbackup": "borg"}
PVE_RCLONE_OPTIONS = ("provider", "env_auth", "access_key_id", "secret_access_key", "region", "no_check_bucket",
                      "endpoint", "host", "port", "user", "pass", "explicit_tls")
_PVE_STORAGE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_.-]{0,63}$")
_PVE_NAME_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_PVE_ENV_RE = re.compile(r"^[A-Z][A-Z0-9_]{1,63}=[^\n'`$]{0,500}$")
_PVE_RAW_RE = re.compile(r"^[a-z0-9_]{1,64}\s*=\s*[^\n\[\]]{0,1000}$")

# Upload-Hook für vzdump – identisch mit backuptargets.HOOK_SCRIPT auf dem Server (ein Test prüft das)
VZDUMP_HOOK = r"""#!/bin/bash
# syschecker: vzdump-Hook (von syschecker erzeugt – nicht von Hand ändern).
# Lädt Sicherungen der Storages, für die es /etc/syschecker/vzdump-upload.d/<Storage>.conf gibt, per rclone an ein
# externes Ziel (S3, SFTP, FTP, Rclone, Borg, Restic) – optional verschlüsselt –, behält dort je VM die letzten KEEP
# und prüft die Kopien am Ziel (nach jedem Upload die Größe, alle CHECKDAYS Tage gründlich). Vor jeder Sicherung prüft
# er den freien Platz am Ziel; danach löscht er die Datei aus der Zwischenablage – auch wenn der Upload scheitert.
phase="${1:-}"; vmid="${3:-}"
case "$phase" in backup-start|backup-end|log-end|job-end) ;; *) exit 0 ;; esac
conf="/etc/syschecker/vzdump-upload.d/${STOREID:-none}.conf"
[ -f "$conf" ] || exit 0
REMOTE=""; KEEP=7; PASSFILE=""; MODE=rclone; REPO=""; SSHKEY=""; KNOWN=""; ENVFILE=""; CHECKDAYS=7; BWLIMIT=0; RAW=0; KEEPLOCAL=0
# shellcheck source=/dev/null
. "$conf"
case "$BWLIMIT" in ''|*[!0-9]*) BWLIMIT=0 ;; esac   # Bandbreite in KiB/s (0 = unbegrenzt)
plain=yes; [ -n "$PASSFILE" ] && plain=no           # Borg mit Passphrase: nie in ein unverschlüsseltes Repository (am Ziel ausgetauscht)
lim=""; [ "$BWLIMIT" -gt 0 ] && lim=" – höchstens $((BWLIMIT * 8192 / 1000000)) Mbit/s"
export PATH="${PATH:+$PATH:}/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"   # fehlende Systempfade hinten anhängen
# Zwischenablage leeren. KEEPLOCAL=1: der Storage ist zugleich selbst ein Sicherungsziel – dann bleibt alles liegen.
# Fremde Sicherungen (nicht von syschecker gestartet, erkennbar an der Notiz) bleiben, wenn ihr Upload scheitert.
file="${TARGET:-${TARFILE:-}}"; raw=""; tmp=""; uploaded=""
own() { grep -qs '^syschecker-Plan' "$1.notes"; }
base_of() { local n="${1##*/}"; printf '%s/%s' "$(dirname "$1")" "${n%%.*}"; }
clean() {
  [ -n "$raw" ] && rm -rf "$raw"
  [ -n "$tmp" ] && rm -f "$tmp"
  [ "$KEEPLOCAL" = 1 ] && return 0
  case "${file##*/}" in *1970_01_01-00_00_00*) return 0 ;; vzdump-*) ;; *) return 0 ;; esac
  if [ -n "$uploaded" ] || own "$file" || grep -qs '^syschecker: vor ' "$file.notes"; then rm -rf "$(base_of "$file")".*; fi
  return 0
}
if [ "$phase" = log-end ]; then          # Protokoll und Notiz zu einer schon gelöschten Sicherung
  case "${file##*/}" in vzdump-*) ;; *) exit 0 ;; esac
  if [ "$KEEPLOCAL" != 1 ] && [ ! -e "$file" ]; then b="$(base_of "$file")"; rm -f "$b.log" "$b"*.notes; fi
  exit 0
fi
[ "$phase" = backup-end ] && trap clean EXIT
if [ "$phase" = job-end ] && [ "$KEEPLOCAL" != 1 ]; then
  # Reste abgebrochener Läufe (Stromausfall, Neustart), älter als ein Tag: nur eigene Sicherungen, halbe Dateien,
  # Rohabbilder und Protokolle ohne Sicherung – nie Dateien, die jemand zurückgeholt hat
  dd="${DUMPDIR:-}"
  [ -n "$dd" ] || dd="$(dirname "$(pvesm path "$STOREID:backup/vzdump-qemu-1-2000_01_01-00_00_00.vma" 2>/dev/null)")"
  if [ "${dd#/}" != "$dd" ] && [ -d "$dd" ]; then
    find "$dd" -maxdepth 1 -name 'vzdump-*' ! -name '*1970_01_01-00_00_00*' -cmin +1440 2>/dev/null | while IFS= read -r f; do
      case "$f" in
        *.notes) own "${f%.notes}" && rm -rf "$(base_of "$f")".* ;;
        *.raw|*.dat|*.tmp) rm -rf "$f" ;;
        *.log) ls "${f%.log}".vma* "${f%.log}".tar* >/dev/null 2>&1 || rm -f "$f" ;;
      esac
    done
    find "$dd" -maxdepth 1 \( -name '.syschecker-upload.*' -o -name '.syschecker-fetch-*' \) -cmin +1440 \
      -exec rm -rf {} + 2>/dev/null
  fi
fi
need=""
case "$MODE" in borg) need="borg" ;; restic) need="restic"; case "$REPO" in rclone:*) need="restic rclone" ;; esac ;;
  *) need="rclone" ;; esac
for p in $need; do                      # fehlt ein Programm, installiert der Node es selbst nach
  if ! command -v "$p" >/dev/null 2>&1; then
    pkg="$p"; [ "$p" = borg ] && pkg=borgbackup
    echo "syschecker-upload: $p fehlt auf Node $(hostname) – wird installiert"
    export DEBIAN_FRONTEND=noninteractive
    apt="apt-get -q -y -o DPkg::Lock::Timeout=300"
    $apt install "$pkg" >/dev/null 2>&1 || { $apt update >/dev/null 2>&1; $apt install "$pkg" >/dev/null 2>&1; }
    if ! command -v "$p" >/dev/null 2>&1; then
      echo "syschecker-upload: FEHLER $p fehlt auf Node $(hostname) und ließ sich nicht installieren (apt-get install $pkg)"
      exit 1
    fi
  fi
done
rc="rclone --config /etc/syschecker/rclone.conf --retries 3 --low-level-retries 10"
[ "$BWLIMIT" -gt 0 ] && rc="$rc --bwlimit=${BWLIMIT}K"
ssh_opts="-i $SSHKEY -o UserKnownHostsFile=$KNOWN -o StrictHostKeyChecking=yes -o BatchMode=yes"
num='s/.*:[[:space:]]*//'
target_space() {                         # -> total, free, src (leer = das Ziel verrät es nicht, z. B. S3)
  about=""; case "$MODE" in borg|restic) ;; *) about="$REMOTE" ;; esac
  case "$REPO" in rclone:*) about="${REPO#rclone:}" ;; esac
  sh_user=""; sh_host=""; sh_port=""
  if [ -z "$about" ] && [ -n "$SSHKEY" ]; then        # SFTP mit Schlüssel: Server direkt fragen (nur gültige Teile)
    re_borg='^ssh://([A-Za-z0-9._-]+)@([A-Za-z0-9.-]+)(:([0-9]+))?/(\./)?([A-Za-z0-9._/~-]*)$'
    re_restic='^sftp:(//)?([A-Za-z0-9._-]+)@([A-Za-z0-9.-]+):(([0-9]+)/)?([A-Za-z0-9._/~-]*)$'
    if [[ "$REPO" =~ $re_borg ]]; then
      p="${BASH_REMATCH[6]}"; [ -z "${BASH_REMATCH[5]}" ] && p="/$p"          # ssh://u@h/abs, ssh://u@h/./rel
      sh_user="${BASH_REMATCH[1]}"; sh_host="${BASH_REMATCH[2]}"; sh_port="${BASH_REMATCH[4]:-22}"
      about=":sftp,host=$sh_host,user=$sh_user,port=$sh_port,key_file=$SSHKEY,known_hosts_file=$KNOWN:$p"
    elif [[ "$REPO" =~ $re_restic ]]; then
      sh_user="${BASH_REMATCH[2]}"; sh_host="${BASH_REMATCH[3]}"; sh_port="${BASH_REMATCH[5]:-22}"
      about=":sftp,host=$sh_host,user=$sh_user,port=$sh_port,key_file=$SSHKEY,known_hosts_file=$KNOWN:${BASH_REMATCH[6]}"
    fi
  fi
  total=""; free=""; src=""
  # Hetzner Storage Box: Größe und freien Platz so abfragen, wie Hetzner es dokumentiert (df über SSH, Port 23) –
  # die SFTP-Abfrage (statvfs) kennt die gebuchte Größe nicht und wird hier nie genommen (lieber keine Zahl)
  case "$sh_host" in
    *.your-storagebox.de)
      about=""
      d="$(timeout 60 ssh $ssh_opts -p 23 "$sh_user@$sh_host" df -m 2>/dev/null | awk 'NR == 2 { print $2, $4 }')"
      sb_total=""; sb_free=""; read -r sb_total sb_free <<< "$d"
      if [[ "$sb_total" =~ ^[0-9]+$ && "$sb_free" =~ ^[0-9]+$ ]] && [ "$sb_total" -gt 0 ]; then
        total=$(( sb_total * 1048576 )); free=$(( sb_free * 1048576 )); src=df
      fi ;;
  esac
  if [ -n "$about" ] && command -v rclone >/dev/null 2>&1; then
    a="$(timeout 120 $rc about --json "$about" 2>/dev/null | tr -d '\n')"
    total="$(printf '%s' "$a" | grep -o '"total": *[0-9]*' | sed "$num")"
    free="$(printf '%s' "$a" | grep -o '"free": *[0-9]*' | sed "$num")"
    [ -n "$total" ] && src=about
  fi
}
use_repo() {                             # Zugang zu Borg/Restic für die folgenden Befehle
  if [ "$MODE" = borg ]; then
    export BORG_REPO="$REPO" BORG_RSH="ssh $ssh_opts" BORG_UNKNOWN_UNENCRYPTED_REPO_ACCESS_IS_OK=$plain
    [ -n "$PASSFILE" ] && export BORG_PASSCOMMAND="cat $PASSFILE"
  elif [ "$MODE" = restic ]; then
    export RESTIC_REPOSITORY="$REPO" RESTIC_PASSWORD_FILE="$PASSFILE"
    if [ -n "$ENVFILE" ]; then set -a; . "$ENVFILE"; set +a; fi
    ro=(); [ -n "$SSHKEY" ] && ro=(-o "sftp.args=$ssh_opts")
  fi
  return 0
}
gib() { awk -v b="${1:-0}" 'BEGIN { if (b < 1073741824) printf "%.0f MiB", b / 1048576; else printf "%.1f GiB", b / 1073741824 }'; }
if [ "$phase" = backup-start ]; then
  # Reicht der Platz am Ziel? Gebraucht wird etwa so viel wie beim letzten Mal für diese VM, dazu 1 GiB Reserve.
  # Reicht er nicht, wird gar nicht erst gesichert (exit 1 bricht nur diese VM ab). Bleibt die Sicherung ohnehin lokal
  # liegen (KEEPLOCAL=1), entsteht sie trotzdem – dann scheitert höchstens der Upload.
  [ "$KEEPLOCAL" = 1 ] && exit 0
  target_space
  [[ "$free" =~ ^[0-9]+$ ]] || exit 0
  use_repo; last=""
  if [ "$MODE" = restic ]; then
    last="$(restic "${ro[@]}" snapshots --tag "vmid-$vmid" --json 2>/dev/null | grep -o '"data_added_packed": *[0-9]*' | tail -n 1 | sed "$num")"
  elif [ "$MODE" = borg ]; then
    last="$(borg info --last 1 --glob-archives "vzdump-*-$vmid-*" --json 2>/dev/null | grep -o '"deduplicated_size": *[0-9]*' | head -n 1 | sed "$num")"
  else
    last="$($rc lsjson --files-only --include "vzdump-{qemu,lxc}-$vmid-*" "$REMOTE" 2>/dev/null | grep -o '"Size": *[0-9]*' | tail -n 1 | sed "$num")"
  fi
  want=$(( ${last:-0} + 1073741824 ))
  if [ "$free" -lt "$want" ]; then       # erst Reste abgebrochener Uploads am Ziel entfernen (höchstens alle 6 h)
    stamp="/var/lib/syschecker/prune-${STOREID}"; mkdir -p /var/lib/syschecker
    if [ "$MODE" = restic ] || [ "$MODE" = borg ]; then
      if [ ! -f "$stamp" ] || [ -n "$(find "$stamp" -mmin +360 2>/dev/null)" ]; then
        touch "$stamp"
        echo "syschecker-progress: Ziel fast voll (frei $(gib "$free")) – nicht mehr benötigte Daten werden dort entfernt"
        if [ "$MODE" = restic ]; then
          restic "${ro[@]}" unlock >/dev/null 2>&1; restic "${ro[@]}" prune --quiet --max-repack-size 0 2>&1 | tail -n 3
        else borg compact 2>&1 | tail -n 3; fi
        target_space
      fi
    fi
    if [[ "$free" =~ ^[0-9]+$ ]] && [ "$free" -lt "$want" ]; then
      echo "syschecker-upload: FEHLER Ziel voll: frei $(gib "$free"), gebraucht werden etwa $(gib "$want") – nicht gesichert"
      exit 1
    fi
  fi
  exit 0
fi
if [ "$phase" = job-end ]; then
  # Inhalt am Ziel für syschecker (Seite „Zurückholen“): nach jedem Lauf, als JSON in Stücken – Fehler stören nicht
  echo "syschecker-list-begin $MODE"
  if [ "$MODE" = borg ]; then
    ( export BORG_REPO="$REPO" BORG_RSH="ssh $ssh_opts" BORG_UNKNOWN_UNENCRYPTED_REPO_ACCESS_IS_OK=$plain
      [ -n "$PASSFILE" ] && export BORG_PASSCOMMAND="cat $PASSFILE"
      borg list --json 2>/dev/null )
  elif [ "$MODE" = restic ]; then
    ( export RESTIC_REPOSITORY="$REPO" RESTIC_PASSWORD_FILE="$PASSFILE"
      if [ -n "$ENVFILE" ]; then set -a; . "$ENVFILE"; set +a; fi
      ro=(); [ -n "$SSHKEY" ] && ro=(-o "sftp.args=$ssh_opts")
      restic "${ro[@]}" snapshots --tag syschecker --json 2>/dev/null )
  else
    $rc lsjson --files-only "$REMOTE" 2>/dev/null
  fi | tr -d '\n' | fold -w 2000 | sed 's/^/syschecker-list: /'
  echo; echo "syschecker-list-end"
  # Platz am Ziel: belegt von den Sicherungen, dazu gesamt und frei, wenn das Ziel es verrät (rclone about)
  used=""
  if [ "$MODE" = borg ]; then
    used="$( (export BORG_REPO="$REPO" BORG_RSH="ssh $ssh_opts" BORG_UNKNOWN_UNENCRYPTED_REPO_ACCESS_IS_OK=$plain
      [ -n "$PASSFILE" ] && export BORG_PASSCOMMAND="cat $PASSFILE"
      borg info --json 2>/dev/null) | grep -o '"unique_csize": *[0-9]*' | head -n 1 | sed "$num")"
  elif [ "$MODE" = restic ]; then
    used="$( (export RESTIC_REPOSITORY="$REPO" RESTIC_PASSWORD_FILE="$PASSFILE"
      if [ -n "$ENVFILE" ]; then set -a; . "$ENVFILE"; set +a; fi
      ro=(); [ -n "$SSHKEY" ] && ro=(-o "sftp.args=$ssh_opts")
      restic "${ro[@]}" stats --mode raw-data --json 2>/dev/null) | grep -o '"total_size": *[0-9]*' | head -n 1 | sed "$num")"
  else
    used="$($rc size --json "$REMOTE" 2>/dev/null | grep -o '"bytes": *[0-9]*' | head -n 1 | sed "$num")"
  fi
  target_space
  echo "syschecker-space: used=${used:--} total=${total:--} free=${free:--} src=${src:--}"
  # gründliche Prüfung am Ziel – höchstens alle CHECKDAYS Tage, nie ein Abbruch
  state="/var/lib/syschecker/check-${STOREID}"
  mkdir -p /var/lib/syschecker
  [ -f "$state" ] && [ -z "$(find "$state" -mmin +$((CHECKDAYS * 1440 - 60)) 2>/dev/null)" ] && exit 0
  if [ "$MODE" = borg ]; then
    export BORG_REPO="$REPO" BORG_RSH="ssh $ssh_opts" BORG_UNKNOWN_UNENCRYPTED_REPO_ACCESS_IS_OK=$plain
    [ -n "$PASSFILE" ] && export BORG_PASSCOMMAND="cat $PASSFILE"
    if out="$(borg check --repository-only 2>&1 && borg check --archives-only --last 3 2>&1)"; then
      n="$(borg list --short 2>/dev/null | grep -c .)"
      echo "syschecker-check: OK Borg-Repository geprüft ($n Archive, Datenblöcke und die letzten 3 Archive)"; touch "$state"
    else echo "syschecker-check: FEHLER Borg: $(printf '%s' "$out" | tail -n 1)"; fi
  elif [ "$MODE" = restic ]; then
    export RESTIC_REPOSITORY="$REPO" RESTIC_PASSWORD_FILE="$PASSFILE"
    if [ -n "$ENVFILE" ]; then set -a; . "$ENVFILE"; set +a; fi
    ro=(); [ -n "$SSHKEY" ] && ro=(-o "sftp.args=$ssh_opts")
    restic "${ro[@]}" unlock >/dev/null 2>&1 || true    # nur veraltete Sperren (abgebrochener Lauf), laufende bleiben
    if out="$(restic "${ro[@]}" check --read-data-subset=5% 2>&1)"; then
      echo "syschecker-check: OK Restic-Repository geprüft (Struktur und 5 % der Daten gelesen)"; touch "$state"
    else echo "syschecker-check: FEHLER Restic: $(printf '%s' "$out" | tail -n 1)"; fi
  else
    if list="$($rc lsjson --files-only "$REMOTE" 2>&1)"; then
      n="$(printf '%s' "$list" | grep -o '"Size": *[0-9]*' | grep -vc ' *0$')"
      if [ "$n" -gt 0 ]; then echo "syschecker-check: OK $n Sicherung(en) am Ziel vorhanden und lesbar"; touch "$state"
      else echo "syschecker-check: FEHLER keine Sicherungen am Ziel gefunden"; fi
    else echo "syschecker-check: FEHLER Ziel nicht lesbar: $(printf '%s' "$list" | tail -n 1)"; fi
  fi
  exit 0
fi
if [ -z "$file" ] || [ ! -f "$file" ]; then echo "syschecker-upload: FEHLER Sicherungsdatei nicht gefunden"; exit 1; fi
# Rohabbilder (RAW=1, nur Borg/Restic und unkomprimierte VM-Sicherungen .vma): die Platten als einzelne Dateien
# entpacken und diese sichern – Blöcke stehen dann jedes Mal an derselben Stelle, unveränderte Teile erkennt das
# Ziel sicher wieder. Braucht vorübergehend so viel Platz wie die Sicherung selbst; reicht er nicht, wird wie bisher
# die .vma-Datei gesichert. Das entpackte Verzeichnis löscht clean am Ende.
src="$file"; vmasize=0
if [ "$RAW" = 1 ] && { [ "$MODE" = borg ] || [ "$MODE" = restic ]; }; then
  case "$file" in
    *.vma)
      dir="$(dirname "$file")"
      find "$dir" -maxdepth 1 -type d -name "vzdump-qemu-$vmid-*.raw" -exec rm -rf {} + 2>/dev/null   # Reste
      vmasize="$(stat -c %s "$file")"
      avail="$(df -P -k "$dir" | awk 'NR == 2 { print $4 }')"; avail=$(( ${avail:-0} * 1024 ))
      reserve=$(( 2 * 1024 * 1024 * 1024 ))
      if ! command -v vma >/dev/null 2>&1; then
        echo "syschecker-raw: vma fehlt auf Node $(hostname) – sichere die .vma-Datei"
      elif [ "$avail" -lt $(( vmasize + reserve )) ]; then
        echo "syschecker-raw: zu wenig Platz in der Zwischenablage für Rohabbilder (frei $(( avail >> 30 )) GiB," \
          "nötig $(( (vmasize + reserve) >> 30 )) GiB) – sichere die .vma-Datei"
      else
        raw="${file%.vma}.raw"
        echo "syschecker-progress: Platten werden als Rohabbilder entpackt (bessere Deduplizierung)"
        nio=(nice -n 10); command -v ionice >/dev/null 2>&1 && nio+=(ionice -c2 -n7)
        if out="$("${nio[@]}" vma extract "$file" "$raw" 2>&1)"; then src="$raw"
        else
          echo "syschecker-raw: Entpacken fehlgeschlagen ($(printf '%s' "$out" | tail -n 1)) – sichere die .vma-Datei"
          rm -rf "$raw"; raw=""
        fi
      fi ;;
    *.vma.*) echo "syschecker-raw: Sicherung ist komprimiert – Rohabbilder nur bei unkomprimierter Sicherung" ;;
  esac
fi
if [ "$MODE" = borg ]; then            # Borg: eigenes Archiv je Sicherung, verschlüsselt mit repokey (falls Passphrase)
  export BORG_REPO="$REPO" BORG_RSH="ssh $ssh_opts" BORG_UNKNOWN_UNENCRYPTED_REPO_ACCESS_IS_OK=$plain
  [ -n "$PASSFILE" ] && export BORG_PASSCOMMAND="cat $PASSFILE"
  arch="$(basename "$file")"; arch="${arch%%.*}"
  echo "syschecker-progress: Upload läuft (Borg, $(du -h "$file" | cut -f1))$lim"
  bl=()                                  # Bandbreite: Borg 1.2+ --upload-ratelimit, ältere --remote-ratelimit
  if [ "$BWLIMIT" -gt 0 ]; then
    if borg create --help 2>/dev/null | grep -q -- --upload-ratelimit; then bl=(--upload-ratelimit "$BWLIMIT")
    else bl=(--remote-ratelimit "$BWLIMIT"); fi
  fi
  if [ -n "$raw" ]; then                 # Rohabbilder: Archiv „….raw“, feste 4-MiB-Blöcke (Borg 1.2+) passen zu Platten
    arch="$arch.raw"; bl+=(--comment "syschecker-raw vma-size=$vmasize")
    borg create --help 2>/dev/null | grep -q 'fixed' && bl+=(--chunker-params fixed,4194304)
  fi
  borg create "${bl[@]}" --stats --compression auto,zstd,3 "::$arch" "$src" 2>&1 | awk '
    /^This archive:/ { print "syschecker-stats: neu übertragen " $(NF-1) " " $NF " von " $3 " " $4 " (nur Änderungen)"; fflush() }
    { print; fflush() }'
  if [ "${PIPESTATUS[0]}" != 0 ]; then echo "syschecker-upload: FEHLER Borg-Sicherung nach $REPO"; exit 1; fi
  borg prune --keep-last "$KEEP" --glob-archives "vzdump-*-$vmid-*" || true
  borg compact >/dev/null 2>&1 || true
  uploaded=1
  echo "syschecker-upload: OK $arch -> $REPO (Borg, ${raw:+Rohabbilder, }dedupliziert)"; exit 0
fi
if [ "$MODE" = restic ]; then          # Restic: verschlüsselt immer, je VM die letzten KEEP Stände
  export RESTIC_REPOSITORY="$REPO" RESTIC_PASSWORD_FILE="$PASSFILE"
  if [ -n "$ENVFILE" ]; then set -a; . "$ENVFILE"; set +a; fi
  ro=(); [ -n "$SSHKEY" ] && ro=(-o "sftp.args=$ssh_opts")
  [ "$BWLIMIT" -gt 0 ] && ro+=(--limit-upload "$BWLIMIT")
  echo "syschecker-progress: Upload beginnt$lim"
  # Fortschritt alle 10 s als „syschecker-progress: Restic 15 % geprüft …“ (syschecker zeigt ihn beim laufenden Plan an).
  # Restic liest die ganze Sicherung, überträgt aber nur Blöcke, die am Ziel fehlen; die Menge steht danach in
  # „syschecker-stats: neu übertragen … von …“.
  tags=(--tag syschecker --tag "vmid-$vmid")
  vmname="$(printf '%s' "${HOSTNAME:-}" | tr -cd 'A-Za-z0-9._-' | cut -c1-60)"   # VM-Name (setzt vzdump)
  [ -n "$vmname" ] && tags+=(--tag "name-$vmname")
  [ -n "$raw" ] && tags+=(--tag raw --tag "vmasize-$vmasize")
  restic "${ro[@]}" unlock >/dev/null 2>&1 || true    # veraltete Sperren eines abgebrochenen Laufs entfernen
  RESTIC_PROGRESS_FPS=0.1 restic "${ro[@]}" backup --json "${tags[@]}" "$src" 2>&1 | awk '
    /"message_type":"status"/ { if (match($0, /"percent_done":[0-9.eE+-]+/)) { p = int(substr($0, RSTART + 15, RLENGTH - 15) * 100)
        if (p != last) { print "syschecker-progress: Restic " p " % geprüft (überträgt nur Änderungen)"; fflush(); last = p } } next }
    /"message_type":"summary"/ { a = t = -1
      if (match($0, /"data_added":[0-9]+/)) a = substr($0, RSTART + 13, RLENGTH - 13)
      if (match($0, /"total_bytes_processed":[0-9]+/)) t = substr($0, RSTART + 24, RLENGTH - 24)
      if (a >= 0 && t >= 0) { print "syschecker-stats: neu übertragen " h(a) " von " h(t) " (nur Änderungen)"; fflush() }
      next }
    { print; fflush() }
    function h(b,  u, i) { split("B KiB MiB GiB TiB", u, " "); i = 1; while (b >= 1024 && i < 5) { b /= 1024; i++ }
      return sprintf("%.1f %s", b, u[i]) }'
  if [ "${PIPESTATUS[0]}" != 0 ]; then
    echo "syschecker-upload: FEHLER Restic-Sicherung nach $REPO"; exit 1
  fi
  # alle Stände dieser VM als eine Gruppe (der Name-Tag kann sich ändern, ältere Stände haben keinen)
  restic "${ro[@]}" unlock >/dev/null 2>&1 || true
  restic "${ro[@]}" forget --quiet --tag "vmid-$vmid" --group-by '' --keep-last "$KEEP" --prune || true
  uploaded=1
  echo "syschecker-upload: OK $(basename "$src") -> $REPO (Restic, ${raw:+Rohabbilder, }dedupliziert)"; exit 0
fi
name="$(basename "$file")"
if [ -n "$PASSFILE" ]; then
  tmp="$(mktemp "$(dirname "$file")/.syschecker-upload.XXXXXX")"
  if ! openssl enc -aes-256-cbc -pbkdf2 -iter 200000 -salt -pass "file:$PASSFILE" -in "$file" -out "$tmp"; then
    echo "syschecker-upload: FEHLER Verschlüsselung"; exit 1
  fi
  src="$tmp"; name="$name.enc"
fi
dir="$REMOTE"; case "$dir" in *:) ;; *) dir="$dir/" ;; esac
echo "syschecker-progress: Upload beginnt$lim"
$rc copyto --stats=10s --stats-one-line --stats-log-level=NOTICE "$src" "$dir$name" 2>&1 | awk '
  /[0-9]+%,/ { if (match($0, /[0-9.]+ ?[KMGT]?i?B \/ [0-9.]+ ?[KMGT]?i?B, [0-9]+%/)) { s = substr($0, RSTART, RLENGTH)
      n = split(s, a, ", "); print "syschecker-progress: Upload " a[n] " (" a[1] ")"; fflush() } next }
  { print; fflush() }'
if [ "${PIPESTATUS[0]}" != 0 ]; then echo "syschecker-upload: FEHLER Upload nach $REMOTE"; exit 1; fi
echo "syschecker-stats: ganze Sicherung übertragen ($(du -h "$src" | cut -f1))"
want="$(stat -c %s "$src")"            # Kopie am Ziel vollständig? (gleiche Größe)
got="$($rc lsjson --files-only "$dir$name" 2>/dev/null | grep -o '"Size": *[0-9]*' | head -n 1 | grep -o '[0-9]*$')"
if [ "$got" != "$want" ]; then echo "syschecker-upload: FEHLER Datei am Ziel unvollständig (${got:-0} von $want Bytes)"; exit 1; fi
old="$($rc lsf --files-only --include "vzdump-{qemu,lxc}-$vmid-*" "$REMOTE" | sort | head -n -"$KEEP")"
for f in $old; do $rc deletefile "$dir$f" || true; done
echo "syschecker-upload: OK $name -> $REMOTE ($(printf '%s' "$old" | grep -c .) alte entfernt)"
"""


def _pve_text(value, what: str, limit: int = 20000) -> str:
    value = "" if value is None else str(value)
    if "\x00" in value or len(value) > limit:
        raise ValueError("%s ungültig" % what)
    return value


def _pve_line(value, what: str, limit: int = 600) -> str:
    value = _pve_text(value, what, limit)
    if "\n" in value or "\r" in value:
        raise ValueError("%s ungültig (Zeilenumbruch)" % what)
    return value


def _pve_write(path: str, content: str, mode: int) -> None:
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "w") as fh:
        fh.write(content.rstrip("\n") + "\n")
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def _pve_install(packages: list, out: list) -> None:
    """Fehlende Programme aus der festen Liste installieren – nur installieren, nie aktualisieren."""
    missing = [p for p in packages if not shutil.which(PVE_PACKAGES[p])]
    if not missing:
        return
    env = {"DEBIAN_FRONTEND": "noninteractive"}
    cmd = ["apt-get", "-q", "-y", "-o", "DPkg::Lock::Timeout=300", "install", "--no-install-recommends"] + missing
    rc, so, se = run(cmd, timeout=900, env=env)
    if rc != 0:
        run(["apt-get", "-q", "-o", "DPkg::Lock::Timeout=300", "update"], timeout=600, env=env)
        rc, so, se = run(cmd, timeout=900, env=env)
    still = [p for p in missing if not shutil.which(PVE_PACKAGES[p])]
    if still:
        raise RuntimeError("konnte nicht installieren: %s (%s)" % (", ".join(still), (se or so).strip()[-500:]))
    out.append("installiert: %s" % ", ".join(missing))


def pve_backup_setup(params: dict) -> tuple:
    """Ziel einrichten (action=install) oder entfernen (action=remove). -> (rc, out, err)"""
    import shlex
    out = []
    storage = _pve_line(params.get("storage"), "Zwischenablage", 64)
    if not _PVE_STORAGE_RE.match(storage):
        raise ValueError("Zwischenablage (Storage-Name) ungültig")
    conf = "%s/%s" % (PVE_CONF_DIR, storage)
    rcl = params.get("rclone") or {}
    rname = _pve_line(rcl.get("name") or "", "rclone-Name", 64)
    if rname and not _PVE_NAME_RE.match(rname):
        raise ValueError("rclone-Name ungültig")
    if params.get("action") == "remove":
        for ext in (".conf", ".key", ".known_hosts", ".pass", ".env"):
            if os.path.exists(conf + ext):
                os.remove(conf + ext)
        if rname and shutil.which("rclone"):
            run(["rclone", "config", "delete", "--config", PVE_RCLONE_CONF, rname])
        return 0, "Ziel auf diesem Node entfernt (%s)\n" % storage, ""
    mode = params.get("mode")
    if mode not in ("rclone", "restic", "borg"):
        raise ValueError("Art des Ziels ungültig")
    packages = list(params.get("packages") or [])
    if any(p not in PVE_PACKAGES for p in packages):
        raise ValueError("Paket nicht erlaubt")
    keep, check_days = int(params.get("keep") or 7), int(params.get("check_days") or 7)
    bwlimit = int(params.get("bwlimit") or 0)              # KiB/s, 0 = unbegrenzt
    if not (1 <= keep <= 1000 and 1 <= check_days <= 365):
        raise ValueError("Aufbewahrung ungültig")
    if not 0 <= bwlimit <= 100000000:
        raise ValueError("Bandbreite ungültig")
    files = params.get("files") or {}
    if any(k not in ("key", "known_hosts", "pass", "env") for k in files):
        raise ValueError("Datei nicht erlaubt")
    env_lines = [x for x in _pve_text(files.get("env"), "Umgebung").split("\n") if x.strip()]
    if any(not _PVE_ENV_RE.match(x) for x in env_lines):
        raise ValueError("Umgebungsvariable ungültig")

    _pve_install(packages, out)
    rc, _, _ = run(["pvesm", "status", "--storage", storage])
    if rc != 0:                      # Zwischenablage anlegen (ein vorhandener Storage bleibt unverändert)
        path = PVE_VZ_DIR + "/" + storage
        os.makedirs(path, mode=0o700, exist_ok=True)
        rc, so, se = run(["pvesm", "add", "dir", storage, "--path", path, "--content", "backup",
                          "--prune-backups", "keep-last=1"])
        out.append("Proxmox-Storage „%s“ angelegt (%s)" % (storage, path) if rc == 0
                   else "Storage %s nicht angelegt: %s" % (storage, (se or so).strip()))
    for d, m in ((os.path.dirname(PVE_CONF_DIR), 0o700), (PVE_CONF_DIR, 0o700), (os.path.dirname(PVE_HOOK_PATH), 0o755)):
        os.makedirs(d, mode=m, exist_ok=True)
    _pve_write(PVE_HOOK_PATH, VZDUMP_HOOK, 0o755)
    if files.get("key"):
        _pve_write(conf + ".key", _pve_text(files["key"], "Schlüssel"), 0o600)
    if files.get("known_hosts"):
        _pve_write(conf + ".known_hosts", _pve_text(files["known_hosts"], "Server-Schlüssel"), 0o600)
    if files.get("pass"):
        _pve_write(conf + ".pass", _pve_text(files["pass"], "Passwort"), 0o600)
    if env_lines:
        _pve_write(conf + ".env", "\n".join(env_lines), 0o600)
    if rname:                         # rclone-Ziel bzw. Restic über rclone (Anmeldung mit Passwort)
        if not os.path.exists(PVE_RCLONE_CONF):
            _pve_write(PVE_RCLONE_CONF, "", 0o600)
        os.chmod(PVE_RCLONE_CONF, 0o600)
        run(["rclone", "config", "delete", "--config", PVE_RCLONE_CONF, rname])
        if rcl.get("raw"):
            lines = [x.strip() for x in _pve_text(rcl["raw"], "rclone-Konfiguration").split("\n") if x.strip()]
            if any(not _PVE_RAW_RE.match(x) for x in lines):
                raise ValueError("rclone-Konfiguration ungültig")
            with open(PVE_RCLONE_CONF, "a") as fh:
                fh.write("\n[%s]\n%s\n" % (rname, "\n".join(lines)))
        else:
            backend = rcl.get("backend")
            if backend not in ("s3", "sftp", "ftp"):
                raise ValueError("rclone-Art ungültig")
            args = ["rclone", "config", "create", "--config", PVE_RCLONE_CONF, "--non-interactive", rname, backend]
            for k, v in sorted((rcl.get("options") or {}).items()):
                if k not in PVE_RCLONE_OPTIONS:
                    raise ValueError("rclone-Option %s nicht erlaubt" % k)
                args.append("%s=%s" % (k, _pve_line(v, "rclone-Option " + k)))
            if files.get("key"):
                args.append("key_file=%s.key" % conf)
            if files.get("known_hosts"):
                args.append("known_hosts_file=%s.known_hosts" % conf)
            if rcl.get("obscure"):
                args.append("--obscure")
            rc, so, se = run(args)
            if rc != 0:
                raise RuntimeError("rclone config: %s" % (se or so).strip()[-500:])
    settings = ["MODE=%s" % mode, "KEEP=%d" % keep, "CHECKDAYS=%d" % check_days, "BWLIMIT=%d" % bwlimit]
    if mode == "rclone":
        settings.append("REMOTE=%s" % shlex.quote(_pve_line(params.get("remote"), "Ziel")))
    else:
        settings.append("REPO=%s" % shlex.quote(_pve_line(params.get("repo"), "Repository")))
    if mode in ("restic", "borg") and params.get("raw") is True:
        settings.append("RAW=1")              # VM-Platten als Rohabbilder sichern (bessere Deduplizierung)
    if params.get("keep_local") is True:
        settings.append("KEEPLOCAL=1")        # Zwischenablage ist selbst ein Sicherungsziel: dort nichts löschen
    if files.get("pass"):
        settings.append("PASSFILE=%s.pass" % conf)
    if files.get("key"):
        settings += ["SSHKEY=%s.key" % conf, "KNOWN=%s.known_hosts" % conf]
    if env_lines:
        settings.append("ENVFILE=%s.env" % conf)
    _pve_write(conf + ".conf", "\n".join(settings), 0o600)
    vz = read_file(PVE_VZDUMP_CONF)
    scripts = [x for x in vz.splitlines() if x.startswith("script:")]
    if not scripts:
        with open(PVE_VZDUMP_CONF, "a") as fh:
            fh.write(("" if not vz or vz.endswith("\n") else "\n") + "script: %s\n" % PVE_HOOK_PATH)
    elif scripts[0].split(":", 1)[1].strip() != PVE_HOOK_PATH:
        out.append("ACHTUNG: /etc/vzdump.conf hat schon ein anderes Hook-Skript (script:) – bitte zusammenführen")
    # Verbindung prüfen (Repository bei Bedarf anlegen)
    ssh = "ssh -i %s.key -o UserKnownHostsFile=%s.known_hosts -o StrictHostKeyChecking=yes -o BatchMode=yes" % (conf, conf)
    env = dict(x.split("=", 1) for x in env_lines)
    if mode == "restic":
        env.update({"RESTIC_REPOSITORY": params["repo"], "RESTIC_PASSWORD_FILE": conf + ".pass"})
        extra = ["-o", "sftp.args=" + ssh[4:]] if files.get("key") else []
        if run(["restic"] + extra + ["cat", "config"], timeout=300, env=env)[0] != 0:
            run(["restic"] + extra + ["init"], timeout=300, env=env)
        rc, so, se = run(["restic"] + extra + ["cat", "config"], timeout=300, env=env)
    elif mode == "borg":
        env.update({"BORG_REPO": params["repo"], "BORG_RSH": ssh,
                    "BORG_UNKNOWN_UNENCRYPTED_REPO_ACCESS_IS_OK": "no" if files.get("pass") else "yes"})
        if files.get("pass"):
            env["BORG_PASSCOMMAND"] = "cat %s.pass" % conf
        if run(["borg", "info"], timeout=300, env=env)[0] != 0:
            run(["borg", "init", "--encryption=" + ("repokey-blake2" if files.get("pass") else "none")],
                timeout=300, env=env)
        rc, so, se = run(["borg", "info", "--json"], timeout=300, env=env)
        if rc == 0 and files.get("pass") and re.search(r'"mode": *"none"', so):
            rc, se = 1, "Repository ist unverschlüsselt, obwohl eine Passphrase gesetzt ist – neuen Pfad angeben"
    else:
        rc, so, se = run(["rclone", "--config", PVE_RCLONE_CONF, "lsf", "--max-depth", "1", params["remote"]],
                         timeout=300)
    if rc == 0:
        out.append("Verbindung zu „%s“ ok" % _pve_line(params.get("name") or storage, "Name", 200))
        out.append("syschecker-setup: OK %s" % params.get("hook_sha", ""))
        return 0, "\n".join(out) + "\n", ""
    out.append("Ziel nicht erreichbar – Angaben prüfen")
    return 1, "\n".join(out) + "\n", (se or so).strip()[-2000:]


_PVE_DUMP_RE = re.compile(r"^vzdump-(qemu|lxc)-\d{1,9}-\d{4}_\d\d_\d\d-\d\d_\d\d_\d\d"
                          r"\.(vma|tar)(\.(zst|lzo|gz))?(\.enc)?$")
_PVE_RAW_RE = re.compile(r"^vzdump-qemu-\d{1,9}-\d{4}_\d\d_\d\d-\d\d_\d\d_\d\d\.raw$")   # Rohabbilder (Verzeichnis)
_PVE_DISK_RE = re.compile(r"^disk-(drive-[a-z]+\d{1,3})\.raw$")
_PVE_ID_RE = re.compile(r"^[0-9a-f]{8,64}$")
PVE_FETCH_RESERVE = 5 * 1024 ** 3          # so viel bleibt mindestens frei …
PVE_FETCH_RESERVE_PCT = 10                 # … bzw. so viel Prozent des Dateisystems
PVE_LOCK_WAIT = 45 * 60                    # so lange auf ein gesperrtes Repository warten (Aufräumen läuft)
PVE_LOCK_POLL = 60
_RESTIC_LOCKED = ("repository is already locked", "unable to create lock")


def _pve_conf(storage: str) -> dict:
    """Ziel-Einstellungen, die die Einrichtung auf dem Node abgelegt hat (KEY=Wert, Shell-Quoting)."""
    path = os.path.join(PVE_CONF_DIR, storage + ".conf")
    if not os.path.isfile(path):
        raise ValueError("Ziel ist auf diesem Node nicht eingerichtet (%s fehlt)" % path)
    import shlex
    out = {}
    for line in read_file(path).splitlines():
        if "=" in line and re.match(r"^[A-Z][A-Z0-9_]*=", line):
            key, _, value = line.partition("=")
            parts = shlex.split(value) if value.strip() else [""]
            out[key] = parts[0] if parts else ""
    return out


def pve_restore_fetch(params: dict) -> tuple:
    """Eine Sicherung vom externen Ziel in die Zwischenablage holen – für den Wiederherstellungstest von syschecker.

    Nur lesend am Ziel, schreibt genau eine Datei in den Dump-Ordner der Zwischenablage (Proxmox findet sie dort als
    Backup). Zugangsdaten nimmt der Agent aus der Einrichtung auf dem Node, der Server schickt nur, welcher Stand.
    Der Node läuft dabei normal weiter: niedrige Priorität (nice/ionice), und vorher wird geprüft, dass danach noch
    mindestens 5 GiB bzw. 10 % des Dateisystems frei bleiben – sonst wird gar nichts geholt."""
    storage = str(params.get("storage") or "")
    if not _PVE_STORAGE_RE.match(storage):
        raise ValueError("Storage-Name ungültig")
    item = params.get("item") or {}
    name = str(item.get("name") or "")
    conf = _pve_conf(storage)
    mode = conf.get("MODE") or "rclone"
    env = {}
    ssh = ""
    if conf.get("SSHKEY"):
        ssh = "ssh -i %s -o UserKnownHostsFile=%s -o StrictHostKeyChecking=yes -o BatchMode=yes" % (
            conf["SSHKEY"], conf.get("KNOWN") or "/dev/null")
    if conf.get("ENVFILE") and os.path.isfile(conf["ENVFILE"]):
        for line in read_file(conf["ENVFILE"]).splitlines():
            if _PVE_ENV_RE.match(line.strip()):
                k, _, v = line.strip().partition("=")
                env[k] = v
    arch = ""
    raw = mode == "restic" and bool(_PVE_RAW_RE.match(name))     # Rohabbilder: Verzeichnis statt einer Datei
    if mode == "borg":                 # Archivname ohne Endung – die Datei im Archiv verrät den echten Namen
        arch = name
        if not re.match(r"^vzdump-(qemu|lxc)-\d{1,9}-\d{4}_\d\d_\d\d-\d\d_\d\d_\d\d(\.raw)?$", arch):
            raise ValueError("Borg-Archiv ungültig")
        env.update({"BORG_REPO": conf.get("REPO", ""),
                    "BORG_UNKNOWN_UNENCRYPTED_REPO_ACCESS_IS_OK": "no" if conf.get("PASSFILE") else "yes"})
        if ssh:
            env["BORG_RSH"] = ssh
        if conf.get("PASSFILE"):
            env["BORG_PASSCOMMAND"] = "cat %s" % conf["PASSFILE"]
        rc, so, se = run(["borg", "list", "--lock-wait", str(PVE_LOCK_WAIT), "--short", "::" + arch],
                         timeout=PVE_LOCK_WAIT + 600, env=env)
        inner = [x for x in (so or "").splitlines() if x.strip()] if rc == 0 else []
        raw = arch.endswith(".raw")
        if not inner or (len(inner) != 1 and not raw):
            raise RuntimeError("Borg-Archiv %s nicht lesbar: %s" % (arch, (se or so).strip()[-300:]))
        name = arch if raw else os.path.basename(inner[0].strip())
    if raw:
        if not _PVE_RAW_RE.match(name):
            raise ValueError("Name der Sicherung ungültig")
        final_name = name[:-4] + ".vma"          # wird wieder zu einer .vma-Datei zusammengesetzt
    elif not _PVE_DUMP_RE.match(name):
        raise ValueError("Name der Sicherung ungültig")
    else:
        final_name = name[:-4] if name.endswith(".enc") else name
    # eigener Dateiname für den Test (Datum 1970-01-01): so wird immer wirklich vom Ziel geholt – auch wenn die
    # lokale Kopie desselben Stands noch in der Zwischenablage liegt –, und das Löschen nach dem Test trifft nie
    # eine echte Sicherung. Als „ältester Stand“ verdrängt die Datei auch beim Aufräumen von Proxmox nichts.
    final_name = re.sub(r"-\d{4}_\d\d_\d\d-\d\d_\d\d_\d\d", "-1970_01_01-00_00_00", final_name, count=1)
    rc, so, se = run(["pvesm", "path", "%s:backup/%s" % (storage, final_name)], timeout=60)
    target = (so or "").strip().splitlines()[-1] if rc == 0 and (so or "").strip() else ""
    if not target.startswith("/") or os.path.basename(target) != final_name:
        raise RuntimeError("Pfad der Zwischenablage unbekannt: %s" % (se or so).strip()[-300:])
    folder = os.path.dirname(target)
    os.makedirs(folder, exist_ok=True)
    if os.path.exists(target):                 # Rest eines abgebrochenen Tests (eigener Name): neu holen
        os.remove(target)
    size = item.get("size") if isinstance(item.get("size"), int) and item.get("size") > 0 else None
    if mode == "restic":
        sid = str(item.get("id") or "")
        path = str(item.get("path") or "")
        if not _PVE_ID_RE.match(sid) or not path.startswith("/") or os.path.basename(path) != name:
            raise ValueError("Restic-Stand ungültig")
        env.update({"RESTIC_REPOSITORY": conf.get("REPO", ""), "RESTIC_PASSWORD_FILE": conf.get("PASSFILE", "")})
        extra = ["-o", "sftp.args=" + ssh[4:]] if ssh else []
        cmd = ["restic"] + extra + ["dump", sid, path]
    elif mode == "borg":
        if size is None:
            rc, so, _ = run(["borg", "info", "--lock-wait", str(PVE_LOCK_WAIT), "--json", "::" + arch],
                            timeout=PVE_LOCK_WAIT + 600, env=env)
            try:
                info = json.loads(so)["archives"][0] if rc == 0 else {}
                # Rohabbilder: der Hook schreibt die Größe der .vma-Datei in den Kommentar (die Platten sind dünn
                # belegt, original_size zählt die volle Plattengröße)
                m = re.search(r"vma-size=(\d+)", str(info.get("comment") or ""))
                size = int(m.group(1)) if m and int(m.group(1)) > 0 else int(info["stats"]["original_size"])
            except (ValueError, KeyError, IndexError, TypeError):
                size = None
        cmd = ["borg", "extract", "--lock-wait", str(PVE_LOCK_WAIT), "--stdout", "::" + arch]
    else:
        remote = conf.get("REMOTE", "")
        cmd = ["rclone", "--config", PVE_RCLONE_CONF, "cat", remote + ("" if remote.endswith(":") else "/") + name]
    if size is None:
        raise RuntimeError("Größe der Sicherung unbekannt – ohne Platzprüfung wird nichts geholt")
    st = os.statvfs(folder)
    free, total = st.f_bavail * st.f_frsize, st.f_blocks * st.f_frsize
    reserve = max(PVE_FETCH_RESERVE, total * PVE_FETCH_RESERVE_PCT // 100)
    need = size * (2 if name.endswith(".enc") or raw else 1) + reserve   # Rohabbilder: Platten + .vma-Datei
    if free < need:
        raise RuntimeError("zu wenig Platz in der Zwischenablage %s: frei %.1f GiB, nötig %.1f GiB (Sicherung %.1f GiB "
                           "plus Reserve) – nichts geholt, der Node bleibt unberührt"
                           % (storage, free / 1024 ** 3, need / 1024 ** 3, size / 1024 ** 3))
    nice = ["nice", "-n", "10"] + (["ionice", "-c2", "-n7"] if shutil.which("ionice") else [])
    for old in listdir(folder):                # Reste eines abgebrochenen Holens (Agent neu gestartet, Stromausfall)
        m = re.match(r"^\.syschecker-fetch-(\d+)(\.\w+)?$", old)
        if m and (int(m.group(1)) == os.getpid() or not os.path.exists("/proc/" + m.group(1))):
            path = os.path.join(folder, old)
            if os.path.isdir(path):
                shutil.rmtree(path, ignore_errors=True)
            else:
                os.remove(path)
    tmp = os.path.join(folder, ".syschecker-fetch-%d" % os.getpid())
    full_env = dict(os.environ, LC_ALL="C", **env)
    if raw:
        got = _pve_fetch_raw(cmd, mode, arch, name, folder, tmp, nice, full_env)
        try:
            os.replace(tmp, target)
        finally:
            if os.path.exists(tmp):
                os.remove(tmp)
        return 0, "syschecker-fetch: OK %s %d (vom Ziel geholt, aus Rohabbildern zusammengesetzt)\n" % (
            final_name, got), ""
    try:
        if mode == "restic":         # restic restore lädt mehrere Teile gleichzeitig – deutlich schneller als dump
            _pve_restic_restore(cmd, name, tmp, nice, full_env)
        else:
            with open(tmp, "wb") as fh:
                proc = subprocess.run(nice + cmd, stdout=fh, stderr=subprocess.PIPE, env=full_env, timeout=6 * 3600)
            if proc.returncode != 0:
                raise RuntimeError("Holen fehlgeschlagen: %s" % proc.stderr.decode("utf-8", "replace").strip()[-500:])
        if name.endswith(".enc"):
            if not conf.get("PASSFILE"):
                raise RuntimeError("verschlüsselte Sicherung, aber keine Passphrase auf dem Node")
            dec = tmp + ".dec"
            rc, so, se = run(nice + ["openssl", "enc", "-d", "-aes-256-cbc", "-pbkdf2", "-iter", "200000", "-pass",
                                     "file:" + conf["PASSFILE"], "-in", tmp, "-out", dec], timeout=6 * 3600)
            if rc != 0:
                if os.path.exists(dec):
                    os.remove(dec)
                raise RuntimeError("Entschlüsseln fehlgeschlagen: %s" % (se or so).strip()[-300:])
            os.replace(dec, tmp)
        got = os.path.getsize(tmp)
        if got == 0:
            raise RuntimeError("leere Datei geholt")
        os.replace(tmp, target)
    finally:
        if os.path.exists(tmp):
            os.remove(tmp)
    return 0, "syschecker-fetch: OK %s %d (vom Ziel geholt)\n" % (final_name, got), ""


def _pve_restic_lock_text(err: str) -> str:
    """Restic-Sperre verständlich: wer sperrt seit wann (statt nur „the unlock command can be used …“)."""
    who = re.search(r"locked (exclusively )?by PID (\d+) on (\S+)", err)
    since = re.search(r"lock was created at ([0-9-]+ [0-9:]+)[^(]*\(([^)]*?) ago\)", err)
    if who and since:
        pid, host, at, age = who.group(2), who.group(3), since.group(1), since.group(2)
        return (f"das Restic-Repository am Ziel ist gesperrt (von PID {pid} auf {host}, seit {at}, vor {age}) – "
                "meist läuft gerade das Aufräumen oder Prüfen der Sicherung; der nächste Test versucht es erneut. "
                "Bleibt die Sperre, auf dem Node „restic unlock“ ausführen")
    return ("das Restic-Repository am Ziel ist gesperrt – meist läuft gerade das Aufräumen oder Prüfen der Sicherung; "
            "der nächste Test versucht es erneut. Bleibt die Sperre, auf dem Node „restic unlock“ ausführen")


def _pve_restic_run(cmd: list, rest: list, cwd: str, nice: list, env: dict, sleep=time.sleep, clock=time.time):
    """restic restore ausführen. Ist das Repository gesperrt (z. B. Aufräumen der Sicherung läuft gerade), veraltete
    Sperren entfernen („restic unlock“ – laufende bleiben) und bis PVE_LOCK_WAIT warten statt sofort aufzugeben.
    Fehler kommen als eine Zeile."""
    deadline = clock() + PVE_LOCK_WAIT
    while True:
        proc = subprocess.run(nice + cmd, cwd=cwd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, env=env,
                              timeout=6 * 3600)
        if proc.returncode == 0:
            return
        err = proc.stderr.decode("utf-8", "replace")
        locked = any(x in err for x in _RESTIC_LOCKED)
        if not locked or clock() >= deadline:
            text = _pve_restic_lock_text(err) if locked else err.strip()[-500:]
            raise RuntimeError("Holen fehlgeschlagen: %s" % " · ".join(x.strip() for x in text.splitlines()
                                                                         if x.strip()))
        run(rest + ["unlock"], timeout=300, env=env)      # nur veraltete Sperren (abgebrochener Lauf)
        sleep(PVE_LOCK_POLL)


def _pve_restic_restore(cmd: list, name: str, tmp: str, nice: list, env: dict) -> None:
    """Einen Restic-Stand (eine Sicherungsdatei) mit „restic restore“ in ein eigenes Verzeichnis neben tmp holen und die
    Datei nach tmp verschieben. Das Verzeichnis wird in jedem Fall gelöscht."""
    work = tmp + ".d"
    shutil.rmtree(work, ignore_errors=True)
    os.makedirs(work, mode=0o700)
    try:
        sid, rest = cmd[cmd.index("dump") + 1], cmd[:cmd.index("dump")]
        _pve_restic_run(rest + ["restore", sid, "--target", work], rest, work, nice, env)
        found = [os.path.join(r, f) for r, _, files in os.walk(work) for f in files if f == name]
        if len(found) != 1:
            raise RuntimeError("Sicherung %s im geholten Stand nicht gefunden" % name)
        os.replace(found[0], tmp)
    finally:
        shutil.rmtree(work, ignore_errors=True)


def _pve_fetch_raw(cmd: list, mode: str, arch: str, name: str, folder: str, tmp: str, nice: list, env: dict) -> int:
    """Rohabbilder vom Ziel in ein eigenes Verzeichnis der Zwischenablage holen und mit „vma create“ wieder zu einer
    .vma-Datei (tmp) zusammensetzen. Das Verzeichnis wird in jedem Fall gelöscht. -> Größe der .vma-Datei"""
    if not shutil.which("vma"):
        raise RuntimeError("vma fehlt auf diesem Node – Rohabbilder lassen sich nicht zusammensetzen")
    work = tmp + ".d"
    shutil.rmtree(work, ignore_errors=True)
    os.makedirs(work, mode=0o700)
    try:
        if mode == "restic":            # restic restore <id> statt dump; dünn belegte Platten bleiben dünn (--sparse)
            sid, rest = cmd[cmd.index("dump") + 1], cmd[:cmd.index("dump")]
            _, help_text, _ = run(rest + ["restore", "--help"], timeout=60)
            _pve_restic_run(rest + ["restore", sid, "--target", work]
                            + (["--sparse"] if "--sparse" in (help_text or "") else []), rest, work, nice, env)
        else:
            proc = subprocess.run(nice + ["borg", "extract", "--lock-wait", str(PVE_LOCK_WAIT), "--sparse", "::" + arch],
                                  cwd=work, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, env=env,
                                  timeout=6 * 3600)
            if proc.returncode != 0:
                raise RuntimeError("Holen fehlgeschlagen: %s" % proc.stderr.decode("utf-8", "replace").strip()[-500:])
        found = [os.path.join(r, d) for r, dirs, _ in os.walk(work) for d in dirs if d == name]
        if len(found) != 1:
            raise RuntimeError("Rohabbilder %s im geholten Stand nicht gefunden" % name)
        src = found[0]
        disks = sorted(f for f in os.listdir(src) if _PVE_DISK_RE.match(f))
        if not disks or not os.path.isfile(os.path.join(src, "qemu-server.conf")):
            raise RuntimeError("Rohabbilder unvollständig (Platten oder qemu-server.conf fehlen)")
        args = ["vma", "create", tmp, "-c", os.path.join(src, "qemu-server.conf")]
        if os.path.isfile(os.path.join(src, "qemu-server.fw")):
            args += ["-c", os.path.join(src, "qemu-server.fw")]
        args += ["%s=%s" % (_PVE_DISK_RE.match(f).group(1), os.path.join(src, f)) for f in disks]
        if os.path.exists(tmp):
            os.remove(tmp)
        rc, so, se = run(nice + args, timeout=6 * 3600)
        if rc != 0 or not os.path.isfile(tmp) or os.path.getsize(tmp) == 0:
            raise RuntimeError("vma create fehlgeschlagen: %s" % (se or so).strip()[-300:])
        return os.path.getsize(tmp)
    finally:
        shutil.rmtree(work, ignore_errors=True)


def self_update(cfg: dict, state: dict, params: dict, target: str = None, fetch=None) -> tuple:
    """Lädt die Agent-Datei samt Signatur vom Server, prüft sie gegen den bei der Installation hinterlegten
    öffentlichen Schlüssel (update_pubkey) und ersetzt die eigene Datei. Liefert (rc, out, err, neu_geladen)."""
    pub_b64 = (cfg.get("update_pubkey") or "").strip()
    if not pub_b64:
        raise RuntimeError("Kein update_pubkey in agent.conf – Agent einmal per install.sh neu installieren, "
                           "danach sind Updates per Knopfdruck möglich")
    fetch = fetch or Client(cfg, state).fetch
    code = fetch("/agent/syschecker_agent.py")
    sig = base64.b64decode(fetch("/agent/syschecker_agent.py.sig").strip())
    if not ed25519_verify(base64.b64decode(pub_b64), code, sig):
        raise RuntimeError("Signatur ungültig – Update abgelehnt")
    m = re.search(rb'^AGENT_VERSION = "([^"]+)"', code, re.M)
    new = m.group(1).decode() if m else ""
    if not new:
        raise RuntimeError("Agent-Datei ohne Versionsangabe – Update abgelehnt")
    # Downgrade nur, wenn es lokal erlaubt ist – nicht per Server-Parameter (ein übernommener Server könnte sonst
    # eine ältere, signierte Version mit bekannter Lücke zurückspielen)
    if _version_tuple(new) < _version_tuple(AGENT_VERSION) and \
            str(cfg.get("allow_downgrade", "false")).lower() not in ("1", "true", "yes"):
        raise RuntimeError("Server bietet %s an, installiert ist %s – kein Downgrade" % (new, AGENT_VERSION))
    if new == AGENT_VERSION and not params.get("force"):
        return 0, "Agent %s ist bereits aktuell.\n" % AGENT_VERSION, "", False
    compile(code, "syschecker_agent.py", "exec")   # Syntaxprüfung vor dem Austausch
    target = target or os.path.realpath(__file__)
    tmp = target + ".new"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o755)
    with os.fdopen(fd, "wb") as fh:
        fh.write(code)
        fh.flush()
        os.fsync(fh.fileno())
    if os.path.exists(target):
        shutil.copy2(target, target + ".bak")
    os.replace(tmp, target)
    return 0, "Agent %s -> %s aktualisiert (Signatur geprüft, sha256 %s). Vorherige Version: %s.bak\n" % (
        AGENT_VERSION, new, hashlib.sha256(code).hexdigest()[:16], target), "", True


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


SERVICE_RE = re.compile(r"^[A-Za-z0-9@._:-]{1,200}$")


def _check_port(port: int) -> bool:
    for host in ("127.0.0.1", "::1"):
        try:
            socket.create_connection((host, port), timeout=3).close()
            return True
        except OSError:
            continue
    return False


def _check_url(url: str):
    """(ok, Text). Nur ob der Dienst antwortet – Zertifikat egal (oft localhost mit Servernamen-Zertifikat)."""
    handlers = [urllib.request.ProxyHandler({})]
    if url.startswith("https://"):
        handlers.append(urllib.request.HTTPSHandler(context=ssl._create_unverified_context()))
    opener = urllib.request.build_opener(*handlers)
    try:
        with opener.open(urllib.request.Request(url, headers={"User-Agent": "syschecker-verify"}), timeout=10) as r:
            return r.status < 400, "HTTP %s" % r.status
    except urllib.error.HTTPError as e:
        return e.code < 400, "HTTP %s" % e.code
    except (OSError, ValueError, http.client.HTTPException) as e:
        return False, str(getattr(e, "reason", e))[:200]


def _container_states(names: list, config: dict) -> dict:
    """{Name: (Zustand, Health)} der Container – Health aus dem Status-Text („(healthy)“, „(health: starting)“)."""
    path = find_docker_socket(config or {})
    if not path:
        return {}
    try:
        data = DockerClient(path, timeout=30).get("/containers/json?all=1") or []
    except Exception:  # noqa: BLE001 – Docker gerade nicht erreichbar: Container gelten als nicht gefunden
        return {}
    out = {}
    for c in data:
        status = str(c.get("Status") or "")
        health = ("unhealthy" if "(unhealthy)" in status else "starting" if "health: starting" in status
                  else "healthy" if "(healthy)" in status else "")
        for n in c.get("Names") or []:
            out[str(n).lstrip("/")] = (str(c.get("State") or ""), health)
    return out


def verify(params: dict, sleep=time.sleep, clock=time.time, config: dict = None):
    """Funktionsprüfung nach Updates/Neustart: Dienste aktiv, Ports offen, URLs antworten, Container laufen (und
    sind gesund, falls sie einen Healthcheck haben). Wiederholt bis ``wait_seconds`` (Dienste brauchen nach dem Boot
    etwas). Ändert nichts."""
    services = [s for s in params.get("services") or [] if isinstance(s, str) and SERVICE_RE.match(s)]
    containers = [c for c in params.get("containers") or [] if isinstance(c, str) and CONTAINER_RE.match(c)]
    ports = [int(p) for p in params.get("ports") or [] if str(p).isdigit() and 0 < int(p) < 65536]
    urls = [u for u in params.get("urls") or [] if isinstance(u, str) and re.match(r"^https?://", u)]
    deadline = clock() + max(0, min(int(params.get("wait_seconds") or 0), 900))
    while True:
        lines, failed = [], 0
        for name in services:
            rc, out, _ = run(["systemctl", "is-active", name], timeout=30)
            ok = out.strip() == "active"
            failed += not ok
            lines.append("%s Dienst %s: %s" % ("OK  " if ok else "FEHLER", name, out.strip() or "unbekannt"))
        for port in ports:
            ok = _check_port(port)
            failed += not ok
            lines.append("%s Port %d: %s" % ("OK  " if ok else "FEHLER", port, "offen" if ok else "nicht erreichbar"))
        for url in urls:
            ok, text = _check_url(url)
            failed += not ok
            lines.append("%s %s: %s" % ("OK  " if ok else "FEHLER", url, text))
        states = _container_states(containers, config) if containers else {}
        for name in containers:
            state, health = states.get(name, ("", ""))
            ok = state == "running" and health not in ("unhealthy", "starting")
            failed += not ok
            text = ("läuft" + (" (%s)" % health if health else "")) if state == "running" else \
                (state or "nicht gefunden")
            lines.append("%s Container %s: %s" % ("OK  " if ok else "FEHLER", name, text))
        if not failed or clock() >= deadline:
            break
        sleep(10)
    head = "Alle %d Prüfungen bestanden.\n" % len(lines) if not failed else \
        "%d von %d Prüfungen fehlgeschlagen.\n" % (failed, len(lines))
    return (0 if not failed else 1), head + "\n".join(lines) + "\n", ""


# --------------------------------------------------------------------------
# Git-Projekte: Stand abgleichen, pull mit Startskript, Deploy-Key, klonen
# --------------------------------------------------------------------------
# Nur in Verzeichnissen unter git_roots (agent.conf, Standard: leer = aus). Git läuft als Besitzer des Repos
# (bzw. run_as), nie mit Passwortabfrage. Das Startskript muss eine versionierte Datei im Repo sein – es kann
# also nur ausführen, was ohnehin mit dem Pull ausgeliefert wird.

GIT_STATUS_MARK = "SYSCHECKER_GIT_STATUS "
GIT_BRANCH_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,199}$")
GIT_SCRIPT_RE = re.compile(r"^[A-Za-z0-9_.][A-Za-z0-9_./-]{0,199}$")
GIT_URL_RE = re.compile(r"^(ssh://[A-Za-z0-9._-]+@[A-Za-z0-9.-]+(:\d+)?/[A-Za-z0-9._/~-]+|"
                        r"[A-Za-z0-9._-]+@[A-Za-z0-9.-]+:[A-Za-z0-9._/~-]+|"
                        r"https://[A-Za-z0-9.-]+(:\d+)?/[A-Za-z0-9._/~-]+)$")


def git_roots(config: dict) -> list:
    return [os.path.realpath(r) for r in re.split(r"[\s,]+", (config or {}).get("git_roots") or "") if r.startswith("/")]


def _git_path(params: dict, config: dict, must_exist: bool = True) -> str:
    roots = git_roots(config)
    if not roots:
        raise ValueError("Git-Projekte sind auf diesem Host nicht freigegeben – in /etc/syschecker/agent.conf "
                         "z. B. „git_roots = /srv /opt/apps“ eintragen")
    raw = str(params.get("path") or "")
    if not raw.startswith("/") or "\0" in raw:
        raise ValueError("Pfad muss absolut sein")
    path = os.path.realpath(raw)
    if not any(path == r or path.startswith(r.rstrip("/") + "/") for r in roots):
        raise ValueError("%s liegt nicht unter git_roots (%s)" % (path, " ".join(roots)))
    if must_exist and not os.path.isdir(os.path.join(path, ".git")):
        raise ValueError("%s ist kein Git-Repository" % path)
    return path


def _git_user(path: str, params: dict):
    import pwd
    name = str(params.get("run_as") or "")
    if name:
        if not re.match(r"^[a-z_][a-z0-9_-]{0,31}\$?$", name):
            raise ValueError("Ungültiger Benutzername")
        try:
            return pwd.getpwnam(name)
        except KeyError:
            raise ValueError("Benutzer %s gibt es auf diesem Host nicht" % name)
    probe = path
    while not os.path.exists(probe):
        probe = os.path.dirname(probe)
    return pwd.getpwuid(os.stat(probe).st_uid)


def _git_run(cmd: list, user, cwd: str = None, timeout: int = 300, env: dict = None):
    """Kommando als Besitzer des Repos, ohne Passwortabfragen."""
    full_env = {"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "HOME": user.pw_dir,
                "USER": user.pw_name, "LOGNAME": user.pw_name, "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8",
                "GIT_TERMINAL_PROMPT": "0", "GIT_ASKPASS": "/bin/false", "SSH_ASKPASS": "/bin/false"}
    full_env.update(env or {})

    def drop():
        if os.getuid() == 0 and user.pw_uid != 0:
            os.setgid(user.pw_gid)
            os.initgroups(user.pw_name, user.pw_gid)
            os.setuid(user.pw_uid)
    try:
        proc = subprocess.run(cmd, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout,
                              env=full_env, universal_newlines=True, preexec_fn=drop, stdin=subprocess.DEVNULL)
    except FileNotFoundError:
        return 127, "", "command not found: %s" % cmd[0]
    except subprocess.TimeoutExpired:
        return 124, "", "timeout after %ss" % timeout
    return proc.returncode, proc.stdout, proc.stderr


def _git(path, user, *args, timeout=300):
    return _git_run(["git", "-C", path] + list(args), user, timeout=timeout)


def _clean_url(url: str) -> str:
    """Zugangsdaten nie melden (https://user:token@… → https://…)."""
    return re.sub(r"(https?://)[^/@]+@", r"\1", (url or "").strip())


def _git_key_file(user, path: str) -> str:
    slug = re.sub(r"[^A-Za-z0-9._-]", "_", os.path.basename(path.rstrip("/")))[:60] or "repo"
    return os.path.join(user.pw_dir, ".ssh", "syschecker_git_" + slug)


def _ssh_command(key: str) -> str:
    return "ssh -i %s -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=accept-new -o ConnectTimeout=%d" % (
        key, GIT_CONNECT_TIMEOUT)


# Manche Firewalls verwerfen den ersten Verbindungsaufbau zu einem Ziel, z. B. solange sie eine Freigabe nach
# AS/Netzliste erst auflösen. Deshalb nach höchstens 20 s aufgeben und nach 10 bzw. 30 s mit einer neuen Verbindung
# noch einmal versuchen – nur bei Verbindungsfehlern, nie bei abgelehntem Schlüssel oder fehlendem Repository.
GIT_CONNECT_TIMEOUT = 20
GIT_NET_RETRY = (10, 30)
GIT_NET_ERROR_RE = re.compile(r"Connection timed out|Connection refused|Connection reset|No route to host|"
                              r"Network is unreachable|Could not resolve host|Temporary failure in name resolution|"
                              r"kex_exchange_identification|Connection closed by|Operation timed out|"
                              r"Failed to connect to|Could not connect to server|"
                              r"cannot lock ref|unable to update local ref", re.I)   # zweites fetch zur selben Zeit


def _git_net_wait(seconds: int) -> None:
    time.sleep(seconds)


def _git_net(path: str, user, *args, timeout: int = 300):
    """Git-Kommando mit Netzzugriff (fetch, pull) – mit Verbindungs-Timeout und Wiederholung bei Netzfehlern."""
    env = {}
    rc, cmd, _ = _git(path, user, "config", "--get", "core.sshCommand")
    key = _git_key_file(user, path)
    if rc != 0 or not cmd.strip():
        # ohne eigenen Befehl: normales ssh (inkl. ~/.ssh/config), nur nicht minutenlang auf eine Antwort warten
        env["GIT_SSH_COMMAND"] = "ssh -o BatchMode=yes -o ConnectTimeout=%d" % GIT_CONNECT_TIMEOUT
    elif key in cmd and cmd.strip() != _ssh_command(key):
        _git(path, user, "config", "core.sshCommand", _ssh_command(key))     # von älteren Agents angelegt
    attempts = 0
    for wait in GIT_NET_RETRY + (None,):
        attempts += 1
        rc, out, err = _git_run(["git", "-C", path] + list(args), user, timeout=timeout, env=env)
        if rc == 0 or wait is None or not GIT_NET_ERROR_RE.search(err or ""):
            break
        _git_net_wait(wait)
    if rc != 0 and attempts > 1:
        err = (err or "").rstrip() + "\n(%d Versuche)" % attempts
    return rc, out, err


def git_state(path: str, user, fetch: bool = True) -> dict:
    st = {"path": path, "run_as": user.pw_name, "checked_at": int(time.time()), "fetch_error": ""}
    if fetch:
        rc, _, err = _git_net(path, user, "fetch", "--prune", "--quiet", timeout=300)
        if rc != 0:
            st["fetch_error"] = (err or "git fetch fehlgeschlagen").strip()[-500:]
    rc, out, _ = _git(path, user, "rev-parse", "--abbrev-ref", "HEAD")
    st["branch"] = out.strip() if rc == 0 else ""
    fmt = "--format=%H%x1f%s%x1f%ct%x1f%an"
    rc, out, _ = _git(path, user, "log", "-1", fmt)
    if rc == 0 and out.strip():
        sha, subject, ts, author = (out.strip().split("\x1f") + ["", "", "0", ""])[:4]
        st["head"] = {"sha": sha, "subject": subject[:200], "time": int(ts or 0), "author": author[:100]}
    rc, out, _ = _git(path, user, "rev-parse", "--abbrev-ref", "--symbolic-full-name", "@{u}")
    st["upstream"] = out.strip() if rc == 0 else ""
    st["ahead"] = st["behind"] = 0
    if st["upstream"]:
        rc, out, _ = _git(path, user, "rev-list", "--left-right", "--count", "HEAD...@{u}")
        if rc == 0 and len(out.split()) == 2:
            st["ahead"], st["behind"] = int(out.split()[0]), int(out.split()[1])
        rc, out, _ = _git(path, user, "log", "-1", fmt, "@{u}")
        if rc == 0 and out.strip():
            sha, subject, ts, author = (out.strip().split("\x1f") + ["", "", "0", ""])[:4]
            st["remote_head"] = {"sha": sha, "subject": subject[:200], "time": int(ts or 0), "author": author[:100]}
        if st["behind"]:
            st["incoming"] = git_incoming(path, user)
    rc, out, _ = _git(path, user, "status", "--porcelain", "--untracked-files=no")
    st["dirty"] = len([line for line in out.splitlines() if line.strip()]) if rc == 0 else 0
    rc, out, _ = _git(path, user, "remote", "get-url", "origin")
    st["remote"] = _clean_url(out) if rc == 0 else ""
    rc, out, _ = _git(path, user, "config", "--get", "core.sshCommand")
    key = _git_key_file(user, path)
    st["deploy_key"] = ""
    if rc == 0 and key in out and os.path.exists(key + ".pub"):
        st["deploy_key"] = read_file(key + ".pub").strip()
    return st


GIT_INCOMING_MAX = 50


def git_incoming(path: str, user, limit: int = GIT_INCOMING_MAX) -> list:
    """Neue Commits auf dem Server (HEAD..@{u}), neueste zuerst: Stand, Betreff, Autor, Zeit, geänderte Dateien."""
    rc, out, _ = _git(path, user, "log", "-n", str(limit), "--name-status", "--no-renames",
                      "--format=%x1e%H%x1f%s%x1f%ct%x1f%an", "HEAD..@{u}")
    commits = []
    if rc != 0:
        return commits
    for block in out.split("\x1e")[1:]:
        lines = block.strip("\n").split("\n")
        sha, subject, ts, author = (lines[0].split("\x1f") + ["", "", "0", ""])[:4]
        files = []
        for line in lines[1:]:
            parts = line.split("\t", 1)
            if len(parts) == 2 and parts[0][:1] in "AMDTC":
                files.append({"status": parts[0][:1], "path": parts[1][:300]})
        commits.append({"sha": sha, "subject": subject[:200], "time": int(ts or 0) if ts.isdigit() else 0,
                        "author": author[:100], "files": files[:30], "files_total": len(files)})
    return commits


def _git_result(text: str, st: dict, rc: int = 0) -> tuple:
    return rc, text.rstrip() + "\n" + GIT_STATUS_MARK + json.dumps(st, ensure_ascii=False) + "\n", ""


def git_status_job(params: dict, config: dict) -> tuple:
    path = _git_path(params, config)
    user = _git_user(path, params)
    st = git_state(path, user)
    head = (st.get("head") or {}).get("sha", "")[:10]
    text = "%s (%s) – Branch %s, Stand %s, %s hinter / %s vor %s%s" % (
        path, user.pw_name, st["branch"] or "?", head or "?", st["behind"], st["ahead"], st["upstream"] or "–",
        ", %d geänderte Datei(en)" % st["dirty"] if st["dirty"] else "")
    if st["fetch_error"]:
        text += "\nAbgleich mit dem Server fehlgeschlagen: " + st["fetch_error"]
    return _git_result(text, st, 1 if st["fetch_error"] else 0)


def _git_script(path: str, user, params: dict, old: str, new: str) -> tuple:
    script = str(params.get("script") or "")
    if not GIT_SCRIPT_RE.match(script) or ".." in script.split("/"):
        raise ValueError("Startskript: Pfad relativ zum Repository, ohne „..“")
    full = os.path.realpath(os.path.join(path, script))
    if not full.startswith(path.rstrip("/") + "/") or not os.path.isfile(full):
        raise ValueError("Startskript %s nicht gefunden" % script)
    rc, _, _ = _git(path, user, "ls-files", "--error-unmatch", script)
    if rc != 0:
        raise ValueError("Startskript %s ist nicht im Repository eingecheckt – nur versionierte Skripte laufen" % script)
    if not os.access(full, os.X_OK):
        raise ValueError("Startskript %s ist nicht ausführbar (chmod +x und einchecken)" % script)
    timeout = max(10, min(int(params.get("script_timeout") or 600), 3600))
    if params.get("script_root"):
        # in syschecker ausdrücklich „als root“ angehakt (z. B. Installationsskript mit Docker); Git bleibt beim
        # Besitzer des Repos, nur das eingecheckte Skript läuft als root
        import pwd
        user = pwd.getpwnam("root")
    return _git_run([full], user, cwd=path, timeout=timeout,
                    env={"SYSCHECKER_OLD_HEAD": old, "SYSCHECKER_NEW_HEAD": new, "SYSCHECKER_REPO": path})


def git_pull_job(params: dict, config: dict) -> tuple:
    path = _git_path(params, config)
    user = _git_user(path, params)
    before = git_state(path, user, fetch=False)
    old = (before.get("head") or {}).get("sha", "")
    if params.get("script_only"):
        # „Startskript ausführen“: nichts holen, nur das Skript auf dem aktuellen Stand
        if not params.get("script"):
            raise ValueError("Kein Startskript eingestellt")
        src, sout, serr = _git_script(path, user, params, old, old)
        before["script_rc"] = src
        text = "$ %s\n%s%s" % (params["script"], sout or "", serr or "")
        if src != 0:
            return _git_result(text + "\nStartskript fehlgeschlagen (Exitcode %d)." % src, before, src)
        return _git_result(text, before, 0)
    want = str(params.get("branch") or "")
    if want and (not GIT_BRANCH_RE.match(want) or ".." in want):
        raise ValueError("Ungültiger Branch")
    if want and before["branch"] != want:
        return _git_result("Auf %s ist Branch %s ausgecheckt, erwartet %s – nichts geändert" % (
            path, before["branch"], want), before, 1)
    if before["dirty"]:
        return _git_result("%d lokal geänderte Datei(en) in %s – kein Pull, damit nichts verloren geht. Änderungen "
                           "einchecken oder verwerfen (git status)." % (before["dirty"], path), before, 1)
    target = str(params.get("target") or "")
    if target:
        # nur bis zu diesem Commit (Fast-Forward): er muss auf dem Server-Branch liegen und neuer als der Stand sein
        if not re.match(r"^[0-9a-f]{7,40}$", target):
            raise ValueError("Ungültiger Commit")
        rc, _, err = _git_net(path, user, "fetch", "--quiet", timeout=300)
        if rc != 0:
            return _git_result("git fetch fehlgeschlagen: %s" % (err or "").strip()[-500:], before, rc)
        if _git(path, user, "merge-base", "--is-ancestor", target, "@{u}")[0] != 0:
            return _git_result("Commit %s liegt nicht auf %s – nichts geändert" % (
                target[:10], before.get("upstream") or "dem Server-Branch"), before, 1)
        if _git(path, user, "merge-base", "--is-ancestor", "HEAD", target)[0] != 0:
            return _git_result("Commit %s ist nicht neuer als der aktuelle Stand – nichts geändert" % target[:10],
                               before, 1)
        rc, out, err = _git(path, user, "merge", "--ff-only", target, timeout=900)
        text = "$ git merge --ff-only %s\n" % target[:12] + (out or "") + (err or "")
    else:
        # Kein „git pull“: Es liest .git/FETCH_HEAD, und holt gleichzeitig jemand anderes (z. B. der Updater von
        # syschecker im selben Verzeichnis), scheitert es mit „Cannot fast-forward to multiple branches“.
        if before["branch"] == "HEAD":
            return _git_result("In %s ist kein Branch ausgecheckt (einzelner Commit oder Tag) – nichts geändert. "
                               "Erst den Branch auschecken, z. B.: git checkout main" % path, before, 1)
        if not before["upstream"]:
            return _git_result("Branch %s in %s ist mit keinem Branch auf dem Server verknüpft – nichts geändert. "
                               "Verknüpfen: git branch --set-upstream-to=origin/%s" % (
                                   before["branch"], path, before["branch"]), before, 1)
        rc, _, err = _git_net(path, user, "fetch", "--quiet", timeout=300)
        if rc != 0:
            return _git_result("git fetch fehlgeschlagen: %s" % (err or "").strip()[-500:], before, rc)
        rc, out, err = _git(path, user, "merge", "--ff-only", "@{u}", timeout=900)
        text = "$ git fetch\n$ git merge --ff-only %s\n" % before["upstream"] + (out or "") + (err or "")
    st = git_state(path, user, fetch=False)
    new = (st.get("head") or {}).get("sha", "")
    if rc != 0 and target:
        return _git_result(text + "\nAktualisieren bis %s fehlgeschlagen." % target[:10], st, rc)
    if rc != 0:
        why = ("Auf dem Host liegen eigene Commits (%d), die der Server-Branch nicht hat – auseinandergelaufene Stände "
               "führt syschecker nicht zusammen." % st["ahead"]) if st["ahead"] else "Der alte Stand bleibt."
        return _git_result(text + "\nAktualisieren fehlgeschlagen. " + why, st, rc)
    st["pulled"] = old != new
    if params.get("script") and (st["pulled"] or params.get("script_always")):
        src, sout, serr = _git_script(path, user, params, old, new)
        text += "\n$ %s\n%s%s" % (params["script"], sout or "", serr or "")
        st["script_rc"] = src
        if src != 0:
            return _git_result(text + "\nStartskript fehlgeschlagen (Exitcode %d)." % src, st, src)
    elif params.get("script"):
        text += "\nKein neuer Stand – Startskript nicht ausgeführt."
    return _git_result(text, st, 0)


def git_keygen_job(params: dict, config: dict) -> tuple:
    path = _git_path(params, config, must_exist=False)
    user = _git_user(path, params)
    key = _git_key_file(user, path)
    sshdir = os.path.dirname(key)
    if not os.path.isdir(sshdir):
        rc, _, err = _git_run(["mkdir", "-p", "-m", "700", sshdir], user)
        if rc != 0:
            raise RuntimeError("~/.ssh anlegen: %s" % err.strip())
    if not os.path.exists(key):
        rc, _, err = _git_run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C",
                               "syschecker@%s:%s" % (socket.gethostname(), os.path.basename(path)), "-f", key], user)
        if rc != 0:
            raise RuntimeError("ssh-keygen: %s" % err.strip())
    pub = read_file(key + ".pub").strip()
    text = "Deploy-Key für %s (Benutzer %s):\n%s\n" % (path, user.pw_name, pub)
    if os.path.isdir(os.path.join(path, ".git")):
        _git(path, user, "config", "core.sshCommand", _ssh_command(key))
        rc, out, _ = _git(path, user, "remote", "get-url", "origin")
        m = re.match(r"^https://([A-Za-z0-9.-]+)/([A-Za-z0-9._-]+)/([A-Za-z0-9._-]+?)(\.git)?/?$", _clean_url(out))
        if params.get("ssh_remote") and rc == 0 and m:
            _git(path, user, "remote", "set-url", "origin", "git@%s:%s/%s.git" % m.groups()[:3])
            text += "Remote auf SSH umgestellt: git@%s:%s/%s.git\n" % m.groups()[:3]
        text += "Im Repository hinterlegt (core.sshCommand) – ein normales „git pull“ nutzt ab jetzt diesen Schlüssel.\n"
        return _git_result(text, git_state(path, user, fetch=False))
    return _git_result(text, {"path": path, "run_as": user.pw_name, "deploy_key": pub, "cloned": False})


def _git_make_dirs(path: str, config: dict, user) -> list:
    """Fehlende Verzeichnisse für einen Klon anlegen – nur innerhalb von git_roots (die freigegebene Wurzel selbst
    eingeschlossen). Zwischenverzeichnisse gehören root (0755), das Zielverzeichnis dem Benutzer, als der Git
    läuft. -> neu angelegte Verzeichnisse (das Ziel zuletzt)."""
    root = next((r for r in git_roots(config) if path == r or path.startswith(r.rstrip("/") + "/")), "")
    missing, probe = [], path
    while not os.path.isdir(probe):
        if probe == "/" or not (probe == root or probe.startswith(root.rstrip("/") + "/")):
            raise ValueError("%s fehlt und liegt außerhalb von git_roots – dort legt der Agent nichts an" % probe)
        missing.append(probe)
        probe = os.path.dirname(probe)
    created = []
    for d in reversed(missing):
        os.mkdir(d, 0o755)
        created.append(d)
    if not os.path.isdir(path):
        os.mkdir(path, 0o755)
        created.append(path)
    os.chown(path, user.pw_uid, user.pw_gid)          # leeres Ziel: git clone darf hinein
    return created


def git_clone_job(params: dict, config: dict) -> tuple:
    path = _git_path(params, config, must_exist=False)
    if os.path.exists(path) and (not os.path.isdir(path) or os.listdir(path)):
        raise ValueError("%s gibt es schon – vorhandenes Repository stattdessen binden" % path)
    url = str(params.get("url") or "")
    if not GIT_URL_RE.match(url) or "@" in url.split("://", 1)[-1].split("/")[0] and url.startswith("https"):
        raise ValueError("Ungültige Repository-Adresse (git@github.com:firma/app.git oder https://… ohne Zugangsdaten)")
    branch = str(params.get("branch") or "")
    if branch and (not GIT_BRANCH_RE.match(branch) or ".." in branch):
        raise ValueError("Ungültiger Branch")
    user = _git_user(path, params)
    created = _git_make_dirs(path, config, user)
    parent = os.path.dirname(path)
    key = _git_key_file(user, path)
    env = {"GIT_SSH_COMMAND": _ssh_command(key)} if os.path.exists(key) else {}
    cmd = ["git", "clone", "--quiet"] + (["--branch", branch] if branch else []) + ["--", url, path]
    rc, out, err = _git_run(cmd, user, cwd=parent, timeout=1800, env=env)
    if rc != 0 and path in created:
        shutil.rmtree(path, ignore_errors=True)       # selbst angelegtes Zielverzeichnis wieder entfernen
    if rc != 0:
        hint = "\nZugriff verweigert? Zuerst den Deploy-Key anlegen und bei GitHub eintragen." \
            if "denied" in (err or "").lower() or "could not read" in (err or "").lower() else ""
        raise RuntimeError("git clone fehlgeschlagen: %s%s" % ((err or out).strip()[-800:], hint))
    if env:
        _git(path, user, "config", "core.sshCommand", env["GIT_SSH_COMMAND"])
    st = git_state(path, user, fetch=False)
    st["cloned"] = True
    made = [d for d in created if d != path]
    return _git_result("Geklont nach %s (Benutzer %s).%s" % (
        path, user.pw_name, " Angelegt: %s." % ", ".join(made) if made else ""), st)


def get_git_repos(config: dict, limit: int = 60) -> dict:
    """Repositories unter git_roots fürs Inventar (nur lokale Angaben, kein Netzzugriff)."""
    roots = git_roots(config)
    if not roots:
        return None
    import pwd
    found = []
    for root in roots:
        base_depth = root.rstrip("/").count("/")
        for dirpath, dirnames, _ in os.walk(root):
            if ".git" in dirnames:
                dirnames[:] = []
                try:
                    user = pwd.getpwuid(os.stat(dirpath).st_uid)
                    st = git_state(dirpath, user, fetch=False)
                except (OSError, KeyError, ValueError):
                    continue
                item = {k: st.get(k) for k in ("path", "run_as", "branch", "remote", "upstream", "dirty")}
                item["head"] = (st.get("head") or {}).get("sha", "")[:12]
                found.append(item)
                if len(found) >= limit:
                    return {"roots": roots, "repos": found}
                continue
            dirnames[:] = [d for d in dirnames if not d.startswith(".") and d not in ("node_modules", "vendor")
                           and os.path.join(dirpath, d) not in GIT_SCAN_SKIP]
            if dirpath.count("/") - base_depth >= 3:
                dirnames[:] = []
    return {"roots": roots, "repos": found}


def kernel_abi(name: str) -> str:
    """„6.8.0-45“ aus linux-image-6.8.0-45-generic, linux-headers-6.8.0-45, 6.8.0-45-generic …; sonst „“."""
    m = re.search(r"(?:^|-)(\d+\.\d+\.\d+-\d+)(?:-|$|\.)", name or "")
    return m.group(1) if m else ""


def _abi_key(abi: str) -> tuple:
    return tuple(int(x) for x in re.findall(r"\d+", abi))


def running_kernel_packages(packages: list) -> list:
    """Pakete, die zum gerade laufenden Kernel gehören (linux-image-6.8.0-45-generic, linux-modules-6.8.0-45 …)."""
    m = re.match(r"^(\d+\.\d+\.\d+-\d+)", platform.release())
    if not m:
        return []
    abi = m.group(1)
    return [p for p in packages or [] if isinstance(p, str) and p.startswith("linux-")
            and re.search(r"(^|-)%s($|-)" % re.escape(abi), p)]


RUNNING_AS_DAEMON = False

DOCKER_JOBS = ("container_start", "container_stop", "container_restart", "compose_update", "image_prune")


NEEDRESTART_CONF = "/etc/needrestart/conf.d/syschecker-agent.conf"


def protect_from_needrestart(path: str = NEEDRESTART_CONF) -> None:
    """needrestart (Ubuntu ab 22.04) startet nach Updates alle Dienste mit alten Bibliotheken neu – auch den Agent, der
    das Update gerade ausführt. Der Job bricht dann mitten im Lauf ab. Darum den Agent dort ausnehmen."""
    text = ("# Von syschecker: den Agent nicht neu starten, während er selbst Pakete installiert\n"
            "$nrconf{override_rc}->{qr(^syschecker-agent)} = 0;\n")
    try:
        if os.path.isdir(os.path.dirname(path)) and read_file(path) != text:
            with open(path, "w") as fh:
                fh.write(text)
            os.chmod(path, 0o644)
    except OSError as e:
        log("needrestart: Ausnahme für den Agent nicht geschrieben (%s)" % e)


def refresh_lists(backend) -> str:
    """Paketlisten vor einer Installation auffrischen. -> '' oder der Grund, warum das nicht (ganz) gelang."""
    protect_from_needrestart()
    rc, _, err = backend.refresh()
    lines = [x.strip() for x in (err or "").splitlines()
             if x.startswith("E:") or "Failed to fetch" in x or "Some index files failed" in x]
    if rc == 0 and not lines:
        return ""
    return "\nPaketlisten nicht vollständig aktualisiert:\n%s\n" % (
        "\n".join(lines[:8]) or (err or "Fehler %s" % rc).strip()[-500:])


def install_packages(backend, packages: list, sleep=time.sleep) -> tuple:
    """Listen auffrischen und installieren. Findet apt ein Paket nicht, obwohl die Listen gerade nicht zu holen waren
    (Netz oder DNS einer neuen VM noch nicht so weit), kurz warten und noch einmal versuchen."""
    for attempt in range(4):
        note = refresh_lists(backend)
        rc, out, err = backend.install(packages)
        if rc == 0 or not note or "Unable to locate package" not in (err or "") or attempt == 3:
            break
        sleep(20)
    return rc, out, (err or "") + (note if rc != 0 else "")


def execute_job(job: dict, backend: PackageBackend, config: dict = None, state: dict = None) -> tuple:
    """Führt einen Job aus. Liefert (status, exit_code, output, after_action)."""
    jtype = job.get("type")
    params = job.get("params") or {}
    after = None
    allowed = [j.strip() for j in ((config or {}).get("allowed_jobs") or "all").split(",") if j.strip()]
    if "all" not in allowed and jtype not in allowed and jtype not in ("refresh", "verify", "diagnose"):
        return "failed", 3, "Job-Typ '%s' ist auf diesem Host per allowed_jobs deaktiviert" % jtype, None
    if is_proxmox_node() and jtype not in PVE_ALLOWED_JOBS:
        return "failed", 3, ("Abgelehnt: Proxmox-Node – geschützt. Der Agent führt hier keine Updates, Neustarts oder "
                             "Änderungen aus (Auftrag '%s').") % jtype, None
    if jtype in ("pve_backup_setup", "pve_restore_fetch") and not is_proxmox_node():
        return "failed", 3, "Abgelehnt: kein Proxmox-Node (/etc/pve fehlt)", None
    try:
        if jtype == "refresh":
            rc, out, err = 0, "Inventar wird neu gemeldet.\n", ""
        elif jtype == "verify":
            rc, out, err = verify(params, config=config)
        elif jtype == "update_cache":
            rc, out, err = backend.refresh()
        elif jtype == "upgrade":
            pkgs = validate_packages(params["packages"]) if params.get("packages") else None
            note = refresh_lists(backend)
            kw = {"include_phased": True} if params.get("include_phased") and backend.name == "apt" else {}
            rc, out, err = backend.upgrade(security_only=bool(params.get("security_only")), packages=pkgs, **kw)
            err = (err or "") + note
        elif jtype == "full_upgrade":
            note = refresh_lists(backend)
            rc, out, err = backend.full_upgrade(**({"include_phased": True} if params.get("include_phased")
                                                    and backend.name == "apt" else {}))
            err = (err or "") + note
        elif jtype == "install":
            rc, out, err = install_packages(backend, validate_packages(params.get("packages")))
        elif jtype == "remove" and running_kernel_packages(validate_packages(params.get("packages"))):
            return "failed", 2, ("Pakete des laufenden Kernels (%s) werden nie entfernt: %s" % (
                platform.release(), ", ".join(running_kernel_packages(params.get("packages"))))), None
        elif jtype == "remove" and params.get("only_installed"):
            # verbotene Pakete laut Profil: nur entfernen, was wirklich installiert ist
            have = {p.get("name") for p in backend.installed()}
            pkgs = [p for p in validate_packages(params.get("packages")) if p.split("=", 1)[0] in have]
            rc, out, err = backend.remove(pkgs) if pkgs else (0, "Keines der Pakete ist installiert – nichts zu tun.\n", "")
        elif jtype == "remove":
            rc, out, err = backend.remove(validate_packages(params.get("packages")))
        elif jtype == "autoremove" and params.get("old_kernels"):
            rc, out, err = backend.remove_old_kernels()
        elif jtype == "autoremove":
            rc, out, err = backend.autoremove()
        elif jtype == "reboot" and params.get("only_if_required") and \
                not reboot_required(backend, platform.release())[0]:
            rc, out, err = 0, "Kein Neustart nötig – nichts zu tun.\n", ""
        elif jtype == "reboot":
            delay = max(0, min(int(params.get("delay_minutes") or 1), 1440))
            rc, out, err = 0, "Reboot in %d Minute(n) geplant.\n" % delay, ""
            if delay:
                n = desktop_notify("Neustart in %d Minute(n)" % delay,
                                   "Die IT startet diesen Rechner neu (syschecker). Bitte Arbeit speichern.")
                if n:
                    out += "Hinweis an %d grafische Sitzung(en) geschickt.\n" % n
            after = ("reboot", delay)
        elif jtype == "user_ensure":
            rc, out, err = ensure_user(params)
        elif jtype == "firewall_enable":
            confirm = (lambda: wait_for_server(config, state if state is not None else {}, 60)) \
                if (config or {}).get("server_url") else None
            rc, out, err = firewall_enable(params, confirm=confirm)
        elif jtype == "root_set":
            rc, out, err = root_set(params)
        elif jtype == "user_edit":
            rc, out, err = edit_user(params)
        elif jtype == "user_remove":
            rc, out, err = remove_user(params)
        elif jtype == "service_access":
            rc, out, err = service_access_job(params, config or {})
        elif jtype == "linux_harden":
            rc, out, err = linux_harden(params)
        elif jtype == "cis_scan":
            rc, out, err = cis_scan(params, backend, Client(config, state if state is not None else {})
                                    if (config or {}).get("server_url") else None, job.get("id"))
        elif jtype == "service_set":
            rc, out, err = service_set(params)
        elif jtype == "locale_set":
            rc, out, err = locale_set(params)
        elif jtype == "ssh_password":
            rc, out, err = ssh_password(params)
        elif jtype == "diagnose":
            rc, out, err = diagnose(params)
        elif jtype == "pkg_search":
            rc, out, err = pkg_search(params, backend)
        elif jtype == "time_set":
            rc, out, err = time_set(params)
            if rc == 0 and state is not None and params.get("servers"):
                state["ntp_servers"] = [s for s in params["servers"] if isinstance(s, str) and NTP_RE.match(s)][:8]
        elif jtype == "nic_apply":
            rc, out, err = nic_apply(params, config or {}, state or {})
        elif jtype == "nic_remove":
            rc, out, err = nic_remove(params)
        elif jtype == "network_apply":
            rc, out, err = apply_network(params.get("network") or {}, config or {}, state or {})
        elif jtype in DOCKER_JOBS:
            rc, out, err = docker_job(jtype, params, config or {})
        elif jtype == "autoupdate_set":
            rc, out, err = autoupdate_set(params, backend)
        elif jtype == "cron_set":
            rc, out, err = cron_set(params, config or {})
        elif jtype == "git_status":
            rc, out, err = git_status_job(params, config or {})
        elif jtype == "git_pull":
            rc, out, err = git_pull_job(params, config or {})
        elif jtype == "git_script":
            # nur das Startskript auf dem aktuellen Stand – nie ein Pull
            rc, out, err = git_pull_job(dict(params, script_only=True, target=""), config or {})
        elif jtype == "git_keygen":
            rc, out, err = git_keygen_job(params, config or {})
        elif jtype == "git_clone":
            rc, out, err = git_clone_job(params, config or {})
        elif jtype == "git_roots_set":
            rc, out, err = git_roots_set_job(params, config if config is not None else {})
        elif jtype == "pve_backup_setup":
            rc, out, err = pve_backup_setup(params)
        elif jtype == "pve_restore_fetch":
            rc, out, err = pve_restore_fetch(params)
        elif jtype == "agent_update":
            rc, out, err, reloaded = self_update(config or {}, state or {}, params)
            if reloaded:
                after = ("restart",)
        else:
            return "failed", 2, "Unbekannter Job-Typ: %s" % jtype, None
    except (ValueError, KeyError, NotImplementedError, RuntimeError, OSError, http.client.HTTPException,
            ApiError) as e:
        return "failed", 2, "Fehler: %s" % e, None
    except Exception as e:  # noqa: BLE001 – unerwartete Parameter dürfen den Agent nicht beenden
        import traceback
        return "failed", 2, "Interner Fehler: %r\n%s" % (e, traceback.format_exc()[-3000:]), None
    if jtype in ("install", "upgrade", "full_upgrade", "remove", "autoremove") and rc == 0:
        try:
            out = (out or "") + reapply_ntp(state)
        except (OSError, ValueError) as e:
            out = (out or "") + "\nNTP erneut anwenden fehlgeschlagen: %s\n" % e
    output = (out or "") + (("\n--- stderr ---\n" + err) if err and err.strip() else "")
    # Ausgabe begrenzen (Ende ist meist interessanter)
    if len(output) > 60000:
        output = "[... gekürzt ...]\n" + output[-60000:]
    return ("success" if rc == 0 else "failed"), rc, output, after


def _descendants(pid: int) -> list:
    """Alle Nachfahren-Prozesse (aus /proc) – zum Beenden eines abgebrochenen Jobs."""
    children = {}
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        try:
            with open("/proc/%s/stat" % entry) as fh:
                ppid = int(fh.read().rsplit(")", 1)[1].split()[1])
        except (OSError, ValueError, IndexError):
            continue
        children.setdefault(ppid, []).append(int(entry))
    out, todo = [], list(children.get(pid, []))
    while todo:
        p = todo.pop()
        out.append(p)
        todo.extend(children.get(p, []))
    return out


def kill_job_processes() -> int:
    """Laufenden Job beenden: alle Kindprozesse des Agents erst mit SIGTERM, nach 5 s mit SIGKILL."""
    import signal
    procs = _descendants(os.getpid())
    for p in procs:
        try:
            os.kill(p, signal.SIGTERM)
        except OSError:
            pass
    time.sleep(5)
    for p in _descendants(os.getpid()):
        try:
            os.kill(p, signal.SIGKILL)
        except OSError:
            pass
    return len(procs)


class JobHeartbeat:
    """Lebenszeichen, solange ein Job läuft (Klonen, Startskript, Updates …): der Server sähe den Host sonst nach
    offline_after Sekunden ohne Job-Abfrage als offline an. Eigener Thread mit eigener Verbindung. Mit ``job_id``
    meldet es sich zu diesem Job – hat syschecker ihn abgebrochen, beendet es seine Prozesse."""

    def __init__(self, cfg: dict, state: dict, interval: int, job_id=None):
        import threading
        self.cfg, self.state, self.interval = cfg, dict(state), max(5, int(interval or 15))
        self.job_id, self.cancelled = job_id, False
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self._loop, name="syschecker-heartbeat", daemon=True)

    def _loop(self):
        while not self.stop.wait(self.interval):
            try:
                path = "/api/v1/agent/ping" + ("?job=%s" % int(self.job_id) if self.job_id else "")
                resp = Client(self.cfg, self.state).request("GET", path) or {}
                if resp.get("cancel") and not self.cancelled:
                    self.cancelled = True
                    log("Job %s von syschecker abgebrochen – beende ihn" % self.job_id)
                    kill_job_processes()
            except Exception:  # noqa: BLE001 - z. B. während einer Netzwerkänderung: nächster Versuch
                pass

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.stop.set()
        self.thread.join(timeout=5)
        return False


def send_pending_results(cfg: dict, state: dict, client) -> bool:
    """Ergebnisse, die beim ersten Versuch nicht ankamen (Host kurz offline), nachliefern. False = noch offen."""
    pending = list(state.get("pending_results") or [])
    while pending:
        item = pending[0]
        try:
            client.request("POST", "/api/v1/agent/jobs/%s" % item["id"], item["result"])
        except ApiError as e:
            if getattr(e, "status", 0) and 400 <= int(e.status) < 500:
                pending.pop(0)                    # Job gibt es nicht mehr o. Ä.: nicht ewig wiederholen
                continue
            break
        except Exception:  # noqa: BLE001 - Netz noch weg
            break
        log("Ergebnis von Job %s nachgeliefert" % item["id"])
        pending.pop(0)
    state["pending_results"] = pending
    save_state(cfg["state_file"], state)
    return not pending


def deliver_result(cfg: dict, state: dict, client, job_id, result: dict) -> None:
    try:
        client.request("POST", "/api/v1/agent/jobs/%s" % job_id, result)
    except ApiError as e:
        if getattr(e, "status", 0) and 400 <= int(e.status) < 500:
            log("Ergebnis von Job %s abgelehnt (%s) – z. B. abgebrochen" % (job_id, e))
            return
        log("Ergebnis von Job %s nicht zugestellt (%s) – wird nachgeliefert" % (job_id, e))
        state.setdefault("pending_results", []).append({"id": job_id, "result": result})
        save_state(cfg["state_file"], state)
    except Exception as e:  # noqa: BLE001 - Netz weg: Ergebnis aufheben und später nachliefern
        log("Ergebnis von Job %s nicht zugestellt (%s) – wird nachgeliefert" % (job_id, e))
        state.setdefault("pending_results", []).append({"id": job_id, "result": result})
        save_state(cfg["state_file"], state)


def process_jobs(cfg: dict, state: dict, backend: PackageBackend) -> int:
    client = Client(cfg, state)
    if state.get("pending_results") and not send_pending_results(cfg, state, client):
        return 0                                  # erst die alten Ergebnisse loswerden, sonst keine neuen Jobs
    resp = client.request("GET", "/api/v1/agent/jobs")
    if resp.get("heartbeat_interval"):
        state["heartbeat_interval"] = int(resp["heartbeat_interval"])
    jobs = resp.get("jobs", [])
    did_work = 0
    for job in jobs:
        log("Job %s: %s" % (job["id"], job["type"]))
        with JobHeartbeat(cfg, state, state.get("heartbeat_interval") or cfg.get("job_poll_interval"),
                          job["id"]) as hb:
            status, rc, output, after = execute_job(job, backend, cfg, state)
        if hb.cancelled:
            status, after = "failed", None
            output = "[Agent] Job auf Anforderung von syschecker abgebrochen.\n" + (output or "")
        deliver_result(cfg, state, client, job["id"], {"status": status, "exit_code": rc, "output": output})
        did_work += 1
        if after and after[0] == "reboot":
            run(["shutdown", "-r", "+%d" % after[1], "syschecker: geplanter Neustart"])
        if after and after[0] == "restart" and RUNNING_AS_DAEMON:
            # neue Version laden (gleiche PID, systemd merkt nichts)
            log("Starte neue Agent-Version")
            report(cfg, state)
            os.execv(sys.executable, [sys.executable, os.path.realpath(__file__)] + sys.argv[1:])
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
    failures = 0          # aufeinanderfolgende Fehlschläge -> längere Pausen, kein Inventar im 10-s-Takt
    planned = 0.0         # geplante Pause der letzten Runde – viel länger weg = Ruhezustand (Laptop/Client)
    last_loop = time.time()
    global RUNNING_AS_DAEMON, METRICS
    RUNNING_AS_DAEMON = True
    try:
        metrics_iv = int(cfg.get("metrics_interval") or 10)
    except ValueError:
        metrics_iv = 10
    METRICS = MetricSampler(metrics_iv)
    METRICS.restore(state.get("metrics_buffer"))          # nach Neustart: noch nicht gemeldete Minuten
    METRICS.start()
    log("Daemon gestartet (Report alle %ss, Job-Abfrage alle %ss)" % (report_iv, poll_iv))
    try:
        recover_pending_network(cfg, state)
    except Exception as e:  # noqa: BLE001 - Start darf daran nicht scheitern
        log("Prüfung ausstehender Netzwerkänderung fehlgeschlagen: %s" % e)
    while True:
        now = time.time()
        if now - last_loop > planned + 120:
            log("Aufgewacht nach %d s Pause – melde sofort" % (now - last_loop))
            last_report, failures = 0.0, 0
        try:
            if refresh_iv > 0 and now - last_refresh >= refresh_iv:
                backend.refresh()
                last_refresh = now
                state["last_refresh"] = now
                save_state(cfg["state_file"], state)
                last_report = 0
            if now - last_report >= report_iv:
                last_report = now    # auch bei Fehlschlag: nächster Versuch erst nach report_iv (Inventar ist teuer)
                resp = report(cfg, state)
                if resp.get("report_interval"):
                    report_iv = int(resp["report_interval"])
                if resp.get("heartbeat_interval"):
                    poll_iv = max(5, int(resp["heartbeat_interval"]))
            process_jobs(cfg, state, backend)
            if state.get("heartbeat_interval"):
                poll_iv = max(5, int(state["heartbeat_interval"]))
            if failures:                     # Server wieder erreichbar (z. B. VPN verbunden): gleich melden
                last_report = 0.0
            failures = 0
        except ApiError as e:
            failures += 1
            log("Serverfehler: %s" % e)
        except (urllib.error.URLError, OSError, ValueError, http.client.HTTPException) as e:
            failures += 1
            log("Verbindungsfehler: %s" % e)
            try:                             # Minutenwerte über einen Neustart retten (Server länger weg)
                state["metrics_buffer"] = METRICS.take()
                save_state(cfg["state_file"], state)
            except Exception:  # noqa: BLE001
                pass
        except SystemExit as e:              # z. B. 401 ohne Registrierungs-Token: weiter versuchen statt beenden
            failures += 1
            log("%s" % e)
        except Exception as e:  # noqa: BLE001 – der Dienst soll nie an einem einzelnen Fehler sterben
            import traceback
            failures += 1
            log("Unerwarteter Fehler: %r\n%s" % (e, traceback.format_exc()))
        # Server weg: 10 s, 20 s, 40 s … bis 5 min zwischen den Versuchen
        planned = poll_iv if not failures else min(300, poll_iv * 2 ** min(failures - 1, 5))
        last_loop = time.time()
        time.sleep(planned)


def main(argv=None):
    parser = argparse.ArgumentParser(prog="syschecker-agent", description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("-c", "--config", default=os.environ.get("SYSCHECKER_AGENT_CONFIG", DEFAULT_CONFIG))
    parser.add_argument("--version", action="version", version=AGENT_VERSION)
    parser.add_argument("command", choices=["collect", "enroll", "run", "daemon"])
    args = parser.parse_args(argv)

    cfg = load_config(args.config)
    state = load_state(cfg["state_file"])
    try:
        return _run_command(args, cfg, state)
    except ApiError as e:
        log("Server lehnt ab: %s" % e)
    except urllib.error.URLError as e:
        log("Server %s nicht erreichbar: %s" % (cfg.get("server_url"), getattr(e, "reason", e)))
    return 2


def _run_command(args, cfg, state):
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
