"""Host-Baupläne: Netzwerk, Benutzer und Pakete pro Host (zusätzlich zum Profil).

Ein Bauplan wird bei der Installation in die Installer-Konfiguration übernommen (Autoinstall, Kickstart,
Preseed, Proxmox-Cloud-Init) oder später auf Knopfdruck per Agent angewendet.

Datenformat (JSON):
{
  "hostname": "web01", "profile": "ubuntu-24.04", "method": "proxmox|pxe|iso|agent", "mac": "",
  "network": {
    "interface": "",                      # leer = erste physische Karte bzw. per MAC
    "vlan": null,                         # null = direkt (untagged), sonst VLAN-ID 1-4094
    "ipv4": {"mode": "dhcp|static", "address": "10.0.0.5/24", "gateway": "10.0.0.1"},
    "ipv6": {"mode": "off|auto|dhcp|static", "address": "", "gateway": ""},
    "dns": ["10.0.0.53"], "search": ["lan"], "mtu": null
  },
  "users": [{"name": "ops", "password_hash": "", "ssh_keys": [], "sudo": true, "groups": [], "shell": "/bin/bash"}],
  "packages": ["htop"],
  "proxmox": {"node": "", "template": 9000, "cores": 2, "memory": 2048, "disk": "20G", "bridge": "vmbr0",
              "storage": ""}
}
"""

from __future__ import annotations

import ipaddress
import re

from .cryptutil import is_crypt_hash, sha512_crypt
from .plural import count as pl_count

HOSTNAME_RE = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
RESERVED_USERS = {"root", "daemon", "bin", "sys", "sync", "nobody", "www-data", "sshd", "systemd-network",
                  "messagebus", "syslog", "_apt", "polkitd", "syschecker"}
USERNAME_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")
NTP_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.:-]{0,252}$")
TZ_RE = re.compile(r"^[A-Za-z0-9_+-]+(/[A-Za-z0-9_+-]+){0,2}$")
GROUP_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")
IFACE_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,15}$")
PACKAGE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9+._:~-]*$")
SSH_KEY_RE = re.compile(r"^(ssh-(ed25519|rsa|dss)|ecdsa-sha2-nistp(256|384|521)|sk-(ssh-ed25519|ecdsa-sha2-nistp256)"
                        r"@openssh\.com)[ \t]+[A-Za-z0-9+/=]{20,}([ \t]+[^\r\n]{0,200})?$")
SHELLS = ("/bin/bash", "/bin/sh", "/bin/zsh", "/usr/bin/zsh", "/bin/dash", "/usr/bin/fish", "/usr/sbin/nologin")
METHODS = ("agent", "proxmox", "pxe", "iso")
MAC_RE = re.compile(r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$")


class PlanError(ValueError):
    pass


def _lines(value) -> list[str]:
    if isinstance(value, str):
        value = re.split(r"[\n,;]+", value)
    return [v.strip() for v in value or [] if v and v.strip()]


def parse_ipv4(address: str, netmask: str = "") -> ipaddress.IPv4Interface:
    """'10.0.0.5/24' oder '10.0.0.5' + Maske '255.255.255.0' bzw. '24'."""
    address = (address or "").strip()
    netmask = (netmask or "").strip().lstrip("/")
    if "/" not in address and netmask:
        address = f"{address}/{netmask}"
    if "/" not in address:
        raise PlanError("IPv4-Adresse braucht eine Subnetzmaske (z. B. 10.0.0.5/24 oder Maske 255.255.255.0)")
    try:
        iface = ipaddress.IPv4Interface(address)
    except ValueError:
        raise PlanError(f"Ungültige IPv4-Adresse/Maske: {address}")
    if iface.network.prefixlen < 31 and iface.ip in (iface.network.network_address, iface.network.broadcast_address):
        raise PlanError(f"{iface.ip} ist Netz- oder Broadcast-Adresse von {iface.network}")
    return iface


def normalize_network(net: dict | None, require_dns: bool = True) -> dict:
    net = dict(net or {})
    out: dict = {"interface": (net.get("interface") or "").strip(), "vlan": None, "dns": [], "search": [], "mtu": None}
    if out["interface"] and not IFACE_RE.match(out["interface"]):
        raise PlanError("Ungültiger Schnittstellenname")
    vlan = net.get("vlan")
    if vlan not in (None, "", 0, "0"):
        try:
            vlan = int(vlan)
        except (TypeError, ValueError):
            raise PlanError("VLAN-ID muss eine Zahl sein")
        if not 1 <= vlan <= 4094:
            raise PlanError("VLAN-ID muss zwischen 1 und 4094 liegen")
        out["vlan"] = vlan
    mtu = net.get("mtu")
    if mtu not in (None, "", 0, "0"):
        mtu = int(mtu)
        if not 576 <= mtu <= 9216:
            raise PlanError("MTU muss zwischen 576 und 9216 liegen")
        out["mtu"] = mtu

    v4 = dict(net.get("ipv4") or {})
    mode4 = v4.get("mode") or "dhcp"
    if mode4 not in ("dhcp", "static"):
        raise PlanError("IPv4: dhcp oder static")
    out["ipv4"] = {"mode": mode4, "address": "", "gateway": ""}
    if mode4 == "static":
        iface = parse_ipv4(v4.get("address", ""), v4.get("netmask", ""))
        out["ipv4"]["address"] = str(iface.with_prefixlen)
        gw = (v4.get("gateway") or "").strip()
        if gw:
            try:
                gw_ip = ipaddress.IPv4Address(gw)
            except ValueError:
                raise PlanError(f"Ungültiges IPv4-Gateway: {gw}")
            if gw_ip not in iface.network:
                raise PlanError(f"Gateway {gw} liegt nicht im Subnetz {iface.network}")
            if gw_ip == iface.ip:
                raise PlanError("Gateway darf nicht die eigene Adresse sein")
            out["ipv4"]["gateway"] = gw

    v6 = dict(net.get("ipv6") or {})
    mode6 = v6.get("mode") or "auto"
    if mode6 not in ("off", "auto", "dhcp", "static"):
        raise PlanError("IPv6: off, auto, dhcp oder static")
    out["ipv6"] = {"mode": mode6, "address": "", "gateway": ""}
    if mode6 == "static":
        try:
            iface6 = ipaddress.IPv6Interface((v6.get("address") or "").strip())
        except ValueError:
            raise PlanError("Ungültige IPv6-Adresse (Format 2001:db8::5/64)")
        if "/" not in (v6.get("address") or ""):
            raise PlanError("IPv6-Adresse braucht ein Präfix (z. B. /64)")
        out["ipv6"]["address"] = str(iface6.with_prefixlen)
        gw6 = (v6.get("gateway") or "").strip()
        if gw6:
            try:
                ipaddress.IPv6Address(gw6)
            except ValueError:
                raise PlanError(f"Ungültiges IPv6-Gateway: {gw6}")
            out["ipv6"]["gateway"] = gw6

    for key, mode in (("ipam", mode4), ("ipam6", mode6)):
        ref = net.get(key)
        if isinstance(ref, dict) and str(ref.get("network_id") or "").strip() and mode == "static":
            # Netz aus dem IPAM (Verwaltung → IPAM): Herkunft merken, „eintragen“ beim Erstellen der VM –
            # ``ipam`` für die IPv4-, ``ipam6`` für die IPv6-Adresse
            nid = str(ref["network_id"]).strip()
            if not re.match(r"^[A-Za-z0-9_.:-]{1,64}$", nid):
                raise PlanError("IPAM: ungültige Netz-Kennung")
            out[key] = {"network_id": nid, "label": str(ref.get("label") or "")[:200],
                        "register": ref.get("register") not in (False, None, "", "0", "false", "no")}
    for d in _lines(net.get("dns")):
        try:
            out["dns"].append(str(ipaddress.ip_address(d)))
        except ValueError:
            raise PlanError(f"Ungültiger DNS-Server: {d}")
    for s in _lines(net.get("search")):
        if not re.match(r"^[A-Za-z0-9.-]{1,253}$", s):
            raise PlanError(f"Ungültige Suchdomäne: {s}")
        out["search"].append(s)
    if mode4 == "static" and not out["dns"] and require_dns:
        raise PlanError("Bei statischer IPv4-Adresse bitte mindestens einen DNS-Server angeben – im Bauplan oder im "
                        "Profil (Installation → DNS-Server für neue Maschinen)")
    return out


MAX_EXTRA_NICS = 7
MAC_RE_NIC = re.compile(r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$")
CPU_TYPES = {"x86-64-v2-AES": "x86-64-v2-AES – schnell (AES für SSH/TLS), migrierbar (empfohlen)",
             "host": "host – alle Befehle der echten CPU, keine Live-Migration zwischen ungleichen CPUs",
             "": "wie im Template"}


def normalize_nic(n: dict) -> dict:
    """Zusätzliche Netzwerkkarte: Bridge/VLAN (Proxmox), Name im System (optional), IP-Einstellungen."""
    bridge = (n.get("bridge") or "").strip()
    if bridge and not re.match(r"^[A-Za-z0-9_.-]+$", bridge):
        raise PlanError("Netzwerkkarte: ungültige Bridge")
    mac = (n.get("mac") or "").strip().lower()
    if mac and not MAC_RE_NIC.match(mac):
        raise PlanError("Netzwerkkarte: ungültige MAC-Adresse")
    # gespeicherte Form (GET /plans/{id}) hat die IP-Einstellungen unter "net" – beide Formen annehmen
    src = n.get("net") if isinstance(n.get("net"), dict) else n
    net = normalize_network({"interface": n.get("interface") or src.get("interface"), "vlan": n.get("vlan"),
                             "mtu": src.get("mtu", n.get("mtu")), "ipv4": src.get("ipv4"),
                             "ipv6": src.get("ipv6") or {"mode": "off"}}, require_dns=False)
    return {"bridge": bridge, "mac": mac, "vlan": net.pop("vlan"), "interface": net["interface"], "net": net}


def nic_network(plan: dict, nic: dict) -> dict:
    """Netzwerk einer Zusatzkarte für den Agent: bei Proxmox-VMs setzt Proxmox das VLAN-Tag, sonst das System."""
    return dict(nic["net"], vlan=None if plan.get("method") == "proxmox" else nic.get("vlan"), dns=[], search=[])


def normalize_user(u: dict) -> dict:
    name = (u.get("name") or "").strip()
    if not USERNAME_RE.match(name):
        raise PlanError(f"Ungültiger Benutzername: {name!r}")
    if name in RESERVED_USERS:
        raise PlanError(f"{name} ist ein Systemkonto und kann nicht verwaltet werden")
    keys = _lines(u.get("ssh_keys")) if not isinstance(u.get("ssh_keys"), list) else \
        [k.strip() for k in u.get("ssh_keys") or [] if k.strip()]
    for k in keys:
        if not SSH_KEY_RE.fullmatch(k):
            raise PlanError(f"Ungültiger SSH-Key für {name}: {k[:40]}…")
    pw_hash = (u.get("password_hash") or "").strip()
    if u.get("password"):
        pw = u["password"]
        if len(pw) < 8:
            raise PlanError(f"Passwort für {name} ist zu kurz (min. 8 Zeichen)")
        pw_hash = sha512_crypt(pw)
    if pw_hash and not is_crypt_hash(pw_hash):
        raise PlanError(f"Passwort-Hash für {name} hat ein unbekanntes Format")
    if not pw_hash and not keys:
        raise PlanError(f"Benutzer {name} braucht ein Passwort oder einen SSH-Key")
    groups = [g for g in _lines(u.get("groups")) if g]
    for g in groups:
        if not GROUP_RE.match(g):
            raise PlanError(f"Ungültiger Gruppenname: {g}")
    shell = (u.get("shell") or "/bin/bash").strip()
    if shell not in SHELLS:
        raise PlanError(f"Shell {shell} ist nicht erlaubt")
    return {"name": name, "password_hash": pw_hash, "ssh_keys": keys, "sudo": bool(u.get("sudo")),
            "groups": groups, "shell": shell, "ssh_password": bool(u.get("ssh_password")) and bool(pw_hash)}


USER_ACTIONS = {"edit": "anlegen oder bearbeiten", "lock": "sperren", "unlock": "entsperren",
                "delete": "löschen (Home bleibt)",
                "delete_home": "löschen inkl. Home-Verzeichnis"}
FP_RE = re.compile(r"^SHA256:[A-Za-z0-9+/]{43}$")


def normalize_user_op(u: dict) -> dict:
    """Benutzer-Aktion aus einer Änderung -> {name, action, job, params, ssh_password}.
    Bei „bearbeiten“ wird nur geändert, was angegeben ist (leeres Passwort = unverändert usw.)."""
    name = (u.get("name") or "").strip()
    if not USERNAME_RE.match(name):
        raise PlanError(f"Ungültiger Benutzername: {name!r}")
    if name in RESERVED_USERS:
        raise PlanError(f"{name} ist ein Systemkonto und kann nicht verwaltet werden")
    action = u.get("action") or "edit"
    if action not in USER_ACTIONS:
        raise PlanError("Unbekannte Benutzer-Aktion")
    if action == "lock":
        return {"name": name, "action": action, "job": "user_remove", "params": {"name": name, "mode": "lock"}}
    if action == "unlock":              # der Agent hebt beim Bearbeiten die Sperre auf; sonst ändert sich nichts
        return dict(normalize_user_op({"name": name}), action=action)
    if action in ("delete", "delete_home"):
        return {"name": name, "action": action, "job": "user_remove",
                "params": {"name": name, "mode": "delete", "remove_home": action == "delete_home"}}
    p: dict = {"name": name}
    if u.get("password"):
        if len(u["password"]) < 8:
            raise PlanError(f"Passwort für {name} ist zu kurz (min. 8 Zeichen)")
        p.update(password_mode="set", password_hash=sha512_crypt(u["password"]))
    elif u.get("password_hash"):
        if not is_crypt_hash(u["password_hash"]):
            raise PlanError(f"Passwort-Hash für {name} hat ein unbekanntes Format")
        p.update(password_mode="set", password_hash=u["password_hash"])
    else:
        p["password_mode"] = "lock" if u.get("lock_password") or u.get("password_mode") == "lock" else "keep"
    keys = _lines(u.get("ssh_keys")) if not isinstance(u.get("ssh_keys"), list) else \
        [k.strip() for k in u.get("ssh_keys") or [] if k.strip()]
    for k in keys:
        if not SSH_KEY_RE.fullmatch(k):
            raise PlanError(f"Ungültiger SSH-Key für {name}: {k[:40]}…")
    p["ssh_keys"] = keys
    p["keys_mode"] = u.get("keys_mode") or "add"
    if p["keys_mode"] not in ("add", "replace", "exclusive"):
        raise PlanError("Ungültiger Modus für SSH-Keys")
    remove = []
    for k in _lines(u.get("keys_remove")) if not isinstance(u.get("keys_remove"), list) else u["keys_remove"]:
        fp = k if FP_RE.match(k) else ssh_fingerprint(k)       # Fingerprint oder kompletter Key
        if not fp:
            raise PlanError(f"Zu entfernender Key nicht erkannt: {k[:40]}")
        remove.append(fp)
    p["keys_remove"] = remove
    groups = [g for g in _lines(u.get("groups")) if g]
    bad = [g for g in groups if not GROUP_RE.match(g)]
    if bad:
        raise PlanError(f"Ungültiger Gruppenname: {bad[0]}")
    p["groups"] = groups
    p["groups_mode"] = u.get("groups_mode") or "add"
    if p["groups_mode"] not in ("add", "remove", "exact"):
        raise PlanError("Ungültiger Modus für Gruppen")
    sudo = u.get("sudo")
    p["sudo"] = True if sudo in (True, "1", "on", "yes") else False if sudo in (False, "0", "off", "no") else None
    shell = (u.get("shell") or "").strip()
    if shell and shell not in SHELLS:
        raise PlanError(f"Shell {shell} ist nicht erlaubt")
    p["shell"] = shell or None
    sshpw = u.get("ssh_password")
    sshpw = True if sshpw in (True, "on", "1") else False if sshpw in (False, "off", "0") else None
    if sshpw and p["password_mode"] == "lock":
        raise PlanError(f"{name}: SSH mit Passwort geht nicht mit gesperrtem Passwort")
    return {"name": name, "action": "edit", "job": "user_edit", "params": p, "ssh_password": sshpw}


def apply_user_op_to_plan(users: list[dict], op: dict) -> list[dict]:
    """Soll-Zustand (Benutzerliste eines Bauplans) an eine Benutzer-Aktion anpassen."""
    by_name = {u["name"]: dict(u) for u in users}
    name = op["name"]
    if op["action"] in ("lock", "unlock"):             # Sperren ist vorübergehend: Soll-Zustand bleibt
        return users
    if op["action"] != "edit":
        by_name.pop(name, None)
        return list(by_name.values())
    p = op["params"]
    u = by_name.get(name) or {"name": name, "password_hash": "", "ssh_keys": [], "sudo": False, "groups": [],
                              "shell": "/bin/bash", "ssh_password": False}
    if p["password_mode"] == "set":
        u["password_hash"] = p["password_hash"]
    elif p["password_mode"] == "lock":
        u["password_hash"] = ""
    keys = list(u.get("ssh_keys") or [])
    if p["keys_mode"] in ("replace", "exclusive"):
        keys = list(p["ssh_keys"])
    else:
        keys += [k for k in p["ssh_keys"] if ssh_fingerprint(k) not in {ssh_fingerprint(x) for x in keys}]
    u["ssh_keys"] = [k for k in keys if ssh_fingerprint(k) not in set(p["keys_remove"])]
    groups = list(u.get("groups") or [])
    if p["groups_mode"] == "exact":
        groups = list(p["groups"])
    elif p["groups_mode"] == "remove":
        groups = [g for g in groups if g not in p["groups"]]
    else:
        groups += [g for g in p["groups"] if g not in groups]
    u["groups"] = groups
    if p["sudo"] is not None:
        u["sudo"] = p["sudo"]
    if p["shell"]:
        u["shell"] = p["shell"]
    if op.get("ssh_password") is not None:
        u["ssh_password"] = op["ssh_password"]
    u["ssh_password"] = bool(u.get("ssh_password")) and bool(u["password_hash"])
    if u["password_hash"] or u["ssh_keys"]:            # ohne Zugang wäre der Soll-Eintrag nicht anlegbar
        by_name[name] = u
    return list(by_name.values())


def normalize_packages(value) -> list[str]:
    pkgs = []
    for p in _lines(value) if not isinstance(value, list) else value:
        p = p.strip()
        if p and not PACKAGE_RE.match(p):
            raise PlanError(f"Ungültiger Paketname: {p}")
        if p:
            pkgs.append(p)
    return list(dict.fromkeys(pkgs))


OWNER_FIELDS = {"contact": 200, "location": 200, "notes": 2000}


def normalize_owner(owner) -> dict:
    """Verantwortlich (für jede Maschine des Bauplans): Team (ID oder Name), Ansprechpartner, Standort, Notiz."""
    if not owner:
        return {}
    if not isinstance(owner, dict):
        raise PlanError("Verantwortlich: Angaben als Objekt (team, contact, location, notes)")
    out = {k: str(owner.get(k) or "").strip()[:n] for k, n in OWNER_FIELDS.items() if str(owner.get(k) or "").strip()}
    team = owner.get("team")
    if team not in (None, "", 0, "0"):
        out["team"] = int(team) if str(team).isdigit() else str(team).strip()
    return out


def apply_owner(db, plan: dict, host_id: str) -> list[str]:
    """Verantwortung aus dem Bauplan auf den Host übertragen – nur, was im Bauplan steht (leere Felder lassen den
    Host, wie er ist). -> geänderte Felder (für das Protokoll)."""
    from . import teams
    owner = plan.get("owner") or {}
    host = db.get_host(host_id) if owner else None
    if not host:
        return []
    team = teams.get_team(db, owner.get("team")) if owner.get("team") else None
    current = teams.get_team(db, host.get("team_id")) if host.get("team_id") else None
    new = {k: owner.get(k) or host.get(k) or "" for k in OWNER_FIELDS}
    changed = [label for key, label in (("contact", "Ansprechpartner"), ("location", "Standort"), ("notes", "Notiz"))
               if owner.get(key) and owner[key] != (host.get(key) or "")]
    if team and (not current or current["id"] != team["id"]):
        changed.insert(0, f"Team {team['name']}")
    if changed:
        teams.set_host_owner(db, host_id, team or current, new["contact"], new["location"], new["notes"])
    return changed


def normalize_plan(plan: dict) -> dict:
    hostname = (plan.get("hostname") or "").strip().lower()
    if not HOSTNAME_RE.match(hostname):
        raise PlanError("Ungültiger Hostname (a-z, 0-9, -)")
    method = plan.get("method") or "agent"
    if method not in METHODS:
        raise PlanError("Unbekannter Installationsweg")
    out = {
        "hostname": hostname,
        "profile": (plan.get("profile") or "").strip(),
        "method": method,
        "mac": (plan.get("mac") or "").strip().lower(),
        "network": normalize_network(plan.get("network")),
        "users": [normalize_user(u) for u in plan.get("users") or [] if (u.get("name") or "").strip()],
        "packages": normalize_packages(plan.get("packages")),
        "ntp_servers": normalize_ntp(plan.get("ntp_servers")),
        "root": normalize_root(plan["root"]) if (plan.get("root") or {}).get("ssh") else None,
        "extra_nics": [normalize_nic(n) for n in plan.get("extra_nics") or []],
        # False = fremde Maschine: nur Proxmox + Grundinstallation, kein Agent
        "managed": plan.get("managed", True) not in (False, "0", "false", "no", ""),
        "owner": normalize_owner(plan.get("owner")),
    }
    out["os"] = "windows" if plan.get("os") == "windows" else "linux"
    if out["os"] == "windows":
        if method != "proxmox":
            raise PlanError("Windows gibt es nur als Proxmox-VM (aus einem Windows-Template)")
        # mit Agent = syschecker-Windows-Agent (eigene VMs); ohne = fremde VM: nur Ping, Snapshots, Backups über Proxmox
        from .windows import WindowsError, normalize_plan
        try:
            out["windows"] = normalize_plan(plan.get("windows"), hostname)
        except WindowsError as e:
            raise PlanError(str(e))
        out["users"], out["packages"], out["root"], out["ntp_servers"] = [], [], None, []
        out["service_access"] = []
    if not out["managed"] and method != "proxmox":
        raise PlanError("Maschinen ohne Agent gibt es nur als Proxmox-VM")
    if len(out["extra_nics"]) > MAX_EXTRA_NICS:
        raise PlanError(f"Höchstens {MAX_EXTRA_NICS} zusätzliche Netzwerkkarten")
    if method != "proxmox" and any(not n["interface"] and not n["mac"] for n in out["extra_nics"]):
        raise PlanError("Zusätzliche Netzwerkkarte: Name im System (z. B. ens19) oder MAC angeben")
    names = [u["name"] for u in out["users"]]
    if len(names) != len(set(names)):
        raise PlanError("Benutzernamen müssen eindeutig sein")
    if plan.get("service_access") and out["os"] == "linux" and out["managed"]:
        from .serviceaccess import normalize_entries
        out["service_access"] = normalize_entries(plan["service_access"], names)
    if out["mac"] and not MAC_RE.match(out["mac"]):
        raise PlanError("Ungültige MAC-Adresse (aa:bb:cc:dd:ee:ff)")
    if method == "pxe" and not out["mac"]:
        raise PlanError("Für PXE wird die MAC-Adresse benötigt (aa:bb:cc:dd:ee:ff)")
    if method == "proxmox":
        px = dict(plan.get("proxmox") or {})
        out["proxmox"] = {
            "node": (px.get("node") or "").strip(),
            "template": int(px.get("template") or 0),
            "cores": max(1, min(int(px.get("cores") or 2), 128)),
            "memory": max(256, min(int(px.get("memory") or 2048), 1048576)),
            "disk": (str(px.get("disk") or "20G")).strip().upper(),
            "bridge": (px.get("bridge") or "").strip(),     # leer = Standard der Umgebung
            "storage": (px.get("storage") or "").strip(),
            "cluster": int(px.get("cluster") or 0) or None,
            "cpu": px.get("cpu") if px.get("cpu") in CPU_TYPES else "x86-64-v2-AES",
        }
        if not out["proxmox"]["template"]:
            raise PlanError("Proxmox: Template (VMID) auswählen – oder im Profil ein Template hinterlegen")
        if not re.match(r"^\d+[GM]$", out["proxmox"]["disk"]):
            raise PlanError("Proxmox: Festplattengröße wie 20G angeben")
        if out["proxmox"]["bridge"] and not re.match(r"^[A-Za-z0-9_.-]+$", out["proxmox"]["bridge"]):
            raise PlanError("Proxmox: ungültige Bridge")
    return out


# --------------------------------------------------------------------------
# Zusammenführen mit dem Profil
# --------------------------------------------------------------------------

def profile_users(profile: dict | None) -> list[dict]:
    """Benutzer aus dem Profil: Hauptbenutzer (Installer-Identität) + weitere Benutzer."""
    if not profile:
        return []
    inst = profile.get("install") or {}
    users = []
    main = inst.get("username") or "admin"
    keys = [k for k in inst.get("ssh_keys") or [] if k.strip()]
    if USERNAME_RE.match(main) and (inst.get("password_hash") or keys):   # ohne Zugangsdaten nicht prüfbar
        users.append({"name": main, "password_hash": inst.get("password_hash") or "",
                      "ssh_keys": keys, "sudo": True,
                      "groups": [], "shell": "/bin/bash",
                      "ssh_password": bool(inst.get("ssh_password")) and bool(inst.get("password_hash"))})
    for u in inst.get("users") or []:
        try:
            users.append(normalize_user(u))
        except PlanError:
            continue
    return users


def desired_users(profile: dict | None, plan: dict | None) -> list[dict]:
    """Profil-Benutzer, ergänzt um die Bauplan-Benutzer. Das Profil hat Vorrang: gleicher Name = Profil gilt."""
    merged = {u["name"]: u for u in profile_users(profile)}
    for u in (plan or {}).get("users") or []:
        merged.setdefault(u["name"], u)
    return list(merged.values())


def ssh_password_users(profile: dict | None, plan: dict | None) -> list[str]:
    """Benutzer, die sich per SSH auch mit Passwort anmelden dürfen (Haken im Bauplan, nur mit Passwort)."""
    return [u["name"] for u in desired_users(profile, plan) if u.get("ssh_password") and u.get("password_hash")]


def desired_packages(profile: dict | None, plan: dict | None) -> list[str]:
    from .drift import parse_requirements
    from .serviceaccess import desired as desired_access
    pkgs = []
    if profile:
        pkgs += [name for name, _, _ in parse_requirements(profile.get("required_packages", ""))]
        pkgs += [p for p in (profile.get("install") or {}).get("extra_packages") or [] if p]
    pkgs += (plan or {}).get("packages") or []
    pkgs += [p for e in desired_access(profile, plan) for p in e["packages"]]
    return list(dict.fromkeys(pkgs))


# --------------------------------------------------------------------------
# Installer-Darstellung des Netzwerks
# --------------------------------------------------------------------------

def normalize_ntp(value) -> list[str]:
    """NTP-Server (Hostname oder IP), max. 8 – z. B. interne Zeitserver, wenn öffentliches NTP gesperrt ist."""
    servers = _lines(value.replace(" ", "\n") if isinstance(value, str) else value)
    bad = [s for s in servers if not NTP_RE.match(s)]
    if bad:
        raise PlanError(f"Ungültiger NTP-Server: {bad[0]}")
    if len(servers) > 8:
        raise PlanError("Höchstens 8 NTP-Server")
    return list(dict.fromkeys(servers))


def normalize_dns(value) -> list[str]:
    out = []
    for d in _lines(value.replace(" ", "\n") if isinstance(value, str) else value):
        try:
            out.append(str(ipaddress.ip_address(d)))
        except ValueError:
            raise PlanError(f"Ungültiger DNS-Server: {d}")
    return list(dict.fromkeys(out))


def normalize_search(value) -> list[str]:
    out = _lines(value.replace(" ", "\n") if isinstance(value, str) else value)
    bad = [d for d in out if not re.match(r"^[A-Za-z0-9]([A-Za-z0-9.-]{0,252})$", d)]
    if bad:
        raise PlanError(f"Ungültige Suchdomäne: {bad[0]}")
    return list(dict.fromkeys(out))


ROOT_SSH = {"no": "keine SSH-Anmeldung (Standard)", "keys": "nur mit SSH-Schlüssel",
            "password": "auch mit Passwort (nicht empfohlen)"}


def normalize_root(r: dict | None) -> dict:
    """root-Konto: Passwort-Hash (leer = gesperrt), SSH-Anmeldung no|keys|password, SSH-Keys."""
    r = dict(r or {})
    out = {"ssh": r.get("ssh") or "no", "password_hash": (r.get("password_hash") or "").strip(),
           "ssh_keys": []}
    if out["ssh"] not in ROOT_SSH:
        raise PlanError("root: ungültige SSH-Einstellung")
    if r.get("password"):
        if len(r["password"]) < 8:
            raise PlanError("root-Passwort ist zu kurz (min. 8 Zeichen)")
        out["password_hash"] = sha512_crypt(r["password"])
    if out["password_hash"] and not is_crypt_hash(out["password_hash"]):
        raise PlanError("root: Passwort-Hash hat ein unbekanntes Format")
    keys = _lines(r.get("ssh_keys")) if not isinstance(r.get("ssh_keys"), list) else r.get("ssh_keys") or []
    for k in keys:
        if not SSH_KEY_RE.fullmatch(k.strip()):
            raise PlanError(f"root: ungültiger SSH-Key {k[:40]}…")
    out["ssh_keys"] = [k.strip() for k in keys if k.strip()]
    if out["ssh"] == "password" and not out["password_hash"]:
        raise PlanError("root: SSH mit Passwort braucht ein root-Passwort")
    if out["ssh"] == "keys" and not out["ssh_keys"]:
        raise PlanError("root: SSH nur mit Schlüssel braucht mindestens einen Schlüssel")
    return out


def desired_root(profile: dict | None, plan: dict | None) -> dict:
    """root kommt aus dem Profil (Vorrang); nur ohne Profil zählt die Angabe im Bauplan. Ohne Angaben: gesperrt,
    keine SSH-Anmeldung."""
    base = dict((profile or {}).get("install", {}).get("root") or {})
    over = (plan or {}).get("root") or {}
    if not profile and over.get("ssh"):
        base.update(over)
    try:
        return normalize_root(base)
    except PlanError:
        return {"ssh": "no", "password_hash": "", "ssh_keys": []}


def root_job(r: dict) -> dict:
    return {"password_mode": "set" if r["password_hash"] else "lock", "password_hash": r["password_hash"],
            "ssh": r["ssh"], "ssh_keys": r["ssh_keys"]}


def desired_time(profile: dict | None, plan: dict | None) -> dict:
    """NTP-Server (Profil zuerst, Bauplan ergänzt) und Zeitzone (Profil) – leer = Standard der Distribution."""
    inst = (profile or {}).get("install") or {}
    servers = list(dict.fromkeys(list(inst.get("ntp_servers") or []) + list((plan or {}).get("ntp_servers") or [])))
    servers = [s for s in servers if isinstance(s, str) and NTP_RE.match(s)][:8]
    tz = inst.get("timezone") or ""
    return {"servers": servers, "timezone": tz if TZ_RE.match(tz) else ""}


def with_profile_defaults(plan: dict, profile: dict | None) -> dict:
    """DNS-Server und Suchdomänen aus dem Profil übernehmen, wenn der Bauplan keine eigenen hat. Bestehende
    Maschinen nur bei statischer IPv4 – dort kommt kein DNS per DHCP, und ohne DNS wäre der Host nach dem
    Anwenden nicht mehr erreichbar; bei DHCP bleibt deren Soll-Zustand unverändert."""
    inst = (profile or {}).get("install") or {}
    net = plan.get("network")
    if not net:
        return plan
    if plan.get("method") == "agent" and ((net.get("ipv4") or {}).get("mode") or "dhcp") != "static":
        return plan
    # Profil zuerst (Vorrang), eigene Einträge des Bauplans kommen dahinter dazu
    prof_dns = profile_dns(profile)
    if prof_dns:
        net["dns"] = list(dict.fromkeys(prof_dns + _lines(net.get("dns"))))[:3]
    if inst.get("search"):
        net["search"] = list(dict.fromkeys(list(inst["search"]) + _lines(net.get("search"))))[:6]
    return plan


def profile_dns(profile: dict | None) -> list[str]:
    """DNS-Server des Profils: „DNS-Server für neue Maschinen“, sonst die „Erwarteten DNS-Server“."""
    inst = (profile or {}).get("install") or {}
    if inst.get("dns"):
        return list(inst["dns"])
    return [x for line in str((profile or {}).get("expected_dns") or "").splitlines()
            for x in re.split(r"[\s,;]+", line.split("#", 1)[0]) if x]


def plan_conflicts(profile: dict | None, plan: dict) -> list[str]:
    """Widersprüche zwischen Bauplan und Profil – werden beim Speichern abgelehnt."""
    from .drift import lines_of, parse_requirements
    if not profile:
        return []
    out = []
    banned = {n for n, _, _ in parse_requirements(profile.get("forbidden_packages", ""))}
    bad = [p for p in plan.get("packages") or [] if p.split("=", 1)[0] in banned]
    if bad:
        out.append(f"Paket {', '.join(bad)} ist im Profil „{profile['name']}“ verboten")
    banned_users = set(lines_of(profile.get("forbidden_users")))
    bad = [u["name"] for u in plan.get("users") or [] if u["name"] in banned_users]
    if bad:
        out.append(f"Benutzer {', '.join(bad)} ist im Profil „{profile['name']}“ verboten")
    own = {u["name"] for u in profile_users(profile)}
    dup = [u["name"] for u in plan.get("users") or [] if u["name"] in own]
    if dup:
        out.append(f"Benutzer {', '.join(dup)} kommt schon aus dem Profil „{profile['name']}“ – dort ändern, "
                   "der Bauplan kann nur weitere Benutzer ergänzen")
    access = {e["name"] for e in plan.get("service_access") or []}
    theirs = {e.get("name") for e in (profile.get("install") or {}).get("service_access") or []}
    if access & theirs:
        out.append(f"Dienstzugang {', '.join(sorted(access & theirs))} kommt schon aus dem Profil "
                   f"„{profile['name']}“ – dort ändern")
    both = sorted((access & own) | (theirs & {u["name"] for u in plan.get("users") or []}))
    if both:
        out.append(f"{', '.join(both)} ist zugleich Benutzer und Dienstzugang")
    bad = sorted(access & banned_users)
    if bad:
        out.append(f"Dienstzugang {', '.join(bad)} ist im Profil „{profile['name']}“ verboten")
    return out


def profile_conflicts(profile: dict) -> list[str]:
    """Widersprüche innerhalb eines Profils (gewollt und zugleich verboten)."""
    from .drift import lines_of, parse_requirements
    inst = profile.get("install") or {}
    out = []
    banned = {n for n, _, _ in parse_requirements(profile.get("forbidden_packages", ""))}
    wanted = [n for n, _, _ in parse_requirements(profile.get("required_packages", ""))] + \
        list(inst.get("extra_packages") or []) + list(inst.get("vm_packages") or [])
    bad = sorted({p for p in wanted if p in banned})
    if bad:
        out.append(f"Paket {', '.join(bad)} ist zugleich gewollt und verboten")
    banned_users = set(lines_of(profile.get("forbidden_users")))
    users = {u["name"] for u in profile_users(profile)} | {u.get("name") for u in inst.get("users") or []} | \
        set(lines_of(profile.get("required_users"))) | set(lines_of(profile.get("allowed_admins")))
    if inst.get("username"):
        users.add(inst["username"])
    bad = sorted(u for u in users if u in banned_users)
    if bad:
        out.append(f"Benutzer {', '.join(bad)} ist zugleich vorgesehen und verboten")
    access = {e.get("name") for e in inst.get("service_access") or []}
    bad = sorted(access & banned_users)
    if bad:
        out.append(f"Dienstzugang {', '.join(bad)} ist zugleich vorgesehen und verboten")
    bad = sorted(access & (users - set(lines_of(profile.get("required_users")))))
    if bad:
        out.append(f"{', '.join(bad)} ist zugleich Benutzer und Dienstzugang")
    on = set(lines_of(profile.get("required_services")))
    bad = sorted(s for s in lines_of(profile.get("forbidden_services")) if s in on)
    if bad:
        out.append(f"Dienst {', '.join(bad)} ist zugleich Pflicht und verboten")
    return out


# ab dieser Version bindet der Agent die Karte per MAC (übersteht die Umbenennung durch cloud-init beim Neustart)
NETWORK_MIN_AGENT = "0.11.7"


def ensure_network_agent(db, host: dict, user: str) -> bool:
    """Vor einer Netzwerkänderung ältere Linux-Agents zuerst signiert aktualisieren – sonst schreibt der alte
    Agent eine Konfiguration, die auf Cloud-Images den nächsten Neustart nicht übersteht."""
    if host.get("os_id") in ("windows", "macos") or not host.get("agent_version"):
        return False
    from .gitprojects import ensure_agent
    return ensure_agent(db, host, NETWORK_MIN_AGENT, user)


def agent_network(plan: dict | None) -> dict | None:
    """Netzwerk, wie es der Agent im Betriebssystem einstellen soll. Proxmox-VMs: das VLAN-Tag setzt Proxmox an
    der virtuellen Netzwerkkarte – in der VM selbst gibt es kein VLAN."""
    net = (plan or {}).get("network")
    if not net:
        return None
    if (plan or {}).get("method") == "proxmox" and net.get("vlan"):
        return dict(net, vlan=None)
    return net


def installer_network(plan: dict | None) -> dict | None:
    """Netzwerk, das schon der Installer verwenden soll. Mit VLAN: None – installiert wird im ungetaggten
    Installationsnetz (PXE kann kein VLAN), die VLAN-Konfiguration setzt danach der Agent mit Rückabwicklung."""
    net = (plan or {}).get("network")
    if not net or net.get("vlan"):
        return None
    return net


def needs_post_install_network(plan: dict | None, family: str = "") -> bool:
    """Muss der Agent das Netzwerk nach der Installation noch umstellen? (mit Rückabwicklung)
    - PXE/USB mit VLAN: installiert wird ungetaggt
    - Debian-Installer: kann weder IPv6-Vorgaben noch MTU
    - Proxmox-Cloud-Init: kennt kein „IPv6 aus“"""
    plan = plan or {}
    net = plan.get("network") or {}
    method = plan.get("method")
    if method in ("pxe", "iso"):
        if net.get("vlan"):
            return True
        return family == "debian" and ((net.get("ipv6") or {}).get("mode", "auto") != "auto" or bool(net.get("mtu")))
    if method == "proxmox":
        return (net.get("ipv6") or {}).get("mode") == "off"
    return False


def netplan_config(net: dict, mac: str = "") -> dict:
    """netplan v2 (Ubuntu Autoinstall, auch vom Agent genutzt)."""
    eth_name = "uplink"
    eth: dict = {}
    if net.get("interface"):
        eth["match"] = {"name": net["interface"]}
        eth["set-name"] = net["interface"]
        eth_name = net["interface"]
    elif mac and re.match(r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$", mac):
        eth["match"] = {"macaddress": mac}
    else:
        eth["match"] = {"name": "en*"}
    if net.get("mtu"):
        eth["mtu"] = net["mtu"]
    target = eth
    cfg: dict = {"version": 2, "ethernets": {eth_name: eth}}
    if net.get("vlan"):
        eth.update({"dhcp4": False, "dhcp6": False, "link-local": []})
        vlan: dict = {"id": net["vlan"], "link": eth_name}
        cfg["vlans"] = {f"vlan{net['vlan']}": vlan}
        target = vlan
    v4, v6 = net["ipv4"], net["ipv6"]
    target["dhcp4"] = v4["mode"] == "dhcp"
    target["dhcp6"] = v6["mode"] == "dhcp"
    if v6["mode"] == "off":
        target["link-local"] = []
        target["accept-ra"] = False
    elif v6["mode"] in ("auto", "dhcp"):
        target["accept-ra"] = True
    addresses = []
    routes = []
    if v4["mode"] == "static":
        addresses.append(v4["address"])
        if v4["gateway"]:
            routes.append({"to": "default", "via": v4["gateway"]})
    if v6["mode"] == "static":
        addresses.append(v6["address"])
        if v6["gateway"]:
            routes.append({"to": "default", "via": v6["gateway"]})
    if addresses:
        target["addresses"] = addresses
    if routes:
        target["routes"] = routes
    if net.get("dns") or net.get("search"):
        target["nameservers"] = {k: v for k, v in (("addresses", net.get("dns")), ("search", net.get("search"))) if v}
    return cfg


def kickstart_network(net: dict, hostname: str) -> str:
    parts = ["network", "--activate", "--onboot=yes", f"--hostname={hostname}"]
    if net.get("interface"):
        parts.append(f"--device={net['interface']}")
    else:
        parts.append("--device=link")
    if net.get("vlan"):
        parts.append(f"--vlanid={net['vlan']}")
    v4, v6 = net["ipv4"], net["ipv6"]
    if v4["mode"] == "static":
        iface = ipaddress.IPv4Interface(v4["address"])
        parts += ["--bootproto=static", f"--ip={iface.ip}", f"--netmask={iface.netmask}"]
        if v4["gateway"]:
            parts.append(f"--gateway={v4['gateway']}")
    else:
        parts.append("--bootproto=dhcp")
    if net.get("dns"):
        parts.append(f"--nameserver={','.join(net['dns'])}")
    if v6["mode"] == "off":
        parts.append("--noipv6")
    elif v6["mode"] == "static":
        parts.append(f"--ipv6={v6['address']}")
        if v6["gateway"]:
            parts.append(f"--ipv6gateway={v6['gateway']}")
    elif v6["mode"] == "dhcp":
        parts.append("--ipv6=dhcp")
    else:
        parts.append("--ipv6=auto")
    if net.get("mtu"):
        parts.append(f"--mtu={net['mtu']}")
    return " ".join(parts)


def preseed_network(net: dict) -> list[str]:
    """debian-installer: statische IPv4 und VLAN. IPv6 konfiguriert der Agent bzw. late.sh danach."""
    lines = []
    if net.get("interface"):
        lines.append(f"d-i netcfg/choose_interface select {net['interface']}")
    if net.get("vlan"):
        lines.append(f"d-i netcfg/vlan_id string {net['vlan']}")
    v4 = net["ipv4"]
    if v4["mode"] == "static":
        iface = ipaddress.IPv4Interface(v4["address"])
        lines += [
            "d-i netcfg/disable_autoconfig boolean true",
            f"d-i netcfg/get_ipaddress string {iface.ip}",
            f"d-i netcfg/get_netmask string {iface.netmask}",
            f"d-i netcfg/get_gateway string {v4['gateway'] or ''}",
            f"d-i netcfg/get_nameservers string {' '.join(net.get('dns') or [])}",
            "d-i netcfg/confirm_static boolean true",
        ]
    if net.get("search"):
        lines.append(f"d-i netcfg/get_domain string {net['search'][0]}")
    return lines


def installer_ip_arg(net: dict, hostname: str, flavor: str) -> str:
    """Kernel-Parameter für eine statische IP schon während der Installation (ohne VLAN, s. Hinweis)."""
    v4 = net["ipv4"]
    if v4["mode"] != "static" or net.get("vlan"):
        return ""
    iface = ipaddress.IPv4Interface(v4["address"])
    dev = net.get("interface") or ""
    if flavor == "debian":
        return (f"netcfg/disable_autoconfig=true netcfg/get_ipaddress={iface.ip} netcfg/get_netmask={iface.netmask} "
                f"netcfg/get_gateway={v4['gateway']} netcfg/get_nameservers={(net.get('dns') or [''])[0]} "
                f"netcfg/confirm_static=true")
    arg = f"ip={iface.ip}::{v4['gateway']}:{iface.netmask}:{hostname}:{dev}:none"
    if net.get("dns"):
        arg += " " + " ".join(f"nameserver={d}" for d in net["dns"][:2])
    return arg


def proxmox_ipconfig(net: dict) -> str:
    v4, v6 = net["ipv4"], net["ipv6"]
    parts = []
    if v4["mode"] == "static":
        parts.append(f"ip={v4['address']}")
        if v4["gateway"]:
            parts.append(f"gw={v4['gateway']}")
    else:
        parts.append("ip=dhcp")
    if v6["mode"] == "static":
        parts.append(f"ip6={v6['address']}")
        if v6["gateway"]:
            parts.append(f"gw6={v6['gateway']}")
    elif v6["mode"] in ("auto", "dhcp"):
        parts.append("ip6=" + ("auto" if v6["mode"] == "auto" else "dhcp"))
    return ",".join(parts)


def summary(plan: dict) -> str:
    net = plan.get("network") or {}
    v4 = (net.get("ipv4") or {})
    s = v4.get("address") if v4.get("mode") == "static" else "DHCP"
    if net.get("vlan"):
        s += f" · VLAN {net['vlan']}"
    return s


# --------------------------------------------------------------------------
# Soll/Ist-Vergleich für bestehende Hosts
# --------------------------------------------------------------------------

def ssh_fingerprint(key: str) -> str:
    import base64
    import hashlib
    parts = key.split()
    if len(parts) < 2:
        return ""
    try:
        blob = base64.b64decode(parts[1].encode(), validate=True)
    except ValueError:
        return ""
    return "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")


def compare(db, host: dict, profile: dict | None, plan: dict | None) -> dict:
    """Vergleicht Soll (Profil + Bauplan) mit dem gemeldeten Ist-Zustand. Nur Anzeige – angewendet wird
    ausschließlich auf Knopfdruck."""
    import json
    installed = {r["name"] for r in db.query("SELECT name FROM packages WHERE host_id = ?", (host["id"],))}
    pkgs = desired_packages(profile, plan)
    result: dict = {"packages": [{"name": p, "ok": p in installed} for p in pkgs]}

    accounts = {r["name"]: r for r in db.query("SELECT * FROM host_users WHERE host_id = ?", (host["id"],))}
    users = []
    for u in desired_users(profile, plan):
        acc = accounts.get(u["name"])
        problems = []
        if not acc:
            problems.append("fehlt")
        else:
            if u["sudo"] and not acc["admin"]:
                problems.append("keine Admin-Rechte")
            if u["password_hash"] and acc["password"] != "set":
                problems.append("kein Passwort gesetzt")
            if not u["password_hash"] and acc["password"] == "set":
                problems.append("hat ein Passwort (soll nur SSH-Key)")
            have = {k["fingerprint"] for k in json.loads(acc["ssh_keys"] or "[]")}
            missing_keys = [k for k in u["ssh_keys"] if ssh_fingerprint(k) not in have]
            if missing_keys:
                problems.append(f"{pl_count(len(missing_keys), 'SSH-Key|SSH-Keys')} fehlen")
        users.append({"user": u, "ok": not problems, "problems": problems,
                      "source": "Bauplan" if any(x["name"] == u["name"] for x in (plan or {}).get("users") or [])
                      else "Profil"})
    result["users"] = users

    net_checks = []
    net = agent_network(plan)
    if net:
        ips = db.query("SELECT iface, address, prefix FROM ip_addresses WHERE host_id = ? AND virtual = 0 "
                       "AND scope != 'link'", (host["id"],))
        facts = host.get("facts") or {}
        netf = facts.get("net") or {}
        v4 = net["ipv4"]
        if v4["mode"] == "static":
            want = v4["address"]
            have = [f"{r['address']}/{r['prefix']}" for r in ips if ":" not in r["address"]]
            net_checks.append({"label": f"IPv4 {want}", "ok": want in have, "actual": ", ".join(have) or "–"})
            if v4["gateway"]:
                gws = [r.get("gateway") for r in netf.get("routes") or [] if r.get("dst") == "default"
                       and r.get("family") == "inet"]
                net_checks.append({"label": f"Gateway {v4['gateway']}", "ok": v4["gateway"] in gws,
                                   "actual": ", ".join(g for g in gws if g) or "–"})
        else:
            dyn = [f"{r['address']}/{r['prefix']}" for r in ips if ":" not in r["address"]]
            net_checks.append({"label": "IPv4 per DHCP", "ok": bool(dyn), "actual": ", ".join(dyn) or "–"})
        if net.get("vlan"):
            names = {i.get("name") for i in netf.get("interfaces") or []}
            vlan_ok = any(n and (n.endswith(f".{net['vlan']}") or n == f"vlan{net['vlan']}") for n in names) or \
                any(i.get("kind") == "vlan" for i in netf.get("interfaces") or [])
            net_checks.append({"label": f"VLAN {net['vlan']}", "ok": vlan_ok,
                               "actual": ", ".join(sorted(n for n in names if n)) or "–"})
        v6 = net["ipv6"]
        has6 = [f"{r['address']}/{r['prefix']}" for r in ips if ":" in r["address"]]
        if v6["mode"] == "static":
            net_checks.append({"label": f"IPv6 {v6['address']}", "ok": v6["address"] in has6,
                               "actual": ", ".join(has6) or "–"})
        elif v6["mode"] == "off":
            net_checks.append({"label": "IPv6 aus", "ok": not has6, "actual": ", ".join(has6) or "keine globale IPv6"})
        if net.get("dns"):
            dns = (netf.get("dns") or {}).get("servers") or []
            net_checks.append({"label": "DNS " + ", ".join(net["dns"]), "ok": dns == net["dns"],
                               "actual": ", ".join(dns) or "–"})
    result["network"] = net_checks
    from . import serviceaccess
    result["service_access"] = serviceaccess.compare(db, host, serviceaccess.desired(profile, plan))
    result["ok"] = all(p["ok"] for p in result["packages"]) and all(u["ok"] for u in users) and \
        all(c["ok"] for c in net_checks) and all(a["ok"] for a in result["service_access"])
    return result


def normalize_pve_templates(value) -> dict[str, int]:
    """Proxmox-Templates eines Profils: {Umgebungs-ID: VMID} – je Proxmox-Umgebung höchstens eins. Leere fallen weg."""
    if not value:
        return {}
    if not isinstance(value, dict):
        raise PlanError("Proxmox-Templates: Zuordnung Umgebungs-ID → VMID, z. B. {\"1\": 9000}")
    out: dict[str, int] = {}
    for key, vmid in value.items():
        if vmid in (None, "", 0, "0"):
            continue
        if not str(key).strip().isdigit():
            raise PlanError(f"Proxmox-Template: „{key}“ ist keine Umgebungs-ID")
        try:
            vmid = int(str(vmid).strip())
        except ValueError:
            raise PlanError(f"Proxmox-Template: „{vmid}“ ist keine VMID") from None
        if not 100 <= vmid <= 999999999:
            raise PlanError("Proxmox-Template: VMID zwischen 100 und 999999999")
        out[str(int(key))] = vmid
    return out


def profile_template(profile: dict | None, cluster_id) -> int:
    """Template (VMID), das ein Profil für eine Proxmox-Umgebung vorgibt – 0, wenn keins hinterlegt ist."""
    if not cluster_id:
        return 0
    tpls = ((profile or {}).get("install") or {}).get("pve_templates") or {}
    try:
        return int(tpls.get(str(int(cluster_id))) or 0)
    except (TypeError, ValueError):
        return 0


def check_profile(db, profile: dict) -> None:
    """Profil vor dem Speichern prüfen: keine Widersprüche in sich und keine mit noch nicht verbundenen
    Bauplänen, die es benutzen. Wirft PlanError mit allen Funden."""
    inst = profile.setdefault("install", {})
    inst["pve_templates"] = normalize_pve_templates(inst.get("pve_templates"))
    if inst.get("service_access"):
        from .serviceaccess import normalize_entries
        inst["service_access"] = normalize_entries(inst["service_access"])
    if inst["pve_templates"]:
        from . import proxmox
        known = {str(c["id"]) for c in proxmox.list_clusters(db)}
        for cid in inst["pve_templates"]:
            if cid not in known:
                raise PlanError(f"Proxmox-Template: Umgebung {cid} existiert nicht")
    problems = profile_conflicts(profile)
    for row in db.list_plans():
        plan = row.get("plan") or {}
        if plan.get("profile") == profile.get("name") and not row.get("host_id"):
            problems += [f"Bauplan {plan.get('hostname')}: {p}" for p in plan_conflicts(profile, plan)
                         if "kommt schon aus dem Profil" not in p]
    if problems:
        raise PlanError("Widerspruch: " + "; ".join(problems))


def profile_summary(profile: dict | None) -> dict:
    """Was ein Profil für neue Maschinen festlegt – für die gesperrte Anzeige „aus Profil“ im Bauplan."""
    from .drift import lines_of, parse_requirements
    if not profile:
        return {}
    inst = profile.get("install") or {}
    root = inst.get("root") or {}
    return {
        "users": [{"name": u["name"], "sudo": bool(u.get("sudo")), "password": bool(u.get("password_hash")),
                   "keys": len(u.get("ssh_keys") or [])} for u in profile_users(profile)],
        "service_access": [{"name": e.get("name", ""), "path": e.get("path", "")} for e in inst.get("service_access") or []],
        "packages": desired_packages(profile, None),
        "vm_packages": [p for p in inst.get("vm_packages") or [] if p],
        "templates": {str(k): int(v) for k, v in (inst.get("pve_templates") or {}).items() if v},
        "forbidden_packages": [n for n, _, _ in parse_requirements(profile.get("forbidden_packages", ""))],
        "forbidden_users": lines_of(profile.get("forbidden_users")),
        "ntp": list(inst.get("ntp_servers") or []), "timezone": inst.get("timezone") or "",
        "dns": profile_dns(profile), "search": list(inst.get("search") or []),
        "root": {"ssh": ROOT_SSH.get(root.get("ssh") or "no", root.get("ssh") or "no"),
                 "password": bool(root.get("password_hash")), "keys": len(root.get("ssh_keys") or [])},
    }
