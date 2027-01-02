"""REST-API: Agent-Endpunkte und Admin-API (JSON)."""

from __future__ import annotations

import hmac
import logging
import re
import time
from typing import Any

from fastapi import APIRouter, Body, Depends, HTTPException, Query, Request
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, Field

from . import categories, drift, enrollment, health, minversions, signing, vulns
from .db import JOB_TYPES, Database, has_role
from .deps import api_role, api_user, get_db, get_settings, require_admin, require_agent
from .permissions import allowed_hosts, require_host
from .security import hash_token, new_token
from .plural import count as pl_count

router = APIRouter(prefix="/api/v1")
log = logging.getLogger("syschecker.api")

PACKAGE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9+._:~-]*(=[A-Za-z0-9+._:~-]+)?$")
CONTAINER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")


# --------------------------------------------------------------------------
# Gemeinsame Logik (wird auch von der Web-UI genutzt)
# --------------------------------------------------------------------------

# Diagnose-Themen (der Agent hat zu jedem eine feste Liste nur lesender Befehle)
DIAG_TOPICS = {"ntp": "Zeit/NTP", "ssh": "SSH-Dienst", "dns": "DNS", "network": "Netzwerk", "cloud-init": "cloud-init",
               "agent": "Agent", "updates": "Updates", "firewall": "Firewall", "errors": "Fehler im Systemlog",
               "disk": "Festplatten", "unit": "Dienst", "defender": "Virenschutz (Defender)", "rdp": "Remotedesktop"}
DIAG_LINUX_ONLY = ("ssh", "cloud-init")
DIAG_WINDOWS_ONLY = ("defender", "rdp")
DIAG_MACOS = ("errors", "updates", "network", "dns", "firewall", "ntp", "agent", "disk", "unit")
WIN_HARDEN = {"firewall_on": "Windows-Firewall einschalten (alle Profile)", "smb1_off": "SMBv1 abschalten",
              "rdp_nla_on": "Remotedesktop nur mit NLA", "guest_off": "Gastkonto deaktivieren",
              "uac_on": "Benutzerkontensteuerung (UAC) einschalten",
              "defender_on": "Defender-Echtzeitschutz einschalten und Signaturen aktualisieren"}
LINUX_HARDEN = {"cloud_users": "Standardkonten des Cloud-Images löschen (ubuntu, debian …)",
                "cloud_sudo": "„sudo ohne Passwort“ von Cloud-Init entfernen (90-cloud-init-users)",
                "x11_off": "SSH: X11-Weiterleitung abschalten",
                "fwupd_off": "Firmware-Abgleich (fwupd-refresh) auf VMs abschalten"}
# Standardkonten der Cloud-Images (Cloud-Init legt sie an, wenn kein eigener Benutzer übergeben wird)
CLOUD_DEFAULT_USERS = ("ubuntu", "debian", "rocky", "almalinux", "cloud-user", "centos", "fedora", "opensuse")
MAC_HARDEN = {"firewall_on": "macOS-Firewall einschalten", "stealth_on": "Firewall-Tarnmodus einschalten",
              "guest_off": "Gastzugang ausschalten", "gatekeeper_on": "Gatekeeper einschalten",
              "autologin_off": "Automatische Anmeldung ausschalten"}


def diag_topics_for(host: dict | None) -> dict:
    """Diagnose-Themen, die der Agent dieses Hosts kennt."""
    if (host or {}).get("os_id") == "macos":
        return {k: v for k, v in DIAG_TOPICS.items() if k in DIAG_MACOS}
    skip = DIAG_LINUX_ONLY if (host or {}).get("os_id") == "windows" else DIAG_WINDOWS_ONLY
    return {k: v for k, v in DIAG_TOPICS.items() if k not in skip}


def validate_job(jtype: str, params: dict[str, Any] | None, db: Database | None = None) -> dict[str, Any]:
    """Prüft Job-Parameter. Mit db: Installationen nur aus dem Paketkatalog (falls eingeschaltet)."""
    clean = _validate_job(jtype, params)
    if db is not None and jtype == "install":
        from .pkgcatalog import check
        check(db, clean.get("packages") or [])
    if db is not None and jtype == "win_install":
        from .windows import WindowsError, resolve_programs
        try:
            resolve_programs(db, clean["programs"])
        except WindowsError as e:
            raise ValueError(str(e))
    return clean


DOCKER_TYPES = ("image_prune", "compose_update", "container_start", "container_stop", "container_restart")


def has_docker(db: Database, host: dict) -> bool:
    """Docker/Podman vorhanden (Container gemeldet oder der Agent hat Docker gefunden)?"""
    if host.get("container_count"):
        return True
    facts = host.get("facts") if isinstance(host.get("facts"), dict) else (db.get_host(host["id"]) or {}).get("facts")
    return bool(((facts or {}).get("docker") or {}).get("available"))


def job_fits_host(host: dict | None, jtype: str) -> bool:
    try:
        check_job_for_host(host, jtype)
        return True
    except ValueError:
        return False


ADMIN_JOB_TYPES = ("git_roots_set", "service_access")


def retry_job(db: Database, job: dict, user: str, role: str, settings=None) -> int:
    """Fehlgeschlagenen oder abgebrochenen Job mit denselben Parametern neu anlegen (der alte bleibt im Verlauf).
    Es gelten dieselben Regeln wie beim ersten Mal: Rechte, Job-Typ passt zum Host, Update-Sperre. Ist eine neuere
    signierte Agent-Version verfügbar, kommt zuerst das Agent-Update – Fehlerbehebungen stecken oft im Agent."""
    if job["status"] not in ("failed", "cancelled"):
        raise ValueError("Nur fehlgeschlagene oder abgebrochene Jobs lassen sich erneut ausführen")
    if job["type"] in ADMIN_JOB_TYPES and not has_role(role, "admin"):
        raise PermissionError("Diesen Job dürfen nur Admins erneut ausführen")
    host = db.get_host(job["host_id"])
    if not host:
        raise ValueError("Den Host gibt es nicht mehr")
    check_job_for_host(host, job["type"])
    from .scheduling import update_lock_reason
    reason = update_lock_reason(host, job["type"], explicit=True)
    if reason:
        raise ValueError(f"Paketänderungen gesperrt: {reason}")
    if settings is not None and job["type"] != "agent_update" and not host.get("pve_node"):
        from . import signing
        if signing.update_state(host, signing.release_for(settings, host)) == "outdated" and not db.one(
                "SELECT 1 AS x FROM jobs WHERE host_id = ? AND type = 'agent_update' AND status IN "
                "('pending', 'running')", (host["id"],)):
            db.create_job(host["id"], "agent_update", {}, created_by=user, immediate=True)
    new_id = db.create_job(host["id"], job["type"], job["params"], created_by=user, immediate=bool(job.get("immediate")),
                           explicit=True)
    if job["type"].startswith("git_") and job["params"].get("path"):
        # Git-Karte zeigt den neuen Auftrag als „letzten Job“
        db.execute("UPDATE git_projects SET last_job_id = ? WHERE host_id = ? AND path = ?",
                   (new_id, host["id"], job["params"]["path"]))
    db.audit(user, "job.retry", f"#{new_id} = #{job['id']} {job['type']} auf {host['hostname']}")
    return new_id


def check_job_for_host(host: dict | None, jtype: str) -> None:
    """Windows- und macOS-Hosts kennen nur wenige Job-Typen; win_*/mac_* gibt es nur dort."""
    from .db import MAC_JOB_TYPES, WINDOWS_JOB_TYPES
    os_id = (host or {}).get("os_id")
    if os_id in ("ios", "ipados"):
        raise ValueError("iPhone und iPad führen keine Aufträge aus – stattdessen „Erinnerung senden“ auf der "
                         "Geräteseite")
    if os_id == "windows" and jtype not in WINDOWS_JOB_TYPES:
        raise ValueError(f"„{JOB_TYPES.get(jtype, jtype)}“ gibt es für Windows-Hosts nicht")
    if os_id == "macos" and jtype not in MAC_JOB_TYPES:
        raise ValueError(f"„{JOB_TYPES.get(jtype, jtype)}“ gibt es für macOS nicht")
    if os_id != "windows" and jtype in ("win_install", "win_harden", "app_update"):
        raise ValueError(f"„{JOB_TYPES.get(jtype, jtype)}“ gibt es nur für Windows-Hosts")
    if os_id in ("windows", "macos") and jtype in ("linux_harden", "service_set", "locale_set", "cis_scan"):
        raise ValueError(f"„{JOB_TYPES.get(jtype, jtype)}“ gibt es nur für Linux")
    if os_id != "macos" and jtype in ("mac_harden", "mac_notify"):
        raise ValueError(f"„{JOB_TYPES.get(jtype, jtype)}“ gibt es nur für macOS")


def _validate_job(jtype: str, params: dict[str, Any] | None) -> dict[str, Any]:
    if jtype not in JOB_TYPES:
        raise ValueError(f"Unbekannter Job-Typ: {jtype}")
    params = dict(params or {})
    clean: dict[str, Any] = {}
    pkgs = params.get("packages")
    if isinstance(pkgs, str):
        pkgs = pkgs.replace(",", " ").split()
    if jtype in ("install", "remove") and not pkgs:
        raise ValueError("Für diesen Job müssen Pakete angegeben werden")
    if pkgs:
        bad = [p for p in pkgs if not isinstance(p, str) or not PACKAGE_RE.match(p)]
        if bad:
            raise ValueError(f"Ungültige Paketnamen: {', '.join(map(str, bad))}")
        clean["packages"] = list(pkgs)
    if jtype == "remove" and params.get("only_installed"):
        clean["only_installed"] = True
    if jtype == "upgrade" and params.get("security_only"):
        clean["security_only"] = True
    if jtype == "autoremove" and params.get("old_kernels") and \
            str(params["old_kernels"]).lower() not in ("0", "false", "no"):
        clean["old_kernels"] = True             # alte Kernel gezielt entfernen (Agent ab 0.11.16, sonst autoremove)
    if jtype in ("upgrade", "full_upgrade") and params.get("include_phased") and \
            str(params["include_phased"]).lower() not in ("0", "false", "no"):
        clean["include_phased"] = True          # apt: von Ubuntu gestaffelt verteilte Updates sofort mitnehmen
    if jtype == "reboot":
        delay = int(params.get("delay_minutes", 1) or 0)
        clean["delay_minutes"] = max(0, min(delay, 1440))
        if params.get("only_if_required") and str(params["only_if_required"]).lower() not in ("0", "false", "no"):
            clean["only_if_required"] = True
    if jtype == "service_set":
        svc_re = re.compile(r"^[A-Za-z0-9@._:-]{1,120}$")
        on = [n for n in params.get("enable") or [] if isinstance(n, str) and svc_re.match(n)]
        off = [n for n in params.get("disable") or [] if isinstance(n, str) and svc_re.match(n)]
        if not on and not off or len(on) != len(params.get("enable") or []) or len(off) != len(params.get("disable") or []):
            raise ValueError("Dienste: enable/disable mit gültigen Unit-Namen angeben")
        clean.update(enable=on[:50], disable=off[:50])
    if jtype == "locale_set":
        loc, kb = str(params.get("locale") or "").strip(), str(params.get("keyboard") or "").strip()
        if (loc and not re.match(r"^[A-Za-z]{2,3}(_[A-Z]{2})?(\.[A-Za-z0-9-]{1,20})?(@[a-z]{1,20})?$", loc)) or \
                (kb and not re.match(r"^[a-z]{2,8}([-_][a-z0-9]{1,20})?$", kb)) or not (loc or kb):
            raise ValueError("Sprache (z. B. de_DE.UTF-8) oder Tastatur (z. B. de) ungültig")
        clean.update({k: v for k, v in (("locale", loc), ("keyboard", kb)) if v})
    if jtype == "service_access":               # Prüfung, Vorschau und Rechte liegen in serviceaccess.py
        raise ValueError("Dienstzugänge bitte über die Host-Seite, das Profil oder den Bauplan einrichten "
                         "(API: /hosts/{id}/service-access)")
    if jtype == "cis_scan":                     # Parameter setzt cis.scan_params (Prüfinhalt, Profil, Prüfsumme)
        if not (re.match(r"^[a-z0-9]{3,20}$", str(params.get("product") or ""))
                and re.match(r"^[a-z0-9_]{2,40}$", str(params.get("profile") or ""))
                and re.match(r"^[0-9a-f]{64}$", str(params.get("sha256") or ""))):
            raise ValueError("CIS-Abgleich bitte über die CIS-Seite des Hosts starten (POST /hosts/{id}/cis/scan)")
        clean.update(product=params["product"], profile=params["profile"], sha256=params["sha256"])
    if jtype == "linux_harden":
        actions = [a for a in params.get("actions") or [] if a in LINUX_HARDEN]
        if not actions:
            raise ValueError("Grundschutz: actions aus " + ", ".join(LINUX_HARDEN))
        names = [u for u in params.get("users") or [] if isinstance(u, str) and re.match(r"^[a-z_][a-z0-9_-]{0,31}$", u)]
        keep = [u for u in params.get("keep") or [] if isinstance(u, str) and re.match(r"^[a-z_][a-z0-9_.-]{0,31}$", u)]
        if "cloud_users" in actions and not names:
            raise ValueError("Grundschutz: cloud_users braucht users (zu löschende Standardkonten)")
        clean.update(actions=list(dict.fromkeys(actions)), users=names[:20], keep=keep[:50])
    if jtype in ("container_start", "container_stop", "container_restart"):
        name = str(params.get("container") or "").strip()
        if not CONTAINER_RE.match(name):
            raise ValueError("Ungültiger oder fehlender Containername")
        clean["container"] = name
    if jtype == "user_ensure" and params.get("locked"):
        from .hostplan import RESERVED_USERS, USERNAME_RE
        name = str(params.get("name") or "")
        if not USERNAME_RE.match(name) or name in RESERVED_USERS:
            raise ValueError(f"Ungültiger Benutzername: {name!r}")
        clean.update(name=name, locked=True, password_hash="", ssh_keys=[], sudo=False, groups=[], shell="/bin/bash")
    elif jtype == "user_ensure":
        from .hostplan import PlanError, normalize_user
        try:
            u = normalize_user(dict(params, password=None))
        except PlanError as e:
            raise ValueError(str(e))
        clean.update(u)
    if jtype in ("nic_apply", "nic_remove"):
        from .hostplan import IFACE_RE, MAC_RE_NIC, PlanError, normalize_network
        mac = str(params.get("mac") or "").lower()
        iface = str(params.get("interface") or "")
        if (mac and not MAC_RE_NIC.match(mac)) or (iface and not IFACE_RE.match(iface)) or not (mac or iface):
            raise ValueError("Netzwerkkarte: MAC oder Name im System angeben")
        clean.update(mac=mac, interface=iface)
        if jtype == "nic_apply":
            try:
                clean["network"] = normalize_network(params.get("network"), require_dns=False)
            except PlanError as e:
                raise ValueError(str(e))
    if jtype == "firewall_enable":
        ports = []
        for p in params.get("ports") or []:
            try:
                port, proto = int(p.get("port")), str(p.get("proto") or "tcp")
            except (TypeError, ValueError, AttributeError):
                raise ValueError("Firewall: ungültiger Port")
            if not 0 < port < 65536 or proto not in ("tcp", "udp"):
                raise ValueError("Firewall: ungültiger Port")
            ports.append({"port": port, "proto": proto})
        clean["ports"] = ports[:200]
    if jtype == "root_set":
        from .cryptutil import is_crypt_hash
        from .hostplan import ROOT_SSH, SSH_KEY_RE
        mode, ssh = params.get("password_mode") or "keep", params.get("ssh") or "no"
        keys = [k.strip() for k in params.get("ssh_keys") or [] if str(k).strip()]
        if mode not in ("keep", "set", "lock") or ssh not in ROOT_SSH:
            raise ValueError("root: ungültige Angaben")
        if mode == "set" and not is_crypt_hash(str(params.get("password_hash") or "")):
            raise ValueError("root: ungültiger Passwort-Hash")
        if any(not SSH_KEY_RE.fullmatch(k) for k in keys):
            raise ValueError("root: ungültiger SSH-Key")
        if ssh == "keys" and not keys:
            raise ValueError("root: SSH nur mit Schlüssel braucht mindestens einen Schlüssel")
        if ssh == "password" and mode == "lock":
            raise ValueError("root: SSH mit Passwort geht nicht mit gesperrtem Passwort")
        clean.update(password_mode=mode, password_hash=params.get("password_hash") if mode == "set" else "",
                     ssh=ssh, ssh_keys=keys)
    if jtype in ("user_edit", "user_remove"):
        from .hostplan import PlanError, normalize_user_op
        try:
            if jtype == "user_remove":
                action = "lock" if params.get("mode") == "lock" else \
                    "delete_home" if params.get("remove_home") else "delete"
                op = normalize_user_op({"name": params.get("name"), "action": action})
            else:
                op = normalize_user_op(dict(params, action="edit", password=None))
        except PlanError as e:
            raise ValueError(str(e))
        if op["job"] != jtype:
            raise ValueError("Ungültige Benutzer-Aktion")
        clean.update(op["params"])
    if jtype == "network_apply":
        from .hostplan import PlanError, normalize_network
        try:
            clean["network"] = normalize_network(params.get("network"))
        except PlanError as e:
            raise ValueError(str(e))
    if jtype == "win_install":
        from .windows import MANAGERS, PKG_ID_RE
        progs = params.get("programs") or []
        if isinstance(progs, str):
            progs = progs.replace(",", " ").split()
        bad = [p for p in progs if not isinstance(p, str) or p.partition(":")[0] not in MANAGERS
               or not PKG_ID_RE.match(p.partition(":")[2])]
        if not progs or bad:
            raise ValueError("Programme als winget:ID oder choco:ID angeben" + (f" ({', '.join(map(str, bad))[:80]})"
                                                                               if bad else ""))
        clean["programs"] = list(progs)[:50]
    if jtype == "win_harden":
        if params.get("action") not in WIN_HARDEN:
            raise ValueError("Härtung: action " + ", ".join(WIN_HARDEN))
        clean["action"] = params["action"]
    if jtype == "app_update":
        from .appupdates import WINGET_ID_RE
        ids = params.get("ids") or []
        if isinstance(ids, str):
            ids = ids.replace(",", " ").split()
        if not params.get("all") and not ids:
            raise ValueError("Programme angeben (ids: winget-IDs) oder all: true")
        bad = [i for i in ids if not isinstance(i, str) or not WINGET_ID_RE.match(i)]
        if bad:
            raise ValueError("Ungültige winget-ID: " + ", ".join(map(str, bad))[:80])
        clean.update({"all": True} if params.get("all") and str(params["all"]).lower() not in ("0", "false")
                     else {"ids": list(dict.fromkeys(ids))[:100]})
    if jtype == "mac_notify":
        text = re.sub(r"[\x00-\x1f\x7f]", " ", str(params.get("message") or "")).strip()[:400]
        if not text:
            raise ValueError("Nachricht fehlt")
        clean["message"] = text
        clean["title"] = re.sub(r"[\x00-\x1f\x7f]", " ", str(params.get("title") or "IT-Hinweis")).strip()[:80]
        # optional: mehrere kurze Mitteilungen (z. B. je Programm eine) – macOS kürzt lange Mitteilungen ab;
        # ältere Agents zeigen weiter „message“
        items = params.get("items") or []
        if not isinstance(items, list) or len(items) > 10:
            raise ValueError("items: Liste mit höchstens 10 Mitteilungen")
        clean_items = []
        for it in items:
            if not isinstance(it, dict):
                raise ValueError("items: je Eintrag {title, message}")
            t = re.sub(r"[\x00-\x1f\x7f]", " ", str(it.get("title") or "")).strip()[:80]
            m = re.sub(r"[\x00-\x1f\x7f]", " ", str(it.get("message") or "")).strip()[:200]
            if t or m:
                clean_items.append({"title": t or clean["title"], "message": m})
        if clean_items:
            clean["items"] = clean_items
    if jtype == "mac_harden":
        if params.get("action") not in MAC_HARDEN:
            raise ValueError("Härtung: action " + ", ".join(MAC_HARDEN))
        clean["action"] = params["action"]
    if jtype == "autoupdate_set":
        clean["enabled"] = bool(params.get("enabled")) and str(params.get("enabled")).lower() not in ("0", "false", "no")
    if jtype.startswith("git_"):
        from .gitprojects import validate_params
        return validate_params(jtype, params)
    if jtype == "cron_set":
        action = params.get("action")
        if action not in ("disable", "enable", "schedule", "command"):
            raise ValueError("Unbekannte Cron-Aktion")
        if not re.match(r"^[0-9a-f]{12}$", str(params.get("id") or "")):
            raise ValueError("Ungültige Cron-ID")
        source = str(params.get("source") or "")
        if not re.match(r"^(/[A-Za-z0-9._@:+-]+)+$|^[A-Za-z0-9._@:-]+\.timer$", source):
            raise ValueError("Ungültige Quelle")
        clean.update(id=params["id"], source=source, action=action)
        if action == "schedule":
            from .crontab import valid_schedule
            if not valid_schedule(str(params.get("schedule") or "")):
                raise ValueError("Ungültiger Zeitplan (5 Felder wie '0 3 * * *' oder @daily)")
            clean["schedule"] = " ".join(str(params["schedule"]).split())
        if action == "command":
            cmd = str(params.get("command") or "").strip()
            if not cmd or "\n" in cmd or "\r" in cmd or len(cmd) > 1000:
                raise ValueError("Ungültiger Befehl (eine Zeile, max. 1000 Zeichen)")
            clean["command"] = cmd
    if jtype == "ssh_password":
        mode = params.get("mode")
        if mode not in ("off", "users", "all"):
            raise ValueError("SSH-Passwort: Modus off, users oder all")
        users = params.get("users") or []
        if isinstance(users, str):
            users = users.replace(",", " ").split()
        if any(not isinstance(u, str) or not re.match(r"^[a-z_][a-z0-9_.-]{0,31}$", u) for u in users):
            raise ValueError("SSH-Passwort: ungültiger Benutzername")
        if mode == "users" and not users:
            raise ValueError("SSH-Passwort: mindestens einen Benutzer wählen")
        clean.update(mode=mode, users=list(dict.fromkeys(users))[:50] if mode == "users" else [])
    if jtype == "diagnose":
        topic = params.get("topic")
        if topic not in DIAG_TOPICS:
            raise ValueError("Diagnose: unbekanntes Thema")
        clean["topic"] = topic
        if topic == "unit":
            unit = str(params.get("unit") or "")
            if not re.match(r"^[A-Za-z0-9@._:-]{1,200}$", unit):
                raise ValueError("Diagnose: ungültiger Dienstname")
            clean["unit"] = unit
    if jtype == "pkg_search":                   # nur lesen – Vorschläge für den Paketkatalog (pkgsearch.py)
        from .pkgsearch import QUERY_RE, MAX_RESULTS
        query = str(params.get("query") or "").strip()
        if not QUERY_RE.match(query):
            raise ValueError("Suchbegriff: 2 bis 64 Zeichen, nur Buchstaben, Ziffern und + . _ -")
        clean.update(query=query, limit=max(1, min(int(params.get("limit") or MAX_RESULTS), MAX_RESULTS)))
    if jtype == "time_set":
        from .hostplan import TZ_RE, PlanError, normalize_ntp
        try:
            clean["servers"] = normalize_ntp(params.get("servers") or [])
        except PlanError as e:
            raise ValueError(str(e))
        tz = str(params.get("timezone") or "").strip()
        if tz and not TZ_RE.match(tz):
            raise ValueError("Ungültige Zeitzone")
        if tz:
            clean["timezone"] = tz
        if not clean["servers"] and not tz:
            raise ValueError("NTP-Server oder Zeitzone angeben")
    if jtype == "verify":
        from .verify import clean as clean_checks
        clean.update(clean_checks(params))
        if not (clean["services"] or clean["ports"] or clean["urls"] or clean.get("containers")):
            raise ValueError("Mindestens eine Prüfung angeben (Dienst, Port, URL oder Container)")
    if jtype == "compose_update":
        project = str(params.get("project") or "").strip()
        if not CONTAINER_RE.match(project):
            raise ValueError("Ungültiges oder fehlendes Compose-Projekt")
        clean["project"] = project
    if re.match(r"^\d+(\.\d+){1,3}$", str(params.get("min_agent") or "")):
        clean["min_agent"] = str(params["min_agent"])   # nur an Agents ab dieser Version (Database.claim_jobs)
    return clean


ROLE_FILTERS = {"": "Server und Clients", "server": "nur Server", "client": "nur Clients"}


def select_hosts(db: Database, target: str, profile: str | None = None, release: dict | None = None,
                 role: str = "") -> list[dict]:
    """Hostauswahl für Massen-Jobs: all | updates | security | reboot | held (zurückgestellte Updates) | profile |
    group | agent_outdated (= Agent veraltet und per Knopfdruck aktualisierbar). role: '' (alle), server oder client."""
    if role not in ROLE_FILTERS:
        raise ValueError("Rolle: server, client oder leer")
    hosts = _select_hosts(db, target, profile, release)
    return [h for h in hosts if (h.get("role") or "server") == role] if role else hosts


def _select_hosts(db: Database, target: str, profile: str | None, release: dict | None) -> list[dict]:
    hosts = db.list_hosts()
    if target == "agent_outdated":
        def rel(h):
            if h.get("os_id") in ("windows", "macos"):
                return (release or {}).get(h["os_id"], {})
            return release or {}
        return [h for h in hosts if signing.update_state(db.get_host(h["id"]) or h, rel(h)) == "outdated"]
    if target == "all":
        return hosts
    if target == "updates":
        return [h for h in hosts if h["update_count"]]
    if target == "security":
        return [h for h in hosts if h["security_count"]]
    if target == "reboot":
        return [h for h in hosts if h["reboot_required"]]
    if target == "held":                 # zurückgestellte Updates: gestaffelt (Ubuntu) oder zurückgehalten (apt)
        return [h for h in hosts if h.get("held_count")]
    if target == "profile":
        return [h for h in hosts if profile and h["profile"] == profile]
    if target == "group":
        from . import groups
        g = groups.get_group(db, profile or "")
        if not g:
            raise ValueError(f"Gruppe {profile} existiert nicht")
        ids = {h["id"] for h in groups.members(db, g)}
        return [h for h in hosts if h["id"] in ids]
    raise ValueError(f"Unbekannte Auswahl: {target}")


def offline_reasons(host: dict, offline_after: int, now: float | None = None, since: float = 0) -> list[str]:
    """Gründe, warum ein Host als offline gilt (leer = online).

    Offline, wenn seit `offline_after` Sekunden kein HTTPS-Lebenszeichen des Agents kam ODER der Host nicht
    mehr auf Ping antwortet. Hosts, die noch nie auf Ping geantwortet haben (ICMP gesperrt), werden nur
    am Lebenszeichen gemessen. Clients sind nie „offline“ (nur „nicht verbunden“, siehe clients.py).
    ``since`` (Benachrichtigungen): Zeitpunkt, ab dem der Server zuhört – die Zeit davor (Neustart, Update)
    zählt nicht als Schweigen des Hosts."""
    if host.get("role") == "client":
        return []
    now = now or time.time()
    reasons = []
    silent = now - (host.get("last_seen") or 0)
    if now - max(host.get("last_seen") or 0, since) > offline_after:
        reasons.append(f"kein Lebenszeichen per HTTPS seit {_human(silent)}")
    if host.get("ping_ok_at") and host.get("ping_checked_at") and \
            host["ping_checked_at"] - max(host["ping_ok_at"], since) > offline_after:
        reasons.append(f"keine Ping-Antwort seit {_human(now - host['ping_ok_at'])}")
    return reasons


def _human(seconds: float) -> str:
    s = int(seconds)
    if s < 120:
        return f"{s} s"
    if s < 7200:
        return f"{s // 60} min"
    if s < 172800:
        return f"{s // 3600} h"
    return f"{s // 86400} d"


def host_status(host: dict, offline_after: int) -> str:
    if not host.get("last_report"):
        return "new"
    if host.get("role") == "client":
        return "online" if time.time() - (host.get("last_seen") or 0) <= offline_after else "away"
    return "offline" if offline_reasons(host, offline_after) else "online"


def queue_initial_plan_jobs(db: Database, plan_id: int, host_id: str) -> int:
    """Nach der Neuinstallation: Pakete und Benutzer aus Profil + Bauplan einmalig per Agent herstellen."""
    from . import hostplan
    row = db.get_plan(plan_id)
    if row:
        changed = hostplan.apply_owner(db, row["plan"], host_id)    # Verantwortlich: Team, Ansprechpartner …
        if changed:
            db.plan_log(plan_id, "Verantwortlich aus dem Bauplan übernommen: " + ", ".join(changed))
    if not row or row["plan"].get("method") == "agent":
        return 0
    plan = row["plan"]
    if plan.get("os") == "windows":          # alles Nötige hat die Einrichtung beim ersten Start erledigt
        db.plan_log(plan_id, "Windows-Agent verbunden – Einrichtung war bereits beim ersten Start erfolgt")
        return 0
    profile = db.get_profile(plan.get("profile") or "")
    n = 0
    # Zuerst Netzwerk/DNS und Uhrzeit: Paketquellen, TLS und Signaturen brauchen beides (falsche Uhrzeit =
    # „Release file not yet valid“), alle weiteren Jobs laufen dann schon im Zielnetz
    from .installers import family
    fam = family(profile) if profile else ""
    if hostplan.needs_post_install_network(plan, fam):
        db.create_job(host_id, "network_apply", {"network": hostplan.agent_network(plan)}, created_by="bauplan", immediate=True)
        n += 1
        db.plan_log(plan_id, "Netzwerk wird per Agent auf den Bauplan umgestellt (mit Rückabwicklung)")
    t = hostplan.desired_time(profile, plan)
    if t["servers"] or t["timezone"]:
        db.create_job(host_id, "time_set", {k: v for k, v in t.items() if v}, created_by="bauplan", immediate=True)
        n += 1
    from .drift import lines_of, parse_requirements
    pkgs = hostplan.desired_packages(profile, plan)
    if plan.get("method") == "proxmox" and profile:
        # „VM-Pakete“ des Profils (z. B. qemu-guest-agent) gelten auch für Proxmox-VMs aus Cloud-Images
        pkgs += [p for p in (profile.get("install") or {}).get("vm_packages") or [] if p and p not in pkgs]
    if profile and (profile.get("firewall_required") or "").strip() in ("1", "true", "yes", "on"):
        from .installers import family as _fam
        fw_pkg = "firewalld" if _fam(profile) in ("rhel", "suse") else "ufw"
        if fw_pkg not in pkgs:
            pkgs.append(fw_pkg)           # Debian-Cloud-Images haben keine Firewall dabei
    forbidden = [name for name, _, _ in parse_requirements((profile or {}).get("forbidden_packages", ""))]
    clash = [p for p in pkgs if p in forbidden]
    if clash:
        db.plan_log(plan_id, "Achtung: " + ", ".join(clash) + " steht in Profil/Bauplan als Paket und zugleich "
                    "als verboten – wird installiert, nicht entfernt")
    if pkgs:
        db.create_job(host_id, "install", {"packages": pkgs}, created_by="bauplan", immediate=True)
        n += 1
    if [p for p in forbidden if p not in pkgs]:
        db.create_job(host_id, "remove", {"packages": [p for p in forbidden if p not in pkgs], "only_installed": True},
                      created_by="bauplan", immediate=True)
        n += 1
    wanted_users = hostplan.desired_users(profile, plan)
    names = {u["name"] for u in wanted_users}
    for u in wanted_users:
        if u.get("ssh_keys") or u.get("password_hash"):
            db.create_job(host_id, "user_ensure", u, created_by="bauplan", immediate=True)
            n += 1
    from . import serviceaccess
    for e in serviceaccess.desired(profile, plan):     # nach Paketen und Benutzern; fehlt nur das Skript, geht es weiter
        db.create_job(host_id, "service_access", serviceaccess.desired_job(e), created_by="bauplan", immediate=True)
        db.audit("bauplan", "service_access.apply", f"{plan['hostname']}: {serviceaccess.audit_text(e)} ({e['source']})")
        names.add(e["name"])                           # Pflichtbenutzer gleichen Namens: kein zweites Konto
        n += 1
    banned_users = set(lines_of((profile or {}).get("forbidden_users")))
    for name in lines_of((profile or {}).get("required_users")):
        # Pflichtbenutzer ohne eigene Zugangsdaten: als gesperrtes Konto anlegen (z. B. Dienstkonto)
        if name not in names and name not in banned_users and hostplan.USERNAME_RE.match(name) \
                and name not in hostplan.RESERVED_USERS:
            db.create_job(host_id, "user_ensure", {"name": name, "locked": True, "password_hash": "", "ssh_keys": [],
                                                   "sudo": False, "groups": [], "shell": "/bin/bash"},
                          created_by="bauplan", immediate=True)
            n += 1
    for name in sorted(banned_users):
        if name in names:
            db.plan_log(plan_id, f"Achtung: {name} ist im Profil verboten, aber als Benutzer vorgesehen – bleibt")
        elif hostplan.USERNAME_RE.match(name) and name not in hostplan.RESERVED_USERS:
            db.create_job(host_id, "user_remove", {"name": name, "mode": "delete", "remove_home": True},
                          created_by="bauplan", immediate=True)
            n += 1
    allowed_admins = set(lines_of((profile or {}).get("allowed_admins")))
    if allowed_admins:
        for u in wanted_users:
            if u.get("sudo") and u["name"] not in allowed_admins:
                db.plan_log(plan_id, f"Achtung: {u['name']} bekommt Admin-Rechte, steht im Profil aber nicht "
                                     "unter „Erlaubte Admins“ – das wird als Abweichung gemeldet")
    pw_users = hostplan.ssh_password_users(profile, plan)
    if pw_users:                         # erst nach dem Anlegen der Benutzer (Jobs laufen in Reihenfolge)
        db.create_job(host_id, "ssh_password", {"mode": "users", "users": pw_users}, created_by="bauplan", immediate=True)
        n += 1
    if plan.get("managed", True):          # root: Standard gesperrt und keine SSH-Anmeldung – ausdrücklich setzen
        db.create_job(host_id, "root_set", hostplan.root_job(hostplan.desired_root(profile, plan)),
                      created_by="bauplan", immediate=True)
        n += 1
    if plan.get("method") in ("pxe", "iso"):     # Proxmox: Zusatzkarten richtet cloud-init ein
        for nic in plan.get("extra_nics") or []:
            db.create_job(host_id, "nic_apply", {"mac": nic.get("mac") or "", "interface": nic.get("interface") or "",
                                                 "network": hostplan.nic_network(plan, nic)}, created_by="bauplan", immediate=True)
            n += 1
    users = [u["name"] for u in hostplan.desired_users(profile, plan)]
    if plan.get("managed", True):
        # Grundschutz: Cloud-Images bringen ein Standardkonto (ubuntu, debian …) mit „sudo ohne Passwort“ mit –
        # weg damit, sobald die eigenen Benutzer angelegt sind; X11-Weiterleitung braucht ein Server nicht
        # VMs: keine Firmware zum Aktualisieren – der tägliche fwupd-Abruf schlägt dort oft fehl (Agent ab 0.11.17)
        actions = (["cloud_users", "cloud_sudo", "fwupd_off"] if plan.get("method") == "proxmox" else []) + ["x11_off"]
        db.create_job(host_id, "linux_harden", {"actions": actions, "keep": users, "users": [
            u for u in CLOUD_DEFAULT_USERS if u not in users] if "cloud_users" in actions else []},
            created_by="bauplan", immediate=True)
        n += 1
    inst = (profile or {}).get("install") or {}
    if plan.get("method") == "proxmox" and (inst.get("locale") or inst.get("keyboard")):
        # Cloud-Images sind englisch mit US-Tastatur; PXE/ISO setzt das schon der Installer
        db.create_job(host_id, "locale_set", {k: inst[k].strip() for k in ("locale", "keyboard") if inst.get(k)},
                      created_by="bauplan", immediate=True)
        n += 1
    svc_on = lines_of((profile or {}).get("required_services"))
    svc_off = [s for s in lines_of((profile or {}).get("forbidden_services")) if s not in svc_on]
    if svc_on or svc_off:
        db.create_job(host_id, "service_set", {"enable": svc_on, "disable": svc_off}, created_by="bauplan", immediate=True)
        n += 1
    if lines_of((profile or {}).get("required_containers")):
        db.plan_log(plan_id, "Hinweis: Pflicht-Container werden nur geprüft – Image und Einstellungen kennt "
                             "syschecker nicht (z. B. per Git-Projekt mit docker compose ausrollen)")
    if profile and (profile.get("firewall_required") or "").strip() in ("1", "true", "yes", "on"):
        from .firewall import profile_ports
        ports = [{"port": int(p), "proto": proto} for p, proto in sorted(profile_ports(profile)) if p.isdigit()]
        db.create_job(host_id, "firewall_enable", {"ports": ports}, created_by="bauplan", immediate=True)
        n += 1
        db.plan_log(plan_id, "Firewall wird eingeschaltet – offen bleiben SSH" + (
            " und " + ", ".join(f"{p['port']}/{p['proto']}" for p in ports) if ports else " (sonst nichts)"))
    if plan.get("managed", True):
        # Neue Maschine komplett fertig bauen: alle Updates (auch zurückgehaltene mit neuen Abhängigkeiten), danach
        # Neustart – sofort, ohne Wartungsfenster (auf der Maschine läuft noch nichts, was gestört werden könnte)
        db.create_job(host_id, "full_upgrade", {}, created_by="bauplan", immediate=True)
        rid = db.create_job(host_id, "reboot", {"delay_minutes": 1}, created_by="bauplan", immediate=True)
        # nach dem Neustart (dann läuft der neue Kernel): alte Kernel und nicht mehr benötigte Pakete entfernen
        cid = db.create_job(host_id, "autoremove", {"old_kernels": True, "after_reboot_job": rid},
                            created_by="bauplan", immediate=True)
        # zum Schluss noch einmal neu starten – nur, wenn das Aufräumen das nötig gemacht hat
        db.create_job(host_id, "reboot", {"delay_minutes": 1, "only_if_required": True, "after_job": cid},
                      created_by="bauplan", immediate=True)
        n += 4
        db.plan_log(plan_id, "Alle Updates werden installiert, danach Neustart, Aufräumen (alte Kernel) und bei "
                             "Bedarf ein weiterer Neustart – sofort, ohne Wartungsfenster")
    db.plan_log(plan_id, f"{pl_count(n, 'Job|Jobs')} für Pakete, Benutzer, Zeit, Grundschutz, Firewall, Netzwerk und Updates angelegt")
    return n


# --------------------------------------------------------------------------
# Agent-Endpunkte
# --------------------------------------------------------------------------

class EnrollRequest(BaseModel):
    enroll_token: str
    machine_id: str = Field(min_length=1, max_length=128)
    hostname: str = Field(min_length=1, max_length=255)
    profile: str | None = None
    previous_token: str = Field("", max_length=200)


@router.post("/agent/enroll", tags=["agent"])
def agent_enroll(req: EnrollRequest, request: Request, db: Database = Depends(get_db)):
    plan_row = db.plan_by_token(req.enroll_token)
    known = db.one("SELECT id, token_hash FROM hosts WHERE machine_id = ?", (req.machine_id,))
    # Machine-ID ist bekannt (und für Betrachter sichtbar): neu verschlüsseln nur mit dem bisherigen Token –
    # sonst könnte jeder mit einem Registrierungs-Token einen vorhandenen Host übernehmen.
    proven = bool(known and req.previous_token and hmac.compare_digest(hash_token(req.previous_token),
                                                                      known["token_hash"] or ""))
    if known and not proven and plan_row:
        raise HTTPException(status_code=409, detail="Diese Machine-ID gehört bereits zu einem registrierten Host. "
                                                    "Host in syschecker entfernen und erneut registrieren.")
    enrolled_as = "" if plan_row else enrollment.token_role(db, req.enroll_token)
    remote = request.client.host if request.client else ""
    if plan_row:
        ok = db.consume_plan_token(plan_row["id"], req.enroll_token)   # atomar: nur eine Registrierung
        token_profile = plan_row["plan"].get("profile") or None
    else:
        ok, token_profile = enrollment.accept(db, req.enroll_token, req.hostname)
    if not ok:
        raise HTTPException(status_code=403, detail="Ungültiges, abgelaufenes oder verbrauchtes Registrierungs-Token")
    wanted = token_profile or req.profile
    profile = wanted if wanted and db.get_profile(wanted) else None
    token = new_token()
    client_wait = ""
    if enrollment.is_client(db, req.enroll_token) and not (known and proven):
        from . import clients
        client_wait = clients.auto_approve_reason(db, req.hostname, remote)
    if not plan_row and ((known and not proven) or client_wait or (enrollment.approval_required(db)
                                                                   and enrollment.is_global(db, req.enroll_token))):
        # Freigabe aktiv: per globalem Token registrierte Hosts (auch bekannte!) warten auf einen Admin.
        # Bauplan- und Einmal-Tokens hat ein Operator bewusst erzeugt – die gelten als freigegeben.
        # Ein bekannter Host ohne sein bisheriges Token wartet immer auf Freigabe.
        pending = db.add_pending(req.machine_id, req.hostname, hash_token(token), profile, remote, enrolled_as)
        request.app.state.notifier.emit(
            "new_host", f"Host wartet auf Freigabe: {req.hostname}",
            "erneute Registrierung eines bekannten Hosts" if pending["existing"] else
            (f"Client: {client_wait}" if client_wait else f"Profil: {profile or '–'}"),
            {"id": pending["id"], "hostname": req.hostname})
        db.audit("agent", "host.pending", req.hostname)
        return {"host_id": pending["id"], "agent_token": token, "pending": True}
    is_new = db.one("SELECT id FROM hosts WHERE machine_id = ?", (req.machine_id,)) is None
    host_id = db.enroll_host(req.machine_id, req.hostname, hash_token(token), profile, enrolled_as)
    if plan_row:
        # Bauplan-Token: einmalig, verbindet den Host direkt mit seinem Bauplan
        db.link_plan_id(plan_row["id"], host_id, req.hostname)
        queue_initial_plan_jobs(db, plan_row["id"], host_id)
    if is_new:
        request.app.state.notifier.emit("new_host", f"Neuer Host registriert: {req.hostname}",
                                        f"Profil: {profile or '–'}", {"id": host_id, "hostname": req.hostname})
    return {"host_id": host_id, "agent_token": token}


@router.post("/agent/report", tags=["agent"])
def agent_report(request: Request, report: dict[str, Any] = Body(...), host: dict = Depends(require_agent),
                 db: Database = Depends(get_db), settings=Depends(get_settings)):
    if host.get("pending"):
        # bis zur Freigabe nur Eckdaten für die Entscheidung speichern, kein Inventar
        net = [n for n in report.get("network") or [] if isinstance(n, dict)]
        db.touch_pending(host["id"], {
            "os": str((report.get("os") or {}).get("pretty_name") or "")[:100],
            "kernel": str((report.get("kernel") or {}).get("release") or "")[:100],
            "ips": [str(n.get("address"))[:50] for n in net if n.get("family") == "inet"][:5],
            "macs": sorted({str(n.get("mac"))[:20] for n in net if n.get("mac")})[:5],
            "agent_version": str(report.get("agent_version") or "")[:20]})
        return {"ok": True, "pending": True, "report_interval": settings.report_interval,
                "heartbeat_interval": settings.heartbeat_interval}
    if not isinstance(report.get("packages", []), list) or not isinstance(report.get("updates", []), list):
        raise HTTPException(status_code=422, detail="packages/updates müssen Listen sein")
    from . import mobile
    if isinstance(report.get("os"), dict) and report["os"].get("id") in mobile.OS_IDS:
        report = mobile.clean_report(report)            # iPhone/iPad (Gerätemodus der App): nur Erwartetes
        mobile.take_push(db, host["id"], report)
    try:
        changes = db.store_report(host["id"], report)
    except (TypeError, AttributeError, KeyError, ValueError) as e:     # Transaktion ist zurückgerollt
        raise HTTPException(status_code=422, detail=f"Report fehlerhaft: {type(e).__name__}: {e}"[:300])
    notifier = request.app.state.notifier
    named = {**host, "hostname": report.get("hostname") or host["hostname"]}

    def step(name, func):
        """Nacharbeit nach dem Speichern: ein Fehler in einem Schritt darf die anderen (v. a. die
        Benachrichtigungen dieses Reports) nicht verhindern."""
        try:
            func()
        except Exception:  # noqa: BLE001
            log.exception("Report von %s: Schritt %s fehlgeschlagen", named["hostname"], name)

    # Benachrichtigungen zuerst – sie hängen an Zustandswechseln, die store_report schon festgeschrieben hat
    if changes.get("events"):
        step("events", lambda: notifier.report_events(named, changes["events"]))
    step("categories", lambda: categories.recompute(db, host["id"]))

    def config_files():
        from . import filewatch
        filewatch.notify(notifier, named, filewatch.process(db, named, report.get("files")))
    step("files", config_files)

    def disk_history():
        from . import forecast
        forecast.record(db, host["id"], ((db.get_host(host["id"]) or {}).get("facts") or {}).get("disks") or [])
    step("disks", disk_history)
    step("health", lambda: health.update(db, named, (db.get_host(host["id"]) or {}).get("facts") or {}, notifier))

    def git_repos():
        from . import gitprojects
        gitprojects.store_inventory(db, host["id"], report.get("git"))
    step("git", git_repos)

    def link_plan():
        macs = [str(n.get("mac") or "").lower() for n in report.get("network") or [] if isinstance(n, dict)]
        net = report.get("net") if isinstance(report.get("net"), dict) else {}
        macs += [str(i.get("mac") or "").lower() for i in net.get("interfaces") or [] if isinstance(i, dict)]
        plan_id = db.link_plan(host["id"], named["hostname"], [m for m in macs if m])
        if plan_id:
            queue_initial_plan_jobs(db, plan_id, host["id"])
    step("plan", link_plan)

    def fwupd_off():
        # VM mit fehlgeschlagenem Firmware-Abgleich (fwupd-refresh): einmalig abschalten – eine VM hat keine Firmware
        # zum Aktualisieren. Nur mit Agent ab 0.11.17 (kennt die Aktion) und nur, wenn es noch nie versucht wurde.
        fresh = db.get_host(host["id"]) or {}
        if "fwupd-refresh.service" not in ((fresh.get("facts") or {}).get("failed_units") or []):
            return
        from . import drift as drift_mod, signing as signing_mod
        if not drift_mod.is_vm(fresh) or signing_mod.version_tuple(fresh.get("agent_version") or "0") < (0, 11, 17):
            return
        if db.one("SELECT 1 AS x FROM jobs WHERE host_id = ? AND type = 'linux_harden' AND params_json LIKE ?",
                  (host["id"], "%fwupd_off%")):
            return
        db.create_job(host["id"], "linux_harden", {"actions": ["fwupd_off"]}, created_by="automatisch", immediate=True)
    step("fwupd", fwupd_off)
    step("minversions", lambda: minversions.notify_new(notifier, minversions.refresh_hits(db, host["id"])))

    def outdated_apps():
        # veraltete Programme: Windows meldet winget-Ergebnisse, macOS gegen den Homebrew-Katalog (Server)
        from . import appupdates
        report_os = (report.get("os") or {}).get("id") if isinstance(report.get("os"), dict) else None
        if report_os == "windows" and isinstance(report.get("app_updates"), list):
            appupdates.ingest_windows(db, host["id"], report["app_updates"])
        elif report_os == "macos":
            appupdates.compute_macos(db, host["id"])
    step("apps", outdated_apps)

    def match_vulns():
        # Windows: Lücken = fehlende Sicherheitsupdates – die ändern sich ohne Paketänderung
        report_os = (report.get("os") or {}).get("id") if isinstance(report.get("os"), dict) else None
        if host.get("last_report") is None or changes["installed"] + changes["removed"] + changes["changed"] \
                or report_os in ("windows", "macos"):
            new_vulns = vulns.match_host(db, db.get_host(host["id"]))
            if host.get("last_report") is not None:      # beim ersten Inventar nicht mit Altlasten fluten
                vulns.notify_new(notifier, db, new_vulns)
    step("vulns", match_vulns)

    def fine_metrics():
        # Minutenwerte (Mittel und Spitze), auch nachgeliefert nach einer Unterbrechung
        from . import trends
        trends.ingest(db, host["id"], report.get("metrics"))
    step("metrics", fine_metrics)

    def role():
        from . import clients
        clients.update_role(db, host["id"])
        clients.auto_agent_update(db, db.get_host(host["id"]) or host, settings)
        from . import discovery
        discovery.link_host(db, host["id"])
    step("role", role)

    def grundschutz():
        from . import baseline
        h = db.get_host(host["id"])
        if h:                                          # Linux und Windows haben je eigene Prüfungen
            h["hostname"] = named["hostname"]
            baseline.update(db, h, notifier)
    step("baseline", grundschutz)
    pending = db.one("SELECT COUNT(*) AS n FROM jobs WHERE host_id = ? AND status = 'pending'", (host["id"],))["n"]
    from .filewatch import patterns
    agent_url = str(report.get("agent_server_url") or "")[:300]
    if agent_url != (host.get("agent_server_url") or ""):
        db.execute("UPDATE hosts SET agent_server_url = ? WHERE id = ?", (agent_url or None, host["id"]))
    from . import discovery, seclog
    if isinstance(report.get("security_events"), list):
        step("seclog", lambda: seclog.ingest(db, db.get_host(host["id"]) or named, report["security_events"],
                                             notifier))
    if isinstance(report.get("dhcp_leases"), list):
        step("dhcp", lambda: discovery.ingest_windows_report(db, named, report["dhcp_leases"]))
    resp = {"ok": True, "changes": changes, "jobs_pending": pending, "report_interval": settings.report_interval,
            "heartbeat_interval": settings.heartbeat_interval, "watch_files": patterns(db)}
    if discovery.wants_dhcp(db, host["id"]):          # Windows-DHCP-Server: Leases mitliefern
        resp["collect_dhcp"] = True
    if seclog.config(db)["enabled"]:                  # Sicherheitsprotokoll seit dem letzten Bericht mitliefern
        resp["collect_seclog"] = True
    from . import appupdates
    apps_cfg = appupdates.config(db)
    if apps_cfg["enabled"]:                           # Windows: winget so oft nach veralteten Programmen fragen
        resp["app_check_hours"] = apps_cfg["winget_hours"]
    if db.get_setting("public_url"):        # Server-Umzug: Agents auf die neue Adresse umstellen
        resp["server_url"] = settings.public_url
    if mobile.is_mobile(db.get_host(host["id"])):   # Gerätemodus der App: was ist zu tun?
        resp["device"] = mobile.device_status(db, host["id"])
    return resp


@router.get("/agent/ping", tags=["agent"])
def agent_ping(job: int | None = None, host: dict = Depends(require_agent), db: Database = Depends(get_db)):
    """Verbindungstest des Agents (z. B. nach einer Netzwerkänderung); zählt als Lebenszeichen. Mit ``job``:
    Lebenszeichen zu einem laufenden Job – „cancel“: true, wenn er abgebrochen wurde (Agent beendet ihn dann)."""
    if host.get("pending"):
        db.touch_pending(host["id"])
        return {"ok": True, "pending": True}
    db.touch_host(host["id"])
    if job:
        status = db.job_heartbeat(host["id"], job)
        return {"ok": True, "cancel": status == "cancelled"}
    return {"ok": True}


@router.get("/agent/jobs", tags=["agent"])
def agent_jobs(request: Request, host: dict = Depends(require_agent), db: Database = Depends(get_db)):
    settings = request.app.state.settings
    if host.get("pending"):
        db.touch_pending(host["id"])
        return {"jobs": [], "pending": True, "heartbeat_interval": settings.heartbeat_interval,
                "report_interval": settings.report_interval}
    db.touch_host(host["id"])
    # Linux-Agent arbeitet Jobs nacheinander ab: fragt er neu, ist ein noch „laufender“ Job verwaist (Ergebnis
    # verloren). Windows/macOS führen Jobs im Hintergrund aus und fragen währenddessen weiter – dort gelten die Zeitlimits.
    # Vor dem ersten Inventar ist os_id noch leer – dann verrät die Machine-ID („win-…“/„mac-…“) den Agent
    background = host.get("os_id") in ("windows", "macos") or (host.get("machine_id") or "").startswith(("win-", "mac-"))
    orphaned = [] if background else db.orphan_running_jobs(host["id"])
    for jid in orphaned:                                     # Ergebnis verloren: weiter wie bei einem Fehlschlag
        try:
            from . import updateguard
            updateguard.on_job_result(db, jid)
        except Exception:  # noqa: BLE001
            log.exception("Geprüftes Update nach verlorenem Ergebnis von Job %s", jid)
    from .scheduling import deliver_filter
    jobs = db.claim_jobs(host["id"], deliver_filter(db, host))
    if any(j["type"] == "service_access" for j in jobs):
        from . import serviceaccess            # Skript erst jetzt einsetzen (steht nie im Job)
        jobs = [serviceaccess.expand(db, db.get_host(host["id"]), j) for j in jobs]
    if any(j["type"] == "pve_backup_setup" for j in jobs):
        from . import pvenodes                 # Zugangsdaten erst jetzt einsetzen (stehen nie im Job)
        jobs = [pvenodes.expand(db, j) for j in jobs]
    if host.get("role") == "client" and jobs:
        from . import clients
        ccfg = clients.config(db)
        jobs = [clients.adjust_job(host, j, ccfg) for j in jobs]
    return {"jobs": jobs, "heartbeat_interval": settings.heartbeat_interval,
            "report_interval": settings.report_interval}


class JobResult(BaseModel):
    status: str
    exit_code: int | None = None
    output: str = ""


@router.post("/agent/jobs/{job_id}", tags=["agent"])
def agent_job_result(job_id: int, result: JobResult, request: Request, host: dict = Depends(require_agent),
                     db: Database = Depends(get_db)):
    if "#syschecker-service-access" in (result.output or ""):
        from . import serviceaccess
        result.output = serviceaccess.take_result(db, host["id"], job_id, result.output)
    if host.get("pending") or not db.finish_job(host["id"], job_id, result.status, result.exit_code, result.output):
        raise HTTPException(status_code=404, detail="Job nicht gefunden oder nicht in Ausführung")
    job = db.get_job(job_id) or {}
    from . import updateguard
    updateguard.on_job_result(db, job_id)              # geprüftes Update: Prüfung starten bzw. auswerten
    if job.get("type") in ("verify", "install"):         # gemeinsames Git-Projekt wartet auf Prüfung bzw. Git
        from . import gitsets
        gitsets.proceed(db, request.app.state.notifier, host["id"])
    if (job.get("type") or "").startswith("git_"):
        from . import gitprojects
        if gitprojects.on_result(db, request.app.state.notifier, host, job, result.status, result.output or ""):
            return {"ok": True}                           # Git-Projekt meldet Fehler selbst (git_failed)
    if result.status != "success":
        tail = (result.output or "").strip().splitlines()[-5:]
        request.app.state.notifier.emit(
            "job_failed", f"{host['hostname']}: Job #{job_id} ({JOB_TYPES.get(job.get('type'), job.get('type'))}) "
                          f"fehlgeschlagen", "\n    ".join(tail), host)
    return {"ok": True}


# --------------------------------------------------------------------------
# Admin-API
# --------------------------------------------------------------------------

admin = [Depends(require_admin)]           # Lesen: ab Rolle viewer
operator = [Depends(api_role("operator"))]  # Jobs auslösen, Hosts zuordnen
admin_only = [Depends(api_role("admin"))]   # Profile, Hosts löschen


@router.get("/groups", tags=["admin"], dependencies=admin)
def list_host_groups(db: Database = Depends(get_db)):
    from . import groups
    return [{"name": g["name"], "description": g["description"], "rules": g["rules"],
             "hosts": [{"id": h["id"], "hostname": h["hostname"]} for h in g["members"]]}
            for g in groups.overview(db)]


@router.get("/hosts", tags=["admin"], dependencies=admin)
def list_hosts(db: Database = Depends(get_db), settings=Depends(get_settings)):
    """Alle Hosts mit Zustand; drift_count = Abweichungen vom Profil (wie die Zeilenfarbe in der Weboberfläche)."""
    hosts = db.list_hosts()
    now_ts = int(time.time())
    for h in hosts:
        h["status"] = host_status(h, settings.offline_after)
        h["offline_reasons"] = offline_reasons(h, settings.offline_after) if h["status"] == "offline" else []
        h["drift_count"] = drift.drift_count(drift.host_issues(db, h, settings.offline_after, now_ts))
    return hosts


def _host_or_404(db: Database, host_id: str) -> dict:
    host = db.get_host(host_id)
    if not host:
        raise HTTPException(status_code=404, detail="Host nicht gefunden")
    return host


@router.get("/hosts/{host_id}", tags=["admin"], dependencies=admin)
def get_host(host_id: str, db: Database = Depends(get_db), settings=Depends(get_settings)):
    host = _host_or_404(db, host_id)
    host.pop("token_hash", None)
    host["status"] = host_status(host, settings.offline_after)
    # held_back: phased (Ubuntu verteilt gestaffelt) | kept_back (braucht neue Pakete) | "" – zählt dann nicht in
    # update_count, sondern in held_count (außer Sicherheitsupdates und Updates mit CVE)
    host["updates"] = db.query("SELECT name, arch, current_version, new_version, source, security, held_back "
                               "FROM updates WHERE host_id = ? ORDER BY security DESC, name", (host_id,))
    host["containers"] = db.query("SELECT * FROM containers WHERE host_id = ? ORDER BY name", (host_id,))
    host["issues"] = drift.host_issues(db, host, settings.offline_after, int(time.time()))
    facts = host.get("facts") if isinstance(host.get("facts"), dict) else None
    if facts and facts.get("failed_units"):      # fwupd-refresh auf VMs: ohne Bedeutung (auch für ältere Apps)
        facts["failed_units"] = [u for u in facts["failed_units"] if not drift.harmless_failed_unit(host, u)]
    return host


@router.get("/tasks", tags=["admin"], dependencies=admin)
def list_tasks(limit: int = 100, status: str = "", db: Database = Depends(get_db)):
    """Server-Aufgaben: was syschecker selbst ausführt (VM-Sicherungspläne, „Jetzt sichern“, Wiederherstellen, Umzug,
    VM-Aktionen, Snapshots, Backup von syschecker, Updates) – ohne Protokoll; ``status`` = running | success |
    failed | cancelled. Unter Jobs in der Oberfläche zusammen mit den Agent-Jobs."""
    from . import tasks
    rows = tasks.recent(db, max(1, min(limit, 500)))
    if status:
        rows = [t for t in rows if t["status"] == status]
    for t in rows:
        t.pop("output", None)
    return rows


@router.get("/tasks/{task_id}", tags=["admin"], dependencies=admin)
def get_task(task_id: int, db: Database = Depends(get_db)):
    """Eine Server-Aufgabe mit Ablauf-Protokoll: ``output`` als Text (Uhrzeiten in der Zeitzone des Kontos) und
    ``lines`` je Zeile ``{ts, text, level}`` (ts = Unix-Zeit oder null, level = error | warning | info) – für eine
    eigene Darstellung. ``params.upids``: gestartete Proxmox-Aufgaben (Node, Beschreibung). ``cancellable``: läuft
    und lässt sich abbrechen (POST …/cancel)."""
    from . import tasks, usertz
    t = tasks.get(db, task_id)
    if not t:
        raise HTTPException(status_code=404, detail="Aufgabe nicht gefunden")
    raw = t.get("output") or ""
    t["lines"] = tasks.lines(raw)
    t["output"] = usertz.log_text(raw, t.get("started_at"))
    return t


@router.post("/tasks/{task_id}/cancel", tags=["admin"])
def cancel_task(task_id: int, user: str = Depends(api_role("operator")), db: Database = Depends(get_db)):
    """Laufende Server-Aufgabe abbrechen – Sicherungspläne, „Jetzt sichern“, Snapshot-Pläne,
    Wiederherstellungstests. Eine laufende Proxmox-Sicherung (vzdump) wird gestoppt; Snapshot und Zurückspielen
    laufen zu Ende, danach hört die Aufgabe auf. 409, wenn sie nicht (mehr) läuft oder nicht abbrechbar ist."""
    from . import tasks
    if not tasks.request_cancel(db, task_id, user):
        raise HTTPException(status_code=409, detail="Aufgabe läuft nicht oder lässt sich nicht abbrechen")
    db.audit(user, "task.cancel", f"S{task_id}")
    return {"ok": True, "task_id": task_id}


@router.post("/tasks/{task_id}/resolve", tags=["admin"])
def resolve_task(task_id: int, user: str = Depends(api_role("operator")), db: Database = Depends(get_db)):
    """Fehlgeschlagene Server-Aufgabe als erledigt markieren (``resolved_by`` = wer). 409, wenn nicht fehlgeschlagen oder
    schon erledigt."""
    from . import tasks
    if not tasks.get(db, task_id):
        raise HTTPException(status_code=404, detail="Aufgabe nicht gefunden")
    if not tasks.resolve(db, task_id, user):
        raise HTTPException(status_code=409, detail="Nur offene Fehlschläge lassen sich als erledigt markieren")
    db.audit(user, "task.resolve", f"S{task_id}")
    return {"ok": True}


@router.delete("/tasks/{task_id}", tags=["admin"])
def delete_task(task_id: int, user: str = Depends(api_role("admin")), db: Database = Depends(get_db)):
    """Fehlgeschlagene oder abgebrochene Server-Aufgabe samt Protokoll löschen (admin). 409, solange sie läuft, erfolgreich
    war oder zu ihr noch etwas aufzuräumen ist (Test-VM, geholte Datei)."""
    from . import tasks
    t = tasks.get(db, task_id)
    if not t:
        raise HTTPException(status_code=404, detail="Aufgabe nicht gefunden")
    err = tasks.delete(db, task_id)
    if err:
        raise HTTPException(status_code=409, detail=err)
    db.audit(user, "task.delete", f"S{task_id} {t['title']}")
    return {"ok": True}


@router.get("/hosts/{host_id}/trends", tags=["admin"], dependencies=admin)
def get_host_trends(host_id: str, range_: str = Query("1d", alias="range",
                                                       description="6h | 1d | 7d | 30d | 90d | 1y"),
                    db: Database = Depends(get_db)):
    """Verlauf von CPU, Systemlast je Kern, Arbeitsspeicher, Platte (am vollsten belegtes Laufwerk) und Antwortzeit.

    Je Abschnitt Mittelwert und Spitze (``cpu_max``, ``mem_max``, ``ping_max``), ``up`` = Anteil der Pings mit
    Antwort in %. Spitzen aus den Minutenwerten der Agents (alle 10–30 s gemessen); ``6h`` in Minuten-Abschnitten. ``summary`` fasst den Zeitraum zusammen (``availability`` = Erreichbarkeit in %)."""
    _host_or_404(db, host_id)
    from . import trends
    try:
        return trends.series(db, host_id, range_)
    except ValueError as e:
        raise HTTPException(status_code=422, detail=str(e))


@router.get("/hosts/{host_id}/packages", tags=["admin"], dependencies=admin)
def get_host_packages(host_id: str, db: Database = Depends(get_db)):
    _host_or_404(db, host_id)
    return db.query("SELECT name, arch, version FROM packages WHERE host_id = ? ORDER BY name", (host_id,))


@router.get("/hosts/{host_id}/events", tags=["admin"], dependencies=admin)
def get_host_events(host_id: str, limit: int = 500, db: Database = Depends(get_db)):
    _host_or_404(db, host_id)
    return db.query("SELECT ts, name, arch, action, old_version, new_version FROM package_events "
                    "WHERE host_id = ? ORDER BY id DESC LIMIT ?", (host_id, min(limit, 5000)))


class HostPatch(BaseModel):
    profile: str | None = None
    tags: str | None = None
    update_lock: bool | None = None        # Paketänderungen/Updates sperren
    update_lock_reason: str | None = None
    team: str | None = None         # Name oder ID, "" = keins
    contact: str | None = None
    location: str | None = None
    notes: str | None = None


@router.patch("/hosts/{host_id}", tags=["admin"])
def patch_host(host_id: str, patch: HostPatch, user: str = Depends(api_role("operator")),
               db: Database = Depends(get_db)):
    _host_or_404(db, host_id)
    require_host(db, user, host_id)
    if patch.profile and not db.get_profile(patch.profile):
        raise HTTPException(status_code=400, detail="Profil existiert nicht")
    if patch.profile and (db.get_host(host_id) or {}).get("pve_node"):
        raise HTTPException(status_code=400, detail="Proxmox-Node: feste Kategorie ohne Profil – syschecker gleicht "
                                                    "dort nur ab und ändert nichts")
    db.update_host_meta(host_id, profile=patch.profile, tags=patch.tags)
    if patch.team is not None:
        from .teams import get_team
        t = get_team(db, patch.team) if patch.team else None
        if patch.team and not t:
            raise HTTPException(status_code=400, detail="Team existiert nicht")
        db.execute("UPDATE hosts SET team_id = ? WHERE id = ?", (t["id"] if t else None, host_id))
    for field, limit in (("contact", 200), ("location", 200), ("notes", 2000)):
        value = getattr(patch, field)
        if value is not None:
            db.execute(f"UPDATE hosts SET {field} = ? WHERE id = ?", (value.strip()[:limit], host_id))
    if patch.update_lock is not None:
        db.execute("UPDATE hosts SET update_lock = ?, update_lock_reason = ? WHERE id = ?",
                   (1 if patch.update_lock else 0, (patch.update_lock_reason or "").strip()[:200] or None
                    if patch.update_lock else None, host_id))
    db.audit(user, "host.patch", f"{host_id}: " + ", ".join(k for k, v in patch.model_dump().items() if v is not None))
    return {"ok": True}


@router.delete("/hosts/{host_id}", tags=["admin"])
def delete_host(host_id: str, user: str = Depends(api_role("admin")), db: Database = Depends(get_db)):
    host = _host_or_404(db, host_id)
    db.delete_host(host_id)
    db.audit(user, "host.delete", host["hostname"])
    return {"ok": True}


class JobRequest(BaseModel):
    type: str
    params: dict[str, Any] = {}
    immediate: bool = False     # Wartungsfenster ignorieren
    draft: bool = False         # nur als Entwurf anlegen – läuft erst nach POST /jobs/{id}/run


@router.post("/hosts/{host_id}/jobs", tags=["admin"])
def create_job(host_id: str, req: JobRequest, request: Request, user: str = Depends(api_role("operator")),
               db: Database = Depends(get_db)):
    host = _host_or_404(db, host_id)
    require_host(db, user, host_id)
    if req.type == "git_roots_set" and not has_role(api_user(request)["role"], "admin"):
        raise HTTPException(status_code=403, detail="git_roots setzen dürfen nur Admins")
    try:
        check_job_for_host(host, req.type)
        params = validate_job(req.type, req.params, db)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    from .scheduling import update_lock_reason
    reason = update_lock_reason(db.get_host(host_id), req.type, explicit=True)
    if reason:
        raise HTTPException(status_code=409, detail=f"Paketänderungen gesperrt: {reason}")
    job_id = db.create_job(host_id, req.type, params, created_by=user, immediate=req.immediate, draft=req.draft,
                           explicit=True)
    db.audit(user, "job.create", f"#{job_id} {req.type} auf {host['hostname']}{' (Entwurf)' if req.draft else ''}")
    return {"job_id": job_id, "status": "draft" if req.draft else "pending"}


class MaintenanceRequest(BaseModel):
    duration: str = "2h"        # 90 / 90m / 2h / 1d
    reason: str = ""


@router.post("/hosts/{host_id}/maintenance", tags=["admin"])
def start_maintenance(host_id: str, req: MaintenanceRequest, user: str = Depends(api_role("operator")),
                      db: Database = Depends(get_db)):
    """Wartungsmodus: keine Meldungen für diesen Host bis zum Ende (z. B. aus einem Skript vor Arbeiten)."""
    from . import maintenance
    host = _host_or_404(db, host_id)
    require_host(db, user, host_id)
    try:
        until = maintenance.start(db, host_id, maintenance.parse_duration(req.duration), req.reason, user)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    db.audit(user, "host.maintenance", f"{host['hostname']} bis {until} {req.reason[:200]} (API)")
    return {"maintenance_until": until}


@router.delete("/hosts/{host_id}/maintenance", tags=["admin"])
def stop_maintenance(host_id: str, user: str = Depends(api_role("operator")), db: Database = Depends(get_db)):
    from . import maintenance
    host = _host_or_404(db, host_id)
    require_host(db, user, host_id)
    maintenance.stop(db, host_id)
    db.audit(user, "host.maintenance_stop", f"{host['hostname']} (API)")
    return {"ok": True}


class BulkJobRequest(BaseModel):
    type: str
    params: dict[str, Any] = {}
    host_ids: list[str] | None = None
    target: str | None = None  # all | updates | security | reboot | held | profile | group | agent_outdated
    profile: str | None = None
    role: str = ""             # zusätzlich nur server oder client
    immediate: bool = False


@router.post("/jobs/bulk", tags=["admin"])
def create_bulk_jobs(req: BulkJobRequest, request: Request, user: str = Depends(api_role("operator")),
                     db: Database = Depends(get_db)):
    try:
        params = validate_job(req.type, req.params, db)
        if req.host_ids:
            hosts = [h for h in (db.get_host(i) for i in req.host_ids) if h]
        elif req.target:
            hosts = select_hosts(db, req.target, req.profile, signing.releases(request.app.state.settings),
                                 req.role)
        else:
            raise ValueError("host_ids oder target angeben")
        hosts = allowed_hosts(db, user, hosts)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    from .scheduling import update_lock_reason
    skipped = [h["hostname"] for h in hosts if update_lock_reason(h, req.type)]
    other_os = [h["hostname"] for h in hosts if not job_fits_host(h, req.type)
                or (req.type in DOCKER_TYPES and not has_docker(db, h))]      # Docker-Jobs nur mit Docker
    hosts = [h for h in hosts if not update_lock_reason(h, req.type) and h["hostname"] not in other_os]
    ids = [db.create_job(h["id"], req.type, params, created_by=user, immediate=req.immediate) for h in hosts]
    db.audit(user, "job.bulk", f"{req.type} auf {pl_count(len(hosts), 'Host|Hosts')} (API)")
    return {"job_ids": ids, "hosts": [h["hostname"] for h in hosts], "skipped_locked": skipped,
            "skipped_other_os": other_os}


class PackageUpdateRequest(BaseModel):
    packages: list[str] | str                  # Namen oder Muster, z. B. ["nodejs", "php*"]
    security_only: bool = False                # nur Updates, die als Sicherheitsupdate markiert sind
    role: str = ""                             # server, client oder leer
    immediate: bool = False                    # sonst im nächsten Wartungsfenster (Server)
    dry_run: bool = False                      # nur anzeigen, keine Jobs


def _package_update_plan(db: Database, user: str, req: PackageUpdateRequest):
    from . import pkgupdate
    patterns = pkgupdate.parse_patterns(req.packages)
    if req.role not in ROLE_FILTERS:
        raise ValueError("Rolle: server, client oder leer")
    hosts = [h for h in db.list_hosts() if not req.role or (h.get("role") or "server") == req.role]
    return pkgupdate.plan(db, patterns, req.security_only, allowed_hosts(db, user, hosts))


@router.get("/updates/packages", tags=["admin"])
def package_update_preview(packages: str, security_only: bool = False, role: str = "",
                           user: str = Depends(api_role("viewer")), db: Database = Depends(get_db)):
    """Welche Hosts haben ein Update für diese Pakete? `packages` = Namen oder Muster, Komma/Leerzeichen getrennt
    (z. B. `nodejs,php*`). Windows/macOS ausgenommen."""
    from . import pkgupdate
    try:
        items = _package_update_plan(db, user, PackageUpdateRequest(packages=packages, security_only=security_only,
                                                                    role=role))
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    return pkgupdate.preview(items)


@router.post("/updates/packages", tags=["admin"])
def package_update(req: PackageUpdateRequest, user: str = Depends(api_role("operator")),
                   db: Database = Depends(get_db)):
    """Bestimmte Pakete überall aktualisieren, wo ein Update bereitliegt: je Host ein Update-Job mit genau den
    passenden Paketen (z. B. nach einer Lücke in Node.js oder PHP). Update-Sperren und Hostgruppen-Rechte gelten;
    ohne `immediate` warten Server auf ihr Wartungsfenster. `dry_run` zeigt nur an."""
    from . import pkgupdate
    try:
        items = _package_update_plan(db, user, req)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    out = pkgupdate.preview(items)
    if req.dry_run:
        return out
    res = pkgupdate.create_jobs(db, user, items, req.immediate)
    db.audit(user, "job.package_update", f"{', '.join(pkgupdate.parse_patterns(req.packages))}: "
                                         f"{pl_count(len(res['hosts']), 'Host|Hosts')} (API)")
    # "hosts" bleibt die Vorschau (wie bei dry_run); die Hostnamen mit Job stehen in "job_hosts"
    return {**out, "job_ids": res["job_ids"], "job_hosts": res["hosts"], "skipped_locked": res["skipped_locked"]}


SECRET_KEYS = ("password_hash", "password", "ubuntu_pro_token")


def redact(obj):
    """Geheimnisse (Passwort-Hashes, Tokens) und Skripte von Dienstzugängen für Nicht-Admins ersetzen."""
    def secret(k, v):       # „script“ eines Git-Projekts ist nur ein Pfad und bleibt sichtbar
        return k in SECRET_KEYS or k == "script" and isinstance(v, str) and v.startswith("#!")
    if isinstance(obj, dict):
        return {k: ("***" if v else "") if secret(k, v) else redact(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [redact(v) for v in obj]
    return obj


@router.get("/jobs", tags=["admin"], dependencies=admin)
def list_jobs(host_id: str | None = None, limit: int = 200, db: Database = Depends(get_db),
              user: dict = Depends(api_user)):
    from .scheduling import annotate_jobs
    jobs = annotate_jobs(db, db.list_jobs(host_id, min(limit, 1000)))   # held_until, snapshot_note wie im Web
    return jobs if user["role"] == "admin" else redact(jobs)


@router.get("/jobs/{job_id}", tags=["admin"], dependencies=admin)
def get_job(job_id: int, db: Database = Depends(get_db), user: dict = Depends(api_user)):
    job = db.get_job(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Job nicht gefunden")
    from .jobhints import explain
    from .scheduling import annotate_jobs
    job = annotate_jobs(db, [job])[0]
    job["hints"] = explain(job)            # warum nichts passiert ist / was helfen würde
    return job if user["role"] == "admin" else redact(job)


@router.post("/jobs/{job_id}/cancel", tags=["admin"])
def cancel_job(job_id: int, user: str = Depends(api_role("operator")), db: Database = Depends(get_db)):
    """Wartenden oder laufenden Job abbrechen. Einen laufenden beendet der Agent (ab 0.11.19) beim nächsten
    Lebenszeichen; ein späteres Ergebnis wird verworfen. Geprüftes Update: danach entscheidet die Funktionsprüfung."""
    job = db.get_job(job_id)
    if job:
        require_host(db, user, job["host_id"])
    if not db.cancel_job(job_id, running=True, by=user):
        raise HTTPException(status_code=409, detail="Job ist schon abgeschlossen")
    from . import updateguard
    updateguard.on_job_result(db, job_id)
    db.audit(user, "job.cancel", f"#{job_id}")
    return {"ok": True, "was_running": (job or {}).get("status") == "running"}


@router.post("/jobs/resolve-failed", tags=["admin"])
def resolve_failed_jobs(user: str = Depends(api_role("operator")), db: Database = Depends(get_db)):
    """Alle offenen Fehlschläge als erledigt markieren – Jobs der eigenen Hosts und Server-Aufgaben. Sie bleiben in den
    Listen (``resolved_by``/``resolved_note`` gesetzt), zählen aber nicht mehr als Fehlschlag."""
    from . import tasks
    from .permissions import allowed_ids
    ids = allowed_ids(db, user)
    jobs_n = db.resolve_failed_jobs(user, sorted(ids) if ids is not None else None)
    tasks_n = tasks.resolve_failed(db, user)
    db.audit(user, "job.resolve_all", f"{jobs_n + tasks_n} Fehlschläge als erledigt markiert")
    return {"ok": True, "jobs": jobs_n, "tasks": tasks_n}


@router.post("/jobs/{job_id}/resolve", tags=["admin"])
def resolve_job(job_id: int, user: str = Depends(api_role("operator")), db: Database = Depends(get_db)):
    """Fehlgeschlagenen Job als erledigt markieren (bleibt sichtbar, zählt nicht mehr als Fehlschlag; ``resolved_by`` =
    eigene Nummer, ``resolved_note`` = wer). 409, wenn er nicht fehlgeschlagen oder schon erledigt ist."""
    job = db.get_job(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Job nicht gefunden")
    require_host(db, user, job["host_id"])
    if not db.resolve_job(job_id, user):
        raise HTTPException(status_code=409, detail="Nur offene Fehlschläge lassen sich als erledigt markieren")
    db.audit(user, "job.resolve", f"#{job_id} {job['type']} auf {job['hostname']}")
    return {"ok": True}


@router.delete("/jobs/{job_id}", tags=["admin"])
def delete_job(job_id: int, user: str = Depends(api_role("admin")), db: Database = Depends(get_db)):
    """Fehlgeschlagenen oder abgebrochenen Job löschen (admin). 409, wenn er läuft, erfolgreich war oder zu einem
    Rollout, einer Änderung oder einem geprüften Update gehört (dann als erledigt markieren)."""
    job = db.get_job(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Job nicht gefunden")
    require_host(db, user, job["host_id"])
    err = db.delete_job(job_id)
    if err:
        raise HTTPException(status_code=409, detail=err)
    db.audit(user, "job.delete", f"#{job_id} {job['type']} auf {job['hostname']} ({job['status']})")
    return {"ok": True}


@router.post("/jobs/{job_id}/now", tags=["admin"])
def job_now(job_id: int, user: str = Depends(api_role("operator")), db: Database = Depends(get_db)):
    """Wartenden Job sofort ausliefern – ohne auf das Wartungsfenster zu warten (Update-Sperren gelten weiter)."""
    job = db.get_job(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Job nicht gefunden")
    require_host(db, user, job["host_id"])
    if db.execute("UPDATE jobs SET immediate = 1 WHERE id = ? AND status = 'pending'", (job_id,)).rowcount != 1:
        raise HTTPException(status_code=409, detail="Job wartet nicht mehr")
    db.audit(user, "job.now", f"#{job_id} {job['type']} (ohne Wartungsfenster)")
    return {"ok": True}


@router.post("/jobs/{job_id}/retry", tags=["admin"])
def job_retry(job_id: int, request: Request, user: str = Depends(api_role("operator")),
              db: Database = Depends(get_db)):
    """Fehlgeschlagenen oder abgebrochenen Job erneut ausführen: neuer Job mit denselben Parametern."""
    job = db.get_job(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Job nicht gefunden")
    require_host(db, user, job["host_id"])
    try:
        new_id = retry_job(db, job, user, api_user(request)["role"], request.app.state.settings)
    except PermissionError as e:
        raise HTTPException(status_code=403, detail=str(e))
    except ValueError as e:
        raise HTTPException(status_code=409, detail=str(e))
    return {"job_id": new_id, "retry_of": job_id}


@router.post("/jobs/{job_id}/run", tags=["admin"])
def run_draft_job(job_id: int, user: str = Depends(api_role("operator")), db: Database = Depends(get_db)):
    """Entwurf (z. B. von einem Fix-Knopf oder mit draft=true angelegt) jetzt ausführen."""
    job = db.get_job(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Job nicht gefunden")
    require_host(db, user, job["host_id"])
    if not db.run_draft(job_id):
        raise HTTPException(status_code=409, detail="Job ist kein Entwurf (mehr)")
    db.audit(user, "job.run_draft", f"#{job_id}")
    return {"ok": True}


@router.get("/packages", tags=["admin"], dependencies=admin)
def search_packages(q: str = "", limit: int = 200, db: Database = Depends(get_db)):
    return db.query(
        "SELECT name, COUNT(DISTINCT host_id) AS hosts, COUNT(DISTINCT version) AS versions FROM packages "
        "WHERE name LIKE ? GROUP BY name ORDER BY name LIMIT ?", (f"%{q}%", min(limit, 2000)))


@router.get("/packages/{name}", tags=["admin"], dependencies=admin)
def package_detail(name: str, db: Database = Depends(get_db)):
    return {
        "name": name,
        "installed": db.query(
            "SELECT h.id AS host_id, h.hostname, h.os_id, h.os_version, p.version, p.arch, "
            "u.new_version, u.security FROM packages p JOIN hosts h ON h.id = p.host_id "
            "LEFT JOIN updates u ON u.host_id = p.host_id AND u.name = p.name AND u.arch = p.arch "
            "WHERE p.name = ? ORDER BY h.hostname", (name,)),
    }


@router.get("/containers", tags=["admin"], dependencies=admin)
def list_containers(problems_only: bool = False, updates_only: bool = False, db: Database = Depends(get_db)):
    sql = ("SELECT c.*, h.hostname FROM containers c JOIN hosts h ON h.id = c.host_id WHERE 1=1 ")
    if problems_only:
        sql += "AND c.problem != '' "
    if updates_only:
        sql += "AND (c.update_available = 1 OR c.recreate_needed = 1) "
    return db.query(sql + "ORDER BY h.hostname, c.name")


class MinVersion(BaseModel):
    package: str = Field(min_length=1, max_length=200)
    min_version: str = Field(min_length=1, max_length=200)
    os_filter: str = ""
    reason: str = ""
    severity: str = "critical"


@router.get("/min-versions", tags=["admin"], dependencies=admin)
def list_min_versions(db: Database = Depends(get_db)):
    rules = db.query("SELECT * FROM min_versions ORDER BY package")
    hits = minversions.violations(db)
    for r in rules:
        r["affected"] = [{"host_id": v["host_id"], "hostname": v["hostname"], "installed": v["installed"]}
                         for v in hits if v["rule_id"] == r["id"]]
    return rules


@router.post("/min-versions", tags=["admin"])
def add_min_version(req: MinVersion, request: Request, user: str = Depends(api_role("admin")),
                    db: Database = Depends(get_db)):
    rule_id = create_min_version(db, req.model_dump(), user)
    minversions.notify_new(request.app.state.notifier, minversions.refresh_hits(db))
    return {"id": rule_id, "affected": len(minversions.violations(db, rule_id=rule_id))}


@router.delete("/min-versions/{rule_id}", tags=["admin"], dependencies=admin_only)
def delete_min_version(rule_id: int, db: Database = Depends(get_db)):
    db.execute("DELETE FROM min_versions WHERE id = ?", (rule_id,))
    return {"ok": True}


def create_min_version(db: Database, data: dict, user: str) -> int:
    pkg = (data.get("package") or "").strip()
    ver = (data.get("min_version") or "").strip()
    if not PACKAGE_RE.match(pkg) or "=" in pkg:
        raise HTTPException(status_code=400, detail="Ungültiger Paketname")
    if not ver or any(ch.isspace() for ch in ver):
        raise HTTPException(status_code=400, detail="Ungültige Version")
    severity = data.get("severity") if data.get("severity") in ("critical", "warning") else "critical"
    cur = db.execute("INSERT INTO min_versions(package, min_version, os_filter, reason, severity, created_by, "
                     "created_at) VALUES(?, ?, ?, ?, ?, ?, strftime('%s','now'))",
                     (pkg, ver, (data.get("os_filter") or "").strip().lower(), (data.get("reason") or "").strip(),
                      severity, user))
    db.audit(user, "min_version.create", f"{pkg} >= {ver} ({data.get('os_filter') or 'alle'})")
    return int(cur.lastrowid)


@router.get("/drift", tags=["admin"], dependencies=admin)
def fleet_drift(os: str | None = None, db: Database = Depends(get_db), settings=Depends(get_settings)):
    now = int(time.time())
    hosts = {h["id"]: h for h in db.list_hosts()}
    return {
        "hosts": {hid: drift.host_issues(db, h, settings.offline_after, now) for hid, h in hosts.items()},
        "version_spread": drift.fleet_version_spread(db, only_os=os),
    }


def _mask_profile(profile: dict, user: dict) -> dict:
    if user["role"] != "admin":
        inst = profile.get("install") or {}
        inst["password_set"] = bool(inst.pop("password_hash", ""))
        inst.pop("ubuntu_pro_token", None)
        profile = redact(profile)                 # auch Benutzer im Profil (install.users[].password_hash)
    return profile


@router.get("/profiles", tags=["admin"])
def list_profiles(db: Database = Depends(get_db), user: dict = Depends(api_user)):
    return [_mask_profile(p, user) for p in db.list_profiles()]


@router.get("/profiles/{name}", tags=["admin"])
def get_profile(name: str, db: Database = Depends(get_db), user: dict = Depends(api_user)):
    profile = db.get_profile(name)
    if not profile:
        raise HTTPException(status_code=404, detail="Profil nicht gefunden")
    return _mask_profile(profile, user)


PROFILE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


def _keep(value) -> bool:
    """Leeres oder maskiertes Geheimnis (so liefert es GET für Nicht-Admins) = bisherigen Wert behalten."""
    return not value or value == "***"


def profile_passwords(profile: dict, old_install: dict) -> None:
    """Passwörter im Profil wie im Formular: `password` (Klartext) wird gehasht; ohne neues Passwort bleibt der
    bisherige Hash; `password_clear: true` entfernt ihn (Hauptbenutzer, weitere Benutzer, root)."""
    from . import hostplan
    from .cryptutil import is_crypt_hash, sha512_crypt
    inst = profile.setdefault("install", {})
    inst.pop("password_set", None)
    pw = (inst.pop("password", None) or "").strip()
    if pw:
        if not is_crypt_hash(pw) and len(pw) < 8:
            raise hostplan.PlanError("Passwort des Hauptbenutzers ist zu kurz (min. 8 Zeichen)")
        inst["password_hash"] = pw if is_crypt_hash(pw) else sha512_crypt(pw)
    elif inst.pop("password_clear", False):
        inst["password_hash"] = ""
    elif _keep(inst.get("password_hash")):
        inst["password_hash"] = old_install.get("password_hash", "")
    old_users = {u.get("name"): u.get("password_hash") for u in old_install.get("users") or []}
    users = []
    for u in inst.get("users") or []:
        u = dict(u)
        clear = u.pop("password_clear", False)
        if clear:
            u["password_hash"] = ""
        elif not u.get("password") and _keep(u.get("password_hash")):
            u["password_hash"] = old_users.get(u.get("name")) or ""
        users.append(hostplan.normalize_user(u))
    inst["users"] = users
    if "root" in inst:
        root = dict(inst["root"] or {})
        clear = root.pop("password_clear", False)
        if clear:
            root["password_hash"] = ""
        elif not root.get("password") and _keep(root.get("password_hash")):
            root["password_hash"] = (old_install.get("root") or {}).get("password_hash") or ""
        inst["root"] = hostplan.normalize_root(root)
    if inst.get("service_access"):
        from . import serviceaccess
        inst["service_access"] = serviceaccess.normalize_entries(inst["service_access"],
                                                                 old=old_install.get("service_access"))


@router.put("/profiles/{name}", tags=["admin"], dependencies=admin_only)
def put_profile(name: str, profile: dict[str, Any] = Body(...), db: Database = Depends(get_db),
                user: dict = Depends(api_user)):
    """Profil anlegen oder ersetzen (Aufbau wie GET; `install.pve_templates` = Proxmox-Template je Umgebung,
    z. B. {"1": 9000}). Passwörter wie im Formular: `install.password`,
    `install.users[].password`, `install.root.password` als Klartext (wird gehasht); fehlt es oder steht dort
    „***“, bleibt das bisherige; `password_clear: true` entfernt es. Dienstzugänge: `install.service_access` = Liste
    mit den Feldern aus POST /hosts/{id}/service-access, zusätzlich `packages`."""
    if not PROFILE_NAME_RE.match(name):
        raise HTTPException(status_code=400, detail="Ungültiger Profilname")
    from . import hostplan
    old = db.get_profile(name) or {}
    try:
        profile_passwords(profile, old.get("install") or {})
    except hostplan.PlanError as e:
        raise HTTPException(status_code=400, detail=str(e))
    profile["name"] = name
    try:
        hostplan.check_profile(db, profile)
    except hostplan.PlanError as e:
        raise HTTPException(status_code=400, detail=str(e))
    db.save_profile(profile)
    db.audit(user["username"], "profile.save", f"{name} (API)")
    return {"ok": True}


@router.delete("/profiles/{name}", tags=["admin"], dependencies=admin_only)
def delete_profile(name: str, db: Database = Depends(get_db)):
    db.delete_profile(name)
    return {"ok": True}


# --------------------------------------------------------------------------
# Prometheus-Metriken
# --------------------------------------------------------------------------

@router.get("/metrics", tags=["admin"], dependencies=admin, response_class=PlainTextResponse)
def metrics(request: Request, hosts: int = 1, db: Database = Depends(get_db), settings=Depends(get_settings)):
    """Prometheus-Metriken (Text-Format): Summen über alle Hosts, Proxmox, Jobs, Meldungen, Backups und – ohne
    ?hosts=0 – Reihen je Host und Container. Liste der Metriken: docs/monitoring.md."""
    from . import metrics as metrics_mod
    return PlainTextResponse(metrics_mod.collect(db, settings, per_host=bool(hosts)),
                             media_type=metrics_mod.CONTENT_TYPE)
