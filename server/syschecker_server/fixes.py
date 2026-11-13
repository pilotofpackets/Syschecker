"""Fix-Vorschläge: zu einer Auffälligkeit einen passenden Job als Entwurf bauen.

Der Entwurf (Status „draft“) wird angezeigt, aber erst nach „Ausführen“ an den Agent ausgeliefert.
"""

from __future__ import annotations

from . import hostplan
from .db import Database
from .firewall import LOCAL

# Grundcheck-Punkt -> Fix-Schlüssel
CHECK_FIX = {"firewall": "firewall_on", "autoupdate": "autoupdate_on", "patches": "security_updates",
             "reboot": "reboot", "ntp": "time", "ssh_root": "root_ssh_off", "vulns": "security_updates",
             "win_smb1": "win:smb1_off", "win_rdp_nla": "win:rdp_nla_on", "win_guest": "win:guest_off",
             "win_uac": "win:uac_on", "win_defender": "win:defender_on",
             "mac_gatekeeper": "mac:gatekeeper_on", "mac_guest": "mac:guest_off", "mac_autologin": "mac:autologin_off"}


def for_check(db: Database, host: dict, check: dict) -> str | None:
    """Fix-Schlüssel für einen Grundcheck-Punkt – nur, wenn ein Job ihn wirklich beheben kann."""
    cid = check.get("id") or check.get("check_id")
    if check.get("status") not in ("fail", "partial") or cid == "ntp":
        return None
    if cid == "sudo_nopasswd":
        # nur die Regel von Cloud-Init lässt sich gefahrlos entfernen; eigene Regeln ändert man bewusst selbst
        return "linux:cloud_sudo" if "90-cloud-init-users" in (check.get("detail") or "") else None
    if cid == "x11" and host.get("os_id") not in ("windows", "macos"):
        return "linux:x11_off"
    if cid == "vulns":
        # nur, wenn es etwas zu tun gibt: Update, Neustart oder alte Kernel aufräumen
        from . import vulns
        rows = db.query("SELECT v.* FROM vuln_hits v WHERE v.host_id = ?", (host["id"],))
        states = {g["fix"] for g in vulns.fix_states(db, host, vulns.group_hits(rows))}
        return "security_updates" if "update" in states else "reboot" if "reboot" in states else \
            "kernel_cleanup" if "cleanup" in states else None
    return CHECK_FIX.get(cid)


def annotate(db: Database, host: dict, result: dict) -> dict:
    for c in result.get("checks") or []:
        c["fix"] = for_check(db, host, c)
    return result


def for_issue(issue: dict) -> str | None:
    kind, msg = issue.get("kind"), issue.get("message") or ""
    if kind in ("firewall", "firewall_profile") and ("inaktiv" in msg or "fehlt" in msg):
        return "firewall_on"
    if kind == "service" and issue.get("service") and not issue.get("missing"):
        return ("service_off:" if issue.get("forbidden") else "service_on:") + issue["service"]
    if kind == "user" and issue.get("user"):
        return ("user_create:" if issue.get("missing") else "user_delete:") + issue["user"]
    if kind == "admin" and issue.get("user"):
        from .api import CLOUD_DEFAULT_USERS
        return ("cloud_user:" if issue["user"] in CLOUD_DEFAULT_USERS else "user_lock:") + issue["user"]
    if kind == "reboot":
        return "reboot"
    if kind == "security":
        return "security_updates"
    if kind == "missing" and issue.get("package"):
        return "install:" + issue["package"]
    if kind == "forbidden" and issue.get("package"):
        return "remove:" + issue["package"]
    return None


def build(db: Database, host: dict, key: str) -> tuple[str, dict, str]:
    """-> (Job-Typ, Parameter, Beschreibung für den Entwurf). Wirft ValueError, wenn es keinen Fix gibt."""
    is_win = host.get("os_id") == "windows"
    if key == "firewall_on" and is_win:
        key = "win:firewall_on"
    if key == "firewall_on" and host.get("os_id") == "macos":
        key = "mac:firewall_on"
    if key.startswith("mac:"):
        from .api import MAC_HARDEN
        if host.get("os_id") != "macos" or key[4:] not in MAC_HARDEN:
            raise ValueError("Diesen Fix gibt es nur für macOS")
        return "mac_harden", {"action": key[4:]}, MAC_HARDEN[key[4:]] + "."
    if key.startswith("win:"):
        from .api import WIN_HARDEN
        if not is_win or key[4:] not in WIN_HARDEN:
            raise ValueError("Diesen Fix gibt es nur für Windows-Hosts")
        return "win_harden", {"action": key[4:]}, WIN_HARDEN[key[4:]] + "."
    if key.startswith("linux:"):
        from .api import LINUX_HARDEN
        if is_win or host.get("os_id") == "macos" or key[6:] not in LINUX_HARDEN:
            raise ValueError("Diesen Fix gibt es nur für Linux")
        params = {"actions": [key[6:]]}
        if key == "linux:fwupd_off":
            params["min_agent"] = "0.11.17"        # ältere Agents kennen die Aktion nicht
        return "linux_harden", params, LINUX_HARDEN[key[6:]] + "." + (
            " Regeln für Benutzer ohne Passwort bleiben, damit niemand seine Admin-Rechte verliert."
            if key == "linux:cloud_sudo" else
            " Nur auf virtuellen Maschinen; auf echter Hardware bleibt der Firmware-Abgleich an." if key == "linux:fwupd_off"
            else " Gilt für neue SSH-Verbindungen.")
    if key.startswith("cloud_user:"):
        name = key[11:]
        row = db.plan_for_host(host["id"])
        keep = [u["name"] for u in hostplan.desired_users(db.get_profile(host.get("profile") or ""),
                                                          row["plan"] if row else None)]
        if name in keep:
            raise ValueError(f"{name} ist im Profil/Bauplan als Benutzer vorgesehen")
        return "linux_harden", {"actions": ["cloud_users", "cloud_sudo"], "users": [name], "keep": keep}, (
            f"Standardkonto {name} des Cloud-Images löschen (mit Home-Verzeichnis) und die „sudo ohne Passwort“-Regel "
            "von Cloud-Init entfernen. Ist es der letzte Admin, bleibt es bestehen.")
    if key.startswith(("service_on:", "service_off:")):
        on = key.startswith("service_on:")
        name = key.split(":", 1)[1]
        return "service_set", {"enable": [name]} if on else {"disable": [name]}, (
            f"Dienst {name} einschalten und starten (Pflichtdienst laut Profil)." if on else
            f"Dienst {name} abschalten und stoppen (laut Profil verboten).")
    if key.startswith("user_create:"):
        name = key[12:]
        return "user_ensure", {"name": name, "locked": True}, (
            f"Benutzer {name} als gesperrtes Konto anlegen (Pflichtbenutzer laut Profil, ohne Anmeldung). "
            "Für Anmeldung mit Passwort oder SSH-Key den Benutzer im Profil unter „Weitere Benutzer“ eintragen.")
    if key.startswith("user_delete:"):
        return "user_remove", {"name": key[12:], "mode": "delete"}, (
            f"Benutzer {key[12:]} löschen (laut Profil verboten; Home-Verzeichnis bleibt). Nie den letzten Admin.")
    if key.startswith("user_lock:"):
        return "user_remove", {"name": key[10:], "mode": "lock"}, (
            f"Benutzer {key[10:]} sperren (Passwort und SSH-Key-Anmeldung, umkehrbar).")
    if key == "kernel_cleanup":
        from . import vulns
        rows = db.query("SELECT v.* FROM vuln_hits v WHERE v.host_id = ?", (host["id"],))
        pkgs = vulns.cleanup_packages(db, host, vulns.fix_states(db, host, vulns.group_hits(rows)))
        if not pkgs:
            raise ValueError("Kein alter Kernel mit gemeldeten Lücken gefunden")
        return "remove", {"packages": pkgs}, (
            f"Pakete des alten Kernels entfernen: {', '.join(pkgs)}. Der laufende Kernel {host.get('kernel') or ''} "
            "bleibt. „apt autoremove“ reicht dafür nicht – apt behält den Vorgänger-Kernel absichtlich als "
            "Rückfallebene.")
    if key == "firewall_on":
        profile = db.get_profile(host.get("profile") or "") or {}
        if (profile.get("allowed_ports") or "").strip():
            from .firewall import profile_ports
            ports = [{"port": int(p), "proto": proto} for p, proto in sorted(profile_ports(profile)) if p.isdigit()]
            listed = ", ".join(f"{p['port']}/{p['proto']}" for p in ports) or "keine"
            return "firewall_enable", {"ports": ports}, (
                f"Firewall einschalten. Offen bleiben die SSH-Ports und die im Profil freigegebenen Ports ({listed}); "
                "alles andere wird eingehend gesperrt.")
        rows = db.query("SELECT DISTINCT proto, port FROM listening_ports WHERE host_id = ? AND loopback = 0 "
                        "AND exposure != ? ORDER BY port", (host["id"], LOCAL))
        ports = [{"port": int(r["port"]), "proto": "udp" if str(r["proto"]).startswith("udp") else "tcp"}
                 for r in rows]
        ports = [dict(t) for t in {tuple(sorted(p.items())) for p in ports}]
        ports.sort(key=lambda p: (p["port"], p["proto"]))
        listed = ", ".join(f"{p['port']}/{p['proto']}" for p in ports) or "keine"
        return "firewall_enable", {"ports": ports}, (
            f"Firewall einschalten. Offen bleiben die SSH-Ports und die bisher erreichbaren Ports ({listed}); "
            "alles andere wird eingehend gesperrt.")
    if key == "reboot":
        return "reboot", {"delay_minutes": 1}, "Neustart in 1 Minute (laufende Dienste werden beendet)."
    if key == "security_updates":
        return "upgrade", {"security_only": True}, "Nur die ausstehenden Sicherheitsupdates installieren."
    if key == "autoupdate_on":
        return "autoupdate_set", {"enabled": True}, "Automatische Sicherheitsupdates einschalten." + (
            " Alternativ einen Zeitplan „Updates installieren“ für diesen Host anlegen." if host.get("os_id") in ("windows", "macos") else "")
    if key == "root_ssh_off":
        return "root_set", {"password_mode": "keep", "password_hash": "", "ssh": "no", "ssh_keys": []}, \
            "SSH-Anmeldung als root abschalten (root-Passwort bleibt unverändert)."
    if key == "time":
        row = db.plan_for_host(host["id"])
        t = hostplan.desired_time(db.get_profile(host.get("profile") or ""), row["plan"] if row else None)
        if not t["servers"]:
            raise ValueError("Keine NTP-Server im Profil/Bauplan hinterlegt – unter „Zeit & DNS“ eintragen")
        return "time_set", {k: v for k, v in t.items() if v}, \
            f"NTP-Server {', '.join(t['servers'])} setzen{' und Zeitzone ' + t['timezone'] if t['timezone'] else ''}."
    if key.startswith("install:"):
        return "install", {"packages": [key[8:]]}, f"Paket {key[8:]} installieren (fehlt laut Profil)."
    if key.startswith("remove:"):
        return "remove", {"packages": [key[7:]]}, f"Paket {key[7:]} entfernen (laut Profil verboten)."
    raise ValueError("Für diese Auffälligkeit gibt es keinen automatischen Fix")
