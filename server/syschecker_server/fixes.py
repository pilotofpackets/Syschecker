"""Fix-Vorschläge: zu einer Auffälligkeit einen passenden Job als Entwurf bauen.

Der Entwurf (Status „draft“) wird angezeigt, aber erst nach „Ausführen“ an den Agent ausgeliefert.
"""

from __future__ import annotations

from . import hostplan
from .db import Database
from .firewall import LOCAL

# Grundcheck-Punkt -> Fix-Schlüssel
CHECK_FIX = {"firewall": "firewall_on", "autoupdate": "autoupdate_on", "patches": "security_updates",
             "reboot": "reboot", "ntp": "time", "ssh_root": "root_ssh_off"}


def for_issue(issue: dict) -> str | None:
    kind, msg = issue.get("kind"), issue.get("message") or ""
    if kind == "firewall" and "inaktiv" in msg:
        return "firewall_on"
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
    if key == "firewall_on":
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
        return "autoupdate_set", {"enabled": True}, "Automatische Sicherheitsupdates einschalten."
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
