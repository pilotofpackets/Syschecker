"""Einrichtung Schritt für Schritt: was nach der Installation zu tun ist und was davon schon erledigt ist.

Der Stand jedes Schritts wird aus der echten Konfiguration gelesen – nichts muss abgehakt werden. Ein Schritt ist
erledigt, sobald die Einstellung gemacht ist – im Assistenten (``/setup``) oder auf der Seite, zu der er verlinkt.
Optionale Schritte zählen nicht zum Fortschritt. Ein Admin kann den Hinweis auf dem Dashboard ausblenden; die Seite
bleibt unter Verwaltung erreichbar.

Der Assistent führt durch ``WIZARD``. Nach einer frischen Installation öffnet ihn die Anmeldung eines Admins von selbst
(``first_run``), bis er abgeschlossen, auf später verschoben oder die erste Maschine angebunden ist. Wo jemand
aufgehört hat, steht in ``setup_at``.
"""

from __future__ import annotations

from .db import Database
from .plural import count as pl_count


# Seiten des Assistenten: (Schlüssel, Titel in der Schrittliste)
WIZARD = (("welcome", "Sprache und Zeit"), ("mfa", "Konto schützen"), ("server", "Adresse"),
          ("notify", "Benachrichtigungen"), ("hosts", "Erste Maschine"), ("proxmox", "Proxmox"),
          ("backup", "Sicherung"), ("updater", "Updates"), ("more", "Weiteres"), ("done", "Übersicht"))
WIZARD_KEYS = tuple(k for k, _ in WIZARD)


def _hosts(db: Database) -> int:
    return db.one("SELECT COUNT(*) AS n FROM hosts")["n"]


def _server_detail(url: str, tz: str) -> list[str]:
    if not url:
        return "Adresse nicht gesetzt"
    parts = [url if url.startswith("https://") else f"{url} (ohne HTTPS – Agents und App brauchen HTTPS)"]
    parts.append(f"Zeitzone {tz}" if tz else "Zeitzone: Voreinstellung (unter Zeitpläne & Wartungsfenster prüfen)")
    return parts


def _backup_detail(bcfg: dict, ocfg: dict) -> list[str]:
    local = f"tägliche Sicherung um {bcfg['time']}" if bcfg.get("enabled") == "1" else "tägliche Sicherung aus"
    return [local, "Kopie am zweiten Ort" if ocfg.get("enabled") else "noch keine Kopie am zweiten Ort"]


def steps(db: Database, settings, username: str = "") -> list[dict]:
    """[{key, title, text, done, optional, href, action, detail}] in sinnvoller Reihenfolge. ``detail``: Text oder
    Liste von Texten (Stand)."""
    from . import apppush, backup, notify, offsite, oncall, proxmox, selfupdate
    me = db.one("SELECT mfa_method FROM users WHERE username = ?", (username,)) or {}
    admins_without_mfa = [u["username"] for u in db.query(
        "SELECT username FROM users WHERE role = 'admin' AND disabled = 0 AND COALESCE(mfa_method, '') = ''")]
    ncfg = notify.load_config(db)
    channels = [notify.CHANNELS[c] for c in notify.CHANNELS if notify.active(ncfg, c)]
    url = settings.public_url or ""
    tz = db.get_setting("timezone") or ""
    hosts = _hosts(db)
    clusters = [c for c in proxmox.list_clusters(db) if proxmox.configured(c)]
    bcfg = backup.config(db)
    ocfg = offsite.config(db)
    upd = selfupdate.status(db)
    on = oncall.config(db)
    push = apppush.active(apppush.load(db))
    devices = db.one("SELECT COUNT(*) AS n FROM devices")["n"]
    return [
        {"key": "mfa", "title": "Admin-Konten mit Zwei-Faktor-Anmeldung schützen",
         "text": "Wer Admin ist, kann Befehle auf allen Maschinen auslösen. Ein zweiter Faktor (Authenticator-App "
                 "oder Code per E-Mail) schützt, falls ein Passwort bekannt wird.",
         "done": not admins_without_mfa, "optional": False,
         "href": "/account", "action": "2FA einrichten" if me.get("mfa_method") == "" else "Mein Konto",
         "detail": f"Noch ohne 2FA: {', '.join(admins_without_mfa)}" if admins_without_mfa else "Alle Admins mit 2FA"},
        {"key": "server", "title": "Server-Adresse und Zeitzone festlegen",
         "text": "Unter dieser Adresse melden sich Agents und App; Links in E-Mails zeigen dorthin. Die Zeitzone gilt "
                 "für Zeitpläne, Wartungsfenster und den Bereitschaftsplan.",
         "done": url.startswith("https://"), "optional": False,
         "href": "/settings/server", "action": "Server-Adresse",
         "detail": _server_detail(url, tz)},
        {"key": "notify", "title": "Benachrichtigungen einrichten",
         "text": "Damit du erfährst, wenn ein Server ausfällt, eine Platte voll läuft oder Sicherheitsupdates warten: "
                 "E-Mail, Slack, Microsoft Teams, Matrix, Telegram, ntfy oder Webhook.",
         "done": bool(channels), "optional": False,
         "href": "/settings/notifications", "action": "Benachrichtigungen",
         "detail": f"Aktiv: {', '.join(channels)}" if channels else "Noch kein Kanal eingeschaltet"},
        {"key": "hosts", "title": "Erste Maschine anbinden",
         "text": "Den Agent auf einem Linux-Server installieren (ein Befehl), Windows- und macOS-Clients anbinden oder "
                 "neue VMs gleich mit syschecker bauen lassen.",
         "done": hosts > 0, "optional": False,
         "href": "/provisioning", "action": "Maschinen aufnehmen",
         "detail": f"{pl_count(hosts, 'Maschine|Maschinen')} angebunden" if hosts else "Noch keine Maschine"},
        {"key": "backup", "title": "syschecker selbst sichern",
         "text": "Tägliche Sicherung der Datenbank – und eine Kopie an einem zweiten Ort (SFTP, SMB, S3 …), damit ein "
                 "defekter syschecker-Server nicht alles mitnimmt.",
         "done": bcfg.get("enabled") == "1" and bool(ocfg.get("enabled")), "optional": False,
         "href": "/settings/backup", "action": "Backup",
         "detail": _backup_detail(bcfg, ocfg)},
        {"key": "updater", "title": "Updates für syschecker einrichten",
         "text": "Der Updater auf dem syschecker-Host meldet neue Versionen samt Änderungen und spielt sie auf Knopfdruck "
                 "ein – mit Sicherung vorher und automatischem Zurückgehen bei Problemen.",
         "done": bool(upd["configured"]) and bool(upd["connected"]), "optional": False,
         "href": "/settings/update", "action": "syschecker aktualisieren",
         "detail": ["Updater verbunden", "Nur signierte Releases" if upd["signatures"]
                    else "Signaturprüfung noch nicht eingerichtet"] if upd["connected"] else ("Updater meldet sich nicht" if upd["configured"]
                                                                 else "Updater noch nicht eingerichtet")},
        {"key": "proxmox", "title": "Proxmox anbinden",
         "text": "VMs, Snapshots, Sicherungen und den Zustand der Nodes sehen; neue VMs per Bauplan fertig "
                 "installieren lassen.",
         "done": bool(clusters), "optional": True,
         "href": "/settings/proxmox", "action": "Proxmox-Umgebungen",
         "detail": f"{pl_count(len(clusters), 'Umgebung|Umgebungen')}" if clusters else "Keine Proxmox-Umgebung"},
        {"key": "oncall", "title": "Bereitschaft festlegen",
         "text": "Kritische Meldungen werden zu Alarmen, die jemand bestätigen muss – sonst ruft syschecker die "
                 "Vertretung und die Admins.",
         "done": bool(on.get("enabled")) and bool(on.get("members")), "optional": True,
         "href": "/oncall", "action": "Bereitschaft",
         "detail": f"{pl_count(len(on.get('members') or []), 'Person|Personen')} im Plan" if on.get("enabled") else "aus"},
        {"key": "app", "title": "App aufs iPhone holen",
         "text": "Alles Wichtige unterwegs, mit Push-Mitteilungen. Gekoppelt wird per QR-Code unter Mein Konto.",
         "done": devices > 0, "optional": True,
         "href": "/settings/devices", "action": "App-Geräte",
         "detail": [f"{pl_count(devices, 'Gerät|Geräte')}"] + ([] if push else ["Apple Push noch nicht eingerichtet"]) if devices
         else "Noch kein Gerät gekoppelt"},
    ]


def progress(items: list[dict]) -> dict:
    required = [s for s in items if not s["optional"]]
    done = [s for s in required if s["done"]]
    nxt = next((s for s in items if not s["done"] and not s["optional"]), None) or \
        next((s for s in items if not s["done"]), None)
    return {"done": len(done), "total": len(required), "complete": len(done) == len(required),
            "next": nxt["key"] if nxt else None}


def dismissed(db: Database) -> bool:
    return (db.get_setting("setup_dismissed") or "") == "1"


def set_dismissed(db: Database, value: bool, actor: str) -> None:
    db.set_setting("setup_dismissed", "1" if value else "")
    db.audit(actor, "setup.dismiss" if value else "setup.show", "")


def banner(db: Database, settings, username: str) -> dict | None:
    """Für das Dashboard: Fortschritt, solange Pflichtschritte offen sind und niemand ausgeblendet hat."""
    if dismissed(db):
        return None
    items = steps(db, settings, username)
    p = progress(items)
    if p["complete"]:
        return None
    p["next_step"] = next(s for s in items if s["key"] == p["next"])
    return p


# --------------------------------------------------------------------------
# Assistent
# --------------------------------------------------------------------------

def first_run(db: Database) -> bool:
    """Frisch installiert: noch keine Maschine, keine Proxmox-Umgebung und die Einrichtung weder abgeschlossen noch
    verschoben. Bestehende Installationen landen dadurch nie ungefragt im Assistenten."""
    from . import proxmox
    return not (db.get_setting("setup_intro") or dismissed(db) or _hosts(db)
                or db.one("SELECT 1 AS x FROM pending_hosts LIMIT 1") or proxmox.list_clusters(db))


def end_intro(db: Database) -> None:
    """Abgeschlossen oder auf später verschoben: die Anmeldung öffnet den Assistenten nicht mehr von selbst."""
    db.set_setting("setup_intro", "1")


def position(db: Database) -> str:
    """Seite, mit der es weitergeht: die zuletzt offene, sonst der Anfang (frisch installiert) bzw. die Übersicht."""
    at = db.get_setting("setup_at") or ""
    return at if at in WIZARD_KEYS else ("welcome" if first_run(db) else "done")


def remember(db: Database, step: str) -> None:
    if (db.get_setting("setup_at") or "") != step:
        db.set_setting("setup_at", step)


def pages(db: Database, items: list[dict], current: str) -> list[dict]:
    """Schrittliste: [{key, title, done, optional, current}]"""
    known = {s["key"]: s for s in items}
    known["welcome"] = {"done": bool(db.get_setting("timezone")), "optional": False}
    return [{"key": k, "title": t, "done": bool(known.get(k, {}).get("done")), "current": k == current,
             "optional": known.get(k, {"optional": True})["optional"] and k != "done"} for k, t in WIZARD]
