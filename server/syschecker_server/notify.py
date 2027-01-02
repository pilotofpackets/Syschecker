"""Benachrichtigungen per E-Mail (SMTP), Slack, Microsoft Teams, Matrix, Telegram, ntfy und Webhook (JSON).

Ereignisse werden in der Tabelle `notifications` gesammelt und von einem Hintergrund-Thread
gebündelt verschickt (eine Nachricht je Kanal und Durchlauf), mit Wiederholung bei Fehlern.
Jeder Kanal ist aus, bis er eingerichtet und eingeschaltet ist; jeder hat eine eigene Ereignis-Auswahl.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import html as htmllib
import json
import logging
import re
import smtplib
import threading
import time
import urllib.error
import urllib.request
from email.message import EmailMessage
from urllib.parse import quote
from typing import Any

from . import expected, i18n, tlsctx
from . import standby
from .db import Database, now

log = logging.getLogger("syschecker.notify")

EVENTS = {
    "security": ("Neue Sicherheitsupdates", True),
    "offline": ("Host meldet sich nicht mehr", True),
    "online": ("Host wieder erreichbar", True),
    "reboot": ("Neustart erforderlich", False),
    "job_failed": ("Job fehlgeschlagen", True),
    "container_problem": ("Container-Problem", True),
    "container_recovered": ("Container wieder in Ordnung", True),
    "container_update": ("Container-Image-Update verfügbar", False),
    "new_host": ("Neuer Host registriert", True),
    "admin_added": ("Konto erhält Admin-Rechte", True),
    "user_change": ("Benutzerkonto angelegt/gelöscht", True),
    "ssh_key": ("Neuer SSH-Key hinterlegt", True),
    "port_opened": ("Neuer offener Netzwerk-Port", False),
    "firewall": ("Firewall deaktiviert / Regeln geändert", True),
    "min_version": ("Paket unter Mindestversion", True),
    "account_locked": ("Web-Konto nach Fehlversuchen gesperrt", True),
    "vulnerability": ("Neue bekannte Sicherheitslücke (Distributionsmeldung)", True),
    "cron_added": ("Neuer Cronjob / systemd-Timer", False),
    "update_report": ("Update-Bericht (per Zeitplan)", True),
    "disk_full": ("Festplatte fast voll", True),
    "unit_failed": ("Dienst (systemd) fehlgeschlagen", True),
    "cert_expiring": ("TLS-Zertifikat läuft ab", True),
    "resources": ("Arbeitsspeicher knapp / hohe Last (anhaltend)", True),
    "health_recovered": ("Zustandsproblem behoben", False),
    "rollout_failed": ("Rollout (Wellen) wegen Fehler angehalten", True),
    "security_overdue": ("Sicherheitsupdates zu lange offen", True),
    "backup_failed": ("Backup oder Backup-Kopie fehlgeschlagen", True),
    "backup_ok": ("VM-Sicherung fertig (mit übertragener Menge je VM)", True),
    "backup_check_ok": ("Kopie außer Haus nach fehlgeschlagener Prüfung wieder in Ordnung", True),
    "target_space": ("Sicherungsziel wird voll (Belegung oder Prognose)", True),
    "os_eol": ("Betriebssystem erhält bald keine Sicherheitsupdates mehr", True),
    "mobile_issue": ("iPhone/iPad: iOS veraltet, keine Code-Sperre oder meldet sich nicht", True),
    "rollout_done": ("Rollout (Wellen) fertig", False),
    "vm_backup": ("VM ohne aktuelles Backup (Proxmox)", True),
    "config_changed": ("Wichtige Konfigurationsdatei geändert (sshd, sudoers, passwd …)", True),
    "baseline": ("Sicherheits-Grundschutz verletzt (z. B. Root-Login, Firewall aus)", True),
    "cis_regression": ("CIS-Abgleich: Regel nicht mehr erfüllt (seit dem letzten Abgleich)", True),
    "ip_changed": ("IP-Adresse eines Hosts hat sich geändert", True),
    "vm_unreachable": ("VM ohne Agent (z. B. Windows) antwortet nicht mehr auf Ping", True),
    "vm_reachable": ("VM ohne Agent wieder erreichbar", True),
    "vm_stopped": ("VM läuft unerwartet nicht mehr (weder von syschecker noch in Proxmox ausgeschaltet)", True),
    "vm_running": ("VM läuft wieder", True),
    "proxmox_problem": ("Proxmox: Problem (Node offline, Storage voll, ZFS/Ceph, Quorum, Zertifikat)", True),
    "proxmox_ok": ("Proxmox: Problem behoben", True),
    "restore_test_failed": ("Wiederherstellungstest eines VM-Backups fehlgeschlagen", True),
    "restore_test_ok": ("Wiederherstellungstest eines VM-Backups erfolgreich", False),
    "client_orphaned": ("Client hat sich lange nicht gemeldet (verwaist)", True),
    "device_discovered": ("Neues Gerät im Netz ohne Agent (AD/DHCP)", True),
    "host_security": ("Sicherheitsprotokoll: Admin-Rechte, Protokoll gelöscht, Schadsoftware, viele Fehlanmeldungen", True),
    "vm_moved": ("VM auf anderen Node bzw. in andere Proxmox-Umgebung verschoben", True),
    "vm_move_failed": ("VM verschieben fehlgeschlagen", True),
    "vm_restored": ("VM aus einem Backup wiederhergestellt", True),
    "vm_restore_failed": ("Wiederherstellung einer VM fehlgeschlagen", True),
    "git_update": ("Git-Projekt: neuer Stand auf dem Server (z. B. GitHub)", True),
    "git_pulled": ("Git-Projekt aktualisiert (pull + Startskript)", True),
    "git_failed": ("Git-Projekt: Abgleich, Pull oder Startskript fehlgeschlagen", True),
    "update_rolled_back": ("Docker-/Git-Update nicht in Ordnung – Snapshot zurückgespielt", True),
    "update_check_failed": ("Funktionsprüfung nach Docker-/Git-Update fehlgeschlagen (nicht zurückgespielt)", True),
    "system_update_available": ("Neue syschecker-Version verfügbar", True),
    "system_update_ok": ("syschecker aktualisiert", True),
    "system_update_failed": ("syschecker-Update fehlgeschlagen", True),
}
SEVERITY = {"security": "critical", "offline": "critical", "job_failed": "warning", "container_problem": "critical",
            "reboot": "warning", "container_update": "info", "online": "ok", "container_recovered": "ok",
            "new_host": "info", "admin_added": "critical", "user_change": "warning", "ssh_key": "warning",
            "port_opened": "warning", "firewall": "critical", "min_version": "critical",
            "account_locked": "warning", "vulnerability": "critical", "cron_added": "warning", "update_report": "info",
            "disk_full": "critical", "unit_failed": "critical", "cert_expiring": "warning", "resources": "warning",
            "health_recovered": "ok", "rollout_failed": "critical", "rollout_done": "ok",
            "security_overdue": "warning", "os_eol": "warning", "mobile_issue": "warning",
            "backup_failed": "critical", "backup_check_ok": "ok",
            "backup_ok": "ok", "target_space": "warning",
            "vm_backup": "warning", "config_changed": "warning",
            "baseline": "warning", "ip_changed": "info", "cis_regression": "warning",
            "vm_unreachable": "critical", "vm_reachable": "ok",
            "vm_stopped": "critical", "vm_running": "ok", "proxmox_problem": "critical", "proxmox_ok": "ok",
            "restore_test_failed": "critical", "restore_test_ok": "ok",
            "client_orphaned": "warning", "device_discovered": "info", "host_security": "critical",
            "vm_moved": "info", "vm_move_failed": "critical", "vm_restored": "ok", "vm_restore_failed": "critical",
            "git_update": "info", "git_pulled": "ok", "git_failed": "critical",
            "update_rolled_back": "critical", "update_check_failed": "critical",
            "system_update_available": "info", "system_update_ok": "ok", "system_update_failed": "critical"}
# Während der Einrichtung einer neuen Maschine (Bauplan) erwartete Zwischenstände – nicht melden
# Nach einem Neustart von syschecker: so lange bleibt ein Host, der sich seit dem Start noch nicht gemeldet hat,
# unbewertet. Agents warten nach Verbindungsfehlern 10 s, 20 s, 40 s … bis 5 min bis zum nächsten Versuch.
STARTUP_GRACE = 330

SETUP_QUIET = {"offline", "online", "reboot", "firewall", "port_opened", "baseline", "security", "security_overdue",
               "unit_failed", "resources", "health_recovered", "min_version", "config_changed", "ssh_key",
               "user_change", "admin_added", "cron_added", "ip_changed", "vulnerability", "container_problem",
               "container_recovered", "disk_full"}
# Ereignisse, die Server und Clients betreffen können: dafür gibt es je Kanal eine zweite Auswahl. „Host meldet sich
# nicht mehr“ fehlt hier absichtlich – Clients gehen ständig aus und an und lösen das nie aus.
CLIENT_EVENTS = ("security", "reboot", "job_failed", "container_problem", "container_recovered", "container_update",
                 "new_host", "admin_added", "user_change", "ssh_key", "port_opened", "firewall", "min_version",
                 "vulnerability", "cron_added", "disk_full", "unit_failed", "cert_expiring", "resources",
                 "health_recovered", "security_overdue", "os_eol", "config_changed", "baseline", "cis_regression",
                 "ip_changed", "host_security")
CLIENT_ONLY = ("client_orphaned", "mobile_issue")           # betreffen nur Clients: eine Auswahl reicht
ICON = {"critical": "🔴", "warning": "🟠", "info": "🔵", "ok": "🟢"}
MAX_ATTEMPTS = 5
BATCH = 50

CHANNELS = {"email": "E-Mail", "slack": "Slack", "teams": "Microsoft Teams", "matrix": "Matrix",
            "telegram": "Telegram", "ntfy": "ntfy", "sms": "SMS-Gateway", "webhook": "Webhook (JSON)"}
# weitere Kanäle: (Feld, Bezeichnung, geheim, Pflicht, Beispiel)
CHANNEL_FIELDS: dict[str, list[tuple[str, str, bool, bool, str]]] = {
    "teams": [("webhook_url", "Workflow-Webhook-URL", True, True, "https://…logic.azure.com/workflows/…")],
    "matrix": [("homeserver", "Homeserver", False, True, "https://matrix.example.org"),
               ("room_id", "Raum-ID", False, True, "!AbCdEf:example.org"),
               ("access_token", "Access-Token des Bot-Kontos", True, True, "syt_…")],
    "telegram": [("bot_token", "Bot-Token", True, True, "123456789:AA…"),
                 ("chat_id", "Chat-ID", False, True, "-1001234567890"),
                 ("api_url", "API-Adresse", False, False, "https://api.telegram.org")],
    "ntfy": [("server", "Server", False, True, "https://ntfy.sh"),
             ("topic", "Thema (Topic)", False, True, "syschecker-a8f3…"),
             ("token", "Zugriffstoken (optional)", True, False, "tk_…")],
    "sms": [("url", "Adresse – Platzhalter {to}, {text}, {key}", False, True,
             "https://sms.example.org/api/v1/sms oder http://router/cgi-bin/sms_send?number={to}&text={text}"),
            ("method", "Methode (GET oder POST, leer = POST)", False, False, "POST"),
            ("body", "Inhalt bei POST – JSON oder Formular mit Platzhaltern (leer = JSON {\"to\", \"text\"})", False, False,
             '{"to": "{to}", "text": "{text}"}'),
            ("header", "Anmelde-Header (optional)", False, False, "Authorization: Bearer {key}"),
            ("key", "API-Schlüssel oder Passwort – für {key}", True, False, ""),
            ("recipients", "Empfänger – Nummern oder Gruppennamen des Gateways, mit Komma", False, True,
             "+4915112345678, Bereitschaft")],
    "webhook": [("url", "URL", False, True, "https://alarm.example.org/syschecker"),
                ("secret", "Signatur-Geheimnis (optional)", True, False, "")],
}
EXTRA_CHANNELS = tuple(CHANNEL_FIELDS)

DEFAULT_CONFIG: dict[str, Any] = {
    "email": {"enabled": False, "host": "", "port": 587, "security": "starttls", "username": "", "password": "",
              "sender": "", "recipients": [], "to_admins": False},
    "slack": {"enabled": False, "webhook_url": ""},
    **{ch: {"enabled": False, **{f[0]: "" for f in fields}} for ch, fields in CHANNEL_FIELDS.items()},
    "events": {k: v[1] for k, v in EVENTS.items()},
    "public_url": "",
    "route_mode": "both",          # both | team (siehe teams.py)
}


def load_config(db: Database) -> dict:
    raw = db.get_setting("notify_config")
    cfg = json.loads(json.dumps(DEFAULT_CONFIG))
    if raw:
        stored = json.loads(raw)
        for key, value in stored.items():
            if isinstance(value, dict) and isinstance(cfg.get(key), dict):
                cfg[key].update(value)
            else:
                cfg[key] = value
    return cfg


def channel_events(cfg: dict, channel: str) -> dict:
    """Ereignisse eines Kanals. Ohne eigene Auswahl: E-Mail/Slack die gemeinsame Liste cfg["events"], neue Kanäle
    die Voreinstellung."""
    own = (cfg.get(channel) or {}).get("events")
    preset = {k: v[1] for k, v in EVENTS.items()}
    if channel == "sms":                 # SMS kosten und stören: ohne eigene Auswahl nur Kritisches
        preset = {k: on and SEVERITY.get(k) == "critical" for k, on in preset.items()}
    if isinstance(own, dict):            # Ereignisse, die es beim Speichern noch nicht gab: Voreinstellung statt stumm
        return {**preset, **own}
    return cfg["events"] if channel in ("email", "slack") else preset


def client_events(cfg: dict, channel: str) -> dict:
    """Auswahl eines Kanals für Meldungen von Clients. Solange nichts Eigenes gespeichert ist: wie für Server."""
    base = channel_events(cfg, channel)
    own = (cfg.get(channel) or {}).get("client_events")
    own = own if isinstance(own, dict) else {}
    return {k: bool(own.get(k, base.get(k, False))) for k in CLIENT_EVENTS}


def wants(cfg: dict, channel: str, kind: str | None, client: bool = False) -> bool:
    """Meldet dieser Kanal das Ereignis – für einen Client bzw. einen Server?"""
    if not kind:
        return True
    if client and kind in CLIENT_EVENTS:
        return client_events(cfg, channel)[kind]
    return bool(channel_events(cfg, channel).get(kind, False))


def missing(cfg: dict, channel: str) -> list[str]:
    """Pflichtfelder eines weiteren Kanals, die noch fehlen (leer = eingerichtet)."""
    conf = cfg.get(channel) or {}
    return [label for key, label, _, required, _ in CHANNEL_FIELDS.get(channel, []) if required and not conf.get(key)]


def active(cfg: dict, channel: str) -> bool:
    """Kanal eingeschaltet und vollständig eingerichtet."""
    conf = cfg.get(channel) or {}
    if channel in ("email", "slack"):
        return bool(conf.get("enabled"))
    return bool(conf.get("enabled")) and not missing(cfg, channel)


def save_config(db: Database, cfg: dict) -> None:
    db.set_setting("notify_config", json.dumps(cfg))


# --------------------------------------------------------------------------
# Transporte
# --------------------------------------------------------------------------

def send_email(cfg: dict, recipients: list[str], subject: str, body: str,
               attachments: list[tuple[str, bytes, str]] | None = None, html: str | None = None) -> None:
    """body: Text; html (optional): dieselbe Nachricht gestaltet – das Mailprogramm zeigt, was es kann."""
    if not recipients:
        raise ValueError("Keine Empfänger konfiguriert")
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = cfg.get("sender") or cfg.get("username") or "syschecker@localhost"
    msg["To"] = ", ".join(recipients)
    msg.set_content(body)
    if html:
        msg.add_alternative(html, subtype="html")
    for name, data, mime in attachments or []:
        maintype, subtype = mime.split("/", 1)
        msg.add_attachment(data, maintype=maintype, subtype=subtype, filename=name)
    host, port = cfg.get("host"), int(cfg.get("port") or 25)
    security = cfg.get("security") or "starttls"
    context = tlsctx.context()
    if security == "ssl":
        server: smtplib.SMTP = smtplib.SMTP_SSL(host, port, timeout=30, context=context)
    else:
        server = smtplib.SMTP(host, port, timeout=30)
    try:
        if security == "starttls":
            server.starttls(context=context)
        if cfg.get("username"):
            server.login(cfg["username"], cfg.get("password") or "")
        server.send_message(msg)
    finally:
        try:
            server.quit()
        except Exception:
            pass


def send_slack(webhook_url: str, text: str) -> None:
    if not webhook_url.startswith("https://") and not webhook_url.startswith("http://"):
        raise ValueError("Ungültige Webhook-URL")
    req = urllib.request.Request(webhook_url, data=json.dumps({"text": text}).encode("utf-8"),
                                 headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(req, timeout=30, context=tlsctx.context()) as resp:
        if resp.status >= 300:
            raise RuntimeError(f"Slack antwortet mit HTTP {resp.status}")


def _post(url: str, payload: bytes, headers: dict, method: str = "POST") -> None:
    if not url.startswith(("https://", "http://")):
        raise ValueError("Ungültige URL")
    req = urllib.request.Request(url, data=payload, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=30, context=tlsctx.context()) as resp:
        if resp.status >= 300:
            raise RuntimeError(f"HTTP {resp.status}")


def _worst(items: list[dict]) -> str:
    order = ["critical", "warning", "info", "ok"]
    return min((i.get("severity") or "info" for i in items), key=lambda s: order.index(s) if s in order else 2)


def _item_tr(items: list[dict]):
    """Übersetzer für die festen Wörter (Stufe, „Maschine öffnen“) in der Sprache, die die Zustellung mitgibt."""
    lang = items[0].get("lang") if items else None
    return (lambda x: i18n.t(x, lang)) if lang else (lambda x: x)


def send_teams(conf: dict, subject: str, body: str, items: list[dict]) -> None:
    """Microsoft Teams über einen Workflow „Post to a channel when a webhook request is received“ (Adaptive Card)."""
    if items:                                        # aus den Meldungen: Stufe, Maschine, was passiert ist, Link
        card = teams_card(items, tr=_item_tr(items))
    else:
        card = {"type": "AdaptiveCard", "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                "version": "1.4", "body": [{"type": "TextBlock", "text": subject, "weight": "Bolder", "size": "Medium",
                                            "wrap": True},
                                           {"type": "TextBlock", "text": body.replace("\n", "\n\n"), "wrap": True}]}
    payload = {"type": "message", "attachments": [{"contentType": "application/vnd.microsoft.card.adaptive",
                                                   "contentUrl": None, "content": card}]}
    _post(conf["webhook_url"], json.dumps(payload).encode(), {"Content-Type": "application/json"})


def send_matrix(conf: dict, subject: str, body: str, items: list[dict]) -> None:
    """Matrix: Nachricht in einen Raum (Client-Server-API, Access-Token eines Bot-Kontos, das im Raum ist)."""
    txn = f"syschecker-{time.time_ns()}"
    url = (f"{conf['homeserver'].rstrip('/')}/_matrix/client/v3/rooms/{quote(conf['room_id'], safe='')}"
           f"/send/m.room.message/{txn}")
    payload = (matrix_compose(items, tr=_item_tr(items)) if items      # wie Telegram: Stufe und Maschine zuerst
               else {"msgtype": "m.text", "body": f"{subject}\n{body}"})  # Testnachricht: einfacher Text
    _post(url, json.dumps(payload).encode(), {"Content-Type": "application/json",
                                              "Authorization": f"Bearer {conf['access_token']}"}, method="PUT")


def send_telegram(conf: dict, subject: str, body: str, items: list[dict]) -> None:
    """Telegram: Bot schreibt in einen Chat/eine Gruppe (Bot muss Mitglied sein)."""
    base = (conf.get("api_url") or "https://api.telegram.org").rstrip("/")
    url, headers = f"{base}/bot{conf['bot_token']}/sendMessage", {"Content-Type": "application/json"}
    if not items:                                    # Testnachricht: einfacher Text
        payload = {"chat_id": conf["chat_id"], "text": f"{subject}\n{body}"[:4000], "disable_web_page_preview": True}
        _post(url, json.dumps(payload).encode(), headers)
        return
    html, plain = telegram_compose(items, tr=_item_tr(items))
    try:                                             # formatiert (fett, kursiv, Link zur Maschine)
        _post(url, json.dumps({"chat_id": conf["chat_id"], "text": html, "parse_mode": "HTML",
                               "disable_web_page_preview": True}).encode(), headers)
    except urllib.error.HTTPError as e:              # Formatierung abgelehnt (z. B. Link): dieselbe Nachricht als Text
        if e.code != 400:
            raise
        _post(url, json.dumps({"chat_id": conf["chat_id"], "text": plain,
                               "disable_web_page_preview": True}).encode(), headers)


NTFY_PRIORITY = {"critical": "5", "warning": "4", "info": "3", "ok": "2"}
NTFY_TAGS = {"critical": "rotating_light", "warning": "warning", "info": "information_source", "ok": "white_check_mark"}


def send_ntfy(conf: dict, subject: str, body: str, items: list[dict]) -> None:
    """ntfy (ntfy.sh oder eigener Server): Push aufs Handy, Priorität nach dem schwersten Ereignis."""
    sev = _worst(items) if items else "info"
    if items:                                        # JSON: Titel, Text, Tippen öffnet die Maschine, Knopf
        msg = ntfy_compose(items, tr=_item_tr(items))
        msg.update(topic=conf["topic"], priority=int(NTFY_PRIORITY[sev]), tags=[NTFY_TAGS[sev]])
        headers = {"Content-Type": "application/json"}
        if conf.get("token"):
            headers["Authorization"] = f"Bearer {conf['token']}"
        _post(conf["server"].rstrip("/") + "/", json.dumps(msg, ensure_ascii=False).encode(), headers)
        return
    # HTTP-Header sind latin-1: Titel mit Umlauten per RFC 2047 (ntfy versteht das)
    headers = {"Title": "=?UTF-8?B?" + base64.b64encode(subject.encode()).decode() + "?=",
               "Priority": NTFY_PRIORITY[sev], "Tags": NTFY_TAGS[sev], "Content-Type": "text/plain; charset=utf-8"}
    if conf.get("token"):
        headers["Authorization"] = f"Bearer {conf['token']}"
    _post(f"{conf['server'].rstrip('/')}/{quote(conf['topic'], safe='')}", body.encode("utf-8"), headers)


SMS_NUMBER_RE = re.compile(r"^\+?[0-9][0-9 ()/.-]{4,24}$")
SMS_GROUP_RE = re.compile(r"^[\w .&()-]{1,80}$")
SMS_MAX = 300                     # Zeichen je Meldung (2 SMS); längere Texte werden gekürzt
SMS_PLACEHOLDERS = ("to", "text", "subject", "key")


def sms_recipients(value: str) -> list[str]:
    """„+49 151 …, Bereitschaft“ -> ["+49151…", "Bereitschaft"]: Nummern (vereinheitlicht) oder Namen, die das Gateway
    selbst auflöst (z. B. Empfängergruppen). Ungültiges -> ValueError."""
    out = []
    for part in re.split(r"[,;\n]", str(value or "")):
        part = part.strip()
        if not part:
            continue
        if SMS_NUMBER_RE.match(part):
            out.append(re.sub(r"[ ()/.-]", "", part))
        elif SMS_GROUP_RE.match(part):
            out.append(part)
        else:
            raise ValueError(f"SMS: Empfänger „{part[:40]}“ ist weder Nummer noch Gruppenname")
    return out


def sms_text(subject: str, body: str) -> str:
    """Kurz und ohne Emoji (die machen aus einer SMS mit 160 Zeichen eine mit 70): Betreff, dann die ersten Zeilen."""
    lines = [_plain(x) for x in str(body or "").splitlines()]
    text = _plain(subject) + ("\n" + "\n".join(x for x in lines if x) if body else "")
    return text if len(text) <= SMS_MAX else text[:SMS_MAX - 1].rstrip() + "…"


# Zeichen außerhalb des SMS-Standardalphabets (GSM 7 bit) machen aus einer SMS mit 160 Zeichen eine mit 70 –
# typografische Zeichen deshalb durch die einfachen ersetzen, Emoji/Symbole weglassen.
_GSM_SWAP = str.maketrans({"–": "-", "—": "-", "„": '"', "“": '"', "”": '"', "‚": "'", "‘": "'", "’": "'",
                           "…": "...", "·": "-", "×": "x", "\u00a0": " ", "\u202f": " "})


def _plain(t: str) -> str:
    """Ohne Emoji/Symbole, typografische Zeichen vereinfacht (SMS bleibt bei 160 Zeichen), Leerraum zusammengefasst."""
    t = "".join(ch for ch in str(t or "").translate(_GSM_SWAP) if ord(ch) < 0x2190 or ch == "€")
    return re.sub(r"[ \t]+", " ", t).strip()


# Stufe vorn in der SMS – so steht zuerst, wie dringend es ist
SMS_LEVEL = {"critical": "KRITISCH", "warning": "Warnung", "info": "Info", "ok": "OK"}


def summary_lines(items: list[dict], tr=lambda x: x, level: bool = False) -> list[str]:
    """Meldungen kurz zusammengefasst, das Wichtigste zuerst: gleiche Meldung auf mehreren Maschinen in einer Zeile
    („offline: web01, db02“), sonst der Titel („web01: Container app – gestoppt“). Ohne Links. level: Stufe davor
    („KRITISCH offline: web01, db02“)."""
    order = ["critical", "warning", "info", "ok"]
    groups: dict[tuple, dict] = {}
    for i in sorted(items, key=lambda i: order.index(i.get("severity")) if i.get("severity") in order else 9):
        title = re.sub(r"^\[syschecker\]\s*", "", tr(i.get("title") or ""))
        host = i.get("hostname") or ""
        sev = i.get("severity") or ""
        if host and title.startswith(host + ": "):
            g = groups.setdefault((i.get("kind"), sev, title[len(host) + 2:]), {"hosts": []})
            if host not in g["hosts"]:
                g["hosts"].append(host)
        else:
            groups.setdefault(("", sev, title), {"hosts": []})
    out = []
    for (_, sev, label), g in groups.items():
        hosts = g["hosts"]
        line = f"{hosts[0]}: {label}" if len(hosts) == 1 else f"{label}: {', '.join(hosts)}" if hosts else label
        out.append(f"{tr(SMS_LEVEL[sev])} {line}" if level and sev in SMS_LEVEL else line)
    return out


def sms_compose(items: list[dict], tr=lambda x: x) -> str:
    """SMS-Text aus den Meldungen: wie dringend, wo, was passiert ist – kein Link, kein doppelter Titel.
    Eine Meldung: „[syschecker] Warnung: web01“, darunter die Meldung und ihre Details. Mehrere: Anzahl, dann je Zeile
    Stufe und Meldung (gleiche zusammengefasst). Passt nicht alles in SMS_MAX, steht am Ende, wie viele noch fehlen."""
    if len(items) == 1:
        i = items[0]
        title = _plain(re.sub(r"^\[syschecker\]\s*", "", tr(i.get("title") or "")))
        body = " ".join(_plain(x) for x in tr(i.get("body") or "").splitlines() if _plain(x))
        head = "[syschecker]"
        if i.get("severity") in SMS_LEVEL:
            head += " " + _plain(tr(SMS_LEVEL[i["severity"]]))
        host = _plain(i.get("hostname") or "")
        if host and title.startswith(host + ": "):
            head += f": {host}"
            title = title[len(host) + 2:]
        return sms_text(head + "\n" + title, body if body and body != title else "")
    lines = [_plain(x) for x in summary_lines(items, tr, level=True)]
    text = f"[syschecker] {_plain(tr(f'{len(items)} Meldungen'))}"
    for n, line in enumerate(lines):
        rest = len(lines) - n - 1
        more = f"\n{_plain(tr(f'… und {rest} weitere'))}" if rest else ""
        if len(text) + 1 + len(line) + len(more) > SMS_MAX:
            if len(text) + 1 + len(line) <= SMS_MAX and not rest:
                text += "\n" + line
            else:
                text += "\n" + _plain(tr(f"… und {len(lines) - n} weitere"))
            break
        text += "\n" + line
    return text if len(text) <= SMS_MAX else text[:SMS_MAX - 1].rstrip() + "…"


EMAIL_COLOR = {"critical": "#c62828", "warning": "#b25e00", "info": "#1565c0", "ok": "#2e7d32"}
EMAIL_ORDER = ("critical", "warning", "info", "ok")


def _split_host(item: dict, title: str) -> tuple[str, str]:
    """„web01: offline“ -> ("web01", "offline"); ohne Maschine ("", Titel)."""
    host = item.get("hostname") or ""
    if host and title.startswith(host + ": "):
        return host, title[len(host) + 2:]
    return "", title


def message_parts(items: list[dict], public_url: str = "", tr=lambda x: x, tz=None) -> dict:
    """Gemeinsame Aufbereitung für E-Mail, Slack, Teams, Matrix, Telegram, ntfy und Webhook: je Meldung Stufe,
    Maschine, was passiert ist, Details, Zeitpunkt und Link; nach Dringlichkeit sortiert und gruppiert, dazu
    Überschrift und Betreff."""
    from . import usertz
    tz = tz or usertz.current()
    public_url = (public_url or "").rstrip("/")
    rows = []
    for i in items:
        title = re.sub(r"^\[syschecker\]\s*", "", tr(i.get("title") or ""))
        host, what = _split_host(i, title)
        body = tr(i.get("body") or "").strip()
        rows.append({"sev": i.get("severity") if i.get("severity") in EMAIL_COLOR else "info", "host": host,
                     "what": what, "body": "" if body == what else body,
                     "when": usertz.fmt(i.get("ts"), "%d.%m.%Y %H:%M", tz, "") if i.get("ts") else "",
                     "link": i.get("link") or (f"{public_url}/hosts/{i['host_id']}" if public_url and i.get("host_id")
                                               else "")})
    rows.sort(key=lambda r: EMAIL_ORDER.index(r["sev"]))
    level = lambda sev: tr(SMS_LEVEL.get(sev, "Info"))
    if len(rows) == 1:
        r = rows[0]
        head = f"{level(r['sev'])}: {r['host']}" if r["host"] else level(r["sev"])
        subject = f"[syschecker] {head} – {r['what']}" if r["host"] else f"[syschecker] {head}: {r['what']}"
    else:
        head = tr(f"{len(rows)} Meldungen")
        if rows[0]["sev"] == "critical":                    # Dringendes gehört auch bei mehreren nach vorn
            head = f"{level('critical')}: {head}"
        subject = f"[syschecker] {head}: " + "; ".join(summary_lines(items, tr))
    if len(subject) > 200:
        subject = subject[:199].rstrip(" ,;") + "…"
    groups = [(sev, [r for r in rows if r["sev"] == sev]) for sev in EMAIL_ORDER]
    return {"rows": rows, "groups": [(sev, g) for sev, g in groups if g], "head": head, "subject": subject,
            "zone": usertz.label(tz), "public_url": public_url}


def email_compose(items: list[dict], public_url: str = "", tr=lambda x: x, tz=None) -> tuple[str, str, str]:
    """E-Mail wie die SMS aufgebaut – Stufe und Maschine zuerst, darunter, was passiert ist, Details, Zeitpunkt und
    Link zur Maschine; mehrere Meldungen nach Dringlichkeit gruppiert. -> (Betreff, Text, HTML). Das HTML kommt ohne
    externe Inhalte aus (keine Schriften, Bilder oder Stylesheets aus dem Netz)."""
    m = message_parts(items, public_url, tr, tz)
    rows, groups, head, subject, zone, public_url = (m["rows"], m["groups"], m["head"], m["subject"], m["zone"],
                                                     m["public_url"])
    level = lambda sev: tr(SMS_LEVEL.get(sev, "Info"))

    # Text
    lines = [head, ""]
    for sev, g in groups:
        if len(rows) > 1:
            lines += [f"{level(sev).upper()} ({len(g)})", ""]
        for r in g:
            indent = "  " if len(rows) > 1 else ""
            lines.append(indent + (f"{r['host']}: {r['what']}" if len(rows) > 1 and r["host"] else r["what"]))
            lines += [indent + "  " + x if len(rows) > 1 else x for x in r["body"].splitlines() if x.strip()]
            if len(rows) == 1 and (r["when"] or r["link"]):
                lines.append("")
            if r["when"]:
                lines.append(f"{indent}{'  ' if len(rows) > 1 else ''}{tr('Zeitpunkt')}: {r['when']}")
            if r["link"]:
                lines.append(f"{indent}{'  ' if len(rows) > 1 else ''}{tr('Maschine')}: {r['link']}")
            lines.append("")
    lines.append(f"-- \nsyschecker{' · ' + public_url if public_url else ''} · {tr('Zeiten')}: {zone}")
    text = "\n".join(lines)

    # HTML (Tabellen und Stile im Element – so zeigen es auch Outlook und Webmailer)
    e = htmllib.escape
    font = "-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif"
    cards = []
    for sev, g in groups:
        color = EMAIL_COLOR[sev]
        if len(rows) > 1:
            cards.append(f'<tr><td style="padding:18px 24px 6px;font-size:12px;font-weight:600;color:{color};'
                         f'letter-spacing:.04em">{e(level(sev).upper())} ({len(g)})</td></tr>')
        for r in g:
            meta = []
            if r["when"]:
                meta.append(e(r["when"]))
            if r["link"]:
                meta.append(f'<a href="{e(r["link"], quote=True)}" style="color:#1565c0;text-decoration:none">'
                            f'{e(tr("Maschine öffnen"))}</a>')
            # Stufe steht in der Überschrift (eine Meldung) bzw. der Gruppe, die Maschine bei mehreren in der Karte
            host_html = (f'<div style="font-size:13px;font-weight:600;color:#1f2328;margin-bottom:4px">{e(r["host"])}'
                         f'</div>' if r["host"] and len(rows) > 1 else "")
            cards.append(
                f'<tr><td style="padding:6px 24px"><table role="presentation" width="100%" cellpadding="0" '
                f'cellspacing="0" style="border-collapse:collapse;border-left:4px solid {color};background:#fafbfc">'
                f'<tr><td style="padding:10px 14px">'
                f'{host_html}<div style="font-size:15px;line-height:1.45;color:#1f2328">{e(r["what"])}</div>'
                + (f'<div style="font-size:13px;line-height:1.45;color:#57606a;margin-top:4px;white-space:pre-line">'
                   f'{e(r["body"])}</div>' if r["body"] else "")
                + (f'<div style="font-size:12px;color:#8c959f;margin-top:6px">{" · ".join(meta)}</div>' if meta else "")
                + '</td></tr></table></td></tr>')
    top = EMAIL_COLOR[groups[0][0]] if groups else EMAIL_COLOR["info"]
    footer = "syschecker" + (f' · <a href="{e(public_url, quote=True)}" style="color:#8c959f">{e(public_url)}</a>'
                             if public_url else "") + f" · {e(tr('Zeiten'))}: {e(zone)}"
    html = (f'<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width">'
            f'<meta name="color-scheme" content="light"><title>{e(subject)}</title></head>'
            f'<body style="margin:0;padding:0;background:#f3f4f6">'
            f'<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:#f3f4f6">'
            f'<tr><td align="center" style="padding:24px 12px">'
            f'<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="max-width:640px;'
            f'background:#ffffff;border-radius:8px;border-top:4px solid {top};font-family:{font}">'
            f'<tr><td style="padding:20px 24px 4px;font-size:12px;color:#8c959f">syschecker</td></tr>'
            f'<tr><td style="padding:0 24px 8px;font-size:20px;font-weight:600;color:#1f2328">{e(head)}</td></tr>'
            + "".join(cards)
            + f'<tr><td style="padding:18px 24px 20px;font-size:12px;color:#8c959f">{footer}</td></tr>'
            f'</table></td></tr></table></body></html>')
    return subject, text, html


TEAMS_COLOR = {"critical": "Attention", "warning": "Warning", "info": "Accent", "ok": "Good"}
TEAMS_STYLE = {"critical": "attention", "warning": "warning", "info": "accent", "ok": "good"}
SLACK_DOT = {"critical": "🔴", "warning": "🟠", "info": "🔵", "ok": "🟢"}


def _slack_esc(t: str) -> str:
    return str(t or "").replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def slack_compose(items: list[dict], public_url: str = "", tr=lambda x: x, tz=None) -> str:
    """Slack-Nachricht wie die E-Mail: fett Stufe und Maschine bzw. Anzahl, darunter je Meldung (bei mehreren nach
    Dringlichkeit gruppiert) was passiert ist, Details, Zeitpunkt und Link zur Maschine."""
    m = message_parts(items, public_url, tr, tz)
    level = lambda sev: tr(SMS_LEVEL.get(sev, "Info"))
    many = len(m["rows"]) > 1
    first = m["groups"][0][0] if m["groups"] else "info"
    out = [f"{SLACK_DOT[first]} *{_slack_esc(m['head'])}*"]
    for sev, g in m["groups"]:
        if many:
            out += ["", f"*{_slack_esc(level(sev).upper())} ({len(g)})*"]
        for r in g:
            line = (f"{SLACK_DOT[sev]} *{_slack_esc(r['host'])}*: " if many and r["host"] else
                    f"{SLACK_DOT[sev]} " if many else "") + _slack_esc(r["what"])
            out.append(line)
            out += [("    " if many else "") + f"_{_slack_esc(x)}_" for x in r["body"].splitlines() if x.strip()]
            meta = [r["when"]] if r["when"] else []
            if r["link"]:
                meta.append(f"<{r['link']}|{_slack_esc(tr('Maschine öffnen'))}>")
            if meta:
                out.append(("    " if many else "") + " · ".join(meta))
    text = "\n".join(out)
    return text if len(text) <= 39000 else text[:38999] + "…"          # Slack: höchstens 40 000 Zeichen


def teams_card(items: list[dict], public_url: str = "", tr=lambda x: x, tz=None) -> dict:
    """Adaptive Card für Microsoft Teams wie die E-Mail: Überschrift in der Farbe der Stufe, je Meldung ein farbig
    umrandeter Kasten (Maschine, was passiert ist, Details, Zeitpunkt) mit Knopf „Maschine öffnen“."""
    m = message_parts(items, public_url, tr, tz)
    level = lambda sev: tr(SMS_LEVEL.get(sev, "Info"))
    many = len(m["rows"]) > 1
    first = m["groups"][0][0] if m["groups"] else "info"
    body: list[dict] = [{"type": "TextBlock", "text": "syschecker", "isSubtle": True, "size": "Small", "spacing": "None"},
                        {"type": "TextBlock", "text": m["head"], "weight": "Bolder", "size": "Large", "wrap": True,
                         "color": TEAMS_COLOR[first], "spacing": "None"}]
    for sev, g in m["groups"][:8]:
        if many:
            body.append({"type": "TextBlock", "text": f"{level(sev).upper()} ({len(g)})", "weight": "Bolder",
                         "size": "Small", "color": TEAMS_COLOR[sev], "spacing": "Medium"})
        for r in g[:20]:
            box: list[dict] = []
            if many and r["host"]:
                box.append({"type": "TextBlock", "text": r["host"], "weight": "Bolder", "wrap": True})
            box.append({"type": "TextBlock", "text": r["what"], "wrap": True, "spacing": "Small" if box else "None"})
            if r["body"]:
                box.append({"type": "TextBlock", "text": r["body"].replace("\n", "\n\n"), "wrap": True,
                            "isSubtle": True, "size": "Small", "spacing": "Small"})
            meta = [r["when"]] if r["when"] else []
            if r["link"] and many:                   # bei einer Meldung steht der Knopf darunter
                meta.append(f"[{tr('Maschine öffnen')}]({r['link']})")
            if meta:
                box.append({"type": "TextBlock", "text": " · ".join(meta), "isSubtle": True, "size": "Small",
                            "spacing": "Small", "wrap": True})
            item = {"type": "Container", "style": TEAMS_STYLE[sev], "bleed": False, "items": box, "spacing": "Small"}
            if r["link"]:
                item["selectAction"] = {"type": "Action.OpenUrl", "url": r["link"], "title": tr("Maschine öffnen")}
            body.append(item)
        if len(g) > 20:
            body.append({"type": "TextBlock", "text": tr(f"… und {len(g) - 20} weitere"), "isSubtle": True})
    actions = []
    links = [r["link"] for r in m["rows"] if r["link"]]
    if len(links) == 1:
        actions.append({"type": "Action.OpenUrl", "title": tr("Maschine öffnen"), "url": links[0]})
    elif m["public_url"]:
        actions.append({"type": "Action.OpenUrl", "title": tr("syschecker öffnen"), "url": m["public_url"]})
    card = {"type": "AdaptiveCard", "$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "version": "1.4",
            "msteams": {"width": "Full"}, "body": body}
    if actions:
        card["actions"] = actions
    return card


def _chat_lines(items: list[dict], public_url: str = "", tr=lambda x: x, tz=None,
                pad_html: str = "    ") -> tuple[list[str], list[str]]:
    """Zeilen für Chat-Nachrichten (Telegram, Matrix) wie Slack: fett Stufe und Maschine bzw. Anzahl, je Meldung was
    passiert ist, Details kursiv, Zeitpunkt und Link zur Maschine, mehrere nach Dringlichkeit gruppiert.
    -> (HTML-Zeilen, dieselben Zeilen als Text)."""
    m = message_parts(items, public_url, tr, tz)
    level = lambda sev: tr(SMS_LEVEL.get(sev, "Info"))
    e = lambda t: htmllib.escape(str(t or ""), quote=False)
    many = len(m["rows"]) > 1
    first = m["groups"][0][0] if m["groups"] else "info"
    html, plain = [f"{SLACK_DOT[first]} <b>{e(m['head'])}</b>"], [f"{SLACK_DOT[first]} {m['head']}"]
    for sev, g in m["groups"]:
        if many:
            html += ["", f"<b>{e(level(sev).upper())} ({len(g)})</b>"]
            plain += ["", f"{level(sev).upper()} ({len(g)})"]
        pad, padh = ("    ", pad_html) if many else ("", "")
        for r in g:
            dot = f"{SLACK_DOT[sev]} " if many else ""
            html.append(dot + (f"<b>{e(r['host'])}</b>: " if many and r["host"] else "") + e(r["what"]))
            plain.append(dot + (f"{r['host']}: " if many and r["host"] else "") + r["what"])
            for x in (x for x in r["body"].splitlines() if x.strip()):
                html.append(f"{padh}<i>{e(x)}</i>")
                plain.append(pad + x)
            meta_h = [e(r["when"])] if r["when"] else []
            meta_p = [r["when"]] if r["when"] else []
            if r["link"]:
                meta_h.append(f'<a href="{htmllib.escape(r["link"], quote=True)}">{e(tr("Maschine öffnen"))}</a>')
                meta_p.append(r["link"])
            if meta_h:
                html.append(padh + " · ".join(meta_h))
                plain.append(pad + " · ".join(meta_p))
    return html, plain


def telegram_compose(items: list[dict], public_url: str = "", tr=lambda x: x, tz=None) -> tuple[str, str]:
    """Telegram wie Slack: fett Stufe und Maschine bzw. Anzahl, je Meldung was passiert ist, Details, Zeitpunkt und
    Link zur Maschine, mehrere nach Dringlichkeit gruppiert. -> (HTML für parse_mode, dieselbe Nachricht als Text)."""
    html, plain = _chat_lines(items, public_url, tr, tz)
    h, p = "\n".join(html), "\n".join(plain)
    if len(h) > 4000:                                 # Telegram: höchstens 4096 Zeichen – ohne Formatierung kürzen
        h = htmllib.escape(p[:3990], quote=False) + "…"
    return h, (p if len(p) <= 4000 else p[:3999] + "…")


def matrix_compose(items: list[dict], public_url: str = "", tr=lambda x: x, tz=None) -> dict:
    """Matrix-Nachricht wie Telegram: formatiert (org.matrix.custom.html, Zeilen mit <br>) und als Text für Programme,
    die kein HTML zeigen."""
    html, plain = _chat_lines(items, public_url, tr, tz, pad_html="&nbsp;&nbsp;&nbsp;&nbsp;")
    h, p = "<br>".join(html), "\n".join(plain)
    if len(h) > 30000:                                # Matrix: Ereignis höchstens 64 KB – ohne Formatierung kürzen
        h = htmllib.escape(p[:29990], quote=False).replace("\n", "<br>") + "…"
    return {"msgtype": "m.text", "body": p if len(p) <= 30000 else p[:29999] + "…",
            "format": "org.matrix.custom.html", "formatted_body": h}


def _base_from(items: list[dict]) -> str:
    """Adresse des Servers aus dem Link einer Meldung (…/hosts/<id>), wenn die Zustellung keine eigene mitgibt."""
    link = next((i.get("link") for i in items if i.get("link")), "")
    return link.rsplit("/hosts/", 1)[0] if "/hosts/" in link else ""


def webhook_payload(items: list[dict], public_url: str = "", tr=lambda x: x, tz=None) -> dict:
    """JSON für den Webhook, aufgebaut wie die E-Mail: subject und text wie dort, title = Stufe und Maschine bzw.
    Anzahl; je Ereignis zusätzlich level, host, what, details, time (ISO 8601, UTC) und link."""
    from datetime import datetime, timezone
    subject, text, _ = email_compose(items, public_url, tr, tz)
    m = message_parts(items, public_url, tr, tz)
    events = []
    for i in items:
        title = re.sub(r"^\[syschecker\]\s*", "", tr(i.get("title") or ""))
        host, what = _split_host(i, title)
        body = tr(i.get("body") or "").strip()
        sev = i.get("severity") if i.get("severity") in EMAIL_COLOR else "info"
        ts = i.get("ts")
        events.append({**{k: i.get(k) for k in ("kind", "severity", "title", "body", "host_id", "hostname", "ts")},
                       "level": tr(SMS_LEVEL.get(sev, "Info")), "host": host, "what": what,
                       "details": "" if body == what else body,
                       "time": datetime.fromtimestamp(ts, timezone.utc).isoformat().replace("+00:00", "Z")
                       if isinstance(ts, (int, float)) and ts else None,
                       "link": i.get("link") or (f"{m['public_url']}/hosts/{i['host_id']}"
                                                 if m["public_url"] and i.get("host_id") else "")})
    return {"source": "syschecker", "subject": subject, "title": m["head"], "text": text,
            "severity": _worst(items), "events": events}


def ntfy_compose(items: list[dict], public_url: str = "", tr=lambda x: x, tz=None) -> dict:
    """ntfy-Nachricht: Titel = Stufe und Maschine bzw. Anzahl; Text = was passiert ist, Details, Zeitpunkt (mehrere nach
    Dringlichkeit gruppiert); Tippen öffnet die Maschine (bzw. syschecker), Knopf „Maschine öffnen“."""
    m = message_parts(items, public_url, tr, tz)
    level = lambda sev: tr(SMS_LEVEL.get(sev, "Info"))
    many = len(m["rows"]) > 1
    lines = []
    for sev, g in m["groups"]:
        if many:
            if lines:
                lines.append("")
            lines.append(f"{level(sev).upper()} ({len(g)})")
        for r in g:
            if many:
                detail = " – ".join(x.strip() for x in r["body"].splitlines() if x.strip())
                lines.append(f"• {r['host'] + ': ' if r['host'] else ''}{r['what']}{' – ' + detail if detail else ''}")
            else:
                lines.append(r["what"])
                lines += [x for x in r["body"].splitlines() if x.strip()]
                if r["when"]:
                    lines.append(r["when"])
    msg: dict = {"title": m["head"], "message": "\n".join(lines)[:4000]}
    links = [r["link"] for r in m["rows"] if r["link"]]
    base = m["public_url"] or _base_from(items)
    if len(links) == 1 and not many:
        msg["click"] = links[0]
        msg["actions"] = [{"action": "view", "label": tr("Maschine öffnen"), "url": links[0], "clear": True}]
    elif base:
        msg["click"] = base
        msg["actions"] = [{"action": "view", "label": tr("syschecker öffnen"), "url": base, "clear": True}]
    return msg


def _fill(template: str, values: dict, how: str) -> str:
    """Platzhalter {to}, {text}, {subject}, {key} einsetzen – passend maskiert: url (URL/Formular), json (in einem
    JSON-String) oder raw (Header)."""
    def enc(v: str) -> str:
        if how == "url":
            return quote(v, safe="")
        if how == "json":
            return json.dumps(v, ensure_ascii=False)[1:-1]
        return v.replace("\r", " ").replace("\n", " ")
    out = template
    for name in SMS_PLACEHOLDERS:
        out = out.replace("{" + name + "}", enc(str(values.get(name) or "")))
    return out


def send_sms(conf: dict, subject: str, body: str, items: list[dict]) -> None:
    """SMS über ein beliebiges HTTP-SMS-Gateway: je Empfänger eine Anfrage nach der Vorlage (Adresse, Methode, Inhalt,
    Anmelde-Header) mit den Platzhaltern {to}, {text}, {subject}, {key}. Ohne Inhalt-Vorlage geht bei POST JSON
    {"to": …, "text": …}. Erfolg = HTTP 2xx und kein „ERROR“ im Text (Router wie Teltonika antworten so).
    Ein Idempotency-Key je Meldung und Empfänger verhindert bei Gateways, die ihn kennen, doppelte SMS."""
    recipients = sms_recipients(conf.get("recipients") or "")
    if not recipients:
        raise ValueError("SMS: keine Empfänger eingetragen")
    method = (str(conf.get("method") or "").strip().upper() or "POST")
    text = sms_compose(items) if items else sms_text(subject, body)
    key_src = json.dumps([subject, body, [[i.get(k) for k in ("kind", "host_id", "ts")] for i in items]], default=str)
    errors = []
    for to in recipients:
        values = {"to": to, "text": text, "subject": sms_text(subject, ""), "key": conf.get("key") or ""}
        url = _fill(str(conf["url"]).strip(), values, "url")
        headers = {"User-Agent": "syschecker", "Accept": "application/json, text/plain, */*",
                   "Idempotency-Key": "syschecker-" + hashlib.sha256((key_src + to).encode()).hexdigest()[:40]}
        header = str(conf.get("header") or "").strip()
        if header:
            name, _, value = _fill(header, values, "raw").partition(":")
            headers[name.strip()] = value.strip()
        data = None
        if method == "POST":
            template = str(conf.get("body") or "").strip()
            if not template:
                data = json.dumps({"to": to, "text": text}, ensure_ascii=False).encode()
                headers["Content-Type"] = "application/json; charset=utf-8"
            elif template.startswith(("{", "[")):
                data = _fill(template, values, "json").encode()
                headers["Content-Type"] = "application/json; charset=utf-8"
            else:
                data = _fill(template, values, "url").encode()
                headers["Content-Type"] = "application/x-www-form-urlencoded"
        try:
            if not url.startswith(("https://", "http://")):
                raise ValueError("Ungültige URL")
            req = urllib.request.Request(url, data=data, headers=headers, method=method)
            with urllib.request.urlopen(req, timeout=30, context=tlsctx.context()) as resp:
                answer = resp.read(2000).decode("utf-8", "replace").strip()
            if answer.upper().startswith("ERROR"):
                raise RuntimeError(answer[:200])
        except urllib.error.HTTPError as e:         # Meldung des Gateways weitergeben (Vorwahl, Limit, Anmeldung …)
            raw = e.read(4000).decode("utf-8", "replace").strip()
            try:
                err = json.loads(raw)
                err = err.get("error") if isinstance(err.get("error"), dict) else err
                detail = err.get("message") or err.get("error") or raw[:200]
                fields = err.get("fields")
                if isinstance(fields, dict) and fields:
                    detail = f"{detail} (" + "; ".join(f"{k}: {v}" for k, v in list(fields.items())[:3]) + ")"
            except (ValueError, AttributeError):
                detail = raw[:200] or e.reason
            errors.append(f"{to}: HTTP {e.code}: {detail}")
        except (OSError, RuntimeError, ValueError) as e:
            errors.append(f"{to}: {e}")
    if errors:
        raise RuntimeError("SMS-Gateway – " + "; ".join(errors)[:600])


def send_webhook(conf: dict, subject: str, body: str, items: list[dict]) -> None:
    """Webhook: JSON an eine eigene URL; mit Geheimnis signiert (Header X-Syschecker-Signature: sha256=<HMAC>).
    Mit Meldungen aufgebaut wie die E-Mail (webhook_payload), sonst (Testnachricht) nur Betreff und Text."""
    payload = (webhook_payload(items, _base_from(items), tr=_item_tr(items)) if items else
               {"source": "syschecker", "subject": subject, "title": subject, "text": body, "severity": "info",
                "events": []})
    data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    headers = {"Content-Type": "application/json; charset=utf-8", "User-Agent": "syschecker"}
    if conf.get("secret"):
        headers["X-Syschecker-Signature"] = "sha256=" + hmac.new(conf["secret"].encode(), data,
                                                                 hashlib.sha256).hexdigest()
    _post(conf["url"], data, headers)


TRANSPORTS = {"teams": send_teams, "matrix": send_matrix, "telegram": send_telegram, "ntfy": send_ntfy,
              "sms": send_sms, "webhook": send_webhook}


# --------------------------------------------------------------------------
# Notifier
# --------------------------------------------------------------------------

class Notifier:
    def __init__(self, db: Database, offline_after: int = 1800):
        self.db = db
        self.offline_after = offline_after
        self.active_since = 0.0     # seit wann dieser Server zuhört (Start, Übernahme als Standby); 0 = immer
        self._deferred: dict[tuple, float] = {}   # (Host, Container): Problem während eines erwarteten Ausfalls
        self.lock = threading.Lock()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        # austauschbar für Tests
        self.email_transport = send_email
        self.slack_transport = send_slack
        self.transports = dict(TRANSPORTS)

    # -- Ereignisse erfassen -------------------------------------------------

    def emit(self, kind: str, title: str, body: str = "", host: dict | None = None, severity: str = "",
             vm: tuple | None = None) -> bool:
        """vm: (Umgebung, VMID), wenn es um eine VM geht – ohne Agent bekommt ihr Team die Meldung. severity: die Stufe dieser Meldung, falls sie von der üblichen der Art abweicht (Platte: Warnung oder
        kritisch) – sonst die der Art (SEVERITY)."""
        severity = severity if severity in ICON else SEVERITY.get(kind, "info")
        try:                                   # Syslog/SIEM bekommen jedes Ereignis (auch abgeschaltete, Wartung)
            from . import forward
            forward.event(self.db, kind, severity, title, body, host)
        except Exception:  # noqa: BLE001
            log.exception("Weiterleitung des Ereignisses")
        from .maintenance import active_id
        in_maintenance = bool(host and active_id(self.db, host.get("id")))
        if host and kind in SETUP_QUIET:
            from .drift import setup_phase
            if setup_phase(self.db, host.get("id")):
                return False                                 # neue Maschine wird gerade eingerichtet
        client, vm_ref = self._is_client(host), f"{vm[0]}/{vm[1]}" if vm else ""
        if not in_maintenance:                               # Bereitschaft: Alarm öffnen oder per Entwarnung schließen
            try:
                from . import oncall
                oncall.on_event(self.db, kind, severity, title, body, host, client, vm_ref)
            except Exception:  # noqa: BLE001
                log.exception("Alarm für die Bereitschaft")
        if not in_maintenance:                               # App: Feed, Push, Stream – unabhängig von den Kanälen
            try:
                from . import appdevices
                appdevices.record_event(self.db, kind, severity, title, body, host, client)
            except Exception:  # noqa: BLE001
                log.exception("Ereignis für die App")
        cfg = load_config(self.db)
        if not any(wants(cfg, ch, kind, client) for ch in CHANNELS) and (client or not cfg["events"].get(kind, False)):
            return False
        if in_maintenance:
            return False                                     # Host im Wartungsmodus
        if not any(active(cfg, ch) for ch in CHANNELS) and \
                not ((host or vm) and self.db.one("SELECT 1 FROM teams WHERE slack_webhook != '' OR webhooks_json != '[]' "
                                          "LIMIT 1")):
            return False
        self.db.execute(
            "INSERT INTO notifications(ts, kind, severity, host_id, hostname, title, body, vm_ref, status, attempts) "
            "VALUES(?, ?, ?, ?, ?, ?, ?, ?, 'pending', 0)",
            (now(), kind, severity, (host or {}).get("id"), (host or {}).get("hostname"),
             title, body, vm_ref))
        return True

    def _is_client(self, host: dict | None) -> bool:
        if not host or not host.get("id"):
            return False
        if "role" in host:
            return host["role"] == "client"
        return bool(self.db.one("SELECT 1 AS x FROM hosts WHERE id = ? AND role = 'client'", (host["id"],)))

    def report_events(self, host: dict, events: list[dict]) -> None:
        """Übersetzt die Zustandswechsel aus Database.store_report in Benachrichtigungen."""
        name = host.get("hostname") or host.get("id")
        for e in events:
            kind = e.get("kind")
            if kind == "security":
                pkgs = e.get("packages") or []
                self.emit("security", (f"{name}: 1 neues Sicherheitsupdate" if len(pkgs) == 1 else f"{name}: {len(pkgs)} neue Sicherheitsupdates"),
                          ", ".join(pkgs[:30]) + (" …" if len(pkgs) > 30 else ""), host)
            elif kind == "reboot":
                self.emit("reboot", f"{name}: Neustart erforderlich", "; ".join(e.get("reasons") or []), host)
            elif kind == "container_problem":
                if host.get("id") and expected.host_reason(self.db, host["id"]):
                    self._deferred[(host["id"], e["container"])] = time.time()   # Neustart durch Update/Job: abwarten
                    continue
                self.emit("container_problem", f"{name}: Container {e['container']} – {e['problem']}",
                          f"Image: {e.get('image') or '?'}", host)
            elif kind == "container_recovered":
                if self._deferred.pop((host.get("id"), e["container"]), None):
                    continue                                 # Problem war nur der erwartete Neustart – nie gemeldet
                self.emit("container_recovered", f"{name}: Container {e['container']} läuft wieder", "", host)
            elif kind == "admin_added":
                self.emit("admin_added", f"{name}: Konto {e['user']} hat jetzt Admin-Rechte", "", host)
            elif kind in ("user_added", "user_removed"):
                verb = "angelegt" if kind == "user_added" else "gelöscht"
                self.emit("user_change", f"{name}: Benutzerkonto {e['user']} {verb}", "", host)
            elif kind == "ssh_key_added":
                self.emit("ssh_key", f"{name}: neuer SSH-Key für {e['user']}", e.get("comment") or "", host)
            elif kind == "firewall_status":
                self.emit("firewall", f"{name}: Firewall {e['old']} → {e['new']}",
                          "Achtung: Firewall wurde deaktiviert!" if e.get("disabled") else "", host)
            elif kind == "firewall_rules":
                lines = [f"+ {r}" for r in e.get("added") or []] + [f"- {r}" for r in e.get("removed") or []]
                self.emit("firewall", f"{name}: Firewall-Regeln geändert ({len(lines)})",
                          "\n    ".join(lines[:20]), host)
            elif kind == "port_opened":
                self.emit("port_opened", f"{name}: neuer offener Port {e['port']}",
                          f"Prozess: {e.get('process') or '?'}", host)
            elif kind == "cron_added":
                self.emit("cron_added", f"{name}: neuer Cronjob/Timer", f"{e['schedule']}  {e['entry']}", host)
            elif kind == "ip_changed":
                self.emit("ip_changed", f"{name}: neue IP-Adresse {e['new']}",
                          f"vorher {e['old']} – Ping, SSH-Link und Übersicht nutzen ab jetzt die neue Adresse", host)
            elif kind == "container_update":
                self.emit("container_update", f"{name}: Update für Container {e['container']} verfügbar",
                          f"Image: {e.get('image') or '?'}", host)

    def check_offline(self) -> None:
        """Erkennt Hosts, die offline gegangen bzw. wieder online sind.

        Nach einem Neustart von syschecker (oder der Übernahme als Standby) zählt die Zeit, in der der Server weg
        war, nicht als Schweigen: Agents versuchen es dann nur noch alle 10 s, 20 s, 40 s … bis 5 min. Wer sich
        seit dem Start noch nicht gemeldet hat, bleibt bis STARTUP_GRACE unbewertet – weder „offline“ noch
        „wieder erreichbar“."""
        from .api import offline_reasons
        from .maintenance import active
        t = time.time()
        since = self.active_since
        for h in self.db.query("SELECT id, hostname, last_seen, offline_notified, ping_ok_at, ping_checked_at, "
                               "maintenance_until, role FROM hosts WHERE last_report IS NOT NULL"):
            if active(h):
                continue            # Wartung: weder melden noch merken – ist er danach noch offline, kommt die Meldung
            if since and (h["last_seen"] or 0) < since and t - since <= max(STARTUP_GRACE, self.offline_after):
                continue            # seit dem Start noch nicht gemeldet – die Agents brauchen etwas, bis sie es merken
            reasons = offline_reasons(h, self.offline_after, t, since)
            offline = bool(reasons)
            if offline and not h["offline_notified"] and expected.host_reason(self.db, h["id"], t):
                continue            # von syschecker ausgelöst (Neustart, Update …) – kein Alarm, solange im Zeitfenster
            if offline and not h["offline_notified"]:
                self.db.execute("UPDATE hosts SET offline_notified = 1 WHERE id = ?", (h["id"],))
                self.emit("offline", f"{h['hostname']}: offline", "; ".join(reasons), h)
            elif not offline and h["offline_notified"]:
                self.db.execute("UPDATE hosts SET offline_notified = 0 WHERE id = ?", (h["id"],))
                self.emit("online", f"{h['hostname']}: wieder erreichbar", "", h)

    def check_deferred(self) -> None:
        """Container-Probleme, die während eines Jobs (Update, Git …) auftraten: Ist das Zeitfenster vorbei und der
        Container immer noch nicht in Ordnung, kommt die Meldung jetzt."""
        for (host_id, name) in list(self._deferred):
            if expected.host_reason(self.db, host_id):
                continue
            self._deferred.pop((host_id, name), None)
            ct = self.db.one("SELECT c.problem, c.image, h.id, h.hostname FROM containers c JOIN hosts h ON "
                             "h.id = c.host_id WHERE c.host_id = ? AND c.name = ? AND c.problem != ''",
                             (host_id, name))
            if ct:
                self.emit("container_problem", f"{ct['hostname']}: Container {name} – {ct['problem']}",
                          f"Image: {ct['image'] or '?'}", {"id": ct["id"], "hostname": ct["hostname"]})

    # -- Versand -------------------------------------------------------------

    def _recipients(self, cfg: dict) -> list[str]:
        rcpts = [r.strip() for r in cfg["email"].get("recipients") or [] if r.strip()]
        if cfg["email"].get("to_admins"):
            rcpts += [u["email"] for u in self.db.query(
                "SELECT email FROM users WHERE role = 'admin' AND disabled = 0 AND email != ''")]
        return list(dict.fromkeys(rcpts))

    def _by_language(self, emails: list[str]) -> dict[str, list[str]]:
        """Empfänger nach Sprache: Adressen von Benutzerkonten in deren Sprache, alle anderen (Verteiler, weitere
        Adressen) in der Standardsprache des Servers."""
        default = i18n.default_language(self.db)
        known = {r["email"].lower(): r["language"] for r in self.db.query(
            "SELECT email, language FROM users WHERE email != '' AND disabled = 0")}
        groups: dict[str, list[str]] = {}
        for e in emails:
            lang = known.get(e.lower()) or default
            groups.setdefault(lang if lang in i18n.LANGS else default, []).append(e)
        return groups

    @staticmethod
    def format(items: list[dict], public_url: str = "", lang: str = i18n.DEFAULT) -> tuple[str, str]:
        t = lambda text: i18n.t(text, lang)                     # Meldungen sind deutsch gespeichert
        if len(items) == 1:
            urgent = f"{t(SMS_LEVEL['critical'])}: " if items[0].get("severity") == "critical" else ""
            subject = urgent + t(items[0]["title"])
        else:
            urgent = f"{t(SMS_LEVEL['critical'])}: " if _worst(items) == "critical" else ""
            subject = f"{urgent}{t(f'{len(items)} Meldungen')}: " + "; ".join(summary_lines(items, t))
            if len(subject) > 160:
                subject = subject[:159].rstrip(" ,;") + "…"
        lines = []
        for i in items:
            lines.append(f"{ICON.get(i['severity'], '•')} {t(i['title'])}")
            if i.get("body"):
                lines.append(f"    {t(i['body'])}")
            if public_url and i.get("host_id"):
                lines.append(f"    {public_url}/hosts/{i['host_id']}")
        return f"[syschecker] {subject}", "\n".join(lines)

    def _targets(self, cfg: dict, item: dict, team: dict | None) -> list[tuple[str, str, object]]:
        """Ziele einer Meldung: (Schlüssel, Art, Empfänger/Webhook). Team-Ziele bei Meldungen zu
        Maschinen und VMs mit Team."""
        out = []
        team_targets = []
        kind = item.get("kind")
        client = self._is_client({"id": item.get("host_id")})
        want_email, want_slack = wants(cfg, "email", kind, client), wants(cfg, "slack", kind, client)
        if team:
            from .teams import recipients, webhooks
            emails = recipients(self.db, team)
            if emails and cfg["email"]["enabled"] and want_email:
                team_targets.append((f"team:{team['id']}:email", "email", emails))
            for n, h in enumerate(webhooks(team)):
                want = wants(cfg, h["type"], kind, client)
                if not want:
                    continue
                key = f"team:{team['id']}:slack" if h["type"] == "slack" and n == 0 else f"team:{team['id']}:{h['type']}{n}"
                dest = h["url"] if h["type"] == "slack" else \
                    ({"webhook_url": h["url"]} if h["type"] == "teams" else {"url": h["url"], "secret": ""})
                team_targets.append((key, h["type"], dest))
        only_team = cfg.get("route_mode") == "team" and team_targets
        if not only_team:
            if cfg["email"]["enabled"] and want_email:
                out.append(("email", "email", None))
            if cfg["slack"]["enabled"] and want_slack:
                out.append(("slack", "slack", cfg["slack"]["webhook_url"]))
            for ch in EXTRA_CHANNELS:
                if active(cfg, ch) and wants(cfg, ch, kind, client):
                    out.append((ch, ch, None))
        return out + team_targets

    def deliver_pending(self) -> int:
        """Verschickt alle offenen Benachrichtigungen gebündelt (je Ziel eine Nachricht). Liefert die Anzahl
        vollständig zugestellter Einträge."""
        with self.lock:
            items = self.db.query("SELECT * FROM notifications WHERE status = 'pending' ORDER BY id LIMIT ?",
                                  (BATCH,))
            if not items:
                return 0
            cfg = load_config(self.db)
            from .teams import team_for_vm, team_map
            tmap = team_map(self.db) if any(i.get("host_id") for i in items) else {}
            targets = {i["id"]: self._targets(cfg, i, tmap.get(i.get("host_id")) or team_for_vm(self.db, i.get("vm_ref")))
                       for i in items}
            done: dict[int, set] = {i["id"]: set(filter(None, (i.get("done_channels") or "").split(",")))
                                    for i in items}
            errors = []
            keys: dict[str, tuple[str, object]] = {}
            for tlist in targets.values():
                for key, kind, dest in tlist:
                    keys[key] = (kind, dest)
            default = i18n.default_language(self.db)              # Kanäle: Standardsprache des Servers
            for key, (kind, dest) in keys.items():
                todo = [i for i in items if key not in done[i["id"]] and any(t[0] == key for t in targets[i["id"]])]
                if not todo:
                    continue
                subject, body = self.format(todo, cfg.get("public_url") or "", default)
                try:
                    if kind == "email":                         # E-Mails: je Empfänger in seiner Sprache
                        rcpts = dest if dest is not None else self._recipients(cfg)
                        for lang, group in (self._by_language(rcpts) or {default: rcpts}).items():
                            subj, text, html = email_compose(todo, cfg.get("public_url") or "",
                                                             lambda x, lang=lang: i18n.t(x, lang))
                            self.email_transport(cfg["email"], group, subj, text, html=html)
                    elif kind == "slack":
                        self.slack_transport(dest, slack_compose(todo, cfg.get("public_url") or "",
                                                                 lambda x: i18n.t(x, default)))
                    elif kind == "sms":                      # SMS baut ihren Text aus den Meldungen (übersetzt)
                        self.transports[kind](cfg[kind], subject, body,
                                              [dict(i, title=i18n.t(i["title"], default),
                                                    body=i18n.t(i.get("body") or "", default)) for i in todo])
                    elif kind in ("teams", "matrix", "telegram", "ntfy", "webhook"):   # aus den Meldungen, übersetzt
                        base = (cfg.get("public_url") or "").rstrip("/")
                        self.transports[kind](dest if isinstance(dest, dict) else cfg[kind], subject, body,
                                              [dict(i, title=i18n.t(i["title"], default),
                                                    body=i18n.t(i.get("body") or "", default),
                                                    link=f"{base}/hosts/{i['host_id']}" if base and i.get("host_id")
                                                    else "", lang=default) for i in todo])
                    else:                                    # Team-Webhook bringt seine Ziel-Angaben mit
                        self.transports[kind](dest if isinstance(dest, dict) else cfg[kind], subject, body, todo)
                    for i in todo:
                        done[i["id"]].add(key)
                except Exception as e:  # noqa: BLE001 - Fehler werden protokolliert und erneut versucht
                    label = CHANNELS.get(kind, kind) + (" (Team)" if key.startswith("team:") else "")
                    errors.append(f"{label}: {e}")
            error = "; ".join(errors)[:1000]
            sent = 0
            for i in items:
                need = [t[0] for t in targets[i["id"]]]
                complete = all(k in done[i["id"]] for k in need)
                if complete:
                    sent += 1
                    self.db.execute("UPDATE notifications SET status = ?, sent_at = ?, last_error = ?, "
                                    "attempts = attempts + 1, done_channels = ? WHERE id = ?",
                                    ("sent" if need else "skipped", now(), error, ",".join(sorted(done[i["id"]])),
                                     i["id"]))
                else:
                    # nur fehlgeschlagene Ziele werden erneut versucht – erfolgreiche verschicken nicht doppelt
                    self.db.execute("UPDATE notifications SET attempts = attempts + 1, last_error = ?, "
                                    "done_channels = ?, status = CASE WHEN attempts + 1 >= ? THEN 'failed' "
                                    "ELSE 'pending' END WHERE id = ?",
                                    (error, ",".join(sorted(done[i["id"]])), MAX_ATTEMPTS, i["id"]))
            if errors:
                log.warning("Benachrichtigung teilweise fehlgeschlagen: %s", error)
            return sent

    def send_test(self, channel: str) -> None:
        cfg = load_config(self.db)
        test = lambda lang: (i18n.t("[syschecker] Testnachricht", lang),
                             i18n.t("Wenn du das liest, funktionieren die Benachrichtigungen. 🎉", lang))
        subject, body = test(i18n.default_language(self.db))
        if channel == "email":
            rcpts = self._recipients(cfg)
            if not cfg["email"].get("host"):
                raise ValueError("SMTP-Server fehlt")
            if not rcpts:
                raise ValueError("Kein Empfänger eingetragen")
            for lang, group in self._by_language(rcpts).items():
                self.email_transport(cfg["email"], group, *test(lang))
        elif channel == "slack":
            self.slack_transport(cfg["slack"]["webhook_url"], f"*{subject}*\n{body}")
        elif channel in EXTRA_CHANNELS:
            if missing(cfg, channel):
                raise ValueError(f"{CHANNELS[channel]} ist nicht eingerichtet (fehlt: {', '.join(missing(cfg, channel))})")
            self.transports[channel](cfg[channel], subject, body, [{"severity": "info", "kind": "test",
                                                                   "title": subject, "body": body, "ts": now()}])
        else:
            raise ValueError("Unbekannter Kanal")

    # -- Hintergrund-Thread ----------------------------------------------------

    def run_once(self) -> None:
        try:
            self.check_offline()
            self.check_deferred()
            self.deliver_pending()
            from . import appdevices, apppush
            apppush.deliver(self.db)                         # Apple Push an die App (inhaltsleer)
            # alte Einträge aufräumen
            self.db.execute("DELETE FROM notifications WHERE ts < ? AND status != 'pending'",
                            (now() - 30 * 86400,))
            appdevices.prune(self.db)
        except Exception:  # noqa: BLE001 - Thread darf nicht sterben
            log.exception("Fehler im Benachrichtigungs-Thread")

    def start(self, interval: int = 30) -> None:
        if self._thread:
            return
        self.active_since = time.time()

        def loop():
            was_active = True
            while not self._stop.wait(interval):
                if standby.active():
                    if not was_active:               # gerade als Standby übernommen: ab jetzt zählt das Schweigen
                        self.active_since = time.time()
                    was_active = True
                    self.run_once()
                else:
                    was_active = False

        self._thread = threading.Thread(target=loop, name="syschecker-notify", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=5)
            self._thread = None
