"""Benachrichtigungen per E-Mail (SMTP) und Slack (Incoming Webhook).

Ereignisse werden in der Tabelle `notifications` gesammelt und von einem Hintergrund-Thread
gebündelt verschickt (eine Nachricht je Kanal und Durchlauf), mit Wiederholung bei Fehlern.
"""

from __future__ import annotations

import json
import logging
import smtplib
import threading
import urllib.request
from email.message import EmailMessage
from typing import Any

from . import tlsctx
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
    "os_eol": ("Betriebssystem erhält bald keine Sicherheitsupdates mehr", True),
    "rollout_done": ("Rollout (Wellen) fertig", False),
    "vm_backup": ("VM ohne aktuelles Backup (Proxmox)", True),
    "config_changed": ("Wichtige Konfigurationsdatei geändert (sshd, sudoers, passwd …)", True),
    "baseline": ("Sicherheits-Grundschutz verletzt (z. B. Root-Login, Firewall aus)", True),
    "ip_changed": ("IP-Adresse eines Hosts hat sich geändert", True),
    "vm_unreachable": ("VM ohne Agent (z. B. Windows) antwortet nicht mehr auf Ping", True),
    "vm_reachable": ("VM ohne Agent wieder erreichbar", True),
    "proxmox_problem": ("Proxmox: Problem (Node offline, Storage voll, ZFS/Ceph, Quorum, Zertifikat)", True),
    "proxmox_ok": ("Proxmox: Problem behoben", True),
    "restore_test_failed": ("Wiederherstellungstest eines VM-Backups fehlgeschlagen", True),
    "restore_test_ok": ("Wiederherstellungstest eines VM-Backups erfolgreich", False),
}
SEVERITY = {"security": "critical", "offline": "critical", "job_failed": "warning", "container_problem": "critical",
            "reboot": "warning", "container_update": "info", "online": "ok", "container_recovered": "ok",
            "new_host": "info", "admin_added": "critical", "user_change": "warning", "ssh_key": "warning",
            "port_opened": "warning", "firewall": "critical", "min_version": "critical",
            "account_locked": "warning", "vulnerability": "critical", "cron_added": "warning", "update_report": "info",
            "disk_full": "critical", "unit_failed": "critical", "cert_expiring": "warning", "resources": "warning",
            "health_recovered": "ok", "rollout_failed": "critical", "rollout_done": "ok",
            "security_overdue": "warning", "os_eol": "warning", "backup_failed": "critical",
            "vm_backup": "warning", "config_changed": "warning",
            "baseline": "warning", "ip_changed": "info",
            "vm_unreachable": "critical", "vm_reachable": "ok", "proxmox_problem": "critical", "proxmox_ok": "ok",
            "restore_test_failed": "critical", "restore_test_ok": "ok"}
ICON = {"critical": "🔴", "warning": "🟠", "info": "🔵", "ok": "🟢"}
MAX_ATTEMPTS = 5
BATCH = 50

DEFAULT_CONFIG: dict[str, Any] = {
    "email": {"enabled": False, "host": "", "port": 587, "security": "starttls", "username": "", "password": "",
              "sender": "", "recipients": [], "to_admins": False},
    "slack": {"enabled": False, "webhook_url": ""},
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
    """Ereignisse eines Kanals (email/slack). Ohne eigene Auswahl gilt die gemeinsame Liste cfg["events"]."""
    own = (cfg.get(channel) or {}).get("events")
    return own if isinstance(own, dict) else cfg["events"]


def save_config(db: Database, cfg: dict) -> None:
    db.set_setting("notify_config", json.dumps(cfg))


# --------------------------------------------------------------------------
# Transporte
# --------------------------------------------------------------------------

def send_email(cfg: dict, recipients: list[str], subject: str, body: str,
               attachments: list[tuple[str, bytes, str]] | None = None) -> None:
    if not recipients:
        raise ValueError("Keine Empfänger konfiguriert")
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = cfg.get("sender") or cfg.get("username") or "syschecker@localhost"
    msg["To"] = ", ".join(recipients)
    msg.set_content(body)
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


# --------------------------------------------------------------------------
# Notifier
# --------------------------------------------------------------------------

class Notifier:
    def __init__(self, db: Database, offline_after: int = 1800):
        self.db = db
        self.offline_after = offline_after
        self.lock = threading.Lock()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        # austauschbar für Tests
        self.email_transport = send_email
        self.slack_transport = send_slack

    # -- Ereignisse erfassen -------------------------------------------------

    def emit(self, kind: str, title: str, body: str = "", host: dict | None = None) -> bool:
        try:                                   # Syslog/SIEM bekommen jedes Ereignis (auch abgeschaltete, Wartung)
            from . import forward
            forward.event(self.db, kind, SEVERITY.get(kind, "info"), title, body, host)
        except Exception:  # noqa: BLE001
            log.exception("Weiterleitung des Ereignisses")
        cfg = load_config(self.db)
        if not (cfg["events"].get(kind, False) or channel_events(cfg, "email").get(kind, False)
                or channel_events(cfg, "slack").get(kind, False)):
            return False
        from .maintenance import active_id
        if host and active_id(self.db, host.get("id")):
            return False                                     # Host im Wartungsmodus
        if not (cfg["email"]["enabled"] or cfg["slack"]["enabled"]) and \
                not (host and self.db.one("SELECT 1 FROM teams WHERE slack_webhook != '' LIMIT 1")):
            return False
        self.db.execute(
            "INSERT INTO notifications(ts, kind, severity, host_id, hostname, title, body, status, attempts) "
            "VALUES(?, ?, ?, ?, ?, ?, ?, 'pending', 0)",
            (now(), kind, SEVERITY.get(kind, "info"), (host or {}).get("id"), (host or {}).get("hostname"),
             title, body))
        return True

    def report_events(self, host: dict, events: list[dict]) -> None:
        """Übersetzt die Zustandswechsel aus Database.store_report in Benachrichtigungen."""
        name = host.get("hostname") or host.get("id")
        for e in events:
            kind = e.get("kind")
            if kind == "security":
                pkgs = e.get("packages") or []
                self.emit("security", f"{name}: {len(pkgs)} neue Sicherheitsupdate(s)",
                          ", ".join(pkgs[:30]) + (" …" if len(pkgs) > 30 else ""), host)
            elif kind == "reboot":
                self.emit("reboot", f"{name}: Neustart erforderlich", "; ".join(e.get("reasons") or []), host)
            elif kind == "container_problem":
                self.emit("container_problem", f"{name}: Container {e['container']} – {e['problem']}",
                          f"Image: {e.get('image') or '?'}", host)
            elif kind == "container_recovered":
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
        """Erkennt Hosts, die offline gegangen bzw. wieder online sind."""
        from .api import offline_reasons
        from .maintenance import active
        for h in self.db.query("SELECT id, hostname, last_seen, offline_notified, ping_ok_at, ping_checked_at, "
                               "maintenance_until FROM hosts WHERE last_report IS NOT NULL"):
            if active(h):
                continue            # Wartung: weder melden noch merken – ist er danach noch offline, kommt die Meldung
            reasons = offline_reasons(h, self.offline_after)
            offline = bool(reasons)
            if offline and not h["offline_notified"]:
                self.db.execute("UPDATE hosts SET offline_notified = 1 WHERE id = ?", (h["id"],))
                self.emit("offline", f"{h['hostname']}: offline", "; ".join(reasons), h)
            elif not offline and h["offline_notified"]:
                self.db.execute("UPDATE hosts SET offline_notified = 0 WHERE id = ?", (h["id"],))
                self.emit("online", f"{h['hostname']}: wieder erreichbar", "", h)

    # -- Versand -------------------------------------------------------------

    def _recipients(self, cfg: dict) -> list[str]:
        rcpts = [r.strip() for r in cfg["email"].get("recipients") or [] if r.strip()]
        if cfg["email"].get("to_admins"):
            rcpts += [u["email"] for u in self.db.query(
                "SELECT email FROM users WHERE role = 'admin' AND disabled = 0 AND email != ''")]
        return list(dict.fromkeys(rcpts))

    @staticmethod
    def format(items: list[dict], public_url: str = "") -> tuple[str, str]:
        if len(items) == 1:
            subject = items[0]["title"]
        else:
            worst = min(items, key=lambda i: ["critical", "warning", "info", "ok"].index(i["severity"]))
            subject = f"{len(items)} Ereignisse – u. a. {worst['title']}"
        lines = []
        for i in items:
            lines.append(f"{ICON.get(i['severity'], '•')} {i['title']}")
            if i.get("body"):
                lines.append(f"    {i['body']}")
            if public_url and i.get("host_id"):
                lines.append(f"    {public_url}/hosts/{i['host_id']}")
        return f"[syschecker] {subject}", "\n".join(lines)

    def _targets(self, cfg: dict, item: dict, team: dict | None) -> list[tuple[str, str, object]]:
        """Ziele einer Meldung: (Schlüssel, Art, Empfänger/Webhook). Team-Ziele bei Hostmeldungen mit Team."""
        out = []
        team_targets = []
        kind = item.get("kind")
        want_email = channel_events(cfg, "email").get(kind, False) if kind else True
        want_slack = channel_events(cfg, "slack").get(kind, False) if kind else True
        if team:
            emails = [e for e in (team.get("emails") or "").split(",") if e]
            if emails and cfg["email"]["enabled"] and want_email:
                team_targets.append((f"team:{team['id']}:email", "email", emails))
            if team.get("slack_webhook") and want_slack:
                team_targets.append((f"team:{team['id']}:slack", "slack", team["slack_webhook"]))
        only_team = cfg.get("route_mode") == "team" and team_targets
        if not only_team:
            if cfg["email"]["enabled"] and want_email:
                out.append(("email", "email", None))
            if cfg["slack"]["enabled"] and want_slack:
                out.append(("slack", "slack", cfg["slack"]["webhook_url"]))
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
            from .teams import team_map
            tmap = team_map(self.db) if any(i.get("host_id") for i in items) else {}
            targets = {i["id"]: self._targets(cfg, i, tmap.get(i.get("host_id"))) for i in items}
            done: dict[int, set] = {i["id"]: set(filter(None, (i.get("done_channels") or "").split(",")))
                                    for i in items}
            errors = []
            keys: dict[str, tuple[str, object]] = {}
            for tlist in targets.values():
                for key, kind, dest in tlist:
                    keys[key] = (kind, dest)
            for key, (kind, dest) in keys.items():
                todo = [i for i in items if key not in done[i["id"]] and any(t[0] == key for t in targets[i["id"]])]
                if not todo:
                    continue
                subject, body = self.format(todo, cfg.get("public_url") or "")
                try:
                    if kind == "email":
                        self.email_transport(cfg["email"], dest if dest is not None else self._recipients(cfg),
                                             subject, body)
                    else:
                        self.slack_transport(dest, f"*{subject}*\n{body}")
                    for i in todo:
                        done[i["id"]].add(key)
                except Exception as e:  # noqa: BLE001 - Fehler werden protokolliert und erneut versucht
                    label = ("E-Mail" if kind == "email" else "Slack") + (" (Team)" if key.startswith("team:") else "")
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
        subject, body = "[syschecker] Testnachricht", "Wenn du das liest, funktionieren die Benachrichtigungen. 🎉"
        if channel == "email":
            self.email_transport(cfg["email"], self._recipients(cfg), subject, body)
        elif channel == "slack":
            self.slack_transport(cfg["slack"]["webhook_url"], f"*{subject}*\n{body}")
        else:
            raise ValueError("Unbekannter Kanal")

    # -- Hintergrund-Thread ----------------------------------------------------

    def run_once(self) -> None:
        try:
            self.check_offline()
            self.deliver_pending()
            # alte Einträge aufräumen
            self.db.execute("DELETE FROM notifications WHERE ts < ? AND status != 'pending'",
                            (now() - 30 * 86400,))
        except Exception:  # noqa: BLE001 - Thread darf nicht sterben
            log.exception("Fehler im Benachrichtigungs-Thread")

    def start(self, interval: int = 30) -> None:
        if self._thread:
            return

        def loop():
            while not self._stop.wait(interval):
                self.run_once()

        self._thread = threading.Thread(target=loop, name="syschecker-notify", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=5)
            self._thread = None
