"""Sicherheitsprotokolle der Hosts: ausgewählte, sicherheitsrelevante Einträge (fehlgeschlagene Anmeldungen, Sperren,
Konten angelegt/gelöscht, Admin-Rechte, Protokoll gelöscht, Schadsoftware, Virenschutz aus …).

Die Agents sammeln nur, wenn der Server es verlangt (``collect_seclog`` in der Antwort auf den Bericht), jeweils seit
dem letzten Bericht (höchstens 300 Einträge). syschecker speichert sie 30 Tage, zeigt sie an, meldet kritische
Einträge und Häufungen fehlgeschlagener Anmeldungen und leitet alles über die Log-Weiterleitung (Syslog, Splunk HEC,
SIEM) weiter – Typ ``hostlog``. Kein Ersatz für einen vollständigen Log-Forwarder (Splunk Universal Forwarder, Winlogbeat).

Quellen: Linux ``journalctl`` (sshd, sudo, su, useradd/userdel/usermod/gpasswd, passwd, pam_faillock) bzw. auth.log/
secure; Windows Ereignisanzeige (Sicherheit 4625, 4624 RDP, 4740, 4720, 4722, 4725, 4726, 4728, 4732, 4756, 1102, 4719;
System 7045, 104; Defender 1116, 1117, 5001); macOS ``log show`` (sshd, sudo, Anmeldung, Konten).
"""

from __future__ import annotations

import json
import re

from .db import Database, now
from .plural import count as pl_count

KINDS = {  # Art: (Bezeichnung, Schwere)
    "login_failed": ("Anmeldung fehlgeschlagen", "warning"),
    "login_remote": ("Anmeldung aus der Ferne (SSH, RDP)", "info"),
    "sudo_failed": ("sudo: falsches Passwort", "warning"),
    "account_locked": ("Konto gesperrt (Fehlversuche)", "warning"),
    "user_created": ("Konto angelegt", "notice"),
    "user_deleted": ("Konto gelöscht", "notice"),
    "user_changed": ("Konto aktiviert/deaktiviert", "notice"),
    "password_changed": ("Passwort geändert", "info"),
    "admin_added": ("Admin-Rechte vergeben", "critical"),
    "group_added": ("Gruppenmitglied hinzugefügt", "info"),
    "log_cleared": ("Protokoll gelöscht", "critical"),
    "audit_policy": ("Überwachungsrichtlinie geändert", "warning"),
    "service_installed": ("Dienst installiert", "notice"),
    "malware": ("Schadsoftware gefunden", "critical"),
    "av_disabled": ("Virenschutz ausgeschaltet", "critical"),
}
# Symbol und kurze Erklärung in Alltagssprache je Art (Seite „Anmeldungen & Ereignisse“)
ICONS = {"login_failed": "🚫", "login_remote": "🖥️", "sudo_failed": "⚠️", "account_locked": "🔒", "user_created": "👤",
         "user_deleted": "🗑️", "user_changed": "👤", "password_changed": "🔑", "admin_added": "⭐", "group_added": "👥",
         "log_cleared": "🧹", "audit_policy": "📋", "service_installed": "⚙️", "malware": "🦠", "av_disabled": "🛡️"}
HINTS = {
    "login_failed": "Jemand hat sich mit falschem Passwort oder unbekanntem Namen angemeldet. Einzelne sind Tippfehler, viele in kurzer Zeit deuten auf Passwort-Raten hin.",
    "login_remote": "Eine Anmeldung über das Netz (SSH oder Remotedesktop). Normal bei Wartung – ungewöhnlich zu seltsamen Zeiten oder von fremden Adressen.",
    "sudo_failed": "Jemand wollte Admin-Rechte und hat das Passwort falsch eingegeben.",
    "account_locked": "Ein Konto wurde nach zu vielen Fehlversuchen gesperrt.",
    "user_created": "Ein neues Benutzerkonto wurde angelegt.", "user_deleted": "Ein Benutzerkonto wurde gelöscht.",
    "user_changed": "Ein Konto wurde aktiviert oder deaktiviert.", "password_changed": "Ein Passwort wurde geändert.",
    "admin_added": "Ein Konto hat Administrator-Rechte bekommen – sollte immer bekannt und gewollt sein.",
    "group_added": "Ein Konto wurde einer Gruppe hinzugefügt.",
    "log_cleared": "Ein Protokoll wurde gelöscht – Angreifer verwischen so ihre Spuren.",
    "audit_policy": "Was protokolliert wird, wurde geändert.", "service_installed": "Ein neuer Systemdienst wurde installiert.",
    "malware": "Der Virenschutz hat Schadsoftware gefunden.", "av_disabled": "Der Virenschutz wurde ausgeschaltet.",
}
NOTIFY_KINDS = ("admin_added", "log_cleared", "malware", "av_disabled", "account_locked")
DEFAULTS = {"enabled": True, "forward": True, "keep_days": 30, "failed_threshold": 10}
MAX_PER_REPORT = 300
MAX_PER_HOST = 5000


def config(db: Database) -> dict:
    cfg = dict(DEFAULTS)
    try:
        cfg.update(json.loads(db.get_setting("seclog_config") or "{}"))
    except ValueError:
        pass
    return cfg


def save_config(db: Database, data: dict, user: str) -> dict:
    cfg = config(db)
    for key in ("enabled", "forward"):
        if key in data:
            cfg[key] = bool(data[key]) and str(data[key]).lower() not in ("0", "false", "no")
    for key, low, high in (("keep_days", 1, 365), ("failed_threshold", 1, 1000)):
        if key in data:
            try:
                cfg[key] = max(low, min(int(data[key]), high))
            except (TypeError, ValueError):
                raise ValueError(f"{key}: Zahl") from None
    db.set_setting("seclog_config", json.dumps(cfg))
    db.audit(user, "settings.seclog", f"{'an' if cfg['enabled'] else 'aus'}, weiterleiten "
                                      f"{'an' if cfg['forward'] else 'aus'}, {cfg['keep_days']} Tage")
    return cfg


def _clean(e: dict, received: int) -> dict | None:
    kind = str(e.get("kind") or "")
    if kind not in KINDS:
        return None
    try:
        ts = int(float(e.get("ts") or received))
    except (TypeError, ValueError):
        ts = received
    ts = min(max(ts, received - 7 * 86400), received + 300)          # Uhr des Hosts falsch: begrenzen
    text = re.sub(r"[\x00-\x08\x0b-\x1f\x7f]", " ", str(e.get("message") or KINDS[kind][0]))
    return {"ts": ts, "kind": kind, "severity": KINDS[kind][1], "user": str(e.get("user") or "")[:120],
            "source": str(e.get("source") or "")[:120], "message": text[:500]}


def ingest(db: Database, host: dict, events, notifier=None) -> int:
    cfg = config(db)
    if not cfg["enabled"] or not isinstance(events, list):
        return 0
    received = now()
    rows = [r for r in (_clean(e, received) for e in events[:MAX_PER_REPORT] if isinstance(e, dict)) if r]
    if not rows:
        return 0
    with db.tx() as c:
        c.executemany("INSERT INTO host_seclog(host_id, ts, kind, severity, user, source, message, received) "
                      "VALUES(?, ?, ?, ?, ?, ?, ?, ?)",
                      [(host["id"], r["ts"], r["kind"], r["severity"], r["user"], r["source"], r["message"], received)
                       for r in rows])
    if cfg["forward"]:
        from . import forward
        for r in rows:
            forward.enqueue(db, {"ts": r["ts"], "type": "hostlog", "action": r["kind"], "severity": r["severity"],
                                 "user": r["user"], "host": host.get("hostname") or "", "host_id": host["id"],
                                 "message": f"{host.get('hostname')}: {r['message']}", "detail": r["source"]})
    if notifier:
        _notify(notifier, cfg, host, rows)
    return len(rows)


def _notify(notifier, cfg: dict, host: dict, rows: list[dict]) -> None:
    serious = [r for r in rows if r["kind"] in NOTIFY_KINDS]
    failed = [r for r in rows if r["kind"] in ("login_failed", "sudo_failed")]
    lines = [f"{KINDS[r['kind']][0]}: {r['message'][:150]}" for r in serious[:10]]
    if len(failed) >= cfg["failed_threshold"]:
        sources: dict = {}
        for r in failed:
            sources[r["source"] or "?"] = sources.get(r["source"] or "?", 0) + 1
        top = ", ".join(f"{s} ({n}×)" for s, n in sorted(sources.items(), key=lambda x: -x[1])[:5])
        lines.append(f"{len(failed)} fehlgeschlagene Anmeldungen seit dem letzten Bericht – von {top}")
    if lines:
        notifier.emit("host_security", f"{host.get('hostname')}: Sicherheitsprotokoll – "
                                       f"{pl_count(len(serious) + (1 if len(lines) > len(serious) else 0), 'Auffälligkeit|Auffälligkeiten')}",
                      "\n    ".join(lines), {"id": host["id"], "hostname": host.get("hostname")})


def entries(db: Database, host_id: str = "", kind: str = "", since: int = 0, limit: int = 500) -> list[dict]:
    sql = ("SELECT s.*, h.hostname FROM host_seclog s JOIN hosts h ON h.id = s.host_id WHERE s.ts >= ?")
    args: list = [since]
    if host_id:
        sql += " AND s.host_id = ?"
        args.append(host_id)
    if kind:
        sql += " AND s.kind = ?"
        args.append(kind)
    return db.query(sql + " ORDER BY s.ts DESC, s.id DESC LIMIT ?", (*args, max(1, min(limit, 5000))))


def counts(db: Database, since: int) -> dict:
    return {r["kind"]: r["n"] for r in db.query("SELECT kind, COUNT(*) AS n FROM host_seclog WHERE ts >= ? GROUP BY kind",
                                               (since,))}


def cleanup(db: Database) -> int:
    cfg = config(db)
    n = db.execute("DELETE FROM host_seclog WHERE ts < ?", (now() - cfg["keep_days"] * 86400,)).rowcount
    for h in db.query("SELECT host_id, COUNT(*) AS n FROM host_seclog GROUP BY host_id HAVING COUNT(*) > ?", (MAX_PER_HOST,)):
        n += db.execute("DELETE FROM host_seclog WHERE host_id = ? AND id NOT IN (SELECT id FROM host_seclog WHERE "
                        "host_id = ? ORDER BY ts DESC LIMIT ?)", (h["host_id"], h["host_id"], MAX_PER_HOST)).rowcount
    return n
