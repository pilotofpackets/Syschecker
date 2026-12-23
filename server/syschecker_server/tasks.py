"""Server-Aufgaben: alles, was syschecker selbst ausführt (nicht ein Agent) – mit Status und Ablauf-Protokoll.

Dazu gehören VM-Sicherungspläne (Backup, Snapshot, Wiederherstellungstest), „Jetzt sichern“, Wiederherstellen,
VM verschieben, VM-Aktionen und Snapshots in Proxmox, das Backup von syschecker selbst, Updates und die Abfrage einer Hetzner Storage Box von Hand. Sie stehen unter
**Jobs** zusammen mit den Aufträgen an die Agents (Bereich „Server“), mit eigener Detailseite ``/tasks/<id>``.

Ablauf: ``start`` legt die Aufgabe an (Status „läuft“), ``log`` hängt Zeilen mit Zeitstempel an, ``finish`` setzt
das Ergebnis. Bleibt eine Aufgabe länger als ``STALE`` im Status „läuft“ (Neustart von syschecker), zählt sie als
abgebrochen.
"""

from __future__ import annotations

import json
import logging
import re
import threading
from contextlib import contextmanager

from . import runlock, usertz
from .db import Database, now

log = logging.getLogger("syschecker.tasks")

KINDS = {
    "vm_backup_plan": "VM-Sicherungsplan",
    "vm_snapshot_plan": "Snapshot-Plan",
    "vm_restore_test": "Wiederherstellungstest",
    "vm_backup": "VM jetzt sichern",
    "vm_restore": "VM wiederherstellen",
    "vm_move": "VM verschieben",
    "vm_action": "VM-Aktion",
    "vm_snapshot": "Snapshot",
    "server_backup": "Backup von syschecker",
    "system_update": "syschecker aktualisieren",
    "cis_content": "CIS-Prüfinhalt laden",
    "ipam_sync": "IPAM abgleichen",
    "ipam_register": "IPAM: Adresse eintragen",
    "storagebox": "Storage Box abfragen",
    "staging_clean": "Zwischenablage leeren",
    "user_expiry": "Benutzer abgelaufen",
}
STATUS = {"running": "läuft", "success": "erfolgreich", "failed": "fehlgeschlagen", "cancelled": "abgebrochen"}
STALE = 8 * 3600
MAX_OUTPUT = 60000
# Abbrechbar: Sicherungen und Wiederherstellungstests. Eine laufende Proxmox-Sicherung (vzdump) wird gestoppt;
# Snapshot und Zurückspielen laufen zu Ende (sonst bliebe die VM gesperrt bzw. eine halbe Test-VM stehen) –
# danach hört die Aufgabe auf, die übrigen VMs kommen nicht mehr dran.
CANCELLABLE = {"vm_backup_plan", "vm_snapshot_plan", "vm_restore_test", "vm_backup"}
_bound = threading.local()
# Laufen diese, darf syschecker nicht neu starten (Update über „Holen“ oder den Updater) – sie brächen sonst ab
GUARDED = CANCELLABLE | {"vm_restore", "vm_move"}


def running_guarded(db: Database) -> list[dict]:
    """Laufende Aufgaben, die ein Neustart von syschecker abbräche: [{id, title, kind_label}]."""
    out = []
    for t in db.query("SELECT id, kind, title FROM tasks WHERE status = 'running' ORDER BY id"):
        if t["kind"] in GUARDED and alive(db, t["id"]):
            out.append({"id": t["id"], "title": t["title"], "kind_label": KINDS.get(t["kind"], t["kind"])})
    return out


def guarded_text(items: list[dict]) -> str:
    names = ", ".join(f"{i['kind_label']}: {i['title']}" for i in items[:3]) + (" …" if len(items) > 3 else "")
    return names


@contextmanager
def bound(db: Database, tid: int | None):
    """Für die Dauer des Blocks gilt ``tid`` als laufende Aufgabe dieses Threads (für ``stop_requested``)."""
    prev = getattr(_bound, "cur", None)
    _bound.cur = (db, tid)
    try:
        yield
    finally:
        _bound.cur = prev


def cancel_requested(db: Database, tid: int | None) -> bool:
    return bool(tid) and bool((db.one("SELECT cancel_requested FROM tasks WHERE id = ?", (tid,)) or {})
                              .get("cancel_requested"))


def stop_requested() -> bool:
    """Wurde für die Aufgabe dieses Threads „Abbrechen“ geklickt? (False ohne gebundene Aufgabe)"""
    cur = getattr(_bound, "cur", None)
    return bool(cur and cur[1]) and cancel_requested(cur[0], cur[1])


def request_cancel(db: Database, tid: int, by: str) -> bool:
    """„Abbrechen“: Markierung setzen – die Aufgabe hält am nächsten sicheren Punkt an. False, wenn sie nicht
    (mehr) läuft oder nicht abbrechbar ist."""
    t = db.one("SELECT kind, status FROM tasks WHERE id = ?", (tid,))
    if not t or t["status"] != "running" or t["kind"] not in CANCELLABLE:
        return False
    db.execute("UPDATE tasks SET cancel_requested = 1 WHERE id = ?", (tid,))
    log_line(db, tid, f"Abbruch angefordert von {by} – laufende Proxmox-Sicherung wird gestoppt, "
                      "sonst endet die Aufgabe nach dem aktuellen Schritt")
    return True


def start(db: Database, kind: str, title: str, by: str = "", target: str = "", target_url: str = "",
          params: dict | None = None) -> int:
    tid = int(db.execute(
        "INSERT INTO tasks(kind, title, target, target_url, status, created_by, started_at, params_json, output, "
        "message) VALUES(?, ?, ?, ?, 'running', ?, ?, ?, '', '')",
        (kind, title[:300], target[:300], target_url[:300], by or "syschecker", now(),
         json.dumps(params or {}))).lastrowid)
    # Lebenszeichen: solange der Prozess läuft, verlängert runlock die Sperre; nach einem Neustart läuft sie ab –
    # so erkennt recovery.py abgebrochene Aufgaben, auch wenn sie sehr lange laufen (Upload zur Storage Box)
    runlock.acquire(db, alive_lock(tid))
    return tid


def alive_lock(tid: int) -> str:
    return f"task:{tid}"


def alive(db: Database, tid: int) -> bool:
    return runlock.held(db, alive_lock(tid))


def add_param(db: Database, tid: int | None, key: str, value) -> None:
    """Eintrag an eine Liste in den Parametern hängen (z. B. gestartete Proxmox-Aufgaben) – für recovery.py."""
    if not tid:
        return
    row = db.one("SELECT params_json FROM tasks WHERE id = ?", (tid,))
    if not row:
        return
    params = json.loads(row["params_json"] or "{}")
    params.setdefault(key, []).append(value)
    db.execute("UPDATE tasks SET params_json = ? WHERE id = ?", (json.dumps(params), tid))


def current_id() -> int | None:
    cur = getattr(_bound, "cur", None)
    return cur[1] if cur else None


def log_line(db: Database, tid: int | None, text: str) -> None:
    if not tid:
        return
    lines = "".join(usertz.stamp() + line + "\n" for line in str(text).rstrip("\n").splitlines() or [""])
    db.execute("UPDATE tasks SET output = substr(COALESCE(output, '') || ?, -?) WHERE id = ?",
               (lines, MAX_OUTPUT, tid))


def finish(db: Database, tid: int | None, ok: bool, message: str = "", status: str | None = None) -> None:
    if not tid:
        return
    if status is None and cancel_requested(db, tid):
        status, message = "cancelled", "abgebrochen" + (f" – {message}" if message else "")
    db.execute("UPDATE tasks SET status = ?, message = ?, finished_at = ? WHERE id = ?",
               (status or ("success" if ok else "failed"), message[:1000], now(), tid))
    runlock.release(db, alive_lock(tid))


@contextmanager
def track(db: Database, kind: str, title: str, by: str = "", target: str = "", target_url: str = ""):
    """Aufgabe für einen Block: Fehler werden mit ihrer Meldung festgehalten (und weitergereicht), sonst
    „erfolgreich“ – außer der Block hat selbst schon ``finish`` gerufen."""
    tid = start(db, kind, title, by, target, target_url)
    try:
        yield tid
    except Exception as e:
        log_line(db, tid, f"Fehler: {e}")
        finish(db, tid, False, str(e).splitlines()[0] if str(e) else type(e).__name__)
        raise
    else:
        if (db.one("SELECT status FROM tasks WHERE id = ?", (tid,)) or {}).get("status") == "running":
            log_line(db, tid, "fertig")
            finish(db, tid, True, "fertig")


def record(db: Database, kind: str, title: str, ok: bool, message: str = "", by: str = "", target: str = "",
           target_url: str = "", output: str = "") -> int:
    """Kurze Aktion in einem Schritt (z. B. VM starten) als fertige Aufgabe festhalten."""
    tid = start(db, kind, title, by, target, target_url)
    log_line(db, tid, output or message or ("fertig" if ok else "fehlgeschlagen"))
    finish(db, tid, ok, message)
    return tid


def _decorate(db: Database, t: dict) -> dict:
    t["params"] = json.loads(t.pop("params_json", None) or "{}")
    if t["status"] == "running" and t["started_at"] < now() - STALE and not alive(db, t["id"]):
        t["status"], t["message"] = "cancelled", t["message"] or "abgebrochen (syschecker wurde neu gestartet)"
    t["kind_label"] = KINDS.get(t["kind"], t["kind"])
    t["cancellable"] = t["status"] == "running" and t["kind"] in CANCELLABLE and not t.get("cancel_requested")
    t["status_label"] = STATUS.get(t["status"], t["status"])
    return t


_ERROR_RE = re.compile(r"\b(FEHLER|Fehler|ERROR|fehlgeschlagen|failed)\b")
_WARN_RE = re.compile(r"\b(WARNUNG|ACHTUNG|WARNING|Abgebrochen|abgebrochen|übersprungen)\b")


def lines(output: str | None) -> list[dict]:
    """Protokoll zeilenweise -> [{ts, text, level}] (ts aus „@<Unix-Zeit> …“, sonst None)."""
    out = []
    for line in (output or "").splitlines():
        if not line.strip():
            continue
        m = usertz.STAMP_RE.match(line)
        ts, text = (int(m.group(1)), line[m.end():]) if m else (None, line)
        level = "error" if _ERROR_RE.search(text) else "warning" if _WARN_RE.search(text) else "info"
        out.append({"ts": ts, "text": text, "level": level})
    return out


def resolve(db: Database, tid: int, by: str) -> bool:
    """Fehlgeschlagene Aufgabe von Hand als erledigt markieren (bleibt in der Liste, zählt nicht mehr als Fehlschlag)."""
    return db.execute("UPDATE tasks SET resolved_by = ?, resolved_at = ? WHERE id = ? AND status = 'failed' "
                      "AND resolved_by IS NULL", (by, now(), tid)).rowcount > 0


def resolve_failed(db: Database, by: str) -> int:
    return db.execute("UPDATE tasks SET resolved_by = ?, resolved_at = ? WHERE status = 'failed' "
                      "AND resolved_by IS NULL", (by, now())).rowcount


def delete(db: Database, tid: int) -> str:
    """Fehlgeschlagene oder abgebrochene Aufgabe löschen. -> '' bei Erfolg, sonst Grund."""
    t = get(db, tid)
    if not t:
        return "Aufgabe nicht gefunden"
    if t["status"] not in ("failed", "cancelled"):
        return "Nur fehlgeschlagene oder abgebrochene Aufgaben lassen sich löschen"
    if db.one("SELECT 1 AS x FROM cleanup_items WHERE task_id = ? LIMIT 1", (tid,)):
        return "Zu dieser Aufgabe ist noch etwas aufzuräumen (Test-VM, geholte Datei) – erst danach löschen"
    db.execute("DELETE FROM tasks WHERE id = ?", (tid,))      # Status oben geprüft (auch „abgebrochen“ durch Neustart)
    return ""


def get(db: Database, tid: int) -> dict | None:
    t = db.one("SELECT * FROM tasks WHERE id = ?", (tid,))
    return _decorate(db, t) if t else None


def recent(db: Database, limit: int = 300) -> list[dict]:
    return [_decorate(db, t) for t in db.query("SELECT * FROM tasks ORDER BY id DESC LIMIT ?", (int(limit),))]


def prune(db: Database, days: int = 180) -> int:
    return db.execute("DELETE FROM tasks WHERE started_at < ?", (now() - days * 86400,)).rowcount
