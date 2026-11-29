"""Server-Aufgaben: alles, was syschecker selbst ausführt (nicht ein Agent) – mit Status und Ablauf-Protokoll.

Dazu gehören VM-Sicherungspläne (Backup, Snapshot, Wiederherstellungstest), „Jetzt sichern“, Wiederherstellen,
VM verschieben, VM-Aktionen und Snapshots in Proxmox, das Backup von syschecker selbst und Updates. Sie stehen unter
**Jobs** zusammen mit den Aufträgen an die Agents (Bereich „Server“), mit eigener Detailseite ``/tasks/<id>``.

Ablauf: ``start`` legt die Aufgabe an (Status „läuft“), ``log`` hängt Zeilen mit Zeitstempel an, ``finish`` setzt
das Ergebnis. Bleibt eine Aufgabe länger als ``STALE`` im Status „läuft“ (Neustart von syschecker), zählt sie als
abgebrochen.
"""

from __future__ import annotations

import json
import logging
import threading
from contextlib import contextmanager

from . import usertz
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
}
STATUS = {"running": "läuft", "success": "erfolgreich", "failed": "fehlgeschlagen", "cancelled": "abgebrochen"}
STALE = 8 * 3600
MAX_OUTPUT = 60000
# Abbrechbar: Sicherungen und Wiederherstellungstests. Eine laufende Proxmox-Sicherung (vzdump) wird gestoppt;
# Snapshot und Zurückspielen laufen zu Ende (sonst bliebe die VM gesperrt bzw. eine halbe Test-VM stehen) –
# danach hört die Aufgabe auf, die übrigen VMs kommen nicht mehr dran.
CANCELLABLE = {"vm_backup_plan", "vm_snapshot_plan", "vm_restore_test", "vm_backup"}
_bound = threading.local()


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
    return int(db.execute(
        "INSERT INTO tasks(kind, title, target, target_url, status, created_by, started_at, params_json, output, "
        "message) VALUES(?, ?, ?, ?, 'running', ?, ?, ?, '', '')",
        (kind, title[:300], target[:300], target_url[:300], by or "syschecker", now(),
         json.dumps(params or {}))).lastrowid)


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


def _decorate(t: dict) -> dict:
    t["params"] = json.loads(t.pop("params_json", None) or "{}")
    if t["status"] == "running" and t["started_at"] < now() - STALE:
        t["status"], t["message"] = "cancelled", t["message"] or "abgebrochen (syschecker wurde neu gestartet)"
    t["kind_label"] = KINDS.get(t["kind"], t["kind"])
    t["cancellable"] = t["status"] == "running" and t["kind"] in CANCELLABLE and not t.get("cancel_requested")
    t["status_label"] = STATUS.get(t["status"], t["status"])
    return t


def get(db: Database, tid: int) -> dict | None:
    t = db.one("SELECT * FROM tasks WHERE id = ?", (tid,))
    return _decorate(t) if t else None


def recent(db: Database, limit: int = 300) -> list[dict]:
    return [_decorate(t) for t in db.query("SELECT * FROM tasks ORDER BY id DESC LIMIT ?", (int(limit),))]


def prune(db: Database, days: int = 180) -> int:
    return db.execute("DELETE FROM tasks WHERE started_at < ?", (now() - days * 86400,)).rowcount
