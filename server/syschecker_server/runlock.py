"""Laufzeit-Sperren in der Datenbank: „läuft gerade“ für Sicherungspläne, Wiederherstellungen, Snapshots vor
Updates, Bauplan-Erstellung und reservierte VMIDs.

Früher lagen diese Zustände im Speicher des Prozesses. In der Datenbank gelten sie für alle Prozesse (Container
``web``, ``ingest``, ``worker``) und für mehrere syschecker-Server an einer gemeinsamen PostgreSQL-Datenbank
(docs/standby.md) – so startet nichts doppelt.

Jede Sperre hat ein Ablaufdatum. Solange der Prozess lebt, verlängert ein Hintergrund-Thread seine Sperren; stürzt
er ab oder fällt der Server aus, werden sie nach ``TTL`` Sekunden von selbst frei.
"""

from __future__ import annotations

import logging
import os
import socket
import threading
import time
import uuid

from .db import Database

log = logging.getLogger("syschecker.runlock")

TTL = 300               # ohne Verlängerung frei nach … Sekunden
RENEW = 60              # Verlängerung alle … Sekunden
PROCESS = f"{socket.gethostname()}/{os.getpid()}/{uuid.uuid4().hex[:8]}"

_held: dict[tuple[int, str], tuple[Database, int]] = {}      # (id(db), Name) -> (db, TTL)
_lock = threading.Lock()
_thread: threading.Thread | None = None


def acquire(db: Database, name: str, ttl: int = TTL, owner: str = "") -> bool:
    """Sperre ``name`` holen. False, wenn ein anderer (Prozess oder Auftrag) sie hält."""
    now = int(time.time())
    cur = db.execute(
        "INSERT INTO run_locks(name, owner, process, acquired_at, expires_at) VALUES(?, ?, ?, ?, ?) "
        "ON CONFLICT(name) DO UPDATE SET owner = excluded.owner, process = excluded.process, "
        "acquired_at = excluded.acquired_at, expires_at = excluded.expires_at WHERE run_locks.expires_at < ?",
        (name, owner, PROCESS, now, now + ttl, now))
    if cur.rowcount != 1:
        return False
    with _lock:
        _held[(id(db), name)] = (db, ttl)
    _ensure_thread()
    return True


def release(db: Database, name: str) -> None:
    with _lock:
        _held.pop((id(db), name), None)
    db.execute("DELETE FROM run_locks WHERE name = ? AND process = ?", (name, PROCESS))


def release_owner(db: Database, owner: str) -> None:
    """Alle Sperren eines Auftrags freigeben (z. B. reservierte VMIDs)."""
    rows = db.query("SELECT name FROM run_locks WHERE owner = ? AND process = ?", (owner, PROCESS))
    for r in rows:
        release(db, r["name"])


def held(db: Database, name: str) -> bool:
    return bool(db.one("SELECT 1 AS x FROM run_locks WHERE name = ? AND expires_at >= ?", (name, int(time.time()))))


def names(db: Database, prefix: str) -> list[str]:
    """Gehaltene Sperren, deren Name mit ``prefix`` beginnt."""
    return [r["name"] for r in db.query("SELECT name FROM run_locks WHERE substr(name, 1, ?) = ? AND expires_at >= ?",
                                        (len(prefix), prefix, int(time.time())))]


def _renew() -> None:
    while True:
        time.sleep(RENEW)
        with _lock:
            items = list(_held.items())
        now = int(time.time())
        for (_, name), (db, ttl) in items:
            try:
                db.execute("UPDATE run_locks SET expires_at = ? WHERE name = ? AND process = ?",
                           (now + ttl, name, PROCESS))
            except Exception:  # noqa: BLE001 – Datenbank kurz weg: nächster Versuch
                log.debug("Sperre %s nicht verlängert", name, exc_info=True)


def _ensure_thread() -> None:
    global _thread
    with _lock:
        if _thread is None or not _thread.is_alive():
            _thread = threading.Thread(target=_renew, name="syschecker-runlock", daemon=True)
            _thread.start()


def prune(db: Database) -> int:
    return db.execute("DELETE FROM run_locks WHERE expires_at < ?", (int(time.time()) - 86400,)).rowcount


class Guard:
    """Menge „läuft gerade“ (z. B. Job-IDs mit laufendem Snapshot) – in der Datenbank statt im Speicher."""

    def __init__(self, prefix: str, ttl: int = TTL):
        self.prefix = prefix
        self.ttl = ttl

    def _name(self, key) -> str:
        return f"{self.prefix}:{key}"

    def add(self, db: Database, key, owner: str = "") -> bool:
        """False, wenn der Eintrag schon (von einem anderen Prozess oder Auftrag) gehalten wird."""
        return acquire(db, self._name(key), self.ttl, owner)

    def discard(self, db: Database, key) -> None:
        release(db, self._name(key))

    def has(self, db: Database, key) -> bool:
        return held(db, self._name(key))

    def keys(self, db: Database) -> set[str]:
        n = len(self.prefix) + 1
        return {name[n:] for name in names(db, self.prefix + ":")}
