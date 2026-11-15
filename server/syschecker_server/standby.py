"""Standby-Betrieb: zwei (oder mehr) syschecker-Server an derselben PostgreSQL-Datenbank.

Alle Server beantworten Weboberfläche, API und Agents – die Daten liegen ja in der gemeinsamen Datenbank. Die
Hintergrund-Dienste (Zeitpläne, VM-Sicherungen, Benachrichtigungen, Ping, Log-Weiterleitung) dürfen aber nur auf
**einem** Server laufen, sonst würde z. B. jede Sicherung doppelt starten. Wer sie ausführt, entscheidet die
Datenbank: Der aktive Server hält eine Sperre (``pg_try_advisory_lock``) über eine eigene Verbindung. Fällt er aus,
löst PostgreSQL die Sperre nach spätestens etwa 30 Sekunden (TCP-Keepalive), und ein Standby-Server übernimmt.

Mit SQLite gibt es nur einen Server; dort ist dieser immer aktiv. Jeder Prozess meldet sich in ``server_nodes`` (für
*Über syschecker → Server und Datenbank*).
"""

from __future__ import annotations

import logging
import os
import socket
import threading
import time

from . import __version__, pgsql
from .db import Database

log = logging.getLogger("syschecker.standby")

INTERVAL = 10           # Sekunden zwischen zwei Versuchen bzw. Lebenszeichen
STALE = 90              # ohne Lebenszeichen gilt ein Server als nicht erreichbar
KEEPALIVE = "keepalives=1&keepalives_idle=10&keepalives_interval=5&keepalives_count=3"

_active = threading.Event()
_active.set()           # ohne Standby-Betrieb (SQLite, Tests) ist jeder Prozess aktiv


def active() -> bool:
    """Darf dieser Prozess die Hintergrund-Dienste ausführen?"""
    return _active.is_set()


def node_name() -> str:
    return (os.environ.get("SYSCHECKER_NODE_NAME") or socket.gethostname() or "syschecker")[:100]


class Coordinator:
    """Bewirbt sich um die Rolle „aktiv“ (nur Prozesse mit Hintergrund-Diensten) und meldet Lebenszeichen."""

    def __init__(self, db: Database, role: str, background: bool):
        self.db = db
        self.role = role
        self.background = background
        self.node = node_name()
        self.key = f"{self.node}/{role}/{os.getpid()}"
        self.started = int(time.time())
        self.leader = False
        self._conn: pgsql.Connection | None = None
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    # -- Sperre -------------------------------------------------------------

    def _lock_url(self) -> str:
        url = self.db.path
        return url + ("&" if "?" in url else "?") + KEEPALIVE

    def _try_lock(self) -> bool:
        if self._conn is None:
            self._conn = pgsql.Connection(self._lock_url(), self.db.conn.schema)
            for setting in ("tcp_keepalives_idle = 10", "tcp_keepalives_interval = 5", "tcp_keepalives_count = 3"):
                try:
                    self._conn._raw("SET " + setting)
                except Exception:  # noqa: BLE001 – nicht jede Plattform kennt alle Keepalive-Optionen
                    pass
        row = self._conn.execute(f"SELECT pg_try_advisory_lock({pgsql.LEADER_LOCK}) AS ok").fetchone()
        return bool(row and row["ok"])

    def _still_leader(self) -> bool:
        try:
            self._conn.execute("SELECT 1")
            return True
        except Exception:  # noqa: BLE001
            return False

    def _drop(self) -> None:
        if self._conn is not None:
            self._conn.close()
        self._conn = None

    def step(self) -> None:
        """Ein Durchgang: Sperre holen bzw. prüfen, Lebenszeichen schreiben."""
        if self.background:
            try:
                if self.leader and not self._still_leader():
                    log.error("Verbindung der Standby-Sperre verloren – Hintergrund-Dienste pausiert")
                    self.leader = False
                    _active.clear()
                    self._drop()
                if not self.leader and self._try_lock():
                    self.leader = True
                    _active.set()
                    log.warning("%s ist jetzt der aktive Server (Hintergrund-Dienste laufen hier)", self.node)
                    self.db.execute("UPDATE server_nodes SET active = 0 WHERE key <> ?", (self.key,))
            except Exception as e:  # noqa: BLE001 – Datenbank weg: weiter versuchen
                log.warning("Standby: Datenbank nicht erreichbar (%s)", str(e).splitlines()[0] if str(e) else e)
                self.leader = False
                _active.clear()
                self._drop()
        self.heartbeat()

    def heartbeat(self) -> None:
        try:
            now = int(time.time())
            self.db.execute(
                "INSERT INTO server_nodes(key, node, role, version, pid, started_at, seen_at, active) "
                "VALUES(?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(key) DO UPDATE SET seen_at = excluded.seen_at, "
                "active = excluded.active, version = excluded.version",
                (self.key, self.node, self.role, __version__, os.getpid(), self.started, now,
                 1 if (self.background and self.leader) else 0))
            self.db.execute("DELETE FROM server_nodes WHERE seen_at < ?", (now - 86400,))
        except Exception:  # noqa: BLE001
            log.debug("Lebenszeichen nicht geschrieben", exc_info=True)

    # -- Thread -------------------------------------------------------------

    def start(self) -> None:
        try:                            # frühere Prozesse dieses Servers in derselben Rolle (Neustart, Absturz)
            self.db.execute("DELETE FROM server_nodes WHERE node = ? AND role = ? AND key <> ?",
                            (self.node, self.role, self.key))
        except Exception:  # noqa: BLE001
            pass
        if self.background:
            _active.clear()             # erst nach gewonnener Sperre aktiv
        self.step()

        def loop():
            while not self._stop.wait(INTERVAL):
                self.step()
        self._thread = threading.Thread(target=loop, name="syschecker-standby", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=5)
        if self.leader:
            try:
                self.db.execute("UPDATE server_nodes SET active = 0, seen_at = 0 WHERE key = ?", (self.key,))
            except Exception:  # noqa: BLE001
                pass
        self._drop()            # Sperre frei: ein Standby-Server übernimmt sofort
        self.leader = False
        _active.set()


def status(db: Database) -> dict:
    """Übersicht für „Über syschecker“ und die API: Datenbank, Server, Replikation."""
    now = int(time.time())
    nodes = db.query("SELECT * FROM server_nodes ORDER BY node, role, started_at")
    for n in nodes:
        n["online"] = n["seen_at"] >= now - STALE
        n["active"] = bool(n["active"]) and n["online"]
    out = {"backend": db.backend, "version": db.version(), "standby": db.pg,
           "nodes": nodes, "active_node": next((n["node"] for n in nodes if n["active"]), ""),
           "replication": [], "replication_error": "", "in_recovery": False}
    if db.pg:
        try:
            out["in_recovery"] = bool(db.one("SELECT pg_is_in_recovery() AS r")["r"])
            out["replication"] = db.query(
                "SELECT application_name AS name, CAST(client_addr AS TEXT) AS address, state, sync_state, "
                "CAST(EXTRACT(EPOCH FROM replay_lag) AS DOUBLE PRECISION) AS lag_seconds FROM pg_stat_replication "
                "ORDER BY application_name")
        except Exception as e:  # noqa: BLE001 – ohne Rechte auf pg_stat_replication
            out["replication_error"] = str(e).splitlines()[0] if str(e) else type(e).__name__
    return out


def cli_status() -> int:
    from .config import Settings
    settings = Settings()
    db = Database(settings.database)
    s = status(db)
    print(f"Datenbank: {s['version']} ({pgsql.redact(settings.database)})")
    if not s["standby"]:
        print("Standby-Betrieb: nein (SQLite – nur ein Server)")
        return 0
    print(f"Aktiver Server: {s['active_node'] or 'keiner'}")
    for n in s["nodes"]:
        state = "aktiv" if n["active"] else ("bereit" if n["online"] else "nicht erreichbar")
        print(f"  {n['node']:<24} {n['role']:<8} {n['version']:<10} {state}")
    for r in s["replication"]:
        lag = f"{r['lag_seconds']:.1f} s" if r.get("lag_seconds") is not None else "–"
        print(f"  Replikation → {r['name'] or r['address']}: {r['state']} ({r['sync_state']}, Verzögerung {lag})")
    if not s["replication"]:
        print("  Replikation: " + (s["replication_error"] or "keine Standby-Datenbank verbunden"))
    return 0
