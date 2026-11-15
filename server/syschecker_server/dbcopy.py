"""Daten zwischen SQLite und PostgreSQL kopieren.

- ``to_sqlite``: konsistente Kopie der laufenden Datenbank (SQLite oder PostgreSQL) als SQLite-Datei – das Format der
  Backups. Backups lassen sich so auf beiden Datenbanken wiederherstellen.
- ``from_sqlite``: SQLite-Datei (Backup oder bisherige Datenbank) in eine leere oder zu ersetzende Datenbank laden –
  für ``syschecker-server migrate-db`` (Umzug SQLite → PostgreSQL) und ``restore`` mit PostgreSQL.
"""

from __future__ import annotations

import logging
import re
import sqlite3
from pathlib import Path

from . import pgsql
from .db import SCHEMA, Database

log = logging.getLogger("syschecker.dbcopy")
CHUNK = 2000


def table_order() -> list[str]:
    """Tabellen so sortiert, dass referenzierte Tabellen vor den verweisenden kommen."""
    deps: dict[str, set[str]] = {}
    for m in re.finditer(r"CREATE TABLE IF NOT EXISTS (\w+)\s*\((.*?)\n\);", SCHEMA, re.S):
        deps[m.group(1)] = set(re.findall(r"REFERENCES (\w+)", m.group(2))) - {m.group(1)}
    out: list[str] = []

    def visit(t: str, seen: set[str]) -> None:
        if t in out or t in seen:
            return
        seen.add(t)
        for d in sorted(deps.get(t, ())):
            visit(d, seen)
        out.append(t)
    for t in sorted(deps):
        visit(t, set())
    return out


def _sqlite_rows(conn: sqlite3.Connection, table: str, cols: list[str]):
    cur = conn.execute(f"SELECT {', '.join(cols)} FROM {table}")
    while True:
        rows = cur.fetchmany(CHUNK)
        if not rows:
            return
        yield [tuple(r) for r in rows]


def to_sqlite(db: Database, path: str) -> dict[str, int]:
    """Alle Tabellen von ``db`` in eine neue SQLite-Datei ``path`` – ein Stand (Snapshot), auch im laufenden Betrieb."""
    dst = Database(path)
    counts: dict[str, int] = {}
    try:
        if not db.pg:
            with db.lock:
                db.conn.backup(dst.conn)
            return {t: dst.one(f"SELECT COUNT(*) AS n FROM {t}")["n"] for t in dst.tables()}
        src = pgsql.Connection(db.path, db.conn.schema, readonly=True)
        try:
            src._raw("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
            have = set(src.tables())
            for table in table_order():
                if table not in have:
                    continue
                cols = sorted(dst.columns(table) & src.columns(table))
                sql = f"INSERT INTO {table}({', '.join(cols)}) VALUES({', '.join('?' * len(cols))})"
                n = 0
                with src._conn.cursor(name=f"copy_{table}") as cur:
                    cur.itersize = CHUNK
                    cur.execute(f"SELECT {', '.join(_q(c) for c in cols)} FROM {table}")
                    while True:
                        rows = cur.fetchmany(CHUNK)
                        if not rows:
                            break
                        with dst.tx() as c:
                            c.executemany(sql, [tuple(pgsql._value(v) for v in r) for r in rows])
                        n += len(rows)
                counts[table] = n
            src._raw("COMMIT")
        finally:
            src.close()
        return counts
    finally:
        dst.conn.close()


def _q(col: str) -> str:
    return '"user"' if col == "user" else col


def is_empty(db: Database) -> bool:
    """Keine Hosts und keine Benutzer – eine frisch angelegte Datenbank."""
    return not (db.one("SELECT COUNT(*) AS n FROM hosts")["n"] or db.one("SELECT COUNT(*) AS n FROM users")["n"])


def from_sqlite(path: str, db: Database, replace: bool = False) -> dict[str, int]:
    """SQLite-Datei ``path`` nach ``db`` laden. Ohne ``replace`` nur in eine leere Datenbank."""
    if not Path(path).is_file():
        raise RuntimeError(f"{path} gibt es nicht")
    src = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    try:
        check = src.execute("PRAGMA integrity_check").fetchone()[0]
        if check != "ok":
            raise RuntimeError(f"Integritätsprüfung von {path} fehlgeschlagen: {check}")
        if not is_empty(db) and not replace:
            raise RuntimeError("Die Ziel-Datenbank enthält schon Hosts oder Benutzer – mit --force ersetzen")
        have = {r[0] for r in src.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
        order = [t for t in table_order() if t in have]
        targets = set(db.tables())
        with db.lock:
            if db.pg:
                db.conn._raw("TRUNCATE " + ", ".join(t for t in order if t in targets) + " RESTART IDENTITY CASCADE")
            else:
                db.conn.execute("PRAGMA foreign_keys = OFF")
                for t in reversed(order):
                    if t in targets:
                        db.conn.execute(f"DELETE FROM {t}")
        counts: dict[str, int] = {}
        skipped = 0
        for table in order:
            if table not in targets:
                continue
            src_cols = {r[1] for r in src.execute(f"PRAGMA table_info({table})")}
            cols = sorted(src_cols & db.columns(table))
            sql = f"INSERT INTO {table}({', '.join(cols)}) VALUES({', '.join('?' * len(cols))})"
            n = 0
            for rows in _sqlite_rows(src, table, [_q(c) for c in cols]):
                try:
                    with db.tx() as c:
                        c.executemany(sql, rows)
                    n += len(rows)
                except sqlite3.Error:
                    for row in rows:             # Paket mit fehlerhafter Zeile: einzeln, kaputte überspringen
                        try:
                            db.execute(sql, row)
                            n += 1
                        except sqlite3.Error as e:
                            skipped += 1
                            log.warning("%s: Zeile übersprungen (%s)", table, str(e).splitlines()[0])
            counts[table] = n
        if db.pg:
            for table in sorted(db.conn.schema.serial & targets):
                db.conn._raw(f"SELECT setval(pg_get_serial_sequence('{table}', 'id'), "
                             f"COALESCE((SELECT MAX(id) FROM {table}), 1), "
                             f"(SELECT MAX(id) FROM {table}) IS NOT NULL)")
        else:
            db.conn.execute("PRAGMA foreign_keys = ON")
        if skipped:
            counts["_skipped"] = skipped
        return counts
    finally:
        src.close()


def cli_migrate(argv: list[str]) -> int:
    """``migrate-db [--from datei.db] [--to postgresql://…] [--force]``: SQLite-Datenbank nach PostgreSQL kopieren."""
    from .config import Settings
    settings = Settings()
    src = settings.db_path
    dst = settings.database_url
    args = list(argv)
    force = "--force" in args
    if force:
        args.remove("--force")
    while args:
        opt = args.pop(0)
        if opt == "--from" and args:
            src = args.pop(0)
        elif opt == "--to" and args:
            dst = args.pop(0)
        else:
            print("Aufruf: syschecker-server migrate-db [--from datei.db] [--to postgresql://…] [--force]")
            return 2
    if not pgsql.is_url(dst):
        print("Ziel fehlt: SYSCHECKER_DATABASE_URL setzen oder --to postgresql://… angeben")
        return 2
    try:
        target = Database(dst)
        counts = from_sqlite(src, target, replace=force)
    except (OSError, RuntimeError, sqlite3.Error) as e:
        print(f"Umzug fehlgeschlagen: {e}")
        return 1
    rows = sum(v for k, v in counts.items() if not k.startswith("_"))
    print(f"{src} → {pgsql.redact(dst)}: {len(counts)} Tabellen, {rows} Zeilen")
    if counts.get("_skipped"):
        print(f"Achtung: {counts['_skipped']} Zeilen mit ungültigen Verweisen übersprungen (siehe Log)")
    print("Fertig. Jetzt SYSCHECKER_DATABASE_URL für alle Container setzen und syschecker neu starten.")
    return 0
