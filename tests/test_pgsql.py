"""PostgreSQL-Anbindung: Übersetzung des SQLite-Dialekts, Literale, Umzug, Sperren und Standby.

Die Übersetzung wird immer geprüft. Gegen eine echte Datenbank laufen die Tests nur mit
``SYSCHECKER_TEST_PG=postgresql://…`` (dann läuft auch die ganze übrige Testsuite gegen PostgreSQL).
"""

import os
import sqlite3
import time
import uuid

import pytest

from syschecker_server import dbcopy, pgsql, runlock, standby
from syschecker_server.db import SCHEMA, Database

SCHEMA_INFO = pgsql.Schema(SCHEMA)
TEST_PG = os.environ.get("SYSCHECKER_TEST_PG", "")
needs_pg = pytest.mark.skipif(not TEST_PG, reason="SYSCHECKER_TEST_PG nicht gesetzt")


def tr(sql):
    out, _ = pgsql._translate(sql, SCHEMA_INFO)
    return out.replace(pgsql._MARK, "?")


def test_insert_or_replace_becomes_upsert_on_primary_key():
    sql = tr("INSERT OR REPLACE INTO packages(host_id, name, arch, version) VALUES(?, ?, ?, ?)")
    assert sql.startswith("INSERT INTO packages(host_id, name, arch, version)")
    assert sql.endswith("ON CONFLICT (host_id, name, arch) DO UPDATE SET version = EXCLUDED.version")


def test_insert_or_ignore_and_returning_id():
    assert tr("INSERT OR IGNORE INTO settings(key, value) VALUES(?, ?)").endswith("ON CONFLICT DO NOTHING")
    out, returning = pgsql._translate("INSERT INTO tasks(kind) VALUES(?)", SCHEMA_INFO)
    assert returning and out.endswith("RETURNING id")
    _, returning = pgsql._translate("INSERT INTO settings(key, value) VALUES(?, ?)", SCHEMA_INFO)
    assert not returning                       # Tabelle ohne Zähler-ID


def test_like_is_case_insensitive_without_default_escape():
    assert tr("SELECT 1 FROM hosts WHERE hostname LIKE ? AND x = 1") == \
        "SELECT 1 FROM hosts WHERE hostname ILIKE ? ESCAPE '' AND x = 1"
    assert tr("SELECT 1 FROM t WHERE a NOT LIKE '%' || ? || '%' ORDER BY a") == \
        "SELECT 1 FROM t WHERE a NOT ILIKE '%' || ? || '%' ESCAPE '' ORDER BY a"
    assert tr(r"SELECT 1 FROM t WHERE a LIKE ? ESCAPE '\'") == r"SELECT 1 FROM t WHERE a ILIKE ? ESCAPE '\'"
    assert tr("SELECT 1 FROM t WHERE 'LIKE' = a") == "SELECT 1 FROM t WHERE 'LIKE' = a"     # nicht im Text


def test_functions():
    assert tr("SELECT MAX(a, ?) FROM t") == "SELECT GREATEST(a, ?) FROM t"
    assert tr("SELECT MAX(a) FROM t") == "SELECT MAX(a) FROM t"
    assert tr("SELECT GROUP_CONCAT(DISTINCT h.hostname) FROM h") == \
        "SELECT string_agg(DISTINCT CAST(h.hostname AS TEXT), ',') FROM h"
    assert tr("SELECT GROUP_CONCAT(h.hostname, ', ') FROM h") == "SELECT string_agg(CAST(h.hostname AS TEXT), ', ') FROM h"
    assert tr("UPDATE t SET o = substr(COALESCE(o, '') || ?, -?)") == "UPDATE t SET o = right(COALESCE(o, '') || ?, ?)"
    assert tr("SELECT ROUND(AVG(x), 1) FROM t") == "SELECT ROUND(CAST(AVG(x) AS NUMERIC), 1) FROM t"
    assert tr("SELECT MAX(MIN(a, b), c) FROM t") == "SELECT GREATEST(LEAST(a, b), c) FROM t"
    assert "EXTRACT(EPOCH FROM now())" in tr("SELECT strftime('%s','now')")


def test_collate_is_user_and_glob():
    assert tr("SELECT * FROM hosts ORDER BY h.hostname COLLATE NOCASE, i.key") == \
        "SELECT * FROM hosts ORDER BY lower(h.hostname), i.key"
    assert tr("SELECT 1 FROM t WHERE a IS ? AND b IS NOT ?") == \
        "SELECT 1 FROM t WHERE a IS NOT DISTINCT FROM ? AND b IS DISTINCT FROM ?"
    assert tr("SELECT 1 FROM t WHERE a IS NULL") == "SELECT 1 FROM t WHERE a IS NULL"
    assert tr("INSERT INTO host_cron(host_id, user) VALUES(?, ?)").startswith('INSERT INTO host_cron(host_id, "user")')
    assert tr("SELECT c.user, user_count FROM users") == 'SELECT c."user", user_count FROM users'
    assert tr("SELECT 1 FROM packages WHERE name GLOB ?") == "SELECT 1 FROM packages WHERE name ~ sc_glob(?)"


def test_pragma_is_skipped_and_named_parameters():
    assert pgsql._translate("PRAGMA foreign_keys = ON", SCHEMA_INFO)[0] is None
    out, _ = pgsql._translate("UPDATE t SET a = :a WHERE b = :b AND c::text = 'x:y'", SCHEMA_INFO)
    assert pgsql.bind(out, {"a": 1, "b": "o'k"}) == "UPDATE t SET a = '1' WHERE b = 'o''k' AND c::text = 'x:y'"


def test_literals_cannot_break_out():
    out, _ = pgsql._translate("SELECT * FROM users WHERE username = ?", SCHEMA_INFO)
    assert pgsql.bind(out, ("x'; DROP TABLE users; --",)) == \
        "SELECT * FROM users WHERE username = 'x''; DROP TABLE users; --'"
    assert pgsql.literal(None) == "NULL"
    assert pgsql.literal(True) == "'1'"
    assert pgsql.literal(b"\x00\xff") == "'\\x00ff'::bytea"
    assert pgsql.literal("a\x00b") == "'ab'"                  # PostgreSQL kennt kein NUL im Text
    assert pgsql.literal("C:\\temp") == "'C:\\temp'"           # standard_conforming_strings: Backslash bleibt
    with pytest.raises(sqlite3.ProgrammingError):
        pgsql.bind(out, ())


def test_ddl_translation():
    stmts = pgsql.ddl(SCHEMA)
    tasks = next(s for s in stmts if s.startswith("CREATE TABLE IF NOT EXISTS tasks"))
    assert "id BIGSERIAL PRIMARY KEY" in " ".join(tasks.split())
    cron = next(s for s in stmts if s.startswith("CREATE TABLE IF NOT EXISTS host_cron"))
    assert '"user"' in cron
    assert not any("--" in s for s in stmts)                  # Kommentare (mit ; darin) entfernt
    assert pgsql.column_type("REAL") == "DOUBLE PRECISION"


def test_redact_hides_password():
    assert pgsql.redact("postgresql://sc:geheim@db:5432/x") == "postgresql://sc:***@db:5432/x"


def test_table_order_puts_referenced_tables_first():
    order = dbcopy.table_order()
    assert order.index("hosts") < order.index("packages")
    assert order.index("users") < order.index("api_tokens") < order.index("devices")


# -- Laufzeit-Sperren (auch mit SQLite: gelten zwischen Prozessen) -----------------------------

def test_runlock_between_two_connections(tmp_path):
    path = str(tmp_path / "x.db")
    a, b = Database(path), Database(path)          # wie zwei Container an derselben Datei
    assert runlock.acquire(a, "policy:1")
    assert not runlock.acquire(b, "policy:1")
    assert runlock.held(b, "policy:1")
    runlock.release(a, "policy:1")
    assert runlock.acquire(b, "policy:1")
    # abgelaufene Sperre (Prozess abgestürzt) ist frei
    b.execute("UPDATE run_locks SET expires_at = 1 WHERE name = 'policy:1'")
    assert runlock.acquire(a, "policy:1")
    g = runlock.Guard("snapshot-host")
    assert g.add(a, "h1") and not g.add(b, "h1") and g.keys(b) == {"h1"}
    g.discard(a, "h1")
    assert not g.has(b, "h1")


def test_vmid_reservation_shared(tmp_path):
    from syschecker_server import proxmox

    class Client:
        def next_vmid(self):
            return 100

        def resources(self):
            return [{"vmid": 100}, {"vmid": 101}]

    path = str(tmp_path / "x.db")
    a, b = Database(path), Database(path)
    first = proxmox.allocate_vmid(Client(), 1, ("plan", 1), a)
    second = proxmox.allocate_vmid(Client(), 1, ("plan", 2), b)
    assert (first, second) == (100, 102)
    proxmox.release_vmids(("plan", 1), a)
    assert proxmox.allocate_vmid(Client(), 1, ("plan", 3), b) == 100


def test_about_shows_database(web, api):
    r = web.get("/about")
    assert "Server und Datenbank" in r.text
    j = api.get("/api/v1/system/nodes").json()
    assert j["backend"] in ("sqlite", "postgresql") and j["version"]


# -- Gegen PostgreSQL ------------------------------------------------------------------------------

@pytest.fixture
def pg_url(request):
    import psycopg
    name = "t_" + uuid.uuid4().hex[:16]
    with psycopg.connect(TEST_PG, autocommit=True) as c:
        c.execute(f"CREATE SCHEMA {name}")

    def drop():
        with psycopg.connect(TEST_PG, autocommit=True) as c:
            c.execute(f"DROP SCHEMA IF EXISTS {name} CASCADE")
    request.addfinalizer(drop)
    return TEST_PG + ("&" if "?" in TEST_PG else "?") + f"options=-csearch_path%3D{name}"


@needs_pg
def test_pg_basics(pg_url):
    db = Database(pg_url)
    assert db.backend == "postgresql" and db.version().startswith("PostgreSQL")
    tid = db.execute("INSERT INTO tasks(kind, title, target, target_url, status, created_by, started_at, params_json, "
                     "output, message) VALUES('a', ?, '', '', 'running', 'x', ?, '{}', '', '')", ("O'Neil", 5)).lastrowid
    assert db.one("SELECT title, started_at FROM tasks WHERE id = ?", (str(tid),)) == {"title": "O'Neil", "started_at": 5}
    with pytest.raises(RuntimeError):
        with db.tx() as c:
            c.execute("UPDATE tasks SET title = 'x' WHERE id = ?", (tid,))
            raise RuntimeError("abbrechen")
    assert db.one("SELECT title FROM tasks WHERE id = ?", (tid,))["title"] == "O'Neil"    # zurückgerollt
    with pytest.raises(sqlite3.IntegrityError):
        db.execute("INSERT INTO settings(key, value) VALUES('a', NULL)")
    with db.tx() as c:
        c.executemany("INSERT INTO settings(key, value) VALUES(?, ?)", [(f"k{i}", str(i)) for i in range(1000)])
    assert db.one("SELECT COUNT(*) AS n, SUM(CAST(value AS INTEGER)) AS s FROM settings WHERE key LIKE 'K%'") == \
        {"n": 1000, "s": 499500}
    db.conn._conn.close()                           # Verbindung weg (z. B. Datenbank neu gestartet)
    assert db.one("SELECT 1 AS x") == {"x": 1}       # verbindet sich neu


@needs_pg
def test_migrate_and_backup_roundtrip(tmp_path, pg_url):
    src = Database(str(tmp_path / "old.db"))
    src.execute("INSERT INTO hosts(id, machine_id, hostname, token_hash, first_seen) VALUES('h1', 'm1', 'web01', 't', 1)")
    src.execute("INSERT INTO packages(host_id, name, arch, version) VALUES('h1', 'bash', 'amd64', '5.2')")
    src.execute("INSERT INTO host_cron(host_id, id, kind, source, line, user, schedule, command) "
                "VALUES('h1', 'c1', 'cron', '/etc/crontab', 3, 'root', '* * * * *', 'true')")
    for i in range(3):
        src.execute("INSERT INTO tasks(kind, title, target, target_url, status, created_by, started_at, params_json, "
                    "output, message) VALUES('a', 'b', '', '', 'success', 'x', 1, '{}', '', '')")
    src.conn.close()
    pg = Database(pg_url)
    counts = dbcopy.from_sqlite(str(tmp_path / "old.db"), pg)
    assert counts["hosts"] == 1 and counts["packages"] == 1 and "_skipped" not in counts
    assert pg.one('SELECT "user" FROM host_cron')["user"] == "root"
    # Zähler geht nach dem Umzug weiter
    new = pg.execute("INSERT INTO tasks(kind, title, target, target_url, status, created_by, started_at, params_json, "
                     "output, message) VALUES('a', 'b', '', '', 'success', 'x', 1, '{}', '', '')").lastrowid
    assert new == 4
    with pytest.raises(RuntimeError, match="--force"):
        dbcopy.from_sqlite(str(tmp_path / "old.db"), pg)
    # Backup-Format: SQLite-Datei mit demselben Stand
    out = dbcopy.to_sqlite(pg, str(tmp_path / "copy.db"))
    assert out["tasks"] == 4 and out["host_cron"] == 1
    back = sqlite3.connect(str(tmp_path / "copy.db"))
    assert back.execute("SELECT user FROM host_cron").fetchone()[0] == "root"


@needs_pg
def test_backup_and_restore_with_postgres(tmp_path, pg_url):
    from syschecker_server import backup
    from syschecker_server.config import Settings
    settings = Settings(db_path=str(tmp_path / "data" / "x.db"), database_url=pg_url, admin_password="x" * 12)
    db = Database(pg_url)
    db.execute("INSERT INTO hosts(id, machine_id, hostname, token_hash, first_seen) VALUES('h1', 'm1', 'web01', 't', 1)")
    result = backup.create_backup(db, settings, "test")
    db.execute("DELETE FROM hosts")
    archive = os.path.join(settings.backup_dir, result["name"])
    msg = backup.restore(archive, settings, force=True)
    assert "Wiederhergestellt" in msg
    assert db.one("SELECT hostname FROM hosts")["hostname"] == "web01"
    # dieselbe Datei geht auch nach SQLite
    plain = Settings(db_path=str(tmp_path / "sqlite" / "x.db"), admin_password="x" * 12)
    backup.restore(archive, plain)
    assert Database(plain.db_path).one("SELECT hostname FROM hosts")["hostname"] == "web01"


@needs_pg
def test_only_one_server_is_active(pg_url, monkeypatch):
    db_a, db_b = Database(pg_url), Database(pg_url)
    monkeypatch.setenv("SYSCHECKER_NODE_NAME", "a")
    a = standby.Coordinator(db_a, "worker", True)
    monkeypatch.setenv("SYSCHECKER_NODE_NAME", "b")
    b = standby.Coordinator(db_b, "worker", True)
    try:
        a.step()
        b.step()
        assert a.leader and not b.leader
        s = standby.status(db_b)
        assert s["active_node"] == "a" and {n["node"] for n in s["nodes"]} == {"a", "b"}
        a._drop()                                   # Server A fällt aus: Verbindung der Sperre weg
        a.leader = False
        until = time.time() + 5                     # PostgreSQL gibt die Sperre erst kurz nach dem Trennen frei
        while not b.leader and time.time() < until:
            b.step()
            time.sleep(0.02)
        assert b.leader
        a.step()
        assert not a.leader                         # A kommt zurück und wartet
        assert standby.status(db_a)["active_node"] == "b"
    finally:
        for c in (a, b):
            c._drop()
        standby._active.set()


@needs_pg
def test_runlock_and_concurrent_writers_on_postgres(pg_url):
    import threading
    db1, db2 = Database(pg_url), Database(pg_url)
    assert runlock.acquire(db1, "restore:1/100") and not runlock.acquire(db2, "restore:1/100")
    db1.set_setting("n", "0")
    errors = []

    def bump(db):
        try:
            for _ in range(20):
                with db.tx() as c:          # lesen und schreiben in einer Transaktion: nacheinander, nichts geht verloren
                    n = int(c.execute("SELECT value FROM settings WHERE key = 'n'").fetchone()[0])
                    time.sleep(0.001)
                    c.execute("UPDATE settings SET value = ? WHERE key = 'n'", (str(n + 1),))
        except Exception as e:  # noqa: BLE001
            errors.append(e)
    threads = [threading.Thread(target=bump, args=(d,)) for d in (db1, db2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert not errors and db1.get_setting("n") == "40"


def test_schema_order_referenced_tables_first():
    """PostgreSQL legt Fremdschlüssel sofort an: eine referenzierte Tabelle muss im Schema vorher stehen."""
    import re
    seen = set()
    for m in re.finditer(r"CREATE TABLE IF NOT EXISTS (\w+)\s*\((.*?)\n\);", SCHEMA, re.S):
        for ref in set(re.findall(r"REFERENCES (\w+)", m.group(2))) - {m.group(1)}:
            assert ref in seen, f"{m.group(1)} verweist auf {ref}, das erst später angelegt wird"
        seen.add(m.group(1))
