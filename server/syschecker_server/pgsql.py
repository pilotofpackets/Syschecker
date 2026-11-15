"""PostgreSQL als Datenbank – statt der SQLite-Datei, für größere Installationen und den Standby-Betrieb.

syschecker schreibt seine Abfragen im SQLite-Dialekt. Dieses Modul übersetzt sie beim ersten Gebrauch (und merkt sich
das Ergebnis) nach PostgreSQL, damit derselbe Code auf beiden Datenbanken läuft:

- Platzhalter ``?`` werden hier im Client als SQL-Literale eingesetzt (immer in Hochkommas, also „typlos“) – so
  vergleicht PostgreSQL wie SQLite eine Zahl auch mit einer Textspalte und umgekehrt.
- ``INSERT OR IGNORE`` / ``INSERT OR REPLACE`` → ``ON CONFLICT``, ``LIKE`` → ``ILIKE … ESCAPE ''`` (SQLite vergleicht
  ohne Groß-/Kleinschreibung und kennt kein Standard-Escape), ``GLOB``, ``COLLATE NOCASE``, ``GROUP_CONCAT``,
  ``MAX(a, b)``, ``substr(x, -n)``, ``ROUND``, ``strftime('%s', 'now')``, ``IS ?``, die Spalte ``user``.
- Neue Zeilen-IDs (``lastrowid``) kommen über ``RETURNING``.
- Schreibende Transaktionen laufen nacheinander (``pg_advisory_xact_lock``) – wie bei SQLite, auch wenn mehrere
  Container (web, ingest, worker) oder Server dieselbe Datenbank nutzen.
- Fehler erscheinen als die gewohnten ``sqlite3``-Ausnahmen (``IntegrityError`` …).

Der Rest von syschecker merkt davon nichts: ``Database`` (db.py) nutzt diese Verbindung statt ``sqlite3``.
"""

from __future__ import annotations

import decimal
import logging
import re
import sqlite3
import time
from functools import lru_cache

log = logging.getLogger("syschecker.pgsql")

SCHEMES = ("postgresql://", "postgres://")
TX_LOCK = 0x5C5C            # Schlüssel der Sperre für schreibende Transaktionen
LEADER_LOCK = 0x5C5D        # Schlüssel der Sperre für den aktiven Hintergrund-Dienst (standby.py)
BATCH = 400                 # Anweisungen je Paket bei executemany


def is_url(target: str) -> bool:
    return str(target).startswith(SCHEMES)


def redact(url: str) -> str:
    """Adresse ohne Passwort (für Logs und die Oberfläche)."""
    return re.sub(r"(://[^:/@]*):[^@]*@", r"\1:***@", url)


# ---------------------------------------------------------------------------------------------------------------
# Übersetzung

_STR = re.compile(r"'(?:[^']|'')*'")
_MARK = "\x01"                                  # Platzhalter für einen Parameter (nach der Übersetzung)
_LIT = re.compile("\x00(\\d+)\x00")              # maskiertes String-Literal


class _Masked:
    """SQL mit maskierten String-Literalen, damit die Umformungen keine Texte in Hochkommas anfassen."""

    def __init__(self, sql: str):
        self.lits: list[str] = []

        def keep(m):
            self.lits.append(m.group(0))
            return f"\x00{len(self.lits) - 1}\x00"
        self.text = _STR.sub(keep, sql)

    def lit(self, s: str) -> str:
        self.lits.append(s)
        return f"\x00{len(self.lits) - 1}\x00"

    def restore(self, text: str) -> str:
        return _LIT.sub(lambda m: self.lits[int(m.group(1))], text)


def _close(s: str, i: int) -> int:
    """Index der schließenden Klammer zur öffnenden bei ``s[i]``."""
    depth = 0
    for j in range(i, len(s)):
        if s[j] == "(":
            depth += 1
        elif s[j] == ")":
            depth -= 1
            if depth == 0:
                return j
    raise ValueError("Klammern passen nicht: " + s)


def _split_args(s: str) -> list[str]:
    out, depth, cur = [], 0, []
    for ch in s:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        if ch == "," and depth == 0:
            out.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
    out.append("".join(cur))
    return out


_FUNC = re.compile(r"\b(MAX|MIN|GROUP_CONCAT|SUBSTR|ROUND|IFNULL)\s*\(", re.I)


def _functions(s: str, m: _Masked) -> str:
    """Funktionsaufrufe umschreiben (rekursiv, innere zuerst)."""
    out, pos = [], 0
    for f in _FUNC.finditer(s):
        if f.start() < pos:
            continue
        open_i = f.end() - 1
        close_i = _close(s, open_i)
        args = [a.strip() for a in _split_args(_functions(s[open_i + 1:close_i], m))]
        name = f.group(1).upper()
        if name in ("MAX", "MIN") and len(args) > 1:
            call = ("GREATEST(" if name == "MAX" else "LEAST(") + ", ".join(args) + ")"
        elif name == "GROUP_CONCAT":
            first = args[0]
            distinct = ""
            if re.match(r"DISTINCT\s", first, re.I):
                distinct, first = "DISTINCT ", first[9:].strip()
            sep = args[1] if len(args) > 1 else m.lit("','")
            call = f"string_agg({distinct}CAST({first} AS TEXT), {sep})"
        elif name == "SUBSTR" and len(args) == 2 and args[1].startswith("-"):
            call = f"right({args[0]}, {args[1][1:].strip()})"
        elif name == "ROUND" and len(args) == 2:
            call = f"ROUND(CAST({args[0]} AS NUMERIC), {args[1]})"
        elif name == "IFNULL":
            call = "COALESCE(" + ", ".join(args) + ")"
        else:
            call = s[f.start():f.end()] + ", ".join(args) + ")"
        out.append(s[pos:f.start()] + call)
        pos = close_i + 1
    out.append(s[pos:])
    return "".join(out)


_OPERAND = re.compile(r"\s*(?:\x00\d+\x00|\x01|\x02\w+\x03|[A-Za-z_][\w.]*|\d+(?:\.\d+)?|\()")


def _operand_end(s: str, i: int) -> int:
    """Ende des rechten Operanden ab ``i`` (für LIKE/GLOB): Begriffe, mit ``||`` verbunden."""
    while True:
        mm = _OPERAND.match(s, i)
        if not mm:
            return i
        if mm.group(0).endswith("("):
            i = _close(s, mm.end() - 1) + 1
        else:
            i = mm.end()
            if s[i:i + 1] == "(":                 # Funktionsaufruf
                i = _close(s, i) + 1
        nxt = re.match(r"\s*\|\|", s[i:])
        if not nxt:
            return i
        i += nxt.end()


def _like(s: str) -> str:
    out, pos = [], 0
    for mm in re.finditer(r"\b(NOT\s+)?(LIKE|GLOB)\b", s, re.I):
        if mm.start() < pos:
            continue
        end = _operand_end(s, mm.end())
        operand = s[mm.end():end]
        if mm.group(2).upper() == "GLOB":
            repl = ("!~ " if mm.group(1) else "~ ") + f"sc_glob({operand.strip()})"
        else:
            repl = (mm.group(1) or "") + "ILIKE" + operand
            if not re.match(r"\s*ESCAPE\b", s[end:], re.I):
                repl += " ESCAPE ''"
        out.append(s[pos:mm.start()] + repl)
        pos = end
    out.append(s[pos:])
    return "".join(out)


class Schema:
    """Was die Übersetzung über die Tabellen wissen muss: Primärschlüssel und Tabellen mit Zähler-ID."""

    def __init__(self, ddl: str):
        self.pk: dict[str, list[str]] = {}
        self.serial: set[str] = set()
        self.columns: dict[str, set[str]] = {}
        for m in re.finditer(r"CREATE TABLE IF NOT EXISTS (\w+)\s*\((.*?)\n\);", ddl, re.S):
            table, body = m.group(1), m.group(2)
            for line in body.splitlines():
                col = re.match(r"\s*(\w+)\s+(TEXT|INTEGER|REAL|BLOB)\b", line)
                if col:
                    self.columns.setdefault(table, set()).add(col.group(1))
                c = re.match(r"\s*(\w+)\s+\w+[^,]*\bPRIMARY KEY\b", line)
                if c:
                    self.pk[table] = [c.group(1)]
                    if re.match(r"\s*id\s+INTEGER PRIMARY KEY", line):
                        self.serial.add(table)
                t = re.search(r"PRIMARY KEY\s*\(([^)]*)\)", line)
                if t and not c:
                    self.pk[table] = [x.strip() for x in t.group(1).split(",")]


    def add_columns(self, migrations) -> None:
        for table, column, _ in migrations:
            self.columns.setdefault(table, set()).add(column)


_KEYWORDS = {"excluded", "case", "when", "then", "else", "end", "and", "or", "not", "null", "is", "in", "coalesce",
             "true", "false", "distinct", "from", "as", "cast", "like", "ilike", "escape"}


def _qualify_upsert(s: str, table: str, schema: Schema) -> str:
    """In ``ON CONFLICT … DO UPDATE SET a = <ausdruck> [WHERE …]`` Spalten der Tabelle mit ``tabelle.`` versehen –
    SQLite nimmt dort die vorhandene Zeile, PostgreSQL meldet sonst „mehrdeutig“ (Tabelle oder EXCLUDED)."""
    mm = re.search(r"\bON\s+CONFLICT\b[^)]*\)?\s*DO\s+UPDATE\s+SET\b", s, re.I)
    cols = schema.columns.get(table) or set()
    if not mm or not cols:
        return s
    head, rest = s[:mm.end()], s[mm.end():]
    tail = ""
    r = re.search(r"\s+RETURNING\s+id$", rest)
    if r:
        rest, tail = rest[:r.start()], rest[r.start():]

    def qualify(expr: str) -> str:
        def one(x):
            name = x.group(1)
            if name.lower() in _KEYWORDS or name not in cols:
                return name
            return f"{table}.{name}"
        return re.sub(r'(?<![.\w"\x00\x02])([A-Za-z_]\w*)\b(?!\s*\(|\.|\x03)', one, expr)

    depth, where = 0, None
    for i, ch in enumerate(rest):
        depth += ch == "("
        depth -= ch == ")"
        if depth == 0 and re.match(r"\bWHERE\b", rest[i:], re.I) and (i == 0 or not rest[i - 1].isalnum()):
            where = i
            break
    sets, cond = (rest, "") if where is None else (rest[:where], rest[where:])
    parts = []
    for a in _split_args(sets):
        left, eq, right = a.partition("=")
        parts.append(left + eq + qualify(right) if eq else a)
    return head + ",".join(parts) + qualify(cond) + tail


def _insert(s: str, schema: Schema, m: _Masked) -> tuple[str, bool]:
    """INSERT OR IGNORE/REPLACE umschreiben; ``RETURNING id`` anhängen, wenn die Tabelle eine Zähler-ID hat."""
    mm = re.match(r"\s*INSERT\s+(?:OR\s+(IGNORE|REPLACE)\s+)?INTO\s+(\w+)\s*(\(([^)]*)\))?", s, re.I)
    if not mm:
        return s, False
    mode, table = (mm.group(1) or "").upper(), mm.group(2)
    cols = [c.strip() for c in (mm.group(4) or "").split(",") if c.strip()]
    s = "INSERT INTO " + s[re.search(r"\bINTO\b", s, re.I).end():].lstrip()
    if mode == "IGNORE":
        s += " ON CONFLICT DO NOTHING"
    elif mode == "REPLACE":
        pk = schema.pk.get(table)
        if not pk or not cols:
            raise ValueError(f"INSERT OR REPLACE ohne Primärschlüssel/Spalten: {table}")
        rest = [c for c in cols if c not in pk]
        s += f" ON CONFLICT ({', '.join(pk)}) DO " + (
            "UPDATE SET " + ", ".join(f"{c} = EXCLUDED.{c}" for c in rest) if rest else "NOTHING")
    s = _qualify_upsert(s, table, schema)
    returning = table in schema.serial and not re.search(r"\bRETURNING\b", s, re.I)
    if returning:
        s += " RETURNING id"
    return s, returning


@lru_cache(maxsize=4096)
def _translate(sql: str, schema: Schema) -> tuple[str | None, bool]:
    """(PostgreSQL-SQL mit ``\\x01`` als Parameter-Stelle oder None = nichts tun, RETURNING angehängt?)"""
    if re.match(r"\s*PRAGMA\b", sql, re.I):
        return None, False
    sql = re.sub(r"strftime\(\s*'%s'\s*,\s*'now'\s*\)", "CAST(EXTRACT(EPOCH FROM now()) AS BIGINT)", sql, flags=re.I)
    m = _Masked(sql)
    s = m.text.strip().rstrip(";")
    s = s.replace("?", _MARK)
    s = re.sub(r"(?<![:\w]):([A-Za-z_]\w*)", "\x02\\1\x03", s)      # benannte Parameter :name
    s = re.sub(r"([\w.]+)\s+COLLATE\s+NOCASE", r"lower(\1)", s, flags=re.I)
    other = r"(?=[\x01\x02\x00\d]|(?!(?:NULL|TRUE|FALSE|DISTINCT|NOT|UNKNOWN)\b)[A-Za-z_])"
    s = re.sub(r"\bIS\s+NOT\s+" + other, "IS DISTINCT FROM ", s, flags=re.I)
    s = re.sub(r"\bIS\s+" + other, "IS NOT DISTINCT FROM ", s, flags=re.I)
    # CASE WHEN spalte THEN … – in SQLite ist jede Zahl ≠ 0 wahr
    s = re.sub(r"\bCASE\s+WHEN\s+([A-Za-z_][\w.]*)\s+THEN\b",
               lambda x: x.group(0) if x.group(1).upper() in ("TRUE", "FALSE", "NOT", "EXISTS") else
               f"CASE WHEN COALESCE({x.group(1)}, 0) <> 0 THEN", s, flags=re.I)
    s = re.sub(r"\bAS\s+REAL\b", "AS DOUBLE PRECISION", s, flags=re.I)
    s = re.sub(r"\bAS\s+INTEGER\b", "AS BIGINT", s, flags=re.I)
    s = re.sub(r'(?<!["\w])user\b(?!\s*\()', '"user"', s)
    s = _functions(s, m)
    s = _like(s)
    s, returning = _insert(s, schema, m)
    return m.restore(s), returning


def ddl(schema_sql: str) -> list[str]:
    """SQLite-Schema als PostgreSQL-Anweisungen."""
    s = re.sub(r"strftime\(\s*'%s'\s*,\s*'now'\s*\)", "CAST(EXTRACT(EPOCH FROM now()) AS BIGINT)", schema_sql,
               flags=re.I)
    s = re.sub(r"\bINTEGER\s+PRIMARY\s+KEY(\s+AUTOINCREMENT)?", "BIGSERIAL PRIMARY KEY", s, flags=re.I)
    s = column_type(s)
    s = re.sub(r"\s+COLLATE\s+NOCASE", "", s, flags=re.I)
    s = re.sub(r"\)\s*WITHOUT\s+ROWID", ")", s, flags=re.I)
    s = re.sub(r'(?<!["\w])user\b(?=\s+\w)', '"user"', s)
    m = _Masked(s)
    text = re.sub(r"--[^\n]*", "", m.text)
    return [m.restore(x).strip() for x in text.split(";") if x.strip()]


def column_type(decl: str) -> str:
    decl = re.sub(r"\bINTEGER\b", "BIGINT", decl)
    decl = re.sub(r"\bREAL\b", "DOUBLE PRECISION", decl)
    return re.sub(r"\bBLOB\b", "BYTEA", decl)


# Hilfsfunktionen in der Datenbank (im Schema von syschecker, ohne Superuser-Rechte)
HELPERS = [
    # GLOB-Muster (* ? [..]) als regulärer Ausdruck
    "CREATE OR REPLACE FUNCTION sc_glob(p text) RETURNS text LANGUAGE sql IMMUTABLE AS $$ SELECT '^' || "
    "replace(replace(regexp_replace(p, '([.+^$(){}|\\\\])', '\\\\\\1', 'g'), '*', '.*'), '?', '.') || '$' $$",
    # json_set(dokument, '$.a.b', wert) wie in SQLite (Zahlen als Zahl, sonst Text)
    "CREATE OR REPLACE FUNCTION json_set(doc text, path text, val text) RETURNS text LANGUAGE sql IMMUTABLE AS $$ "
    "SELECT CAST(jsonb_set(CAST(COALESCE(NULLIF(doc, ''), '{}') AS jsonb), string_to_array(substr(path, 3), '.'), "
    "CASE WHEN val ~ '^-?[0-9]+(\\.[0-9]+)?$' THEN to_jsonb(CAST(val AS numeric)) ELSE to_jsonb(val) END, true) "
    "AS text) $$",
    # SUM(bedingung) wie in SQLite (wahr = 1)
    "CREATE OR REPLACE FUNCTION sc_sum_bool(acc bigint, v boolean) RETURNS bigint LANGUAGE sql IMMUTABLE AS "
    "$$ SELECT COALESCE(acc, 0) + CASE WHEN v THEN 1 ELSE 0 END $$",
    "DO $$ BEGIN CREATE AGGREGATE sum(boolean) (SFUNC = sc_sum_bool, STYPE = bigint); "
    "EXCEPTION WHEN duplicate_function THEN NULL; END $$",
]


# ---------------------------------------------------------------------------------------------------------------
# Parameter als Literale

def literal(v) -> str:
    if v is None:
        return "NULL"
    if isinstance(v, bool):
        return "'1'" if v else "'0'"
    if isinstance(v, (bytes, bytearray, memoryview)):
        return "'\\x" + bytes(v).hex() + "'::bytea"
    if isinstance(v, float):
        return f"'{int(v)}'" if v.is_integer() and abs(v) < 2 ** 63 else f"'{v!r}'"   # 1.7e9 auch für BIGINT
    s = str(v)
    if "\x00" in s:
        s = s.replace("\x00", "")           # PostgreSQL speichert kein NUL in Text
    return "'" + s.replace("'", "''") + "'"


def bind(template: str, params) -> str:
    if isinstance(params, dict):
        try:
            return re.sub("\x02(\\w+)\x03", lambda m: literal(params[m.group(1)]), template)
        except KeyError as e:
            raise sqlite3.ProgrammingError(f"Parameter {e} fehlt") from None
    parts = template.split(_MARK)
    params = tuple(params or ())
    if len(parts) - 1 != len(params):
        raise sqlite3.ProgrammingError(f"{len(parts) - 1} Platzhalter, aber {len(params)} Parameter")
    out = [parts[0]]
    for p, rest in zip(params, parts[1:]):
        out.append(literal(p))
        out.append(rest)
    return "".join(out)


# ---------------------------------------------------------------------------------------------------------------
# Zeilen und Cursor im Stil von sqlite3

def _value(v):
    if isinstance(v, decimal.Decimal):
        return int(v) if v == v.to_integral_value() and v.as_tuple().exponent >= 0 else float(v)
    if isinstance(v, bool):
        return int(v)
    if isinstance(v, memoryview):
        return bytes(v)
    return v


class Row(tuple):
    """Wie ``sqlite3.Row``: Zugriff über Index und Spaltenname, ``dict(row)``."""

    def __new__(cls, names, values):
        r = super().__new__(cls, values)
        r._names = names
        return r

    def keys(self):
        return list(self._names)

    def __getitem__(self, key):
        if isinstance(key, str):
            try:
                return tuple.__getitem__(self, self._names.index(key))
            except ValueError:
                raise IndexError(f"keine Spalte {key}") from None
        return tuple.__getitem__(self, key)


class Cursor:
    def __init__(self, rows=None, rowcount=-1, lastrowid=None):
        self._rows = rows or []
        self._i = 0
        self.rowcount = rowcount
        self.lastrowid = lastrowid

    def fetchone(self):
        if self._i >= len(self._rows):
            return None
        self._i += 1
        return self._rows[self._i - 1]

    def fetchall(self):
        rest, self._i = self._rows[self._i:], len(self._rows)
        return rest

    def fetchmany(self, n=1):
        rest = self._rows[self._i:self._i + n]
        self._i += len(rest)
        return rest

    def __iter__(self):
        return iter(self.fetchall())


def _error(e: Exception) -> Exception:
    import psycopg
    msg = str(e).strip()
    if isinstance(e, psycopg.errors.IntegrityError):
        return sqlite3.IntegrityError(msg)
    if isinstance(e, psycopg.OperationalError):
        return sqlite3.OperationalError(msg)
    if isinstance(e, (psycopg.errors.SyntaxError, psycopg.errors.UndefinedColumn, psycopg.errors.UndefinedTable)):
        return sqlite3.OperationalError(msg)
    return sqlite3.DatabaseError(msg)


class Connection:
    """Eine Verbindung zu PostgreSQL mit der Oberfläche von ``sqlite3.Connection`` (soweit syschecker sie nutzt)."""

    def __init__(self, url: str, schema: Schema, readonly: bool = False):
        self.url = url
        self.schema = schema
        self.readonly = readonly
        self.in_tx = False
        self._conn = None
        self._connect()

    def _connect(self) -> None:
        import psycopg
        last = None
        for attempt in range(5):
            try:
                self._conn = psycopg.connect(self.url, autocommit=True, connect_timeout=10,
                                             application_name="syschecker")
                break
            except psycopg.OperationalError as e:
                last = e
                time.sleep(min(2 ** attempt, 8))
        else:
            raise sqlite3.OperationalError(f"PostgreSQL nicht erreichbar ({redact(self.url)}): {last}")
        with self._conn.cursor() as c:
            c.execute("SET standard_conforming_strings = on")
            c.execute("SET client_encoding = 'UTF8'")
            if self.readonly:
                c.execute("SET default_transaction_read_only = on")

    def _raw(self, sql: str):
        """Eine Anweisung ausführen; nach Verbindungsabbruch außerhalb einer Transaktion einmal neu verbinden."""
        import psycopg
        for attempt in (0, 1):
            try:
                cur = self._conn.cursor()
                cur.execute(sql)
                return cur
            except psycopg.OperationalError as e:
                if self.in_tx or attempt or not self._conn.closed and not self._conn.broken:
                    raise _error(e) from e
                log.warning("Verbindung zu PostgreSQL verloren – verbinde neu: %s", e)
                self._connect()
            except psycopg.Error as e:
                raise _error(e) from e

    def execute(self, sql: str, params=()):
        pg, returning = _translate(sql, self.schema)
        if pg is None:
            return Cursor()
        cur = self._raw(bind(pg, params))
        rows = []
        if cur.description is not None:
            names = [d.name for d in cur.description]
            rows = [Row(names, [_value(v) for v in r]) for r in cur.fetchall()]
        lastrowid = None
        if returning:
            lastrowid = rows[0][0] if rows else None
            rows = []
        return Cursor(rows, cur.rowcount, lastrowid)

    def executemany(self, sql: str, seq):
        pg, _ = _translate(sql, self.schema)
        if pg is None:
            return Cursor()
        pg = re.sub(r" RETURNING id$", "", pg)
        batch, total = [], 0
        for params in seq:
            batch.append(bind(pg, params))
            if len(batch) >= BATCH:
                self._raw("; ".join(batch))
                total += len(batch)
                batch = []
        if batch:
            self._raw("; ".join(batch))
            total += len(batch)
        return Cursor(rowcount=total)

    def executescript(self, script: str):
        for stmt in ddl(script):
            self._raw(stmt)

    # Transaktionen (db.tx)
    def begin(self) -> None:
        self._raw("BEGIN")
        self.in_tx = True
        try:
            self._raw(f"SELECT pg_advisory_xact_lock({TX_LOCK})")
        except Exception:
            self.rollback()
            raise

    def commit(self) -> None:
        try:
            self._raw("COMMIT")
        finally:
            self.in_tx = False

    def rollback(self) -> None:
        try:
            self._raw("ROLLBACK")
        except sqlite3.Error:
            pass
        finally:
            self.in_tx = False

    def columns(self, table: str) -> set[str]:
        return {r[0] for r in self.execute(
            "SELECT column_name FROM information_schema.columns WHERE table_schema = current_schema() "
            "AND table_name = ?", (table,)).fetchall()}

    def tables(self) -> list[str]:
        return [r[0] for r in self.execute(
            "SELECT table_name FROM information_schema.tables WHERE table_schema = current_schema() "
            "AND table_type = 'BASE TABLE' ORDER BY table_name").fetchall()]

    def version(self) -> str:
        return self.execute("SHOW server_version").fetchone()[0]

    def close(self) -> None:
        try:
            self._conn.close()
        except Exception:
            pass

