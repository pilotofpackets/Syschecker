"""SQLite-Datenhaltung."""

from __future__ import annotations

import json
import sqlite3
import threading
import time
import uuid
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

SCHEMA = """
CREATE TABLE IF NOT EXISTS settings (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS hosts (
    id              TEXT PRIMARY KEY,
    machine_id      TEXT UNIQUE NOT NULL,
    hostname        TEXT NOT NULL,
    fqdn            TEXT,
    token_hash      TEXT NOT NULL,
    profile         TEXT,
    tags            TEXT NOT NULL DEFAULT '',
    os_id           TEXT,
    os_version      TEXT,
    os_pretty       TEXT,
    kernel          TEXT,
    arch            TEXT,
    pkg_manager     TEXT,
    agent_version   TEXT,
    primary_ip      TEXT,
    uptime_seconds  INTEGER,
    reboot_required INTEGER NOT NULL DEFAULT 0,
    package_count   INTEGER NOT NULL DEFAULT 0,
    update_count    INTEGER NOT NULL DEFAULT 0,
    security_count  INTEGER NOT NULL DEFAULT 0,
    facts_json      TEXT NOT NULL DEFAULT '{}',
    first_seen      INTEGER NOT NULL,
    last_seen       INTEGER,
    last_report     INTEGER
);

CREATE TABLE IF NOT EXISTS packages (
    host_id TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    name    TEXT NOT NULL,
    arch    TEXT NOT NULL,
    version TEXT NOT NULL,
    PRIMARY KEY (host_id, name, arch)
);
CREATE INDEX IF NOT EXISTS idx_packages_name ON packages(name);

CREATE TABLE IF NOT EXISTS updates (
    host_id         TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    name            TEXT NOT NULL,
    arch            TEXT NOT NULL,
    current_version TEXT,
    new_version     TEXT NOT NULL,
    source          TEXT,
    security        INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (host_id, name, arch)
);
CREATE INDEX IF NOT EXISTS idx_updates_name ON updates(name);

CREATE TABLE IF NOT EXISTS package_events (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    host_id     TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    ts          INTEGER NOT NULL,
    name        TEXT NOT NULL,
    arch        TEXT NOT NULL,
    action      TEXT NOT NULL,      -- installed | removed | upgraded | downgraded | changed
    old_version TEXT,
    new_version TEXT
);
CREATE INDEX IF NOT EXISTS idx_events_host ON package_events(host_id, ts);

CREATE TABLE IF NOT EXISTS report_history (
    host_id        TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    ts             INTEGER NOT NULL,
    kernel         TEXT,
    package_count  INTEGER,
    update_count   INTEGER,
    security_count INTEGER
);
CREATE INDEX IF NOT EXISTS idx_history_host ON report_history(host_id, ts);

CREATE TABLE IF NOT EXISTS containers (
    host_id          TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    name             TEXT NOT NULL,
    container_id     TEXT,
    image            TEXT,
    image_id         TEXT,
    image_digest     TEXT,
    remote_digest    TEXT,
    update_available INTEGER NOT NULL DEFAULT 0,
    recreate_needed  INTEGER NOT NULL DEFAULT 0,
    state            TEXT,
    status           TEXT,
    health           TEXT,
    exit_code        INTEGER,
    restart_count    INTEGER,
    restart_policy   TEXT,
    started_at       TEXT,
    compose_project  TEXT,
    compose_service  TEXT,
    ports            TEXT,
    problem          TEXT,
    PRIMARY KEY (host_id, name)
);
CREATE INDEX IF NOT EXISTS idx_containers_image ON containers(image);

CREATE TABLE IF NOT EXISTS jobs (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    host_id     TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    type        TEXT NOT NULL,
    params_json TEXT NOT NULL DEFAULT '{}',
    status      TEXT NOT NULL DEFAULT 'pending', -- pending | running | success | failed | cancelled
    created_at  INTEGER NOT NULL,
    created_by  TEXT,
    started_at  INTEGER,
    finished_at INTEGER,
    exit_code   INTEGER,
    output      TEXT
);
CREATE INDEX IF NOT EXISTS idx_jobs_host ON jobs(host_id, status);

CREATE TABLE IF NOT EXISTS profiles (
    name               TEXT PRIMARY KEY,
    description        TEXT NOT NULL DEFAULT '',
    os_id              TEXT NOT NULL DEFAULT 'ubuntu',
    os_version         TEXT NOT NULL DEFAULT '',
    kernel_pattern     TEXT NOT NULL DEFAULT '',
    required_packages  TEXT NOT NULL DEFAULT '',
    forbidden_packages TEXT NOT NULL DEFAULT '',
    install_json       TEXT NOT NULL DEFAULT '{}',
    updated_at         INTEGER
);

CREATE TABLE IF NOT EXISTS users (
    username      TEXT PRIMARY KEY,
    password_hash TEXT NOT NULL,
    role          TEXT NOT NULL DEFAULT 'viewer',   -- viewer | operator | admin
    email         TEXT NOT NULL DEFAULT '',
    disabled      INTEGER NOT NULL DEFAULT 0,
    session_gen   INTEGER NOT NULL DEFAULT 0,       -- erhöhen = alle Sessions ungültig
    created_at    INTEGER NOT NULL,
    last_login    INTEGER
);

CREATE TABLE IF NOT EXISTS audit_log (
    id       INTEGER PRIMARY KEY AUTOINCREMENT,
    ts       INTEGER NOT NULL,
    username TEXT,
    action   TEXT NOT NULL,
    detail   TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS notifications (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    ts         INTEGER NOT NULL,
    kind       TEXT NOT NULL,
    severity   TEXT NOT NULL,
    host_id    TEXT,
    hostname   TEXT,
    title      TEXT NOT NULL,
    body       TEXT NOT NULL DEFAULT '',
    status     TEXT NOT NULL DEFAULT 'pending',  -- pending | sent | failed | skipped
    attempts   INTEGER NOT NULL DEFAULT 0,
    last_error TEXT,
    sent_at    INTEGER
);
CREATE INDEX IF NOT EXISTS idx_notifications_status ON notifications(status);

-- Vorab registrierte Maschinen (MAC -> Hostname/Profil) für Zero-Touch.
CREATE TABLE IF NOT EXISTS machines (
    mac        TEXT PRIMARY KEY,
    hostname   TEXT NOT NULL,
    profile    TEXT,
    notes      TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    last_boot  INTEGER,
    installed_at INTEGER,          -- gesetzt, sobald eine Installation abgeschlossen wurde
    reinstall  INTEGER NOT NULL DEFAULT 0  -- 1 = beim nächsten PXE-Boot neu installieren
);
"""

JOB_TYPES = {
    "refresh": "Inventar neu melden",
    "update_cache": "Paketquellen aktualisieren",
    "upgrade": "Updates installieren",
    "full_upgrade": "Vollständiges Upgrade (dist-upgrade)",
    "install": "Pakete installieren",
    "remove": "Pakete entfernen",
    "autoremove": "Unbenutzte Pakete entfernen",
    "reboot": "Neustart",
    "container_start": "Container starten",
    "container_stop": "Container stoppen",
    "container_restart": "Container neu starten",
    "compose_update": "Compose-Projekt aktualisieren (pull + up)",
    "image_prune": "Ungenutzte Images entfernen",
}


ROLES = {"viewer": "Betrachter", "operator": "Operator", "admin": "Admin"}
ROLE_LEVEL = {"viewer": 1, "operator": 2, "admin": 3}


def has_role(role: str | None, required: str) -> bool:
    return ROLE_LEVEL.get(role or "", 0) >= ROLE_LEVEL[required]


def container_problem(c: dict) -> str:
    """Leerer String, wenn der Container in Ordnung ist, sonst eine Beschreibung."""
    state = (c.get("state") or "").lower()
    if (c.get("health") or "").lower() == "unhealthy":
        return "unhealthy"
    if state == "restarting":
        return "startet ständig neu"
    if state in ("exited", "dead") and c.get("exit_code") not in (0, None):
        return f"beendet mit Exit-Code {c.get('exit_code')}"
    return ""


def now() -> int:
    return int(time.time())


class Database:
    def __init__(self, path: str):
        if path != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self.conn.row_factory = sqlite3.Row
        self.lock = threading.RLock()
        with self.lock:
            self.conn.execute("PRAGMA foreign_keys = ON")
            if path != ":memory:":
                self.conn.execute("PRAGMA journal_mode = WAL")
            self.conn.executescript(SCHEMA)
            self._migrate()

    # Spalten, die nach der ersten Version hinzugekommen sind (für bestehende Datenbanken)
    MIGRATIONS = [
        ("hosts", "container_count", "INTEGER NOT NULL DEFAULT 0"),
        ("hosts", "container_problems", "INTEGER NOT NULL DEFAULT 0"),
        ("hosts", "container_updates", "INTEGER NOT NULL DEFAULT 0"),
        ("profiles", "required_containers", "TEXT NOT NULL DEFAULT ''"),
        ("hosts", "offline_notified", "INTEGER NOT NULL DEFAULT 0"),
    ]

    def _migrate(self) -> None:
        for table, column, decl in self.MIGRATIONS:
            cols = {r[1] for r in self.conn.execute(f"PRAGMA table_info({table})")}
            if column not in cols:
                self.conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {decl}")

    # -- Grundfunktionen ---------------------------------------------------

    @contextmanager
    def tx(self) -> Iterator[sqlite3.Connection]:
        with self.lock:
            self.conn.execute("BEGIN")
            try:
                yield self.conn
            except BaseException:
                self.conn.execute("ROLLBACK")
                raise
            else:
                self.conn.execute("COMMIT")

    def query(self, sql: str, params: tuple | dict = ()) -> list[dict]:
        with self.lock:
            return [dict(r) for r in self.conn.execute(sql, params).fetchall()]

    def one(self, sql: str, params: tuple | dict = ()) -> dict | None:
        with self.lock:
            row = self.conn.execute(sql, params).fetchone()
            return dict(row) if row else None

    def execute(self, sql: str, params: tuple | dict = ()) -> sqlite3.Cursor:
        with self.lock:
            return self.conn.execute(sql, params)

    # -- Settings ----------------------------------------------------------

    def get_setting(self, key: str) -> str | None:
        row = self.one("SELECT value FROM settings WHERE key = ?", (key,))
        return row["value"] if row else None

    def set_setting(self, key: str, value: str) -> None:
        self.execute("INSERT INTO settings(key, value) VALUES(?, ?) "
                     "ON CONFLICT(key) DO UPDATE SET value = excluded.value", (key, value))

    # -- Hosts -------------------------------------------------------------

    def enroll_host(self, machine_id: str, hostname: str, token_hash: str, profile: str | None) -> str:
        existing = self.one("SELECT id, profile FROM hosts WHERE machine_id = ?", (machine_id,))
        if existing:
            self.execute("UPDATE hosts SET token_hash = ?, hostname = ?, profile = COALESCE(NULLIF(?, ''), profile) "
                         "WHERE id = ?", (token_hash, hostname, profile or "", existing["id"]))
            return existing["id"]
        host_id = str(uuid.uuid4())
        self.execute("INSERT INTO hosts(id, machine_id, hostname, token_hash, profile, first_seen, last_seen) "
                     "VALUES(?, ?, ?, ?, ?, ?, ?)",
                     (host_id, machine_id, hostname, token_hash, profile or None, now(), now()))
        return host_id

    def host_by_token(self, token_hash: str) -> dict | None:
        return self.one("SELECT * FROM hosts WHERE token_hash = ?", (token_hash,))

    def get_host(self, host_id: str) -> dict | None:
        host = self.one("SELECT * FROM hosts WHERE id = ?", (host_id,))
        if host:
            host["facts"] = json.loads(host.pop("facts_json") or "{}")
        return host

    def list_hosts(self) -> list[dict]:
        return self.query("SELECT id, hostname, fqdn, profile, tags, os_id, os_version, os_pretty, kernel, arch, "
                          "pkg_manager, agent_version, primary_ip, uptime_seconds, reboot_required, package_count, "
                          "update_count, security_count, container_count, container_problems, container_updates, "
                          "first_seen, last_seen, last_report FROM hosts ORDER BY hostname COLLATE NOCASE")

    def delete_host(self, host_id: str) -> None:
        self.execute("DELETE FROM hosts WHERE id = ?", (host_id,))

    def update_host_meta(self, host_id: str, profile: str | None = None, tags: str | None = None) -> None:
        if profile is not None:
            self.execute("UPDATE hosts SET profile = ? WHERE id = ?", (profile or None, host_id))
        if tags is not None:
            self.execute("UPDATE hosts SET tags = ? WHERE id = ?", (tags, host_id))

    def touch_host(self, host_id: str) -> None:
        self.execute("UPDATE hosts SET last_seen = ? WHERE id = ?", (now(), host_id))

    def store_report(self, host_id: str, report: dict[str, Any]) -> dict[str, Any]:
        """Speichert einen Agent-Report, protokolliert Paketänderungen und liefert Zustandswechsel
        (neue Sicherheitsupdates, Neustart nötig, Container-Probleme) für Benachrichtigungen."""
        ts = now()
        packages = report.get("packages") or []
        updates = report.get("updates") or []
        os_info = report.get("os") or {}
        kernel = (report.get("kernel") or {}).get("release", "")
        network = report.get("network") or []
        primary_ip = next((n.get("address") for n in network if n.get("family") == "inet"), None) \
            or next((n.get("address") for n in network), None)

        facts = {k: report.get(k) for k in (
            "kernel", "hardware", "disks", "network", "failed_units", "reboot_reasons",
            "held_packages", "boot_time", "collected_at")}
        facts["os"] = os_info
        docker = report.get("docker")
        containers = []
        if isinstance(docker, dict):
            containers = [c for c in docker.get("containers") or [] if isinstance(c, dict) and c.get("name")]
            facts["docker"] = {k: docker.get(k) for k in ("available", "engine", "version", "api_version", "images",
                                                         "socket", "error")}
        for ct in containers:
            ct["problem"] = container_problem(ct)

        security_count = sum(1 for u in updates if u.get("security"))
        changes: dict[str, Any] = {"installed": 0, "removed": 0, "changed": 0, "events": []}

        with self.tx() as c:
            prev = c.execute("SELECT reboot_required, last_report FROM hosts WHERE id = ?", (host_id,)).fetchone()
            old_security = {r["name"] for r in c.execute(
                "SELECT name FROM updates WHERE host_id = ? AND security = 1", (host_id,))}
            old_containers = {r["name"]: dict(r) for r in c.execute(
                "SELECT name, problem, update_available FROM containers WHERE host_id = ?", (host_id,))}
            old = {(r["name"], r["arch"]): r["version"] for r in
                   c.execute("SELECT name, arch, version FROM packages WHERE host_id = ?", (host_id,))}
            new = {(p["name"], p.get("arch", "")): p["version"] for p in packages if p.get("name")}
            had_inventory = c.execute("SELECT last_report FROM hosts WHERE id = ?",
                                      (host_id,)).fetchone()["last_report"] is not None

            if had_inventory:
                events = []
                for key, ver in new.items():
                    if key not in old:
                        events.append((host_id, ts, key[0], key[1], "installed", None, ver))
                        changes["installed"] += 1
                    elif old[key] != ver:
                        events.append((host_id, ts, key[0], key[1], "changed", old[key], ver))
                        changes["changed"] += 1
                for key, ver in old.items():
                    if key not in new:
                        events.append((host_id, ts, key[0], key[1], "removed", ver, None))
                        changes["removed"] += 1
                c.executemany("INSERT INTO package_events(host_id, ts, name, arch, action, old_version, new_version) "
                              "VALUES(?, ?, ?, ?, ?, ?, ?)", events)

            c.execute("DELETE FROM packages WHERE host_id = ?", (host_id,))
            c.executemany("INSERT OR REPLACE INTO packages(host_id, name, arch, version) VALUES(?, ?, ?, ?)",
                          [(host_id, k[0], k[1], v) for k, v in new.items()])
            c.execute("DELETE FROM updates WHERE host_id = ?", (host_id,))
            c.executemany(
                "INSERT OR REPLACE INTO updates(host_id, name, arch, current_version, new_version, source, security) "
                "VALUES(?, ?, ?, ?, ?, ?, ?)",
                [(host_id, u["name"], u.get("arch", ""), u.get("current_version"), u.get("new_version", ""),
                  u.get("source"), 1 if u.get("security") else 0) for u in updates if u.get("name")])
            c.execute(
                "UPDATE hosts SET hostname = ?, fqdn = ?, os_id = ?, os_version = ?, os_pretty = ?, kernel = ?, "
                "arch = ?, pkg_manager = ?, agent_version = ?, primary_ip = ?, uptime_seconds = ?, "
                "reboot_required = ?, package_count = ?, update_count = ?, security_count = ?, facts_json = ?, "
                "last_seen = ?, last_report = ?, profile = COALESCE(profile, NULLIF(?, '')) WHERE id = ?",
                (report.get("hostname") or "unknown", report.get("fqdn"), os_info.get("id"),
                 os_info.get("version_id"), os_info.get("pretty_name"), kernel, report.get("arch"),
                 report.get("package_manager"), report.get("agent_version"), primary_ip,
                 report.get("uptime_seconds"), 1 if report.get("reboot_required") else 0, len(new), len(updates),
                 security_count, json.dumps(facts), ts, ts, report.get("profile") or "", host_id))
            if "docker" in report:  # ältere Agents senden das Feld nicht
                c.execute("DELETE FROM containers WHERE host_id = ?", (host_id,))
                c.executemany(
                    "INSERT OR REPLACE INTO containers(host_id, name, container_id, image, image_id, image_digest, "
                    "remote_digest, update_available, recreate_needed, state, status, health, exit_code, "
                    "restart_count, restart_policy, started_at, compose_project, compose_service, ports, problem) "
                    "VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    [(host_id, ct["name"], ct.get("id"), ct.get("image"), ct.get("image_id"), ct.get("image_digest"),
                      ct.get("remote_digest"), 1 if ct.get("update_available") else 0,
                      1 if ct.get("recreate_needed") else 0, ct.get("state"), ct.get("status"), ct.get("health"),
                      ct.get("exit_code"), ct.get("restart_count"), ct.get("restart_policy"), ct.get("started_at"),
                      ct.get("compose_project"), ct.get("compose_service"), json.dumps(ct.get("ports") or []),
                      ct["problem"]) for ct in containers])
                c.execute("UPDATE hosts SET container_count = ?, container_problems = ?, container_updates = ? "
                          "WHERE id = ?", (len(containers), sum(1 for ct in containers if ct["problem"]),
                                           sum(1 for ct in containers if ct.get("update_available")
                                               or ct.get("recreate_needed")), host_id))

            # Zustandswechsel für Benachrichtigungen (nicht beim allerersten Report)
            if prev["last_report"] is not None:
                new_sec = sorted({u["name"] for u in updates if u.get("security")} - old_security)
                if new_sec:
                    changes["events"].append({"kind": "security", "packages": new_sec})
                if report.get("reboot_required") and not prev["reboot_required"]:
                    changes["events"].append({"kind": "reboot", "reasons": report.get("reboot_reasons") or []})
                for ct in containers:
                    before = old_containers.get(ct["name"]) or {}
                    if ct["problem"] and not before.get("problem"):
                        changes["events"].append({"kind": "container_problem", "container": ct["name"],
                                                  "problem": ct["problem"], "image": ct.get("image")})
                    elif not ct["problem"] and before.get("problem"):
                        changes["events"].append({"kind": "container_recovered", "container": ct["name"]})
                    if ct.get("update_available") and not before.get("update_available"):
                        changes["events"].append({"kind": "container_update", "container": ct["name"],
                                                  "image": ct.get("image")})

            c.execute("INSERT INTO report_history(host_id, ts, kernel, package_count, update_count, security_count) "
                      "VALUES(?, ?, ?, ?, ?, ?)", (host_id, ts, kernel, len(new), len(updates), security_count))
            # Historie auf ~90 Tage begrenzen
            c.execute("DELETE FROM report_history WHERE host_id = ? AND ts < ?", (host_id, ts - 90 * 86400))
        return changes

    # -- Jobs --------------------------------------------------------------

    def create_job(self, host_id: str, jtype: str, params: dict | None = None, created_by: str = "") -> int:
        if jtype not in JOB_TYPES:
            raise ValueError(f"Unbekannter Job-Typ: {jtype}")
        cur = self.execute("INSERT INTO jobs(host_id, type, params_json, created_at, created_by) VALUES(?, ?, ?, ?, ?)",
                           (host_id, jtype, json.dumps(params or {}), now(), created_by))
        return int(cur.lastrowid)

    def claim_jobs(self, host_id: str) -> list[dict]:
        with self.tx() as c:
            rows = [dict(r) for r in c.execute(
                "SELECT id, type, params_json FROM jobs WHERE host_id = ? AND status = 'pending' ORDER BY id",
                (host_id,))]
            for r in rows:
                c.execute("UPDATE jobs SET status = 'running', started_at = ? WHERE id = ?", (now(), r["id"]))
        return [{"id": r["id"], "type": r["type"], "params": json.loads(r["params_json"])} for r in rows]

    def finish_job(self, host_id: str, job_id: int, status: str, exit_code: int | None, output: str) -> bool:
        if status not in ("success", "failed"):
            status = "failed"
        cur = self.execute("UPDATE jobs SET status = ?, exit_code = ?, output = ?, finished_at = ? "
                           "WHERE id = ? AND host_id = ? AND status = 'running'",
                           (status, exit_code, output[:100000] if output else "", now(), job_id, host_id))
        return cur.rowcount > 0

    def cancel_job(self, job_id: int) -> bool:
        cur = self.execute("UPDATE jobs SET status = 'cancelled', finished_at = ? WHERE id = ? AND status = 'pending'",
                           (now(), job_id))
        return cur.rowcount > 0

    def list_jobs(self, host_id: str | None = None, limit: int = 200) -> list[dict]:
        sql = ("SELECT j.id, j.host_id, h.hostname, j.type, j.params_json, j.status, j.created_at, j.created_by, "
               "j.started_at, j.finished_at, j.exit_code FROM jobs j JOIN hosts h ON h.id = j.host_id ")
        params: tuple = ()
        if host_id:
            sql += "WHERE j.host_id = ? "
            params = (host_id,)
        sql += "ORDER BY j.id DESC LIMIT ?"
        rows = self.query(sql, params + (limit,))
        for r in rows:
            r["params"] = json.loads(r.pop("params_json"))
        return rows

    def get_job(self, job_id: int) -> dict | None:
        job = self.one("SELECT j.*, h.hostname FROM jobs j JOIN hosts h ON h.id = j.host_id WHERE j.id = ?", (job_id,))
        if job:
            job["params"] = json.loads(job.pop("params_json"))
        return job

    # -- Profile -----------------------------------------------------------

    def list_profiles(self) -> list[dict]:
        return [self._profile(r) for r in self.query("SELECT * FROM profiles ORDER BY name")]

    def get_profile(self, name: str) -> dict | None:
        row = self.one("SELECT * FROM profiles WHERE name = ?", (name,))
        return self._profile(row) if row else None

    @staticmethod
    def _profile(row: dict) -> dict:
        row = dict(row)
        row["install"] = json.loads(row.pop("install_json") or "{}")
        return row

    def save_profile(self, profile: dict) -> None:
        self.execute(
            "INSERT INTO profiles(name, description, os_id, os_version, kernel_pattern, required_packages, "
            "forbidden_packages, required_containers, install_json, updated_at) VALUES(:name, :description, :os_id, "
            ":os_version, :kernel_pattern, :required_packages, :forbidden_packages, :required_containers, "
            ":install_json, :updated_at) "
            "ON CONFLICT(name) DO UPDATE SET description = excluded.description, os_id = excluded.os_id, "
            "os_version = excluded.os_version, kernel_pattern = excluded.kernel_pattern, "
            "required_packages = excluded.required_packages, forbidden_packages = excluded.forbidden_packages, "
            "required_containers = excluded.required_containers, "
            "install_json = excluded.install_json, updated_at = excluded.updated_at",
            {
                "name": profile["name"],
                "description": profile.get("description", ""),
                "os_id": profile.get("os_id", "ubuntu"),
                "os_version": profile.get("os_version", ""),
                "kernel_pattern": profile.get("kernel_pattern", ""),
                "required_packages": profile.get("required_packages", ""),
                "forbidden_packages": profile.get("forbidden_packages", ""),
                "required_containers": profile.get("required_containers", ""),
                "install_json": json.dumps(profile.get("install") or {}),
                "updated_at": now(),
            })

    def delete_profile(self, name: str) -> None:
        self.execute("DELETE FROM profiles WHERE name = ?", (name,))

    # -- Benutzer und Audit-Log --------------------------------------------

    def list_users(self) -> list[dict]:
        return self.query("SELECT username, role, email, disabled, created_at, last_login FROM users "
                          "ORDER BY username")

    def get_user(self, username: str) -> dict | None:
        return self.one("SELECT * FROM users WHERE username = ?", (username,))

    def create_user(self, username: str, password_hash: str, role: str, email: str = "") -> None:
        if role not in ROLES:
            raise ValueError(f"Unbekannte Rolle: {role}")
        self.execute("INSERT INTO users(username, password_hash, role, email, created_at) VALUES(?, ?, ?, ?, ?)",
                     (username, password_hash, role, email, now()))

    def update_user(self, username: str, *, role: str | None = None, email: str | None = None,
                    disabled: bool | None = None, password_hash: str | None = None) -> None:
        if role is not None:
            if role not in ROLES:
                raise ValueError(f"Unbekannte Rolle: {role}")
            self.execute("UPDATE users SET role = ? WHERE username = ?", (role, username))
        if email is not None:
            self.execute("UPDATE users SET email = ? WHERE username = ?", (email, username))
        if disabled is not None:
            self.execute("UPDATE users SET disabled = ?, session_gen = session_gen + ? WHERE username = ?",
                         (1 if disabled else 0, 1 if disabled else 0, username))
        if password_hash is not None:
            # Neues Passwort beendet alle bestehenden Sessions
            self.execute("UPDATE users SET password_hash = ?, session_gen = session_gen + 1 WHERE username = ?",
                         (password_hash, username))

    def delete_user(self, username: str) -> None:
        self.execute("DELETE FROM users WHERE username = ?", (username,))

    def active_admin_count(self) -> int:
        return self.one("SELECT COUNT(*) AS n FROM users WHERE role = 'admin' AND disabled = 0")["n"]

    def touch_login(self, username: str) -> None:
        self.execute("UPDATE users SET last_login = ? WHERE username = ?", (now(), username))

    def audit(self, username: str | None, action: str, detail: str = "") -> None:
        self.execute("INSERT INTO audit_log(ts, username, action, detail) VALUES(?, ?, ?, ?)",
                     (now(), username, action, detail[:1000]))

    def list_audit(self, limit: int = 200) -> list[dict]:
        return self.query("SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (limit,))

    # -- Vorregistrierte Maschinen ----------------------------------------

    def list_machines(self) -> list[dict]:
        return self.query("SELECT * FROM machines ORDER BY hostname")

    def get_machine(self, mac: str) -> dict | None:
        return self.one("SELECT * FROM machines WHERE mac = ?", (normalize_mac(mac),))

    def save_machine(self, mac: str, hostname: str, profile: str | None, notes: str = "") -> None:
        self.execute("INSERT INTO machines(mac, hostname, profile, notes, created_at) VALUES(?, ?, ?, ?, ?) "
                     "ON CONFLICT(mac) DO UPDATE SET hostname = excluded.hostname, profile = excluded.profile, "
                     "notes = excluded.notes", (normalize_mac(mac), hostname, profile or None, notes, now()))

    def delete_machine(self, mac: str) -> None:
        self.execute("DELETE FROM machines WHERE mac = ?", (normalize_mac(mac),))

    def mark_machine_boot(self, mac: str) -> None:
        self.execute("UPDATE machines SET last_boot = ? WHERE mac = ?", (now(), normalize_mac(mac)))

    def mark_machine_installed(self, mac: str, hostname: str, profile: str | None) -> None:
        """Wird am Ende einer Installation aufgerufen; legt unbekannte Maschinen automatisch an."""
        mac = normalize_mac(mac)
        if not mac:
            return
        self.execute("INSERT INTO machines(mac, hostname, profile, created_at, installed_at, reinstall) "
                     "VALUES(?, ?, ?, ?, ?, 0) ON CONFLICT(mac) DO UPDATE SET installed_at = excluded.installed_at, "
                     "reinstall = 0", (mac, hostname, profile or None, now(), now()))

    def set_machine_reinstall(self, mac: str, reinstall: bool) -> None:
        self.execute("UPDATE machines SET reinstall = ? WHERE mac = ?", (1 if reinstall else 0, normalize_mac(mac)))


def normalize_mac(mac: str) -> str:
    hexchars = "".join(ch for ch in (mac or "").lower() if ch in "0123456789abcdef")
    if len(hexchars) != 12:
        return ""
    return ":".join(hexchars[i:i + 2] for i in range(0, 12, 2))
