import os
import re
import shutil
import uuid
from urllib.parse import urlsplit

import pytest
from fastapi import APIRouter, FastAPI
from fastapi.testclient import TestClient

from syschecker_server import security
from syschecker_server.config import Settings
from syschecker_server.db import Database
from syschecker_server.main import create_app

from ldap_server import slapd  # noqa: F401 - Fixture für die LDAP-Tests (echter OpenLDAP)
from test_agent_git import git_repo  # noqa: F401 - Fixture: Git-Repositories für die Git-Projekt-Tests


# Testlauf gegen PostgreSQL: SYSCHECKER_TEST_PG=postgresql://postgres@/postgres?host=/tmp&port=55432
# Jeder Test bekommt eine eigene Datenbank aus einer Vorlage (danach gelöscht).
TEST_PG = os.environ.get("SYSCHECKER_TEST_PG", "")


# Tests melden sich hunderte Male an: wenige Runden statt 600 000 und keine Bremse nach Fehlversuchen. Wer genau das
# prüft, nimmt die Fixture real_login_cost.
_REAL = security.PBKDF2_ROUNDS, security.FAIL_DELAY
security.PBKDF2_ROUNDS, security.FAIL_DELAY = 1000, 0


@pytest.fixture
def real_login_cost(monkeypatch):
    monkeypatch.setattr(security, "PBKDF2_ROUNDS", _REAL[0])
    monkeypatch.setattr(security, "FAIL_DELAY", _REAL[1])


# FastAPI baut die gut 900 Routen für jede neue App bei der ersten Anfrage neu auf (rund 0,5 s). Sie hängen nicht von der
# App ab: einmal je Testprozess genügt, jede App bekommt dieselben.
_routes: dict[int, list] = {}


def _include_once(self, router):
    if id(router) not in _routes:
        holder = APIRouter()
        holder.include_router(router)
        _routes[id(router)] = holder.routes
    self.router.routes.extend(_routes[id(router)])


FastAPI.include_router = _include_once


def _pg(sql: str) -> None:
    import psycopg
    with psycopg.connect(TEST_PG, autocommit=True) as c:
        c.execute(sql)


def _pg_name(url: str, name: str) -> str:
    return urlsplit(url)._replace(path="/" + name).geturl()


@pytest.fixture(scope="session")
def empty_db(tmp_path_factory):
    """Leere Datenbank mit allen Tabellen, einmal je Testprozess angelegt: Sie jedes Mal neu aufzubauen kostete mehr
    als die Tests selbst. Liefert die SQLite-Datei bzw. den Namen der PostgreSQL-Vorlage."""
    if not TEST_PG:
        path = tmp_path_factory.mktemp("vorlage") / "leer.db"
        Database(str(path)).conn.close()
        yield path
        return
    name = "sctpl_" + uuid.uuid4().hex[:12]
    _pg(f"CREATE DATABASE {name}")
    Database(_pg_name(TEST_PG, name)).conn.close()
    yield name
    _pg(f"DROP DATABASE IF EXISTS {name} WITH (FORCE)")


def pg_url(request, template: str) -> str:
    """Eigene Datenbank für diesen Test, danach gelöscht."""
    name = "t_" + uuid.uuid4().hex[:16]
    _pg(f"CREATE DATABASE {name} TEMPLATE {template}")
    request.addfinalizer(lambda: _pg(f"DROP DATABASE IF EXISTS {name} WITH (FORCE)"))
    return _pg_name(TEST_PG, name)


@pytest.fixture
def app(tmp_path, request, empty_db):
    if not TEST_PG:
        shutil.copyfile(empty_db, tmp_path / "test.db")
    settings = Settings(
        db_path=str(tmp_path / "test.db"),
        database_url=pg_url(request, empty_db) if TEST_PG else "",
        public_url="http://checker.test",
        admin_user="admin",
        admin_password="secret",
        enroll_token="enroll-123",
        api_token="api-456",
        boot_dir=str(tmp_path / "boot"),
        background_tasks=False,
        require_https=False,
        secure_cookies=False,
    )
    application = create_app(settings)
    if TEST_PG:
        def close():
            db = application.state.db
            # nur mit Sperre schließen: Ein Hintergrund-Thread, der die Verbindung gerade benutzt, liest sonst an der
            # Verbindung des nächsten Tests mit (gleiche Dateinummer, „got no result from the query“)
            for conn, lock in ((db.conn, db.lock), (db._ro, db._ro_lock)):
                if conn is not None:
                    got = lock.acquire(timeout=10)
                    conn.close()
                    if got:
                        lock.release()
        request.addfinalizer(close)
    return application


@pytest.fixture
def client(app):
    return TestClient(app)


@pytest.fixture
def api(client):
    client.headers["Authorization"] = "Bearer api-456"
    return client


@pytest.fixture
def web(app):
    c = TestClient(app)
    r = c.post("/login", data={"username": "admin", "password": "secret", "next": "/"}, follow_redirects=False)
    assert r.status_code == 303
    return c


def script_of(client, page: str) -> str:
    """Das ausgelagerte Skript der Oberfläche, wie es diese Seite lädt (assets.py)."""
    return client.get(re.search(r'<script src="(/static/app-[^"]+)"', page).group(1)).text


def make_report(hostname="web01", packages=None, updates=None, kernel="6.8.0-45-generic", reboot=False,
                os_version="24.04"):
    return {
        "agent_version": "0.1.0",
        "machine_id": hostname + "-mid",
        "hostname": hostname,
        "os": {"id": "ubuntu", "version_id": os_version, "pretty_name": f"Ubuntu {os_version} LTS"},
        "kernel": {"release": kernel, "installed": [kernel]},
        "arch": "x86_64",
        "uptime_seconds": 3600,
        "reboot_required": reboot,
        "reboot_reasons": ["reboot-required"] if reboot else [],
        "hardware": {"cpu": {"model": "Test CPU", "cores": 4}, "memory_kb": 8000000},
        "disks": [{"device": "/dev/sda1", "mount": "/", "fstype": "ext4", "total": 100, "used": 50, "free": 50}],
        "network": [{"iface": "eth0", "address": "10.0.0.5", "family": "inet", "mac": "52:54:00:aa:bb:cc"}],
        "failed_units": [],
        "package_manager": "apt",
        "packages": packages if packages is not None else [
            {"name": "openssl", "version": "3.0.13-0ubuntu3.1", "arch": "amd64"},
            {"name": "curl", "version": "8.5.0-2ubuntu10.6", "arch": "amd64"},
        ],
        "updates": updates if updates is not None else [
            {"name": "openssl", "current_version": "3.0.13-0ubuntu3.1", "new_version": "3.0.13-0ubuntu3.4",
             "arch": "amd64", "source": "noble-security", "security": True},
        ],
        "held_packages": [],
    }


def enroll(client, hostname="web01", profile=""):
    r = client.post("/api/v1/agent/enroll", json={"enroll_token": "enroll-123", "machine_id": hostname + "-mid",
                                                   "hostname": hostname, "profile": profile})
    assert r.status_code == 200, r.text
    return r.json()


@pytest.fixture(autouse=True)
def _no_gateway_ping(monkeypatch):
    """Bauten in Tests pingen keine echten Gateways (test_firstboot_wait.py prüft die Warnung gezielt)."""
    from syschecker_server import proxmox
    monkeypatch.setattr(proxmox, "gateway_answers", lambda address: True)


@pytest.fixture(autouse=True)
def _no_eol_download(monkeypatch):
    """Kein Abruf von endoflife.date: Tests, die alle Hintergrund-Aufgaben laufen lassen, gingen sonst ins Netz."""
    from syschecker_server import eol

    def offline(url):
        raise OSError("kein Netz im Test")
    monkeypatch.setattr(eol, "_http_get", offline)
