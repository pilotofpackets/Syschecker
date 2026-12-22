import os
import uuid

import pytest
from fastapi.testclient import TestClient

from syschecker_server.config import Settings
from syschecker_server.main import create_app

from ldap_server import slapd  # noqa: F401 - Fixture für die LDAP-Tests (echter OpenLDAP)
from test_agent_git import git_repo  # noqa: F401 - Fixture: Git-Repositories für die Git-Projekt-Tests


# Testlauf gegen PostgreSQL: SYSCHECKER_TEST_PG=postgresql://postgres@/postgres?host=/tmp&port=55432
# Jeder Test bekommt ein eigenes, leeres Schema (danach gelöscht).
TEST_PG = os.environ.get("SYSCHECKER_TEST_PG", "")


def pg_url(request) -> str:
    if not TEST_PG:
        return ""
    import psycopg
    name = "t_" + uuid.uuid4().hex[:16]
    with psycopg.connect(TEST_PG, autocommit=True) as c:
        c.execute(f"CREATE SCHEMA {name}")
    url = TEST_PG + ("&" if "?" in TEST_PG else "?") + f"options=-csearch_path%3D{name}"

    def drop():
        with psycopg.connect(TEST_PG, autocommit=True) as c:
            c.execute(f"DROP SCHEMA IF EXISTS {name} CASCADE")
    request.addfinalizer(drop)
    return url


@pytest.fixture
def app(tmp_path, request):
    settings = Settings(
        db_path=str(tmp_path / "test.db"),
        database_url=pg_url(request),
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
