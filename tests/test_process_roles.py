"""Getrennte Prozesse (SYSCHECKER_ROLE): web, ingest, worker aus einem Image mit gemeinsamer Datenbank."""

import re
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from syschecker_server import roles, vms
from syschecker_server.config import Settings
from syschecker_server.db import Database
from syschecker_server.main import create_app

ROOT = Path(__file__).resolve().parents[1]


def _app(tmp_path, role, **kw):
    return create_app(Settings(db_path=str(tmp_path / "test.db"), public_url="http://checker.test",
                               admin_user="admin", admin_password="secret", enroll_token="enroll-123",
                               api_token="api-456", boot_dir=str(tmp_path / "boot"), require_https=False,
                               secure_cookies=False, background_tasks=False, role=role, **kw))


def test_unknown_role_is_rejected(tmp_path):
    with pytest.raises(ValueError):
        Settings(db_path=str(tmp_path / "x.db"), role="frontend")


def test_role_from_environment(tmp_path, monkeypatch):
    monkeypatch.setenv("SYSCHECKER_ROLE", " Ingest ")
    assert Settings(db_path=str(tmp_path / "x.db")).role == "ingest"
    monkeypatch.delenv("SYSCHECKER_ROLE")
    assert Settings(db_path=str(tmp_path / "x.db")).role == "all"


def test_ingest_serves_only_agent_paths(tmp_path):
    c = TestClient(_app(tmp_path, "ingest"))
    # Agents und Installer
    r = c.post("/api/v1/agent/enroll", json={"enroll_token": "enroll-123", "machine_id": "m1", "hostname": "h1"})
    assert r.status_code == 200
    tok = r.json()["agent_token"]
    assert c.get("/api/v1/agent/ping", headers={"Authorization": f"Bearer {tok}"}).status_code == 200
    assert c.get("/healthz").status_code == 200
    assert c.get("/windows/install-agent.ps1").status_code == 200
    assert c.get("/macos/agent-version").status_code == 200
    # Oberfläche, Benutzer-API, API-Doku: gibt es hier nicht – auch nicht mit gültigem Token
    for path in ("/", "/login", "/api/v1/hosts", "/api/v1/summary", "/api/docs", "/openapi.json", "/static/style.css",
                 "/windows/prepare-template.ps1", "/clients/gpo/syschecker-gpo.ps1"):
        assert c.get(path, headers={"Authorization": "Bearer api-456"}).status_code == 404, path
    assert c.post("/login", data={"username": "admin", "password": "secret"}).status_code == 404


def test_worker_answers_only_health(tmp_path):
    c = TestClient(_app(tmp_path, "worker"))
    assert c.get("/healthz").json() == {"ok": True}
    for path in ("/login", "/api/v1/hosts", "/api/v1/agent/ping", "/install.sh"):
        assert c.get(path).status_code == 404, path


def test_web_serves_ui_and_api(tmp_path):
    c = TestClient(_app(tmp_path, "web"))
    assert c.get("/login").status_code == 200
    assert c.get("/api/v1/hosts", headers={"Authorization": "Bearer api-456"}).status_code == 200


def test_background_tasks_only_for_all_and_worker(tmp_path):
    assert roles.background("all") and roles.background("worker")
    assert not roles.background("web") and not roles.background("ingest")
    app = _app(tmp_path, "web")
    app.state.settings.background_tasks = True
    with TestClient(app):                         # Lifespan läuft, startet aber nichts
        assert app.state.notifier._thread is None
        assert app.state.scheduler is not None


def test_all_agent_routes_are_reachable_in_ingest(tmp_path):
    """Jede Route, die Agents/Installer ohne Benutzer-Anmeldung brauchen, muss die ingest-Rolle durchlassen."""
    app = _app(tmp_path, "all")
    paths = set()
    for r in app.routes:                          # FastAPI ≥ 0.140 hängt eingebundene Router als Ganzes an
        router = getattr(r, "original_router", None)
        prefix = r.include_context.prefix if router else ""
        paths |= {prefix + x.path
                  for x in (router.routes if router else [r]) if hasattr(x, "methods")}
    agent = {p for p in paths if p.startswith(("/api/v1/agent/", "/provision/", "/macos/", "/agent/"))}
    agent |= {"/install.sh", "/ca.crt", "/api/v1/windows/setup", "/api/v1/windows/setup/log",
              "/windows/install-agent.ps1", "/windows/syschecker-agent.ps1", "/windows/syschecker-agent.ps1.sig",
              "/windows/agent-version"}
    assert agent <= paths
    for p in agent:
        assert roles.allowed("ingest", p.replace("{", "").replace("}", "")), p


def test_caddyfile_matches_ingest_allowlist():
    text = (ROOT / "deploy" / "Caddyfile").read_text()
    line = re.search(r"^\s*@ingest path (.+)$", text, re.M).group(1).split()
    prefixes = {p[:-1] for p in line if p.endswith("*")}
    exact = {p for p in line if not p.endswith("*")}
    assert prefixes == set(roles.INGEST_PREFIXES)
    assert exact == set(roles.INGEST_PATHS)


def test_compose_runs_each_role_once():
    yaml = pytest.importorskip("yaml")
    compose = yaml.safe_load((ROOT / "deploy" / "docker-compose.yml").read_text())
    svc = compose["services"]
    assert {svc[n]["environment"]["SYSCHECKER_ROLE"] for n in ("web", "ingest", "worker")} == \
        {"web", "ingest", "worker"}
    assert "ports" not in svc["web"] and "ports" not in svc["worker"]    # nur über Caddy bzw. gar nicht
    for n in ("web", "ingest"):
        assert svc[n]["depends_on"]["worker"]["condition"] == "service_healthy"
        assert svc[n]["environment"]["SYSCHECKER_TRUSTED_PROXIES"] == \
            svc["caddy"]["networks"]["syschecker"]["ipv4_address"]


def test_refresh_soon_reaches_other_process(tmp_path, monkeypatch):
    """Eine VM-Aktion im web-Prozess lässt den Proxmox-Abgleich im worker beim nächsten Takt laufen."""
    path = str(tmp_path / "shared.db")
    web_db, worker_db = Database(path), Database(path)
    started = []
    monkeypatch.setattr(vms.proxmox, "list_clusters", lambda db: [{"id": 1}])
    monkeypatch.setattr(vms.threading, "Thread", lambda target, **kw: type("T", (), {
        "start": lambda self: started.append(1)})())
    monkeypatch.setitem(vms._last, "status", 0.0)
    task = vms.scheduled_task(worker_db)
    t0 = time.time() - 100
    task(t0)                                       # erster Abgleich
    task(t0 + 1)                                   # zu früh – nichts
    assert len(started) == 1
    vms.refresh_soon(web_db)
    vms._last["status"] = t0                       # Speicher des worker-Prozesses kennt die Aktion nicht
    task(time.time())                              # … die Datenbank schon
    task(time.time())                              # danach wieder im normalen Takt
    assert len(started) == 2


def test_trusted_proxies_include_load_balancers():
    """Hinter einem Load Balancer zählt dessen X-Forwarded-For auch für syschecker selbst (Kontosperre, Audit);
    Tippfehler werden ignoriert statt alles freizugeben."""
    from syschecker_server.main import trusted_proxies
    assert trusted_proxies({}) == "127.0.0.1"
    assert trusted_proxies({"SYSCHECKER_TRUSTED_PROXIES": "172.30.53.2",
                            "SYSCHECKER_LB_NETS": "10.0.0.5 10.0.1.0/24,172.30.53.2"}) == \
        "172.30.53.2,10.0.0.5,10.0.1.0/24"
    assert trusted_proxies({"SYSCHECKER_TRUSTED_PROXIES": "172.30.53.2", "SYSCHECKER_LB_NETS": "lb.example"}) == \
        "172.30.53.2"


def test_caddy_trusts_only_configured_load_balancers():
    text = (ROOT / "deploy" / "Caddyfile").read_text()
    assert "trusted_proxies static {$SYSCHECKER_LB_NETS:127.0.0.1/32}" in text
    assert "@outside not client_ip {$SYSCHECKER_ADMIN_NETS:private_ranges}" in text and "remote_ip" not in text
    compose = (ROOT / "deploy" / "docker-compose.yml").read_text()
    assert "SYSCHECKER_LB_NETS: ${SYSCHECKER_LB_NETS:-127.0.0.1/32}" in compose     # Caddy nie mit leerer Liste
