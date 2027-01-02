"""syschecker aktualisieren: Updater-API, Update-Knopf, Updater-Ablauf (mit Rückgang), Version/Changelog."""

import importlib.util
import pathlib
import re

from fastapi.testclient import TestClient

from syschecker_server import __version__, selfupdate

ROOT = pathlib.Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("updater", ROOT / "tools" / "syschecker-updater.py")
updater = importlib.util.module_from_spec(spec)
spec.loader.exec_module(updater)


def newer(n=1):
    major, minor, patch = (int(x) for x in __version__.split("."))
    return f"{major}.{minor + n}.0"


def test_version_and_changelog_consistent():
    pyproject = (ROOT / "pyproject.toml").read_text()
    assert f'version = "{__version__}"' in pyproject
    assert re.search(rf"^## \[{re.escape(__version__)}\]", (ROOT / "CHANGELOG.md").read_text(), re.M)


def test_update_flow_via_api(app, web, api):
    db = app.state.db
    page = web.get("/settings/update").text
    assert "Updater noch nicht eingerichtet" in page
    page = web.post("/settings/update/token").text
    token = re.search(r"--token (upd_[\w-]+)", page).group(1)
    assert "install-updater.sh --url" in page
    u = TestClient(app)
    assert u.get("/api/v1/updater/poll").status_code == 401
    u.headers["Authorization"] = f"Bearer {token}"
    assert u.get("/api/v1/updater/poll").json() == {"update": None, "current": __version__}
    v = newer()
    u.post("/api/v1/updater/status", json={"mode": "compose", "available": [
        {"version": v, "date": "2026-12-01", "notes": "### Neu\n- Diagramme"}, {"version": "0.0.1"}]})
    st = api.get("/api/v1/system/update").json()
    assert st["latest"] == v and st["connected"] and st["mode"] == "compose" and len(st["available"]) == 1
    page = web.get("/settings/update").text
    assert f"Version {v} ist verfügbar" in page and "Diagramme" in page and f"Auf {v} aktualisieren" in page
    assert api.post("/api/v1/system/update", json={"version": "9.9.9"}).status_code == 400
    r = web.post("/settings/update", data={"version": v}, follow_redirects=False)
    assert "msg=" in r.headers["location"]
    assert u.get("/api/v1/updater/poll").json()["update"] == v
    assert api.get("/api/v1/system/update").json()["state"] == "requested"
    assert api.post("/api/v1/system/update", json={"version": v}).status_code == 400      # schon angefordert
    u.post("/api/v1/updater/status", json={"state": "running", "target": v, "log": "12:00:00 Sicherung\n"})
    assert u.get("/api/v1/updater/poll").json()["update"] is None                     # läuft: nicht doppelt
    assert "Sicherung" in web.get("/settings/update").text
    u.post("/api/v1/updater/status", json={"state": "ok", "target": v, "message": "aktualisiert"})
    st = selfupdate.status(db)
    assert st["state"] == "ok" and st["target"] == v
    assert u.get("/api/v1/updater/poll").json()["update"] is None
    assert u.post("/api/v1/updater/backup").json()["ok"]
    actions = {a["action"] for a in db.query("SELECT action FROM audit_log")}
    assert {"system.update_request", "system.update", "system.updater_token"} <= actions


class FakeServer:
    def __init__(self, current, update=None, comes_up=True):
        self.current, self.update, self.comes_up = current, update, comes_up
        self.reports = []

    def api(self, method, path, body=None, timeout=30):
        if path == "/api/v1/updater/poll":
            return {"update": self.update, "current": self.current}
        if path == "/api/v1/updater/status":
            self.reports.append(body)
            return {"ok": True}
        if path == "/api/v1/updater/backup":
            return {"ok": True, "name": "syschecker-backup.tar.gz"}
        raise AssertionError(path)


def make(server, deploy_ok=True, switch_version=True):
    calls = []

    def runner(cmd, as_owner=False, timeout=1800):
        calls.append(cmd)
        if cmd[:2] == ["git", "tag"]:
            return 0, "v0.12.0\nv0.13.0\nv0.14.0\nquatsch\n"
        if cmd[:2] == ["git", "show"]:
            return 0, "# Changelog\n## [0.14.0] – 2026-12-01\n### Neu\n- Verläufe\n## [0.13.0]\n- alt\n"
        if cmd[:2] == ["git", "log"]:
            return 0, "2026-12-01\n"
        if cmd[:2] == ["git", "rev-parse"]:
            return 0, "abc123\n"
        if cmd[:2] == ["git", "symbolic-ref"]:
            return 0, "main\n"
        if cmd[:2] == ["git", "checkout"] and switch_version:
            server.current = cmd[-1].lstrip("v") if cmd[-1].startswith("v") else server.old
        if cmd[0] == "docker":
            return (0 if deploy_ok else 1), "gestartet"
        return 0, ""
    up = updater.Updater({"REPO_DIR": "/srv/System-Checker", "URL": "https://sc.lan", "TOKEN": "upd_x",
                          "MODE": "compose", "COMPOSE_FILE": "deploy/docker-compose.yml"}, runner=runner,
                         sleep=lambda s: None)
    up.api = server.api
    return up, calls


def test_updater_reports_releases_and_updates():
    srv = FakeServer("0.13.0", update="0.14.0")
    srv.old = "0.13.0"
    up, calls = make(srv)
    up.tick()
    first = srv.reports[0]
    assert [a["version"] for a in first["available"]] == ["0.14.0"]
    assert first["available"][0]["notes"] == "### Neu\n- Verläufe" and first["mode"] == "compose"
    assert ["git", "checkout", "-q", "v0.14.0"] in calls
    compose = ["docker", "compose", "-f", "deploy/docker-compose.yml"]
    assert [c for c in calls if c[0] == "docker"] == [compose + ["pull", "--quiet", "--ignore-buildable"],
                                                      compose + ["build", "--pull"],
                                                      compose + ["images", "-q"],
                                                      compose + ["up", "-d", "--remove-orphans"],
                                                      compose + ["images", "-q"],
                                                      ["docker", "builder", "prune", "-f", "--filter", "until=168h"]]
    assert srv.reports[-1]["state"] == "ok" and "0.13.0 auf 0.14.0" in srv.reports[-1]["message"]
    assert "Datenbank gesichert" in "".join(r.get("log", "") for r in srv.reports)


def test_updater_rolls_back_when_new_version_fails(monkeypatch):
    monkeypatch.setattr(updater, "HEALTH_WAIT", 0)
    srv = FakeServer("0.13.0", update="0.14.0")
    srv.old = "0.13.0"
    up, calls = make(srv, deploy_ok=False)
    up.tick()
    assert ["git", "checkout", "-q", "main"] in calls                   # zurück auf den Branch von vorher
    assert srv.reports[-1]["state"] in ("rolled_back", "failed")
    assert "Neustart fehlgeschlagen" in srv.reports[-1]["message"]


def test_updater_removes_replaced_images():
    """Nach gelungenem Update: das abgelöste Abbild weg – benannte (z. B. caddy:2, noch genutzt) bleiben."""
    srv = FakeServer("0.13.0", update="0.14.0")
    srv.old = "0.13.0"
    up, calls = make(srv)
    plain, state = up.run, {"up": False}
    old, new, caddy = "a" * 64, "b" * 64, "c" * 64

    def runner(cmd, as_owner=False, timeout=1800):
        rc, out = plain(cmd, as_owner, timeout)
        if cmd[-2:] == ["images", "-q"]:
            return 0, "\n".join([new] if state["up"] else [old, caddy]) + "\n"
        if cmd[-1] == "--remove-orphans":
            state["up"] = True
        if cmd[:3] == ["docker", "image", "inspect"]:
            return 0, "0\n" if cmd[-1] == old else "1\n"
        return rc, out
    up.run = runner
    up.tick()
    assert [c for c in calls if c[:3] == ["docker", "image", "rm"]] == [["docker", "image", "rm", old]]


def test_changelog_section():
    text = "## [Unveröffentlicht]\n- x\n## [1.2.3] – 2026-01-01\n### Neu\n- a\n## [1.2.2]\n- b\n"
    assert updater.section(text, "1.2.3") == "### Neu\n- a"
    assert updater.section(text, "9.9.9") == ""


def test_release_notes_are_readable_and_safe(app, web):
    token = re.search(r"--token (upd_[\w-]+)", web.post("/settings/update/token").text).group(1)
    u = TestClient(app, headers={"Authorization": f"Bearer {token}"})
    v = newer()
    notes = ("Linux-Agent 1. **Danach:** neu einrichten.\n\n### Neu\n- **Händler** im Inventar, `supplier`\n"
             "- <script>alert(1)</script> [x](javascript:alert(1)) [Anleitung](docs/git.md) [weg](docs/gibtsnicht.md)\n")
    u.post("/api/v1/updater/status", json={"mode": "compose", "available": [{"version": v, "notes": notes}]})
    page = web.get("/settings/update").text
    block = re.search(r'<div class="release-notes" lang="de">(.*?)</div>', page, re.S).group(1)
    assert "<h3>Neu</h3>" in block and "<strong>Händler</strong>" in block and "<code>supplier</code>" in block
    assert "<script" not in block and 'href="javascript' not in block and "gibtsnicht" not in block
    assert 'href="/help/handbuch/git"' in block
    assert page.index(f"Auf {v} aktualisieren") < page.index("release-notes")      # Knopf steht vor dem langen Text
    web.post("/account/language", data={"language": "en"})
    assert "<strong>Händler</strong> im Inventar" in web.get("/settings/update").text


def test_requested_update_does_not_show_the_old_log(app, web, api):
    """Bis der Updater beginnt, stand unter „Update auf … angefordert“ das Protokoll des vorigen Updates."""
    token = re.search(r"--token (upd_[\w-]+)", web.post("/settings/update/token").text).group(1)
    u = TestClient(app, headers={"Authorization": f"Bearer {token}"})
    v = newer()
    for body in ({"state": "running", "target": "0.1.0", "log": "ALTES PROTOKOLL\n"},
                 {"state": "ok", "target": "0.1.0", "message": "ALTE MELDUNG"}, {"available": [{"version": v}]}):
        u.post("/api/v1/updater/status", json={"mode": "compose", **body})
    web.post("/settings/update", data={"version": v})
    page, st = web.get("/settings/update").text, api.get("/api/v1/system/update").json()
    assert st["state"] == "requested" and st["log"] == "" and st["message"] == ""
    assert "ALTE" not in page and "Warte auf den Updater" in page
    u.post("/api/v1/updater/status", json={"state": "running", "target": v, "log": "NEUES PROTOKOLL\n"})
    page = web.get("/settings/update").text
    assert "NEUES PROTOKOLL" in page and "ALTES" not in page
    live = web.get("/settings/update/live").json()
    assert live["log"] == "NEUES PROTOKOLL\n" and f'var key = "{live["key"]}"' in page
    u.post("/api/v1/updater/status", json={"state": "ok", "target": v})
    assert web.get("/settings/update/live").json()["key"] != live["key"]             # fertig: Seite lädt neu
    assert TestClient(app).get("/settings/update/live", follow_redirects=False).status_code in (302, 303, 401)
