"""Git: empfohlene Freigabe /srv, mehrere Verzeichnisse als einzelne Felder, /var erlaubt, Ziel aus der Adresse,
Anleitung „So geht's“."""

import os

import syschecker_agent as agent
from test_git_projects import host

from syschecker_server import gitprojects


def test_default_target_and_repo_name():
    assert gitprojects.repo_name("git@github.com:firma/shop.git") == "shop"
    assert gitprojects.repo_name("https://github.com/firma/web-app/") == "web-app"
    assert gitprojects.default_target([], "git@github.com:firma/shop.git") == "/srv/shop"
    assert gitprojects.default_target(["/var/www"], "https://github.com/f/api.git") == "/var/www/api"


def test_var_allowed_system_dirs_not():
    assert gitprojects.validate_roots(["/var", "/var/www", "/srv"]) == ["/var", "/var/www", "/srv"]
    for bad in ("/", "/etc", "/usr", "/root"):
        try:
            gitprojects.validate_roots([bad])
        except ValueError:
            continue
        raise AssertionError(bad)
    assert "/var" not in agent.GIT_ROOT_FORBIDDEN and "/etc" in agent.GIT_ROOT_FORBIDDEN


def test_roots_as_separate_fields(web, api, app):
    hid, _ = host(app)
    db = app.state.db
    page = web.get(f"/hosts/{hid}?tab=git").text
    assert 'name="roots" value="/srv"' in page and "+ weiteres Verzeichnis" in page      # Empfehlung vorbelegt
    assert 'data-open="dlg-git-help"' in page and 'id="dlg-git-help"' in page           # Anleitung
    assert api.get(f"/api/v1/hosts/{hid}/git-projects").json()["found"]["recommended_root"] == "/srv"
    db.execute("UPDATE hosts SET agent_version = '0.11.18' WHERE id = ?", (hid,))
    r = web.post(f"/hosts/{hid}/git/roots", data={"roots": ["/srv", "/var/www", "", "/var"]}, follow_redirects=False)
    assert "msg=" in r.headers["location"]
    job = next(j for j in db.list_jobs(hid, 10) if j["type"] == "git_roots_set")
    assert job["params"] == {"roots": ["/srv", "/var/www", "/var"]}


def test_var_root_updates_old_agent_first(api, app):
    hid, _ = host(app)
    db = app.state.db
    db.execute("UPDATE hosts SET agent_version = '0.11.17' WHERE id = ?", (hid,))
    r = api.put(f"/api/v1/hosts/{hid}/git-roots", json={"roots": ["/var"]})       # /var braucht Agent 0.11.18
    assert r.status_code == 400 and "install.sh" in r.text                          # (Test-Agent ohne Update-Schlüssel)
    assert api.put(f"/api/v1/hosts/{hid}/git-roots", json={"roots": ["/var/www"]}).status_code == 200  # wie bisher


def test_overview_has_help(web):
    page = web.get("/git").text
    assert 'data-open="dlg-git-help"' in page and "So bringst du ein Git-Projekt auf einen Server" in page


def test_clone_without_path_and_public_https(web, api, app):
    hid, _ = host(app)
    db = app.state.db
    db.execute("UPDATE hosts SET agent_version = ? WHERE id = ?", (agent.AGENT_VERSION, hid))
    r = api.post(f"/api/v1/hosts/{hid}/git-projects/clone", json={"url": "git@github.com:firma/shop.git", "keygen": True})
    assert r.status_code == 201 and r.json()["path"] == "/srv/shop"
    r = web.post(f"/hosts/{hid}/git/clone", data={"url": "https://github.com/firma/blog.git"}, follow_redirects=False)
    assert "msg=" in r.headers["location"]
    p = db.one("SELECT * FROM git_projects WHERE path = '/srv/blog'")
    jobs = [j["type"] for j in db.list_jobs(hid, 20) if j["params"].get("path") == "/srv/blog"]
    assert p and "git_clone" in jobs and "git_keygen" not in jobs                 # öffentlich: gleich klonen


def test_scan_skips_var_system_data(tmp_path, monkeypatch):
    monkeypatch.setattr(agent, "GIT_SCAN_SKIP", (str(tmp_path / "lib" / "docker"),))
    (tmp_path / "lib" / "docker" / "x").mkdir(parents=True)
    os.system(f"git init -q {tmp_path / 'lib' / 'docker' / 'x'}")
    os.system(f"git init -q {tmp_path / 'www' / 'site'}")
    found = agent.get_git_repos({"git_roots": str(tmp_path)})
    paths = [r["path"] for r in found["repos"]]
    assert any(p.endswith("/www/site") for p in paths) and not any("docker" in p for p in paths)
