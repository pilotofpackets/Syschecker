"""Git-Projekte: binden, abgleichen, automatisch melden/aktualisieren, Deploy-Key, klonen – Server mit echtem Agent."""

import os
import subprocess
import time
from urllib.parse import unquote

import syschecker_agent as agent
from conftest import make_report
from test_agent_git import commit, sh

from syschecker_server import gitprojects


def host(app, git=None):
    from fastapi.testclient import TestClient
    client = TestClient(app)
    r = client.post("/api/v1/agent/enroll", json={"enroll_token": "enroll-123", "machine_id": "m-git",
                                                  "hostname": "app01"})
    tok = r.json()["agent_token"]
    rep = make_report("app01")
    if git is not None:
        rep["git"] = git
    client.post("/api/v1/agent/report", json=rep, headers={"Authorization": f"Bearer {tok}"})
    client.headers["Authorization"] = f"Bearer {tok}"
    return r.json()["host_id"], client


def agent_round(client, cfg):
    """Wie der Agent: Jobs holen, mit dem echten Agent-Code ausführen, Ergebnis melden."""
    done = []
    for job in client.get("/api/v1/agent/jobs").json()["jobs"]:
        status, rc, out, _ = agent.execute_job(job, None, cfg)
        client.post(f"/api/v1/agent/jobs/{job['id']}", json={"status": status, "exit_code": rc, "output": out})
        done.append((job["type"], status))
    return done


def test_bind_check_notify_and_pull(api, client, app, git_repo, web):
    inv = agent.get_git_repos(git_repo["cfg"])
    hid, client = host(app, inv)
    found = api.get(f"/api/v1/hosts/{hid}/git-projects").json()["found"]
    assert found["enabled"] and found["repos"][0]["path"] == os.path.realpath(git_repo["app"])
    r = api.post(f"/api/v1/hosts/{hid}/git-projects", json={"path": found["repos"][0]["path"], "name": "App",
                                                            "script": "./deploy.sh", "action": "notify"})
    assert r.status_code == 201, r.text
    pid = r.json()["id"]
    assert r.json()["script"] == "deploy.sh"
    assert agent_round(client, git_repo["cfg"]) == [("git_status", "success")]
    p = api.get(f"/api/v1/git-projects/{pid}").json()
    assert p["state"] == "current" and p["status"]["branch"] == "main"
    assert api.get(f"/api/v1/hosts/{hid}/git-projects").json()["found"]["repos"][0]["bound"] is True
    # neuer Stand auf „GitHub“ → Abgleich → Meldung (einmal)
    commit(git_repo["work"], "README", "v2", msg="Version 2")
    sh("git", "push", "-q", "origin", "main", cwd=git_repo["work"])
    api.post(f"/api/v1/git-projects/{pid}/check")
    agent_round(client, git_repo["cfg"])
    p = api.get(f"/api/v1/git-projects/{pid}").json()
    assert p["state"] == "behind" and p["status"]["behind"] == 1
    feed = app.state.db.query("SELECT kind, title, body FROM app_events WHERE kind LIKE 'git_%'")
    assert [e["kind"] for e in feed] == ["git_update"] and "Version 2" in feed[0]["body"]
    api.post(f"/api/v1/git-projects/{pid}/check")
    agent_round(client, git_repo["cfg"])
    assert len(app.state.db.query("SELECT 1 FROM app_events WHERE kind = 'git_update'")) == 1   # nicht doppelt
    # Pull per Knopf: Startskript läuft
    assert api.post(f"/api/v1/git-projects/{pid}/pull").status_code == 200
    assert api.post(f"/api/v1/git-projects/{pid}/pull").status_code == 409          # läuft schon
    # während der Job wartet/läuft: Karte zeigt das statt „neuer Stand“, Knöpfe ausgegraut
    busy = next(p for p in gitprojects.list_projects(app.state.db) if p["id"] == pid)["busy"]
    assert busy["label"] == "Aktualisieren wartet …" and busy["type"] == "git_pull"
    hid = busy and next(p for p in gitprojects.list_projects(app.state.db) if p["id"] == pid)["host_id"]
    page = web.get(f"/hosts/{hid}?tab=git").text
    assert "Aktualisieren wartet …" in page and f'disabled title="Läuft gerade: Job #{busy["job_id"]}"' in page
    app.state.db.execute("UPDATE jobs SET status = 'running', started_at = ? WHERE id = ?", (int(time.time()), busy["job_id"]))
    assert "wird aktualisiert …" in web.get(f"/hosts/{hid}?tab=git").text
    assert "wird aktualisiert …" in web.get("/git").text
    app.state.db.execute("UPDATE jobs SET status = 'pending', started_at = NULL WHERE id = ?", (busy["job_id"],))
    assert agent_round(client, git_repo["cfg"]) == [("git_pull", "success")]
    p = api.get(f"/api/v1/git-projects/{pid}").json()
    assert p["state"] == "current" and p["last_pull_ok"] == 1 and p["status"]["script_rc"] == 0
    assert os.path.exists(os.path.join(git_repo["app"], "started.txt"))
    assert app.state.db.query("SELECT 1 FROM app_events WHERE kind = 'git_pulled'")


def test_auto_pull_and_failure_event(api, client, app, git_repo):
    hid, client = host(app)
    pid = api.post(f"/api/v1/hosts/{hid}/git-projects", json={"path": os.path.realpath(git_repo["app"]),
                                                              "action": "pull", "script": "deploy.sh"}).json()["id"]
    agent_round(client, git_repo["cfg"])
    commit(git_repo["work"], "README", "v3", msg="Version 3")
    sh("git", "push", "-q", "origin", "main", cwd=git_repo["work"])
    api.post(f"/api/v1/git-projects/{pid}/check")
    assert agent_round(client, git_repo["cfg"]) == [("git_status", "success")]
    assert agent_round(client, git_repo["cfg"]) == [("git_pull", "success")]           # automatisch angelegt
    assert api.get(f"/api/v1/git-projects/{pid}").json()["status"]["behind"] == 0
    # lokale Änderung: Pull verweigert → git_failed statt job_failed
    with open(os.path.join(git_repo["app"], "deploy.sh"), "a") as f:
        f.write("# lokal\n")
    api.post(f"/api/v1/git-projects/{pid}/pull")
    # dazu die Funktionsprüfung des vorigen (geprüften) Updates
    assert [r for r in agent_round(client, git_repo["cfg"]) if r[0] != "verify"] == [("git_pull", "failed")]
    kinds = [e["kind"] for e in app.state.db.query("SELECT kind FROM app_events")]
    assert "git_failed" in kinds and "job_failed" not in kinds
    assert api.get(f"/api/v1/git-projects/{pid}").json()["state"] == "dirty"


def test_validation_permissions_and_delete(api, client, web, app):
    from test_users import make_user
    hid, client = host(app)
    for body in ({"path": "relativ"}, {"path": "/srv/../etc"}, {"path": "/srv/app", "script": "/bin/sh"},
                 {"path": "/srv/app", "script": "../x"}, {"path": "/srv/app", "run_as": "Root Bob"},
                 {"path": "/srv/app", "action": "boom"}, {"path": "/srv/app", "interval_min": 7}):
        assert api.post(f"/api/v1/hosts/{hid}/git-projects", json=body).status_code == 400, body
    pid = api.post(f"/api/v1/hosts/{hid}/git-projects", json={"path": "/srv/app"}).json()["id"]
    assert api.post(f"/api/v1/hosts/{hid}/git-projects", json={"path": "/srv/app/"}).status_code == 400  # doppelt
    make_user(web, "otto", "operator")
    from fastapi.testclient import TestClient
    o = TestClient(app)
    o.post("/login", data={"username": "otto", "password": "langes-passwort-1", "next": "/"})
    assert o.put(f"/api/v1/git-projects/{pid}", json={"action": "pull"}).status_code == 403   # nur Admin
    r = api.put(f"/api/v1/git-projects/{pid}", json={"action": "pull", "interval_min": 60, "path": "/etc"})
    assert r.json()["action"] == "pull" and r.json()["path"] == "/srv/app"
    assert api.delete(f"/api/v1/git-projects/{pid}").json() == {"ok": True}
    assert api.get(f"/api/v1/git-projects/{pid}").status_code == 404


def test_scheduler_checks_by_interval(api, client, app):
    db = app.state.db
    hid, client = host(app)
    pid = api.post(f"/api/v1/hosts/{hid}/git-projects", json={"path": "/srv/app", "interval_min": 15}).json()["id"]
    client.get("/api/v1/agent/jobs")                       # erster Abgleich ausgeliefert …
    db.execute("UPDATE jobs SET status = 'success' WHERE type = 'git_status'")
    db.execute("UPDATE git_projects SET checked_at = ? WHERE id = ?", (int(time.time()) - 60, pid))
    tick = gitprojects.scheduled_task(db)
    tick(time.time())
    assert db.one("SELECT COUNT(*) AS n FROM jobs WHERE type = 'git_status' AND status = 'pending'")["n"] == 0
    db.execute("UPDATE git_projects SET checked_at = ? WHERE id = ?", (int(time.time()) - 16 * 60, pid))
    db.execute("UPDATE jobs SET created_at = ? WHERE type = 'git_status'", (int(time.time()) - 16 * 60,))
    tick = gitprojects.scheduled_task(db)
    tick(time.time())
    tick2 = gitprojects.scheduled_task(db)
    tick2(time.time())                                    # Job wartet noch (Host offline) → kein zweiter
    assert db.one("SELECT COUNT(*) AS n FROM jobs WHERE type = 'git_status' AND status = 'pending'")["n"] == 1


def test_clone_with_deploy_key(api, client, app, git_repo, tmp_path, monkeypatch):
    import pwd
    me = pwd.getpwuid(os.getuid())
    fake = pwd.struct_passwd((me.pw_name, "x", me.pw_uid, me.pw_gid, "", str(tmp_path / "home"), "/bin/sh"))
    os.makedirs(fake.pw_dir)
    monkeypatch.setattr(agent, "_git_user", lambda path, params: fake)
    hid, client = host(app)
    target = os.path.join(git_repo["roots"], "neu")
    r = api.post(f"/api/v1/hosts/{hid}/git-projects/clone", json={"path": target, "url": "git@127.0.0.1:firma/neu.git",
                                                                  "keygen": True})
    assert r.status_code == 201, r.text
    pid = r.json()["id"]
    assert agent_round(client, git_repo["cfg"]) == [("git_keygen", "success")]
    p = api.get(f"/api/v1/git-projects/{pid}").json()
    assert p["status"]["deploy_key"].startswith("ssh-ed25519 ")
    for url in ("https://u:pw@github.com/a/b.git", "file:///etc", "git@x:a b"):
        assert api.post(f"/api/v1/hosts/{hid}/git-projects/clone",
                        json={"path": target + "2", "url": url}).status_code == 400
    assert api.post(f"/api/v1/git-projects/{pid}/clone").status_code == 200       # klont (hier: Gegenstelle lehnt ab)
    assert agent_round(client, git_repo["cfg"])[0] == ("git_clone", "failed")


def test_windows_hosts_excluded(api, client, app):
    hid, client = host(app)
    app.state.db.execute("UPDATE hosts SET os_id = 'windows' WHERE id = ?", (hid,))
    assert api.post(f"/api/v1/hosts/{hid}/git-projects", json={"path": "/srv/app"}).status_code == 400


def test_web_pages(web, app, git_repo):
    hid, client = host(app, agent.get_git_repos(git_repo["cfg"]))
    page = web.get(f"/hosts/{hid}?tab=git").text
    path = os.path.realpath(git_repo["app"])
    assert "Gefundene Repositories" in page and path in page and "Projekt hinzufügen" in page
    r = web.post(f"/hosts/{hid}/git", data={"path": path, "interval_min": "15", "action": "notify",
                                           "script": "deploy.sh"}, follow_redirects=False)
    assert "msg=" in r.headers["location"]
    agent_round(client, git_repo["cfg"])
    page = web.get(f"/hosts/{hid}?tab=git").text
    assert "aktuell" in page and "deploy.sh" in page and ">Abgleichen</button>" in page and 'Git <span class="tab-n">1</span>' in page
    pid = app.state.db.one("SELECT id FROM git_projects")["id"]
    r = web.post(f"/git/{pid}", data={"name": "Shop", "run_as": "", "branch": "main", "script": "deploy.sh",
                                      "script_timeout": "120", "interval_min": "60", "action": "pull"},
                 follow_redirects=False)
    assert "msg=" in r.headers["location"]
    p = app.state.db.one("SELECT * FROM git_projects WHERE id = ?", (pid,))
    assert (p["name"], p["action"], p["interval_min"], p["script_timeout"], p["script_always"]) == ("Shop", "pull", 60,
                                                                                                   120, 0)
    overview = web.get("/git").text
    assert "Shop" in overview and "app01" in overview and "Git-Projekte (pull, Startskript)" in overview
    assert "msg=" in web.post(f"/git/{pid}/check", data={"back": "/git"}, follow_redirects=False).headers["location"]
    # der wartende Abgleich weicht der Aktion von Hand; ein zweites „Aktualisieren“ wartet dann auf das erste
    assert "msg=" in web.post(f"/git/{pid}/pull", follow_redirects=False).headers["location"]
    assert "err=" in web.post(f"/git/{pid}/pull", follow_redirects=False).headers["location"]
    r = web.post(f"/hosts/{hid}/git/clone", data={"url": "git@github.com:firma/neu.git",
                                                  "path": git_repo["roots"] + "/neu"}, follow_redirects=False)
    assert "msg=" in r.headers["location"]
    assert "git@github.com:firma/neu.git" in web.get(f"/hosts/{hid}?tab=git").text
    web.post(f"/git/{pid}/delete")
    assert app.state.db.one("SELECT COUNT(*) AS n FROM git_projects WHERE id = ?", (pid,))["n"] == 0


def test_tab_explains_git_roots(web, app):
    hid, _ = host(app)
    page = web.get(f"/hosts/{hid}?tab=git").text
    assert "noch nicht freigegeben" in page and f'action="/hosts/{hid}/git/roots"' in page


def test_admin_sets_git_roots_via_agent(web, api, app):
    hid, _ = host(app)
    db = app.state.db
    db.execute("UPDATE hosts SET agent_version = '0.11.1' WHERE id = ?", (hid,))
    r = web.post(f"/hosts/{hid}/git/roots", data={"roots": "/srv /opt/apps/"}, follow_redirects=False)
    assert "msg=" in r.headers["location"]
    jobs = {j["type"]: j for j in db.list_jobs(hid, 10)}
    assert jobs["git_roots_set"]["params"] == {"roots": ["/srv", "/opt/apps"]} and "refresh" in jobs
    assert "err=" in web.post(f"/hosts/{hid}/git/roots", data={"roots": "/etc"}, follow_redirects=False).headers["location"]
    r = api.put(f"/api/v1/hosts/{hid}/git-roots", json={"roots": ["/home/administrator/System-Checker"]})
    assert r.status_code == 200 and r.json()["roots"] == ["/home/administrator/System-Checker"]
    assert api.put(f"/api/v1/hosts/{hid}/git-roots", json={"roots": ["/"]}).status_code == 400
    assert "job.git_roots_set" in {a["action"] for a in db.query("SELECT action FROM audit_log")}


def test_failed_job_error_shown_on_card(web, app, git_repo):
    # Fehler des letzten Auftrags direkt in der Projektkarte, nicht nur hinter „letzter Job“
    hid, client = host(app, agent.get_git_repos(git_repo["cfg"]))
    path = os.path.realpath(git_repo["app"])
    web.post(f"/hosts/{hid}/git", data={"path": path, "interval_min": "0", "action": "off"})
    db = app.state.db
    pid = db.one("SELECT id FROM git_projects")["id"]
    db.execute("UPDATE jobs SET status = 'success' WHERE type = 'git_status'")      # Abgleich nach dem Binden
    web.post(f"/git/{pid}/keygen", data={})
    job_id = db.one("SELECT last_job_id AS j FROM git_projects WHERE id = ?", (pid,))["j"]
    db.execute("UPDATE jobs SET status = 'failed', output = ? WHERE id = ?",
               ("Fehler: /x liegt nicht unter git_roots (/y)", job_id))
    page = web.get(f"/hosts/{hid}?tab=git").text
    assert "Git: Deploy-Key anlegen fehlgeschlagen" in page and "liegt nicht unter git_roots (/y)" in page



def test_old_agent_is_updated_before_git_roots(web, app):
    # Agent 0.11.0 kennt git_roots_set nicht: zuerst signiertes Update, die Freigabe bekommt erst die neue Version
    hid, _ = host(app)
    db = app.state.db
    db.execute("UPDATE hosts SET agent_version = '0.11.0' WHERE id = ?", (hid,))
    db.execute("UPDATE jobs SET status = 'success' WHERE host_id = ?", (hid,))
    gitprojects.set_roots(db, db.get_host(hid), ["/srv"], "admin")       # ohne settings: Update annehmen
    types = [j["type"] for j in db.query("SELECT type FROM jobs WHERE host_id = ? AND status = 'pending' ORDER BY id",
                                         (hid,))]
    assert types == ["agent_update", "git_roots_set", "refresh"]
    # erster Abruf: nur bis einschließlich Agent-Update – der Rest bleibt für die neue Version ausstehend
    assert [j["type"] for j in db.claim_jobs(hid)] == ["agent_update"]
    assert [j["type"] for j in db.claim_jobs(hid)] == ["git_roots_set", "refresh"]


def test_https_remote_hint(web, app, git_repo):
    # „could not read Username“: Knopf stellt auf SSH um und legt den Deploy-Key an (kein Haken mehr nötig)
    hid, client = host(app, agent.get_git_repos(git_repo["cfg"]))
    web.post(f"/hosts/{hid}/git", data={"path": os.path.realpath(git_repo["app"]), "interval_min": "0", "action": "off"})
    db = app.state.db
    db.execute("UPDATE git_projects SET status_json = ?", (
        '{"remote": "https://github.com/firma/app.git", "fetch_error": "fatal: could not read Username for '
        "'https://github.com': terminal prompts disabled\"}",))
    page = web.get(f"/hosts/{hid}?tab=git").text
    assert "Auf SSH umstellen und Deploy-Key anlegen" in page and "Private Repositories gehen nur per SSH" in page
    assert 'name="ssh_remote"' not in page
    db.execute("UPDATE jobs SET status = 'success'")
    web.post(f"/git/{db.one('SELECT id FROM git_projects')['id']}/keygen")
    assert [j["params"]["ssh_remote"] for j in db.list_jobs(hid, 10) if j["type"] == "git_keygen"] == [True]


def test_ssh_address_shows_no_switch(web, app, git_repo):
    """Bei einer SSH-Adresse gibt es nichts umzustellen."""
    hid, client = host(app, agent.get_git_repos(git_repo["cfg"]))
    web.post(f"/hosts/{hid}/git", data={"path": os.path.realpath(git_repo["app"]), "interval_min": "0", "action": "off"})
    app.state.db.execute("UPDATE git_projects SET status_json = ?", (
        '{"remote": "git@github.com:firma/app.git", "head": {"sha": "abc"}, "deploy_key": "ssh-ed25519 AAAA x"}',))
    page = web.get(f"/hosts/{hid}?tab=git").text
    assert "umstellen" not in page and "ssh-ed25519 AAAA x" in page


def test_add_dialog_clone_or_bind(web, app, git_repo):
    """Ein Fenster für beides: neu klonen (mit allen Einstellungen) oder ein vorhandenes Verzeichnis übernehmen."""
    hid, client = host(app, agent.get_git_repos(git_repo["cfg"]))
    db = app.state.db
    page = web.get(f"/hosts/{hid}?tab=git").text
    assert 'id="dlg-git-add"' in page and 'name="mode" value="bind"' in page and "data-git-pick=" in page
    r = web.post(f"/hosts/{hid}/git/add", data={"mode": "bind", "path": os.path.realpath(git_repo["app"]), "script": "deploy.sh",
                                                "interval_min": "60", "action": "pull"}, follow_redirects=False)
    assert "msg=" in r.headers["location"]
    r = web.post(f"/hosts/{hid}/git/add", data={"mode": "clone", "url": "https://github.com/firma/neu.git", "script": "x.sh",
                                                "path": git_repo["roots"] + "/neu", "script_clone": "1", "interval_min": "5",
                                                "action": "pull"}, follow_redirects=False)
    assert "msg=" in r.headers["location"]
    a, b = db.query("SELECT * FROM git_projects ORDER BY id")
    assert (a["script"], a["interval_min"], a["action"], a["clone_url"]) == ("deploy.sh", 60, "pull", "")
    assert (b["script"], b["script_clone"], b["interval_min"], b["action"]) == ("x.sh", 1, 5, "pull")
    r = web.post(f"/hosts/{hid}/git/add", data={"mode": "clone", "url": "ftp://x/y"}, follow_redirects=False)
    assert "err=" in r.headers["location"]
    # doch privat: Adresse des noch nicht geklonten Projekts wird gleich mit umgestellt
    db.execute("UPDATE jobs SET status = 'failed'")
    web.post(f"/git/{b['id']}/keygen")
    assert db.one("SELECT clone_url FROM git_projects WHERE id = ?", (b["id"],))["clone_url"] == "git@github.com:firma/neu.git"


def test_script_as_root_option(web, app, git_repo):
    hid, client = host(app, agent.get_git_repos(git_repo["cfg"]))
    db = app.state.db
    path = os.path.realpath(git_repo["app"])
    web.post(f"/hosts/{hid}/git", data={"path": path, "script": "tools/test-install.sh", "script_root": "1",
                                       "script_timeout": "1200", "interval_min": "0", "action": "off"})
    p = db.one("SELECT * FROM git_projects")
    assert p["script_root"] == 1 and p["script_timeout"] == 1200
    assert "als root</span>" in web.get(f"/hosts/{hid}?tab=git").text
    assert "Startskript als root" in db.one("SELECT detail FROM audit_log WHERE action = 'git.project_add'")["detail"]
    # alter Agent: zuerst Update, dann Pull mit script_root
    db.execute("UPDATE jobs SET status = 'success'")
    db.execute("UPDATE hosts SET agent_version = '0.11.1' WHERE id = ?", (hid,))
    web.post(f"/git/{p['id']}/pull")
    jobs = db.query("SELECT type, params_json FROM jobs WHERE status = 'pending' ORDER BY id")
    assert [j["type"] for j in jobs] == ["agent_update", "git_pull"] and '"script_root": true' in jobs[1]["params_json"]
    # Haken wieder aus (Bearbeiten-Formular ohne Checkbox)
    web.post(f"/git/{p['id']}", data={"name": "x", "script": "tools/test-install.sh", "interval_min": "0",
                                      "action": "off", "script_timeout": "1200"})
    assert db.one("SELECT script_root FROM git_projects")["script_root"] == 0


def test_failed_check_and_uncloned_project_not_retried_every_minute(web, api, app):
    # gebunden, aber das Verzeichnis ist kein Repository: der Abgleich scheitert, checked_at bleibt leer –
    # trotzdem erst nach dem Intervall wieder versuchen (sonst jede Minute ein Fehler + Meldung)
    db = app.state.db
    hid, client = host(app)
    pid = api.post(f"/api/v1/hosts/{hid}/git-projects", json={"path": "/var/www/api", "interval_min": 15}).json()["id"]
    db.execute("UPDATE jobs SET status = 'failed', output = 'Fehler: /var/www/api ist kein Git-Repository' "
               "WHERE type = 'git_status'")
    gitprojects.scheduled_task(db)(time.time())
    assert db.one("SELECT COUNT(*) AS n FROM jobs WHERE type = 'git_status'")["n"] == 1
    # Karte bietet Adresse + „Jetzt klonen“ an; Adresse nachtragen startet den Klon
    page = web.get(f"/hosts/{hid}?tab=git").text
    assert "noch nicht als Repository" in page and f'action="/git/{pid}/clone"' in page
    assert "err=" in web.post(f"/git/{pid}/clone", data={"url": "https://u:pw@github.com/a/b.git"},
                              follow_redirects=False).headers["location"]
    r = web.post(f"/git/{pid}/clone", data={"url": "https://github.com/firma/api.git"}, follow_redirects=False)
    assert "msg=" in r.headers["location"]
    p = gitprojects.get(db, pid)
    assert p["clone_url"] == "https://github.com/firma/api.git" and p["state"] == "uncloned"
    job = db.one("SELECT type, params_json FROM jobs ORDER BY id DESC LIMIT 1")
    assert job["type"] == "git_clone" and "github.com/firma/api.git" in job["params_json"]
    # bis zum Klon kein automatischer Abgleich
    db.execute("UPDATE jobs SET status = 'failed', created_at = ?", (int(time.time()) - 3600,))
    gitprojects.scheduled_task(db)(time.time())
    assert db.one("SELECT COUNT(*) AS n FROM jobs WHERE type = 'git_status'")["n"] == 1
    assert "nicht geklont" in web.get("/git").text


def test_run_script_without_new_commit(web, api, app, git_repo):
    # „Startskript ausführen“: läuft auch ohne neuen Stand (z. B. direkt nach dem Klonen)
    inv = agent.get_git_repos(git_repo["cfg"])
    hid, client = host(app, inv)
    app.state.db.execute("UPDATE hosts SET agent_version = ? WHERE id = ?", (agent.AGENT_VERSION, hid))
    path = os.path.realpath(git_repo["app"])
    pid = api.post(f"/api/v1/hosts/{hid}/git-projects", json={"path": path, "interval_min": 0, "action": "off"}).json()["id"]
    agent_round(client, git_repo["cfg"])
    assert api.post(f"/api/v1/git-projects/{pid}/run-script").status_code == 400      # noch kein Skript eingestellt
    commit(git_repo["work"], "neu.txt", "x", msg="noch nicht holen")                    # neuer Stand bleibt draußen
    sh("git", "push", "-q", "origin", "main", cwd=git_repo["work"])
    assert api.put(f"/api/v1/git-projects/{pid}", json={"script": "deploy.sh"}).status_code == 200
    assert f'action="/git/{pid}/run-script"' in web.get(f"/hosts/{hid}?tab=git").text
    assert api.post(f"/api/v1/git-projects/{pid}/run-script").status_code == 200
    assert agent_round(client, git_repo["cfg"]) == [("git_script", "success")]
    assert os.path.isfile(os.path.join(path, "started.txt"))                           # Skript lief ohne neuen Stand
    assert not os.path.exists(os.path.join(path, "neu.txt"))                             # … und hat nichts geholt
    r = web.post(f"/git/{pid}/run-script", data={}, follow_redirects=False)
    assert "msg=" in r.headers["location"]


def test_commit_list_and_pull_up_to_commit(web, api, app, git_repo):
    # neue Commits auf der Karte (mit Link und Dateien), „bis hierher“ holt nur bis zu diesem Commit
    db = app.state.db
    inv = agent.get_git_repos(git_repo["cfg"])
    hid, client = host(app, inv)
    db.execute("UPDATE hosts SET agent_version = ? WHERE id = ?", (agent.AGENT_VERSION, hid))
    path = os.path.realpath(git_repo["app"])
    pid = api.post(f"/api/v1/hosts/{hid}/git-projects", json={"path": path, "interval_min": 0, "action": "off"}).json()["id"]
    agent_round(client, git_repo["cfg"])
    db.execute("UPDATE git_projects SET clone_url = 'git@github.com:firma/app.git' WHERE id = ?", (pid,))
    for i in (1, 2, 3):
        commit(git_repo["work"], f"f{i}.txt", "x", msg=f"Änderung {i}")
    sh("git", "push", "-q", "origin", "main", cwd=git_repo["work"])
    api.post(f"/api/v1/git-projects/{pid}/check")
    agent_round(client, git_repo["cfg"])
    st = api.get(f"/api/v1/git-projects/{pid}").json()["status"]
    assert [c["subject"] for c in st["incoming"]] == ["Änderung 3", "Änderung 2", "Änderung 1"]
    page = web.get(f"/hosts/{hid}?tab=git").text
    sha2 = st["incoming"][1]["sha"]
    assert "Änderung 2" in page and "f2.txt" in page and f'name="target" value="{sha2}"' in page
    assert "bis hierher" in page and "alle holen" in page
    # Weboberfläche: bis Änderung 2
    r = web.post(f"/git/{pid}/pull", data={"target": sha2}, follow_redirects=False)
    assert "msg=" in r.headers["location"]
    assert agent_round(client, git_repo["cfg"]) == [("git_pull", "success")]
    st = api.get(f"/api/v1/git-projects/{pid}").json()["status"]
    assert st["head"]["subject"] == "Änderung 2" and st["behind"] == 1
    # API mit ungültigem Commit
    assert api.post(f"/api/v1/git-projects/{pid}/pull", json={"target": "main; id"}).status_code == 400
    # alter Agent: zuerst Update, sonst würde er „target“ ignorieren und alles holen
    db.execute("UPDATE hosts SET agent_version = '0.11.8' WHERE id = ?", (hid,))
    assert api.post(f"/api/v1/git-projects/{pid}/pull", json={"target": st["remote_head"]["sha"]}).status_code == 200
    types = [j["type"] for j in db.query("SELECT type FROM jobs WHERE host_id = ? AND status = 'pending' "
                                         "AND type != 'verify' ORDER BY id", (hid,))]   # verify: geprüftes Update
    assert types == ["agent_update", "git_pull"]


def test_new_commits_shown_everywhere_and_bulk(web, api, app, git_repo):
    # neue Commits: Hinweis in der Server-Liste, im Host-Kopf, Kachel im Dashboard; Massenaktion auf /git
    db = app.state.db
    inv = agent.get_git_repos(git_repo["cfg"])
    hid, client = host(app, inv)
    db.execute("UPDATE hosts SET agent_version = ? WHERE id = ?", (agent.AGENT_VERSION, hid))
    path = os.path.realpath(git_repo["app"])
    pid = api.post(f"/api/v1/hosts/{hid}/git-projects", json={"path": path, "interval_min": 0, "action": "off",
                                                              "script": "deploy.sh"}).json()["id"]
    agent_round(client, git_repo["cfg"])
    commit(git_repo["work"], "neu.txt", "x", msg="neu")
    sh("git", "push", "-q", "origin", "main", cwd=git_repo["work"])
    api.post(f"/api/v1/git-projects/{pid}/check")
    agent_round(client, git_repo["cfg"])
    assert gitprojects.behind_count(db, hid) == 1
    dash = web.get("/").text
    assert "⇣ 1 Git" in dash and "Git-Projekte mit neuen Commits" in dash
    assert "neue Commits in 1 Git-Projekt" in web.get(f"/hosts/{hid}").text
    page = web.get("/git?filter=behind").text
    assert f'name="pid" value="{pid}"' in page and 'action="/git/bulk"' in page
    # Massenaktion: nur Startskript (holt nichts), dann Aktualisieren
    r = web.post("/git/bulk", data={"pid": [pid], "action": "run-script"}, follow_redirects=False)
    assert "msg=" in r.headers["location"]
    assert agent_round(client, git_repo["cfg"]) == [("git_script", "success")]
    assert gitprojects.behind_count(db, hid) == 1 and os.path.isfile(os.path.join(path, "started.txt"))
    # ein wartender Abgleich: ein zweiter wird übersprungen, Aktualisieren ersetzt ihn
    assert api.post("/api/v1/git-projects/bulk", json={"ids": [pid], "action": "check"}).json()["started"] == 1
    r = api.post("/api/v1/git-projects/bulk", json={"ids": [pid], "action": "check"})
    assert r.json()["started"] == 0 and "läuft schon" in r.json()["skipped"][0]
    r = api.post("/api/v1/git-projects/bulk", json={"ids": [pid], "action": "pull"})
    assert r.json() == {"started": 1, "skipped": []}
    assert db.one("SELECT status FROM jobs WHERE host_id = ? AND type = 'git_status' ORDER BY id DESC LIMIT 1",
                  (hid,))["status"] == "cancelled"
    r = api.post("/api/v1/git-projects/bulk", json={"ids": [pid], "action": "pull"})      # läuft schon
    assert r.json()["started"] == 0 and "läuft schon" in r.json()["skipped"][0]
    assert agent_round(client, git_repo["cfg"]) == [("git_pull", "success")]
    assert gitprojects.behind_count(db, hid) == 0 and os.path.isfile(os.path.join(path, "neu.txt"))
    assert api.post("/api/v1/git-projects/bulk", json={"ids": [pid], "action": "rm"}).status_code == 400
    assert "err=" in web.post("/git/bulk", data={"action": "pull"}, follow_redirects=False).headers["location"]


def test_old_agent_never_gets_script_or_target_job(web, api, app, git_repo):
    # Ein alter Agent kennt git_script/target nicht und würde einen normalen Pull machen – der Server gibt solche
    # Jobs nur an einen Agent ab der Mindestversion heraus: Update anstehend -> warten, sonst fehlschlagen.
    db = app.state.db
    inv = agent.get_git_repos(git_repo["cfg"])
    hid, client = host(app, inv)
    path = os.path.realpath(git_repo["app"])
    db.execute("UPDATE hosts SET agent_version = ? WHERE id = ?", (agent.AGENT_VERSION, hid))
    pid = api.post(f"/api/v1/hosts/{hid}/git-projects", json={"path": path, "interval_min": 0, "action": "off",
                                                              "script": "deploy.sh"}).json()["id"]
    agent_round(client, git_repo["cfg"])
    commit(git_repo["work"], "neu.txt", "x", msg="neu")
    sh("git", "push", "-q", "origin", "main", cwd=git_repo["work"])
    # aktueller Agent: eigener Job-Typ, holt nichts
    assert api.post(f"/api/v1/git-projects/{pid}/run-script").status_code == 200
    assert agent_round(client, git_repo["cfg"]) == [("git_script", "success")]
    assert not os.path.exists(os.path.join(path, "neu.txt")) and os.path.isfile(os.path.join(path, "started.txt"))
    # alter Agent: zuerst Update; solange es ansteht, bleibt der Job liegen
    db.execute("UPDATE hosts SET agent_version = '0.11.8' WHERE id = ?", (hid,))
    api.post(f"/api/v1/git-projects/{pid}/run-script")
    jobs = client.get("/api/v1/agent/jobs").json()["jobs"]
    assert [j["type"] for j in jobs] == ["agent_update"]
    # Update schlägt fehl -> Job wird nie an den alten Agent gegeben, sondern scheitert mit Hinweis
    client.post(f"/api/v1/agent/jobs/{jobs[0]['id']}", json={"status": "failed", "exit_code": 1, "output": "x"})
    assert client.get("/api/v1/agent/jobs").json()["jobs"] == []
    job = db.one("SELECT status, output FROM jobs WHERE host_id = ? AND type = 'git_script' ORDER BY id DESC", (hid,))
    assert job["status"] == "failed" and "zu alt" in job["output"]
    assert not os.path.exists(os.path.join(path, "neu.txt"))
    # gleiches für „bis hierher“
    st = api.get(f"/api/v1/git-projects/{pid}").json()["status"]
    api.post(f"/api/v1/git-projects/{pid}/pull", json={"target": (st.get("remote_head") or {}).get("sha") or "a" * 40})
    for j in client.get("/api/v1/agent/jobs").json()["jobs"]:
        client.post(f"/api/v1/agent/jobs/{j['id']}", json={"status": "failed", "exit_code": 1, "output": "x"})
    assert client.get("/api/v1/agent/jobs").json()["jobs"] == []
    assert not os.path.exists(os.path.join(path, "neu.txt"))


def test_automatic_check_retries_before_reporting(api, web, app):
    """Automatischer Abgleich scheitert kurz (DNS, Firewall): erst nach 1 bzw. 3 Minuten erneut versuchen, kein
    Fehler und keine Meldung – erst der dritte Fehlschlag in Folge. Von Hand gestartet: sofort melden."""
    db = app.state.db
    hid, client = host(app)
    pid = api.post(f"/api/v1/hosts/{hid}/git-projects", json={"path": "/srv/app", "interval_min": 15}).json()["id"]
    client.get("/api/v1/agent/jobs")
    db.execute("UPDATE jobs SET status = 'success', created_at = ? WHERE type = 'git_status'", (int(time.time()) - 3600,))
    db.execute("UPDATE git_projects SET checked_at = ? WHERE id = ?", (int(time.time()) - 3600, pid))

    def fail_auto(at):
        gitprojects.scheduled_task(db)(at)
        jobs = client.get("/api/v1/agent/jobs").json()["jobs"]
        assert [j["type"] for j in jobs] == ["git_status"]
        client.post(f"/api/v1/agent/jobs/{jobs[0]['id']}", json={
            "status": "failed", "exit_code": 128,
            "output": "fatal: unable to access 'https://git.firma.de/app.git/': Could not resolve host: git.firma.de\n"})
        return jobs[0]["id"]

    def events():
        return [e["kind"] for e in db.query("SELECT kind FROM app_events")]
    now = time.time()
    first = fail_auto(now)
    p = db.one("SELECT retry_count, retry_at FROM git_projects WHERE id = ?", (pid,))
    assert db.get_job(first)["status"] == "retry" and p["retry_count"] == 1 and 50 < p["retry_at"] - now < 70
    assert "git_failed" not in events() and "job_failed" not in events()
    gitprojects.scheduled_task(db)(now + 30)                      # vor der Wartezeit: kein neuer Versuch
    assert not client.get("/api/v1/agent/jobs").json()["jobs"]
    second = fail_auto(now + 61)                                  # 2. Versuch nach 1 Minute
    assert db.get_job(second)["status"] == "retry" and "git_failed" not in events()
    third = fail_auto(now + 61 + 181)                             # 3. Versuch nach 3 Minuten → jetzt ein Fehler
    assert db.get_job(third)["status"] == "failed" and events().count("git_failed") == 1
    assert db.one("SELECT retry_count FROM git_projects WHERE id = ?", (pid,))["retry_count"] == 0
    page = web.get(f"/hosts/{hid}?tab=jobs").text
    assert ">wiederholt</span>" in page and "fehlgeschlagen" in page
    # von Hand gestartet: sofort melden, keine Wiederholung
    api.post(f"/api/v1/git-projects/{pid}/check")
    job = client.get("/api/v1/agent/jobs").json()["jobs"][0]
    client.post(f"/api/v1/agent/jobs/{job['id']}", json={"status": "failed", "exit_code": 128, "output": "fatal: x\n"})
    assert db.get_job(job["id"])["status"] == "failed" and events().count("git_failed") == 2


def test_busy_project_names_the_blocking_job(web, api, app):
    """Ein nur wartender Abgleich blockiert keine Aktion von Hand (wird ersetzt); sonst nennt die Meldung den Job."""
    db = app.state.db
    hid, client = host(app)
    pid = api.post(f"/api/v1/hosts/{hid}/git-projects", json={"path": "/srv/app", "interval_min": 15}).json()["id"]
    first = db.one("SELECT id FROM jobs WHERE type = 'git_status' AND status = 'pending'")["id"]
    # nochmal „Abgleichen“, während einer wartet/läuft: derselbe Job, kein Fehler, kein zweiter Job
    r = api.post(f"/api/v1/git-projects/{pid}/check")
    assert r.status_code == 200 and r.json()["job_id"] == first and r.json()["already"] is True
    assert "wartet schon" in r.json()["detail"] and db.get_job(first)["status"] == "pending"
    jid = first
    db.execute("UPDATE jobs SET status = 'running', started_at = ? WHERE id = ?", (int(time.time()) - 300, jid))
    r = web.post(f"/git/{pid}/check", follow_redirects=False)
    assert "msg=" in r.headers["location"] and "err=" not in r.headers["location"]
    assert "läuft schon" in unquote(r.headers["location"]) and f"#{jid}" in unquote(r.headers["location"])
    assert db.one("SELECT COUNT(*) AS n FROM jobs WHERE type = 'git_status' AND status IN ('pending', 'running')")["n"] == 1
    r = api.post(f"/api/v1/git-projects/{pid}/pull")
    assert r.status_code == 409 and f"#{jid}" in r.json()["detail"] and "seit 5 min" in r.json()["detail"]
    resp = web.post(f"/git/{pid}/pull", follow_redirects=True)
    assert f"#{jid}" in resp.text and "abbrechen" in resp.text
    db.execute("UPDATE jobs SET status = 'success' WHERE id = ?", (jid,))
    pull = api.post(f"/api/v1/git-projects/{pid}/pull").json()["job_id"]
    db.execute("UPDATE hosts SET last_seen = ? WHERE id = ?", (int(time.time()) - 3600, hid))
    r = api.post(f"/api/v1/git-projects/{pid}/check")
    assert r.status_code == 409 and "wartet schon" in r.json()["detail"] and f"#{pull}" in r.json()["detail"]
    assert "wartet darauf, dass app01 sich meldet" in r.json()["detail"]


def test_git_errors_explained():
    # Häufige SSH-/Git-Fehler bekommen einen verständlichen Satz (Meldung und Job-Seite)
    from syschecker_server import gitprojects, jobhints
    out = ("ssh: connect to host github.com port 22: Connection timed out\n"
           "fatal: Could not read from remote repository.\n\nPlease make sure you have the correct access rights")
    why = gitprojects.explain_error(out)
    assert "Port 22" in why and "AS36459" in why and "443" not in why
    assert "Port 2222" in gitprojects.explain_error("ssh: connect to host git.firma.lan port 2222: Connection refused")
    assert "Deploy-Key" in gitprojects.explain_error("git@github.com: Permission denied (publickey).")
    assert "DNS" in gitprojects.explain_error("ssh: Could not resolve hostname github.com: Name or service not known")
    assert "noch einmal aktualisieren" in gitprojects.explain_error("fatal: Cannot fast-forward to multiple branches.")
    assert gitprojects.explain_error("alles gut") == ""
    hints = jobhints.explain({"type": "git_status", "status": "failed", "output": out})
    assert hints and hints[0]["level"] == "crit" and "AS36459" in hints[0]["text"]
    assert jobhints.explain({"type": "git_status", "status": "success", "output": out}) == []


def test_agent_retries_git_on_connection_errors(git_repo, monkeypatch):
    # Firewall verwirft den ersten Verbindungsaufbau: der Agent versucht es mit neuer Verbindung noch einmal –
    # bei abgelehntem Schlüssel aber nicht
    import pwd
    user = pwd.getpwuid(os.getuid())
    path = git_repo["app"]
    calls, waits = [], []
    answers = []
    real = agent._git_run

    def fake(cmd, user, cwd=None, timeout=300, env=None):
        if "fetch" in cmd or "pull" in cmd:
            calls.append(env)
            return answers.pop(0)
        return real(cmd, user, cwd=cwd, timeout=timeout, env=env)
    monkeypatch.setattr(agent, "_git_run", fake)
    monkeypatch.setattr(agent, "_git_net_wait", waits.append)
    timeout = (255, "", "ssh: connect to host github.com port 22: Connection timed out\nfatal: Could not read")
    answers[:] = [timeout, (0, "", "")]
    assert agent.git_state(path, user)["fetch_error"] == ""
    assert waits == [10] and len(calls) == 2
    assert "ConnectTimeout=20" in calls[0]["GIT_SSH_COMMAND"]        # ohne core.sshCommand: normales ssh mit Timeout
    answers[:] = [timeout, timeout, timeout]
    waits.clear()
    err = agent.git_state(path, user)["fetch_error"]
    assert waits == [10, 30] and "Connection timed out" in err and "(3 Versuche)" in err
    answers[:] = [(128, "", "git@github.com: Permission denied (publickey).")]
    waits.clear()
    assert "publickey" in agent.git_state(path, user)["fetch_error"] and waits == []
    # von einem älteren Agent hinterlegter Deploy-Key-Befehl bekommt den Timeout dazu
    key = agent._git_key_file(user, path)
    old = "ssh -i %s -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=accept-new" % key
    sh("git", "-C", path, "config", "core.sshCommand", old)
    answers[:] = [(0, "", "")]
    agent.git_state(path, user)
    assert calls[-1] == {}
    got = subprocess.run(["git", "-C", path, "config", "--get", "core.sshCommand"], capture_output=True, text=True)
    assert got.stdout.strip() == agent._ssh_command(key)


def test_detached_head_is_not_current(api, client, app, web):
    """Tag oder einzelner Commit ausgecheckt: nicht „aktuell“, sondern erklärt – syschecker selbst mit eigenem Hinweis."""
    import json
    hid, _ = host(app)
    st = {"branch": "HEAD", "upstream": "", "behind": 0, "ahead": 0, "remote": "git@github.com:firma/shop.git",
          "head": {"sha": "a" * 40, "subject": "Release 1.2", "time": 1, "author": "x"}}
    pid = app.state.db.execute(
        "INSERT INTO git_projects(host_id, name, path, branch, status_json, checked_at, created_at) "
        "VALUES(?, 'Shop', '/srv/shop', 'main', ?, 1, 1)", (hid, json.dumps(st))).lastrowid
    data = api.get("/api/v1/git-projects").json()
    assert data["projects"][0]["state"] == "detached" and data["counts"]["detached"] == 1 and not data["counts"]["current"]
    page = web.get(f"/hosts/{hid}?tab=git").text
    assert "fester Stand, kein Branch" in page and "git checkout main" in page and "Jetzt aktualisieren" not in page
    assert "fester Stand" in web.get("/git?filter=detached").text
    st["remote"] = "git@github.com:firma/System-Checker.git"
    app.state.db.execute("UPDATE git_projects SET status_json = ? WHERE id = ?", (json.dumps(st), pid))
    page = web.get(f"/hosts/{hid}?tab=git").text
    assert "Das ist syschecker selbst" in page and "git checkout main" not in page
