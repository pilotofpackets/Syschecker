"""Gemeinsame Git-Projekte: dasselbe Repository auf mehreren Maschinen – mit echtem Agent-Code und echtem git."""

import os
import re
import pwd
from urllib.parse import unquote

import pytest
from conftest import enroll, make_report
from fastapi.testclient import TestClient
from test_agent_git import commit, sh

import syschecker_agent as agent
from syschecker_server import gitprojects, gitsets

URL = "https://github.com/firma/shop.git"
SSH = "git@github.com:firma/shop.git"
GIT = [{"name": "git", "version": "1:2.43.0", "arch": "amd64"}]


class Machine:
    """Eine Maschine mit eigenem Verzeichnisbaum: /srv/… der Jobs liegt unter tmp/<name>/srv/…"""

    def __init__(self, app, tmp, name, git=True, roots=None, version="0.11.35", **extra):
        self.name, self.dir = name, tmp / name
        self.dir.mkdir()
        (self.dir / "srv").mkdir()
        self.client = TestClient(app)
        r = enroll(self.client, name)
        self.id = r["host_id"]
        self.client.headers["Authorization"] = f"Bearer {r['agent_token']}"
        self.conf = self.dir / "agent.conf"
        self.conf.write_text("server = x\n")
        self.cfg = {"git_roots": " ".join(str(self.dir) + x for x in roots or []), "_path": str(self.conf)}
        self.packages, self.roots, self.version, self.extra = (GIT if git else []) + [
            {"name": "curl", "version": "8", "arch": "amd64"}], roots, version, extra
        self.report()

    def report(self, repos=()):
        rep = make_report(self.name, packages=self.packages)
        rep.update(agent_version=self.version, **self.extra)
        if self.roots:
            rep["git"] = {"roots": self.roots, "repos": list(repos)}
        assert self.client.post("/api/v1/agent/report", json=rep).status_code == 200

    def round(self):
        """Wie der Agent, bis nichts mehr ansteht (auch die Funktionsprüfung nach dem Pull) -> [(Typ, Status)]"""
        done = []
        while part := self.once():
            done += [x for x in part if x[0] != "verify"]
        return done

    def once(self):
        """Einmal Jobs holen, ausführen, melden."""
        done = []
        for job in self.client.get("/api/v1/agent/jobs").json()["jobs"]:
            p = job["params"]
            if p.get("path"):
                p["path"] = str(self.dir) + p["path"]
            if job["type"] == "git_roots_set":
                self.roots = p["roots"]
                p["roots"] = [str(self.dir) + x for x in p["roots"]]
            if job["type"] == "install":
                self.packages = GIT + self.packages
                status, rc, out = "success", 0, ""
            elif job["type"] in ("refresh", "verify", "agent_update"):
                status, rc, out = "success", 0, ""
            else:
                status, rc, out, _ = agent.execute_job(job, None, self.cfg)
            r = self.client.post(f"/api/v1/agent/jobs/{job['id']}", json={"status": status, "exit_code": rc,
                                                                         "output": out})
            assert r.status_code == 200
            done.append((job["type"], status))
        return done

    def file(self, rel):
        path = self.dir / "srv" / "shop" / rel
        return path.read_text() if path.exists() else None


@pytest.fixture
def farm(app, api, tmp_path, monkeypatch, git_repo):
    """Drei Webserver; https/ssh-Adressen von github.com/firma/shop zeigen auf ein lokales Repository."""
    home = tmp_path / "home"
    home.mkdir()
    origin = tmp_path / "origin.git"
    (home / ".gitconfig").write_text(f'[url "{origin}"]\n\tinsteadOf = {URL}\n\tinsteadOf = {SSH}\n[safe]\n\tdirectory = *\n')
    me = pwd.getpwuid(os.getuid())
    fake = pwd.struct_passwd((me.pw_name, "x", me.pw_uid, me.pw_gid, "", str(home), "/bin/sh"))
    monkeypatch.setattr(agent, "_git_user", lambda path, params: fake)
    m = [Machine(app, tmp_path, n) for n in ("web01", "web02", "web03")]
    m.sort(key=lambda x: x.name)

    def push(name="README", text="neu", mode=None):
        commit(git_repo["work"], name, text, mode, msg=f"{name}: {text[:20]}")
        sh("git", "push", "-q", "origin", "main", cwd=git_repo["work"])
    m[0].push = push
    return m


def create(api, farm, **body):
    r = api.post("/api/v1/git-sets", json={"url": URL, "host_ids": [m.id for m in farm], **body})
    assert r.status_code == 201, r.text
    return r.json()


def heads(api, sid):
    s = api.get(f"/api/v1/git-sets/{sid}").json()
    return {p["hostname"]: (p["status"].get("head") or {}).get("sha", "") for p in s["projects"]}, s


def test_public_repository_on_three_machines(api, farm):
    s = create(api, farm, script="deploy.sh")
    assert s["path"] == "/srv/shop" and s["name"] == "shop" and s["skipped"] == [] and s["rolling"] == 1
    assert s["summary"]["state"] == "setup" and len(s["projects"]) == 3
    for m in farm:                          # Freigabe, Inventar, Klon – alles in einem Rutsch
        assert m.round() == [("git_roots_set", "success"), ("refresh", "success"), ("git_clone", "success")]
        assert m.file("deploy.sh") and "git_roots = " in m.conf.read_text()
    sha, s = heads(api, s["id"])
    assert len(set(sha.values())) == 1 and s["summary"]["state"] == "current"
    assert all(p["script"] == "deploy.sh" and p["clone_url"] == URL for p in s["projects"])


def test_private_repository_keys_first_then_clone(api, web, farm):
    s = create(api, farm, url=SSH)
    for m in farm:
        assert m.round()[-1] == ("git_keygen", "success")
    s = api.get(f"/api/v1/git-sets/{s['id']}").json()
    keys = {p["status"]["deploy_key"] for p in s["projects"]}
    assert all(k.startswith("ssh-ed25519 ") for k in keys) and s["summary"]["keys_open"] == 3
    page = web.get(f"/git/sets/{s['id']}").text
    assert "Schlüssel bei GitHub eintragen" in page and "https://github.com/firma/shop/settings/keys/new" in page
    r = web.post(f"/git/sets/{s['id']}/clone", follow_redirects=False)
    assert "3 Maschinen gestartet" in unquote(r.headers["location"])
    for m in farm:
        assert m.round() == [("git_clone", "success")]
    assert heads(api, s["id"])[1]["summary"]["state"] == "current"
    assert "Schlüssel bei GitHub eintragen" not in web.get(f"/git/sets/{s['id']}").text


def test_rolling_update_one_after_the_other(api, farm):
    s = create(api, farm, script="deploy.sh")
    for m in farm:
        m.round()
    old = heads(api, s["id"])[0]["web01"]
    farm[0].push("README", "v2")
    r = api.post(f"/api/v1/git-sets/{s['id']}/pull")
    assert r.json()["roll"]["state"] == "running" and r.json()["roll"]["current_host"] == "web01"
    assert farm[1].round() == [] and farm[2].round() == []             # warten, bis web01 fertig ist
    assert farm[0].round() == [("git_pull", "success")]
    farm[0].push("README", "v3")                                         # inzwischen gibt es etwas Neueres …
    assert farm[2].round() == []
    assert farm[1].round() == [("git_pull", "success")]
    assert farm[2].round() == [("git_pull", "success")]
    sha, s2 = heads(api, s["id"])
    assert len(set(sha.values())) == 1 and sha["web01"] != old           # … aber alle haben denselben Commit
    assert [m.file("README") for m in farm] == ["v2"] * 3
    assert s2["roll"]["state"] == "done" and s2["roll"]["done"] == ["web01", "web02", "web03"]
    assert all(m.file("started.txt") for m in farm)


def test_rolling_update_stops_at_first_failure(api, app, farm):
    s = create(api, farm, script="deploy.sh")
    for m in farm:
        m.round()
    farm[0].push("deploy.sh", "#!/bin/sh\necho kaputt; exit 7\n", 0o755)
    api.post(f"/api/v1/git-sets/{s['id']}/pull")
    assert farm[0].round() == [("git_pull", "failed")]
    s2 = api.get(f"/api/v1/git-sets/{s['id']}").json()                   # noch nicht abgeglichen: trotzdem nicht „aktuell“
    assert [p["outdated"] for p in s2["projects"]] == [False, True, True]
    assert farm[1].round() == farm[2].round() == [("git_status", "success")]   # nur abgleichen, nicht aktualisieren
    sha, s2 = heads(api, s["id"])
    assert [p["state"] for p in s2["projects"]][1:] == ["behind", "behind"]
    assert s2["roll"]["state"] == "halted" and s2["roll"]["failed"] == "web01" and s2["roll"]["rest"] == ["web02", "web03"]
    assert "Exitcode 7" in s2["roll"]["error"] and s2["summary"]["state"] == "error"
    assert sha["web02"] == sha["web03"] != sha["web01"]
    assert app.state.db.one("SELECT 1 AS x FROM app_events WHERE title = 'shop: Aktualisieren angehalten'")
    # noch einmal, ohne Korrektur: web01 kommt zuerst dran, das Skript läuft erneut – die übrigen bleiben verschont
    api.post(f"/api/v1/git-sets/{s['id']}/pull")
    assert farm[0].round() == [("git_pull", "failed")]
    assert {t for m in farm[1:] for t, _ in m.round()} == {"git_status"}
    # korrigiert: jetzt laufen alle durch
    farm[0].push("deploy.sh", "#!/bin/sh\necho gut > started.txt\n", 0o755)
    api.post(f"/api/v1/git-sets/{s['id']}/pull")
    assert [m.round() for m in farm] == [[("git_pull", "success")]] * 3
    sha, s2 = heads(api, s["id"])
    assert len(set(sha.values())) == 1 and s2["roll"]["state"] == "done" and s2["summary"]["state"] == "current"


def test_automatic_rolling_and_single_notification(api, app, farm):
    s = create(api, farm, action="pull")
    for m in farm:
        m.round()
    farm[0].push("README", "v2")
    pid = {p["hostname"]: p["id"] for p in api.get(f"/api/v1/git-sets/{s['id']}").json()["projects"]}
    api.post(f"/api/v1/git-projects/{pid['web02']}/check")
    assert farm[1].once() == [("git_status", "success")]                  # findet den neuen Stand → Durchgang läuft an
    assert api.get(f"/api/v1/git-sets/{s['id']}").json()["roll"]["by"] == "automatisch"
    order = []
    for _ in range(4):
        for m in farm:
            order += [m.name for t, _st in m.round() if t == "git_pull"]
    assert sorted(order) == ["web01", "web02", "web03"] and [m.file("README") for m in farm] == ["v2"] * 3
    # „melden“: eine Meldung für alle statt drei
    api.put(f"/api/v1/git-sets/{s['id']}", json={"action": "notify"})
    farm[0].push("README", "v3")
    api.post(f"/api/v1/git-sets/{s['id']}/check")
    for m in farm:
        assert m.round() == [("git_status", "success")]
    ev = app.state.db.query("SELECT title FROM app_events WHERE kind = 'git_update'")
    assert [e["title"] for e in ev] == ["shop: neuer Stand für 3 Maschinen"]


def test_offline_machine_is_skipped_and_stop(api, app, farm):
    s = create(api, farm)
    for m in farm:
        m.round()
    farm[0].push("README", "v2")
    app.state.db.execute("UPDATE hosts SET last_seen = last_seen - 4000 WHERE id = ?", (farm[1].id,))
    api.post(f"/api/v1/git-sets/{s['id']}/pull")
    farm[0].round()
    assert farm[2].round() == [("git_pull", "success")]
    roll = api.get(f"/api/v1/git-sets/{s['id']}").json()["roll"]
    assert roll["state"] == "done" and roll["skipped"] == [{"host": "web02", "why": "nicht erreichbar"}]
    # anhalten verwirft den wartenden Auftrag
    farm[0].push("README", "v3")
    api.post(f"/api/v1/git-sets/{s['id']}/pull")
    assert api.post(f"/api/v1/git-sets/{s['id']}/pull").status_code == 400
    r = api.post(f"/api/v1/git-sets/{s['id']}/stop").json()
    assert r["roll"]["state"] == "cancelled"
    assert not [t for m in farm for t, _ in m.round() if t == "git_pull"]
    assert api.post(f"/api/v1/git-sets/{s['id']}/stop").status_code == 400


def test_failed_function_check_stops_the_rest(api, app, farm):
    """Pull gelungen, Funktionsprüfung danach nicht: Die übrigen Maschinen behalten den alten Stand."""
    s = create(api, farm)
    for m in farm:
        m.round()
    farm[0].push("README", "v2")
    api.post(f"/api/v1/git-sets/{s['id']}/pull")
    db = app.state.db
    job = db.one("SELECT id FROM jobs WHERE type = 'git_pull' AND host_id = ?", (farm[0].id,))
    farm[0].once()
    guard = db.one("SELECT id, state FROM update_guards WHERE job_id = ?", (job["id"],))
    assert guard and guard["state"] == "verify"                           # erst prüfen, dann weiter
    assert farm[1].round() == []
    db.execute("UPDATE update_guards SET state = 'rolled_back', message = 'url antwortet nicht' WHERE id = ?",
               (guard["id"],))
    gitsets.scheduled_task(db)(0)
    s2 = api.get(f"/api/v1/git-sets/{s['id']}").json()
    assert s2["roll"]["state"] == "halted" and s2["roll"]["error"] == "url antwortet nicht"
    assert farm[1].round() == [("git_status", "success")]


def test_git_is_installed_where_missing(api, app, tmp_path, farm):
    bare = Machine(app, tmp_path, "web04", git=False)
    s = create(api, [bare])
    p = s["projects"][0]
    assert p["busy"]["label"] == "Git wird installiert …" and p["busy"]["type"] == "install"
    assert [t for t, _ in bare.round()] == ["install", "git_roots_set", "refresh", "git_clone"]
    assert heads(api, s["id"])[1]["summary"]["state"] == "current"
    # Paketänderungen gesperrt: gleich sagen statt scheitern
    locked = Machine(app, tmp_path, "web05", git=False)
    app.state.db.execute("UPDATE hosts SET update_lock = 1 WHERE id = ?", (locked.id,))
    r = api.post(f"/api/v1/git-sets/{s['id']}/hosts", json={"host_ids": [locked.id]}).json()
    assert r["added"] == [] and "Git ist nicht installiert" in r["skipped"][0]


def test_existing_projects_are_taken_over_and_roots_kept(api, app, tmp_path, farm):
    repo = {"path": "/srv/shop", "run_as": "deploy", "branch": "main", "remote": SSH, "head": "a" * 40, "dirty": 0}
    web1, web2, web3 = farm
    web1.roots = ["/opt/apps", "/srv"]
    web1.report([repo])                                                   # liegt dort schon (Adresse als SSH)
    web2.roots = ["/opt/apps"]
    web2.report()                                                         # andere Freigabe: bleibt erhalten
    web3.roots = ["/srv"]
    web3.report([dict(repo, remote="git@github.com:firma/anderes.git")])  # etwas anderes am selben Ort
    s = create(api, farm)
    assert [p["hostname"] for p in s["projects"]] == ["web01", "web02"]
    assert "anderes Repository" in s["skipped"][0] and s["skipped"][0].startswith("web03")
    jobs = api.get(f"/api/v1/jobs?host_id={web1.id}").json()
    assert [j["type"] for j in jobs if j["host_id"] == web1.id] == ["git_status"]
    web2.round()
    assert web2.roots == ["/opt/apps", "/srv"]
    # einzeln eingerichtetes Projekt wird übernommen und bekommt die gemeinsamen Einstellungen
    api.delete(f"/api/v1/git-sets/{s['id']}")
    ids = [p["id"] for p in api.get("/api/v1/git-projects").json()["projects"]]
    assert len(ids) == 2                                                  # aufgelöst: einzeln noch da
    s = create(api, [web1, web2], script="deploy.sh", interval_min=60)
    assert sorted(p["id"] for p in s["projects"]) == sorted(ids)
    assert {(p["script"], p["interval_min"]) for p in s["projects"]} == {("deploy.sh", 60)}


def test_settings_are_shared_and_members_locked(api, web, farm):
    s = create(api, farm)
    pid = s["projects"][0]["id"]
    r = api.put(f"/api/v1/git-projects/{pid}", json={"script": "x.sh"})
    assert r.status_code == 400 and "gemeinsamen Projekt" in r.json()["detail"]
    r = api.put(f"/api/v1/git-sets/{s['id']}", json={"script": "deploy.sh", "interval_min": 5, "rolling": False,
                                                    "path": "/srv/anders"})
    assert r.status_code == 200 and r.json()["path"] == "/srv/shop" and r.json()["rolling"] == 0
    assert {(p["script"], p["interval_min"]) for p in r.json()["projects"]} == {("deploy.sh", 5)}
    assert api.put(f"/api/v1/git-sets/{s['id']}", json={"script": "../x"}).status_code == 400
    # lösen: danach einzeln änderbar, das gemeinsame hat eine Maschine weniger
    assert api.post(f"/api/v1/git-projects/{pid}/detach").status_code == 200
    assert api.post(f"/api/v1/git-projects/{pid}/detach").status_code == 400
    assert api.put(f"/api/v1/git-projects/{pid}", json={"script": "x.sh"}).status_code == 200
    assert api.get(f"/api/v1/git-sets/{s['id']}").json()["summary"]["machines"] == 2
    assert api.delete(f"/api/v1/git-sets/{s['id']}?projects=true").status_code == 200
    assert [p["id"] for p in api.get("/api/v1/git-projects").json()["projects"]] == [pid]


def test_unsuitable_machines_and_validation(api, app, tmp_path, farm):
    db = app.state.db
    db.execute("UPDATE hosts SET pve_node = 1 WHERE id = ?", (farm[0].id,))
    db.execute("UPDATE hosts SET os_id = 'windows' WHERE id = ?", (farm[1].id,))
    s = create(api, farm)
    assert [p["hostname"] for p in s["projects"]] == ["web03"] and len(s["skipped"]) == 2
    assert any("Proxmox-Node" in x for x in s["skipped"])
    assert not db.query("SELECT id FROM jobs WHERE host_id = ?", (farm[0].id,))     # der Node bekommt nichts, auch kein Protokoll
    assert farm[0].id not in {h["id"] for h in gitsets.candidates(db)}
    r = api.post("/api/v1/git-sets", json={"url": URL, "path": "/srv/x", "host_ids": [farm[0].id]})
    assert r.status_code == 400 and "Auf keiner Maschine" in r.json()["detail"]
    for bad in ({"host_ids": []}, {"host_ids": [farm[2].id], "url": "https://u:p@github.com/a/b.git"},
                {"host_ids": [farm[2].id], "path": "srv/x"}, {"host_ids": [farm[2].id]},
                {"host_ids": [farm[2].id], "path": "/srv/x", "groups": ["gibt es nicht"]}):
        assert api.post("/api/v1/git-sets", json={"url": URL, **bad}).status_code == 400, bad
    assert len(api.get("/api/v1/git-sets").json()) == 1                    # nichts Halbes übrig
    assert api.post(f"/api/v1/git-sets/{s['id']}/quatsch").status_code == 404


def test_groups_and_permissions(api, app, web, farm):
    from syschecker_server import groups
    db = app.state.db
    groups.save(db, {"name": "Webserver", "description": "", "rules": {"hosts": ["web01", "web02"]}})
    r = api.post("/api/v1/git-sets", json={"url": URL, "groups": ["Webserver"]})
    assert [p["hostname"] for p in r.json()["projects"]] == ["web01", "web02"]
    page = web.get("/git?new=1").text
    assert re.search(r'data-pick-ids="[^"]+">Webserver', page) and "Auf allen einrichten" in page
    # Betrachter sehen, starten aber nichts
    sid = r.json()["id"]
    api.post("/api/v1/users", json={"username": "gast", "password": "Passwort-123456", "role": "viewer"})
    c = TestClient(app)
    assert c.post("/login", data={"username": "gast", "password": "Passwort-123456", "next": "/"},
                  follow_redirects=False).status_code == 303
    assert "Mehr ▾" not in c.get(f"/git/sets/{sid}").text and "Auf allen einrichten" not in c.get("/git?new=1").text
    assert c.post(f"/git/sets/{sid}/run/roll").status_code == 403


def test_web_flow_keeps_input(web, api, app, farm):
    assert "Projekt auf mehreren Maschinen" in web.get("/git").text
    # Fehler: Eingaben und Auswahl bleiben stehen
    r = web.post("/git/sets", data={"url": URL, "path": "falsch", "script": "deploy.sh", "rolling": "0",
                                    "host_ids": [farm[0].id, farm[2].id]})
    assert r.status_code == 200 and "Pfad: absolut" in r.text and 'value="falsch"' in r.text and 'value="deploy.sh"' in r.text
    assert len(re.findall(r'name="host_ids" value="[^"]+" checked', r.text)) == 2
    r = web.post("/git/sets", data={"url": URL, "path": "", "rolling": "1", "script": "deploy.sh", "interval_min": "15",
                                    "action": "notify", "script_timeout": "600", "host_ids": [m.id for m in farm]},
                 follow_redirects=False)
    assert "3 Maschinen eingerichtet" in unquote(r.headers["location"])
    sid = int(re.search(r"/git/sets/(\d+)", r.headers["location"]).group(1))
    for m in farm:
        m.round()
    page = web.get(f"/git/sets/{sid}").text
    assert "überall gleich" in page and page.count("tab=git#git-") == 3
    assert "Auf mehreren Maschinen" in web.get("/git").text and "überall gleich" in web.get("/git").text
    r = web.post(f"/git/sets/{sid}/settings", data={"rolling": "1", "script": "/etc/passwd", "name": "Shop"})
    assert r.status_code == 200 and 'value="/etc/passwd"' in r.text and "dlg-set-edit').showModal" not in r.text
    assert web.post(f"/git/sets/{sid}/settings", data={"rolling": "0", "script": "", "name": "Shop"},
                    follow_redirects=False).status_code == 303
    s = api.get(f"/api/v1/git-sets/{sid}").json()
    assert s["name"] == "Shop" and s["rolling"] == 0 and {p["name"] for p in s["projects"]} == {"Shop"}
    r = web.post(f"/git/sets/{sid}/run/pull", follow_redirects=False)
    assert "3 Maschinen gestartet" in unquote(r.headers["location"])
    # Reiter der Maschine: Hinweis statt eigener Einstellungen; von dort auf weitere Maschinen übertragen
    host_page = web.get(f"/hosts/{farm[0].id}?tab=git").text
    assert f'href="/git/sets/{sid}"' in host_page and "/git?new=1&amp;copy=" not in host_page
    pid = s["projects"][0]["id"]
    assert web.post(f"/git/{pid}/detach", follow_redirects=False).status_code == 303
    assert f"/git?new=1&amp;copy={pid}" in web.get(f"/hosts/{farm[0].id}?tab=git").text
    copy = web.get(f"/git?new=1&copy={pid}").text
    assert re.search(rf'value="{farm[0].id}" checked', copy) and 'value="/srv/shop"' in copy
    r = web.post(f"/git/sets/{sid}/hosts", data={"host_ids": [farm[0].id]}, follow_redirects=False)
    assert "web01 wird eingerichtet" in unquote(r.headers["location"])
    web.post(f"/git/sets/{sid}/delete", data={"projects": "1"})
    assert api.get("/api/v1/git-projects").json()["projects"] == [] and api.get("/api/v1/git-sets").json() == []


def test_repo_key_ignores_spelling():
    k = "github.com/firma/shop"
    for u in (URL, SSH, "https://github.com/Firma/Shop", "ssh://git@github.com:22/firma/shop.git", "https://github.com/firma/shop/"):
        assert gitsets.repo_key(u) == k
    assert gitsets.repo_key("git@github.com:firma/shop2.git") != k
    assert gitsets._root_for("/srv/a/b") == "/srv" and gitsets._root_for("/var/www/shop") == "/var/www"
    assert gitsets._root_for("/shop") == "/shop"
    assert gitprojects.SET_LOCKED


def test_start_script_right_after_clone(app, api, farm):
    """Haken „gleich nach dem ersten Klonen ausführen“: eigener Job je Maschine, danach nicht noch einmal."""
    farm[0].push("deploy.sh", "#!/bin/sh\necho x >> gestartet\n", 0o755)
    s = create(api, farm[:2], script="deploy.sh", script_clone=True)
    assert s["script_clone"] == 1
    for m in farm[:2]:
        assert [t for t in m.round() if t[0] in ("git_clone", "git_script")] == [("git_clone", "success"),
                                                                                ("git_script", "success")]
        assert m.file("gestartet") == "x\n" and m.round() == []
    api.post(f"/api/v1/git-sets/{s['id']}/check")                    # Abgleich startet es nicht erneut
    assert farm[0].round() == [("git_status", "success")] and farm[0].file("gestartet") == "x\n"
    # Eine Maschine, die später dazukommt, ist genauso gleich fertig
    api.post(f"/api/v1/git-sets/{s['id']}/hosts", json={"host_ids": [farm[2].id]})
    assert ("git_script", "success") in farm[2].round() and farm[2].file("gestartet") == "x\n"


def test_start_script_after_clone_private_and_failing(app, api, farm):
    """Privat: erst Schlüssel, dann Klon, dann Skript. Scheitert das Skript, ist die Maschine als Fehler zu sehen."""
    farm[0].push("deploy.sh", "#!/bin/sh\nexit 3\n", 0o755)
    s = create(api, farm[:1], url=SSH, script="deploy.sh", script_clone=True)
    assert "git_script" not in [t for t, _ in farm[0].round()]       # nur der Schlüssel
    api.post(f"/api/v1/git-sets/{s['id']}/clone")
    assert farm[0].round()[-2:] == [("git_clone", "success"), ("git_script", "failed")]
    p = api.get(f"/api/v1/git-sets/{s['id']}").json()
    assert p["summary"]["state"] == "error" and p["projects"][0]["state"] != "uncloned"


def test_start_script_after_clone_only_when_wanted(app, api, web, farm):
    """Ohne Haken kein erster Lauf; auf einer einzelnen Maschine gibt es den Haken im Formular „Klonen“ auch."""
    farm[0].push("deploy.sh", "#!/bin/sh\ntouch gestartet\n", 0o755)
    create(api, farm[:1], script="deploy.sh")
    assert "git_script" not in [t for t, _ in farm[0].round()]
    farm[1].roots = ["/srv"]
    farm[1].cfg["git_roots"] = str(farm[1].dir) + "/srv"
    farm[1].report()
    page = web.get(f"/hosts/{farm[1].id}?tab=git").text
    assert 'name="script_clone"' in page
    web.post(f"/hosts/{farm[1].id}/git/clone", data={"url": URL, "path": "/srv/shop", "script": "deploy.sh",
                                                      "script_clone": "1"})
    assert farm[1].round() == [("git_clone", "success"), ("git_script", "success")] and farm[1].file("gestartet") == ""
    pid = api.get(f"/api/v1/hosts/{farm[1].id}/git-projects").json()
    pid = (pid["projects"] if isinstance(pid, dict) else pid)[0]["id"]
    web.post(f"/git/{pid}", data={"name": "Shop", "script": "deploy.sh", "interval_min": "15", "action": "notify"})
    assert api.get(f"/api/v1/git-projects/{pid}").json()["script_clone"] == 1        # Speichern löscht den Haken nicht
    assert 'name="script_clone"' in web.get("/git?new=1").text
    r = web.post("/git/sets", data={"url": URL, "path": "falsch", "script": "deploy.sh", "script_clone": "1",
                                    "host_ids": [farm[2].id]})
    assert re.search(r'name="script_clone" value="1" checked', r.text)               # Eingabe bleibt bei Fehlern


def test_license_in_product(web):
    r = web.get("/about/license")
    assert r.status_code == 200 and "GNU AFFERO GENERAL PUBLIC LICENSE" in r.text and "Version 3" in r.text
    assert 'href="/about/license"' in web.get("/about").text
    main = web.get("/about/sbom.json").json()["metadata"]["component"]
    assert main["licenses"] == [{"license": {"id": "AGPL-3.0-only"}}]


def test_release_notes_without_markdown():
    from syschecker_server.web_about import release_notes
    text = "## [1.0.0]\n- **Neu:** unter *Hilfe → Anleitungen*,\n  auch `x.y`.\n"
    assert release_notes("1.0.0", text) == ["Neu: unter „Hilfe → Anleitungen“, auch x.y."]
