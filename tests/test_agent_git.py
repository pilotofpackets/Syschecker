"""Agent: Git-Projekte (Stand, Pull mit Startskript, Deploy-Key, Klonen, Inventar) mit echtem git."""

import json
import os
import subprocess

import pytest

import syschecker_agent as agent


def sh(*cmd, cwd=None):
    subprocess.run(cmd, cwd=cwd, check=True, capture_output=True,
                   env={**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t", "GIT_COMMITTER_NAME": "t",
                        "GIT_COMMITTER_EMAIL": "t@t"})


def commit(repo, name, content, mode=None, msg="c"):
    path = os.path.join(repo, name)
    with open(path, "w") as f:
        f.write(content)
    if mode:
        os.chmod(path, mode)
    sh("git", "add", name, cwd=repo)
    sh("git", "commit", "-q", "-m", msg, cwd=repo)


@pytest.fixture
def git_repo(tmp_path):
    origin = tmp_path / "origin.git"
    sh("git", "init", "-q", "--bare", "-b", "main", str(origin))
    work = tmp_path / "work"
    sh("git", "clone", "-q", str(origin), str(work))
    sh("git", "checkout", "-q", "-b", "main", cwd=work)
    commit(str(work), "deploy.sh", "#!/bin/sh\necho gestartet $SYSCHECKER_NEW_HEAD > started.txt\n", 0o755, "v1")
    sh("git", "push", "-q", "origin", "main", cwd=work)
    roots = tmp_path / "srv"
    roots.mkdir()
    app = roots / "app"
    sh("git", "clone", "-q", "--branch", "main", str(origin), str(app))
    cfg = {"git_roots": str(roots)}
    return {"work": str(work), "app": str(app), "cfg": cfg, "roots": str(roots)}


def status_of(out):
    line = [x for x in out.splitlines() if x.startswith(agent.GIT_STATUS_MARK)][-1]
    return json.loads(line[len(agent.GIT_STATUS_MARK):])


def test_requires_git_roots(git_repo):
    with pytest.raises(ValueError, match="git_roots"):
        agent.git_status_job({"path": git_repo["app"]}, {})
    with pytest.raises(ValueError, match="nicht unter git_roots"):
        agent.git_status_job({"path": git_repo["work"]}, git_repo["cfg"])
    with pytest.raises(ValueError, match="nicht unter git_roots"):
        agent.git_status_job({"path": git_repo["app"] + "/../../work"}, git_repo["cfg"])


def test_status_pull_and_script(git_repo):
    rc, out, _ = agent.git_status_job({"path": git_repo["app"]}, git_repo["cfg"])
    st = status_of(out)
    assert rc == 0 and st["branch"] == "main" and st["behind"] == 0 and st["dirty"] == 0
    commit(git_repo["work"], "README", "neu", msg="v2")
    sh("git", "push", "-q", "origin", "main", cwd=git_repo["work"])
    st = status_of(agent.git_status_job({"path": git_repo["app"]}, git_repo["cfg"])[1])
    assert st["behind"] == 1 and st["remote_head"]["subject"] == "v2"
    rc, out, _ = agent.git_pull_job({"path": git_repo["app"], "script": "deploy.sh", "branch": "main"}, git_repo["cfg"])
    st = status_of(out)
    assert rc == 0 and st["pulled"] and st["behind"] == 0 and st["script_rc"] == 0
    assert open(os.path.join(git_repo["app"], "started.txt")).read().startswith("gestartet " + st["head"]["sha"])
    # nichts Neues: Skript läuft nicht (außer script_always)
    os.remove(os.path.join(git_repo["app"], "started.txt"))
    rc, out, _ = agent.git_pull_job({"path": git_repo["app"], "script": "deploy.sh"}, git_repo["cfg"])
    assert rc == 0 and not status_of(out)["pulled"] and not os.path.exists(os.path.join(git_repo["app"], "started.txt"))
    agent.git_pull_job({"path": git_repo["app"], "script": "deploy.sh", "script_always": True}, git_repo["cfg"])
    assert os.path.exists(os.path.join(git_repo["app"], "started.txt"))


def test_pull_refuses_dirty_and_wrong_branch(git_repo):
    with open(os.path.join(git_repo["app"], "deploy.sh"), "a") as f:
        f.write("# lokal\n")
    rc, out, _ = agent.git_pull_job({"path": git_repo["app"]}, git_repo["cfg"])
    assert rc == 1 and "lokal geänderte" in out
    sh("git", "checkout", "-q", "deploy.sh", cwd=git_repo["app"])
    rc, out, _ = agent.git_pull_job({"path": git_repo["app"], "branch": "release"}, git_repo["cfg"])
    assert rc == 1 and "erwartet release" in out


def test_script_must_be_tracked_and_inside(git_repo):
    with open(os.path.join(git_repo["app"], "evil.sh"), "w") as f:
        f.write("#!/bin/sh\ntouch /tmp/x\n")
    os.chmod(os.path.join(git_repo["app"], "evil.sh"), 0o755)
    for script, msg in (("evil.sh", "nicht im Repository"), ("../x.sh", "ohne"), ("/bin/sh", "relativ")):
        with pytest.raises(ValueError, match=msg):
            agent.git_pull_job({"path": git_repo["app"], "script": script, "script_always": True}, git_repo["cfg"])


def test_keygen_sets_ssh_command(git_repo, tmp_path, monkeypatch):
    import pwd
    me = pwd.getpwuid(os.getuid())
    fake = pwd.struct_passwd((me.pw_name, "x", me.pw_uid, me.pw_gid, "", str(tmp_path / "home"), "/bin/sh"))
    os.makedirs(fake.pw_dir)
    monkeypatch.setattr(agent, "_git_user", lambda path, params: fake)
    sh("git", "remote", "set-url", "origin", "https://user:geheim@github.com/firma/app.git", cwd=git_repo["app"])
    rc, out, _ = agent.git_keygen_job({"path": git_repo["app"], "ssh_remote": True}, git_repo["cfg"])
    st = status_of(out)
    assert rc == 0 and st["deploy_key"].startswith("ssh-ed25519 ")
    assert st["remote"] == "git@github.com:firma/app.git"
    cfg = subprocess.run(["git", "-C", git_repo["app"], "config", "core.sshCommand"], capture_output=True, text=True).stdout
    assert "syschecker_git_app" in cfg and "IdentitiesOnly=yes" in cfg
    assert oct(os.stat(fake.pw_dir + "/.ssh").st_mode)[-3:] == "700"
    # nochmal: gleicher Schlüssel
    assert status_of(agent.git_keygen_job({"path": git_repo["app"]}, git_repo["cfg"])[1])["deploy_key"] == st["deploy_key"]


def test_clean_url_hides_credentials():
    assert agent._clean_url("https://x:tok@github.com/a/b.git") == "https://github.com/a/b.git"


def test_clone_validation(git_repo):
    for url in ("file:///etc", "https://user:pw@github.com/a/b.git", "git@github.com:a/b.git; rm -rf /", "-u x"):
        with pytest.raises(ValueError):
            agent.git_clone_job({"path": git_repo["roots"] + "/neu", "url": url}, git_repo["cfg"])
    with pytest.raises(ValueError, match="gibt es schon"):
        agent.git_clone_job({"path": git_repo["app"], "url": "git@github.com:a/b.git"}, git_repo["cfg"])


def test_inventory_lists_repos(git_repo):
    inv = agent.get_git_repos(git_repo["cfg"])
    assert [r["path"] for r in inv["repos"]] == [os.path.realpath(git_repo["app"])]
    assert inv["repos"][0]["branch"] == "main" and len(inv["repos"][0]["head"]) == 12
    assert agent.get_git_repos({}) is None


def test_execute_job_dispatch(git_repo):
    status, rc, out, _ = agent.execute_job({"type": "git_status", "params": {"path": git_repo["app"]}}, None, git_repo["cfg"])
    assert status == "success" and agent.GIT_STATUS_MARK in out
    status, rc, out, _ = agent.execute_job({"type": "git_status", "params": {"path": git_repo["app"]}}, None, {})
    assert status == "failed" and "git_roots" in out


def test_root_itself_may_be_the_repository(git_repo):
    # git_roots = /home/user/app (das Projekt selbst) – früher „liegt nicht unter git_roots“
    rc, out, _ = agent.git_status_job({"path": git_repo["app"]}, {"git_roots": git_repo["app"]})
    assert rc == 0 and status_of(out)["branch"] == "main"
    assert [r["path"] for r in agent.get_git_repos({"git_roots": git_repo["app"]})["repos"]] == [git_repo["app"]]


def test_git_roots_set_writes_own_config(tmp_path):
    conf = tmp_path / "agent.conf"
    conf.write_text("[agent]\nserver_url = http://x\ngit_roots = /alt\nprofile = p\n")
    cfg = {"_path": str(conf), "git_roots": "/alt"}
    status, rc, out, _ = agent.execute_job({"type": "git_roots_set", "params": {"roots": ["/srv/", "/opt/apps"]}},
                                           None, cfg, {})
    assert status == "success" and "git_roots = /srv /opt/apps" in out
    text = conf.read_text()
    assert text.count("git_roots") == 1 and "git_roots = /srv /opt/apps" in text and "server_url = http://x" in text
    assert cfg["git_roots"] == "/srv /opt/apps" and oct(conf.stat().st_mode & 0o777) == "0o600"
    for bad in (["/etc"], ["/"], ["/srv/../etc"], ["relativ"]):
        assert agent.git_roots_set_job({"roots": bad}, cfg)[0] == 2, bad
    # per allowed_jobs ausschließbar
    status, rc, out, _ = agent.execute_job({"type": "git_roots_set", "params": {"roots": ["/srv"]}}, None,
                                           dict(cfg, allowed_jobs="refresh,git_status"), {})
    assert status == "failed" and "allowed_jobs" in out


def test_forget_enroll_token_keeps_single_note(tmp_path):
    conf = tmp_path / "agent.conf"
    note = "# Registrierungs-Token nach erfolgreicher Anmeldung entfernt (keep_enroll_token = true behält es)\n"
    conf.write_text("[agent]\n" + note * 4 + "enroll_token = neu\nprofile = p\n")
    assert agent.forget_enroll_token(str(conf))
    text = conf.read_text()
    assert text.count("Registrierungs-Token") == 1 and "enroll_token =\n" in text and "neu" not in text


def test_script_root_runs_only_the_script_as_root(git_repo, monkeypatch):
    # „als root ausführen“: Git bleibt beim Besitzer des Repos, nur das Startskript läuft als root
    import pwd
    seen = []
    real = agent._git_run

    def spy(cmd, user, **kw):
        seen.append((os.path.basename(cmd[0]), user.pw_name))
        return real(cmd, user, **kw)
    monkeypatch.setattr(agent, "_git_run", spy)
    owner = pwd.getpwuid(os.stat(git_repo["app"]).st_uid)
    monkeypatch.setattr(agent, "_git_user", lambda path, params: pwd.struct_passwd(
        ("deploy",) + tuple(owner)[1:]))                       # Besitzer, der nicht root heißt
    rc, out, _ = agent.git_pull_job({"path": git_repo["app"], "script": "deploy.sh", "script_always": True,
                                     "script_root": True}, git_repo["cfg"])
    assert rc == 0 and status_of(out)["script_rc"] == 0
    assert ("deploy.sh", "root") in seen and ("git", "deploy") in seen
    assert all(u == "deploy" for c, u in seen if c == "git")
    seen.clear()
    agent.git_pull_job({"path": git_repo["app"], "script": "deploy.sh", "script_always": True}, git_repo["cfg"])
    assert ("deploy.sh", "deploy") in seen                     # ohne Haken: wie bisher als Besitzer


def test_clone_creates_missing_dirs_inside_git_roots(git_repo, tmp_path, monkeypatch):
    # /var/www fehlt noch: der Agent legt Wurzel und Zwischenverzeichnisse an, aber nichts außerhalb von git_roots
    import pwd
    me = pwd.getpwuid(os.getuid())
    (tmp_path / "var").mkdir()                       # wie /var: gibt es, www darunter fehlt
    www = tmp_path / "var" / "www"
    cfg = {"git_roots": str(www)}
    target = str(www / "intranet" / "api")
    monkeypatch.setattr(agent, "_git_user", lambda path, params: me)
    origin = os.path.join(os.path.dirname(git_repo["roots"]), "origin.git")
    real_run = agent._git_run
    # Gegenstelle: der lokale Bare-Clone des Fixtures statt GitHub
    monkeypatch.setattr(agent, "_git_run", lambda cmd, user, **kw: real_run(
        [origin if c == "git@github.com:firma/api.git" else c for c in cmd], user, **kw))
    rc, out, _ = agent.git_clone_job({"path": target, "url": "git@github.com:firma/api.git"}, cfg)
    assert rc == 0 and os.path.isfile(os.path.join(target, "deploy.sh"))
    assert "Angelegt: %s, %s" % (www, www / "intranet") in out
    # fehlendes Verzeichnis oberhalb der Freigabe: nichts anlegen
    with pytest.raises(ValueError, match="außerhalb von git_roots"):
        agent._git_make_dirs(str(tmp_path / "gibtsnicht" / "www" / "x"), {"git_roots": str(tmp_path / "gibtsnicht" / "www")}, me)
    assert not (tmp_path / "gibtsnicht").exists()
    # Klon schlägt fehl: das selbst angelegte Zielverzeichnis verschwindet wieder
    monkeypatch.setattr(agent, "_git_run", lambda cmd, user, **kw: (128, "", "Permission denied (publickey)"))
    with pytest.raises(RuntimeError, match="Deploy-Key"):
        agent.git_clone_job({"path": str(www / "neu"), "url": "git@github.com:firma/neu.git"}, cfg)
    assert not (www / "neu").exists()
    # leeres, schon vorhandenes Ziel ist erlaubt, ein gefülltes nicht
    (www / "leer").mkdir()
    assert agent._git_make_dirs(str(www / "leer"), cfg, me) == []


def test_incoming_commits_and_pull_up_to_one(git_repo):
    # neue Commits ansehen (mit geänderten Dateien) und nur bis zu einem bestimmten Commit aktualisieren
    work, app, cfg = git_repo["work"], git_repo["app"], git_repo["cfg"]
    for i in (1, 2, 3):
        commit(work, "f%d.txt" % i, "x", msg="Änderung %d" % i)
    sh("git", "rm", "-q", "f1.txt", cwd=work)
    sh("git", "commit", "-q", "-m", "f1 weg", cwd=work)
    sh("git", "push", "-q", "origin", "main", cwd=work)
    st = status_of(agent.git_status_job({"path": app}, cfg)[1])
    inc = st["incoming"]
    assert st["behind"] == 4 and [c["subject"] for c in inc] == ["f1 weg", "Änderung 3", "Änderung 2", "Änderung 1"]
    assert inc[0]["files"] == [{"status": "D", "path": "f1.txt"}] and inc[3]["files"] == [{"status": "A", "path": "f1.txt"}]
    assert len(inc[0]["sha"]) == 40 and inc[0]["author"] == "t" and inc[0]["time"] > 0
    # bis „Änderung 2“: zwei Commits, die neueren bleiben draußen
    rc, out, _ = agent.git_pull_job({"path": app, "target": inc[2]["sha"]}, cfg)
    st = status_of(out)
    assert rc == 0 and st["pulled"] and st["head"]["subject"] == "Änderung 2" and st["behind"] == 2
    assert os.path.exists(os.path.join(app, "f2.txt")) and not os.path.exists(os.path.join(app, "f3.txt"))
    # älterer Commit (schon drin) oder fremder Commit: nichts ändern
    rc, out, _ = agent.git_pull_job({"path": app, "target": inc[3]["sha"]}, cfg)
    assert rc == 1 and "nicht neuer" in out
    rc, out, _ = agent.git_pull_job({"path": app, "target": "0" * 40}, cfg)
    assert rc == 1 and "liegt nicht auf" in out
    with pytest.raises(ValueError):
        agent.git_pull_job({"path": app, "target": "HEAD~1; rm -rf /"}, cfg)
    assert status_of(agent.git_status_job({"path": app}, cfg)[1])["head"]["subject"] == "Änderung 2"


def test_pull_survives_parallel_fetch(git_repo, monkeypatch):
    """Holt gleichzeitig ein anderer Vorgang, stehen in FETCH_HEAD zwei Einträge – „git pull“ scheitert daran."""
    app, cfg, real = git_repo["app"], git_repo["cfg"], agent._git_run
    commit(git_repo["work"], "neu.txt", "x", msg="neu")
    sh("git", "push", "-q", "origin", "main", cwd=git_repo["work"])

    def run(cmd, *a, **kw):
        assert "pull" not in cmd, "git pull liest FETCH_HEAD"
        res = real(cmd, *a, **kw)
        if "fetch" in cmd:
            head = os.path.join(app, ".git", "FETCH_HEAD")
            with open(head) as f:
                text = f.read()
            with open(head, "a") as f:
                f.write(text)
        return res
    monkeypatch.setattr(agent, "_git_run", run)
    rc, out, _ = agent.git_pull_job({"path": app}, cfg)
    st = status_of(out)
    assert rc == 0 and st["pulled"] and st["behind"] == 0, out


def test_pull_names_the_real_reason(git_repo):
    app, cfg = git_repo["app"], git_repo["cfg"]
    commit(git_repo["work"], "neu.txt", "x", msg="neu")
    sh("git", "push", "-q", "origin", "main", cwd=git_repo["work"])
    commit(app, "lokal.txt", "y", msg="eigener Stand")
    rc, out, _ = agent.git_pull_job({"path": app}, cfg)
    assert rc != 0 and "eigene Commits (1)" in out and not status_of(out).get("pulled")
    sh("git", "reset", "-q", "--hard", "HEAD~1", cwd=app)
    sh("git", "branch", "--unset-upstream", cwd=app)
    rc, out, _ = agent.git_pull_job({"path": app}, cfg)
    assert rc == 1 and "mit keinem Branch auf dem Server verknüpft" in out
    sh("git", "checkout", "-q", "--detach", cwd=app)
    rc, out, _ = agent.git_pull_job({"path": app}, cfg)
    assert rc == 1 and "kein Branch ausgecheckt" in out
