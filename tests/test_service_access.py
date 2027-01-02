"""Dienstzugang auf dem Server: Prüfen, Vorschau, Anwenden, Profil und Bauplan – mit dem echten Agent-Code als
Gegenstelle (nachgebautes System aus test_service_access_agent)."""

import hashlib
import json
import time

import pytest
from fastapi.testclient import TestClient

import syschecker_agent as agent
from conftest import enroll, make_report
from syschecker_server import cleanup, drift, serviceaccess as sa
from syschecker_server.hostplan import PlanError
from test_service_access_agent import ALLOW, BAD, DENY, PATH, SCRIPT, SHA, SPEC, Box, key

FULL = dict(SPEC, sha256=SHA, script=SCRIPT)


class Host:
    """Ein Host mit Agent: holt Jobs ab, führt Dienstzugangs-Jobs im nachgebauten System aus und meldet sich."""

    def __init__(self, app, root, hostname="web01", version=sa.MIN_AGENT, **report):
        self.app, self.box, self.config, self.version, self.extra = app, Box(root), {}, version, report
        self.http = TestClient(app)
        creds = enroll(self.http, hostname)
        self.id, self.hostname = creds["host_id"], hostname
        self.http.headers["Authorization"] = f"Bearer {creds['agent_token']}"
        self.url = f"/api/v1/hosts/{self.id}/service-access"
        self.report()

    def report(self):
        data = dict(make_report(self.hostname), agent_version=self.version, **self.extra)
        if self.version >= sa.MIN_AGENT:
            data.update(service_access=agent.get_service_access(str(self.box.root)), service_scripts=self.config != DENY)
        assert self.http.post("/api/v1/agent/report", json=data).status_code == 200

    def work(self):
        """-> [(Job wie vom Server geschickt, Ausgabe des Agents)]"""
        done = []
        for j in self.http.get("/api/v1/agent/jobs").json()["jobs"]:
            rc, out = 0, ""
            if j["type"] == "service_access":
                rc, out, err = agent.service_access_job(j["params"], self.config, str(self.box.root), self.box.run)
                out += err
            self.http.post(f"/api/v1/agent/jobs/{j['id']}", json={"status": "success" if rc == 0 else "failed",
                                                                  "exit_code": rc, "output": out})
            done.append((j, out))
        self.report()
        return done


@pytest.fixture
def host(app, tmp_path):
    return Host(app, tmp_path / "box")


def _check(api, host, spec):
    r = api.post(host.url + "/check", json=spec)
    assert r.status_code == 200, r.text
    host.work()
    return api.get(f"{host.url}/checks/{r.json()['check']}").json()


# -- Regeln: Server und Agent gleich -----------------------------------------------------------------------------

def test_server_and_agent_agree():
    good = [SPEC, FULL, dict(SPEC, **{"from": ["192.0.2.10/32", "192.0.2.10", "2001:db8::/32"]}),
            dict(SPEC, ssh_keys=[key(2), key(1, "a b"), key(2, "doppelt")]), dict(SPEC, sudo=False, comment=" ä: b ")]
    for spec in good:
        assert sa.normalize(spec) == agent.access_spec(spec)
    for bad in BAD:
        with pytest.raises(PlanError):
            sa.normalize(dict(SPEC, **bad))
    assert sa.FIELDS == agent.ACCESS_FIELDS and sa.HEAD == agent.ACCESS_HEAD and sa.MIN_AGENT <= agent.AGENT_VERSION


TEMPLATE = {"format": "syschecker-service-access", "version": 1, "name": "intranet", "comment": "Zertifikate holen",
            "packages": ["sudo"], "ssh_keys": [key()], "from": [],
            "command": {"path": PATH, "sudo": True, "pass_original_command": True, "sha256": SHA, "script": SCRIPT},
            "files": [{"path": "/etc/beispiel.conf", "content": "a=1\n", "only_if_missing": True}]}


def test_template(api):
    r = api.post("/api/v1/service-access/template", json=TEMPLATE)
    assert r.status_code == 200, r.text
    res = r.json()
    assert res["spec"]["name"] == "intranet" and res["spec"]["script"] == SCRIPT and res["packages"] == ["sudo"]
    assert res["files"][0]["path"] == "/etc/beispiel.conf"
    assert sa.parse_template(json.dumps(TEMPLATE)) == res
    small = {"format": TEMPLATE["format"], "version": 1, "name": "a", "ssh_keys": [key()], "command": {"path": PATH}}
    assert sa.parse_template(small)["spec"]["sudo"] is False


@pytest.mark.parametrize("change, text", [
    ({"version": 2}, "Version 2"), ({"version": True}, "Version"), ({"version": "1"}, "Version"),
    ({"format": "anderes"}, "format"), ({"sudoers": "ALL"}, "sudoers"), ({"uid": 0}, "uid"),
    ({"command": {"path": PATH, "args": "-x"}}, "args"), ({"command": [PATH]}, "command"), ({"command": None}, "command"),
    ({"command": {"path": "/bin/sh"}}, "Befehl"), ({"command": {"path": PATH, "sudo": "ja"}}, "sudo"),
    ({"command": {"path": PATH, "script": SCRIPT}}, "SHA-256"),
    ({"command": {"path": PATH, "script": SCRIPT, "sha256": "0" * 64}}, "SHA-256"),
    ({"name": "root"}, "Systemkonto"), ({"name": "www-data"}, "Systemkonto"), ({"name": "a b"}, "Kontoname"),
    ({"comment": "a\nb"}, "Kommentar"), ({"comment": {"a": 1}}, "comment"), ({"ssh_keys": key()}, "ssh_keys"),
    ({"ssh_keys": ['command="sh" ' + key()]}, "SSH-Schlüssel"), ({"from": ['*"']}, "Absender"),
    ({"packages": ["sudo; id"]}, "Pakete"), ({"packages": ["-o", "x"]}, "Pakete"),
    ({"files": [{"path": "etc/x", "content": ""}]}, "files"), ({"files": [{"path": "/etc/x", "mode": "0777"}]}, "mode"),
    ({"files": [{"path": "/etc/\n", "content": ""}]}, "files"), ({"files": [{"path": "/x"}] * 21}, "Dateien")])
def test_bad_templates(change, text):
    with pytest.raises(PlanError) as e:
        sa.parse_template(json.dumps(dict(TEMPLATE, **change)))
    assert text in str(e.value)


def test_template_is_no_json():
    for raw in ("", "{", "[]", '"x"', "[" * 100000, json.dumps(TEMPLATE)[:-1] + ', "name": "zwei"}', "1" * 5000):
        with pytest.raises(PlanError):
            sa.parse_template(raw)


# -- ein Host ----------------------------------------------------------------------------------------------------

def test_check_apply_change_remove(api, app, host):
    host.box.script()
    c = _check(api, host, SPEC)
    assert c["state"] == "ready" and c["result"]["changes"] and not host.box.keys.exists(), c
    assert c["result"]["key_lines"][0].startswith("restrict,command=")
    r = api.post(host.url, json={"check": c["id"]})
    assert r.status_code == 200 and host.work() and host.box.keys.exists()
    assert app.state.db.get_job(r.json()["job_id"])["status"] == "success"
    assert api.post(host.url, json={"check": c["id"]}).status_code == 409           # nur einmal
    item = api.get(host.url).json()["items"][0]
    assert item["name"] == "zertdienst" and item["path"] == PATH and item["problems"] == []
    h = app.state.db.get_host(host.id)
    assert not [i for i in drift.host_issues(app.state.db, h, 9999999, int(time.time())) if "zertdienst" in i["message"]]
    # ändern: ohne sudo, nur ein Absender
    c = _check(api, host, dict(SPEC, sudo=False, **{"from": ["192.0.2.10"]}))
    assert "sudo-Regel entfernen" in c["result"]["changes"]
    api.post(host.url, json={"check": c["id"]})
    host.work()
    assert not host.box.sudo.exists() and 'from="192.0.2.10"' in host.box.keys.read_text()
    assert api.delete(host.url + "/fremd").status_code == 404
    r = api.delete(host.url + "/zertdienst")
    assert r.status_code == 200 and host.work()
    assert api.get(host.url).json()["items"] == [] and (host.box.root / PATH.lstrip("/")).exists()
    log = [a["action"] for a in app.state.db.list_audit(50)]
    assert {"service_access.check", "service_access.apply", "service_access.remove"} <= set(log)


def test_state_changed_since_preview(api, app, host):
    host.box.script()
    c = _check(api, host, SPEC)
    host.box.script(SCRIPT + "# neu\n")
    job = api.post(host.url, json={"check": c["id"]}).json()["job_id"]
    host.work()
    job = app.state.db.get_job(job)
    assert job["status"] == "failed" and "seit der Vorschau geändert" in job["output"] and not host.box.keys.exists()


def test_missing_script_shows_the_command(api, host):
    host.config = DENY
    c = _check(api, host, FULL)
    assert c["state"] == "waiting" and c["result"]["script"]["allowed"] is False
    assert c["command"].startswith("base64 -d <<'ENDE' | install -o root -g root -m 0755 /dev/stdin " + PATH)
    assert api.post(host.url, json={"check": c["id"]}).status_code == 409
    # der Befehl legt genau dieses Skript ab
    import subprocess
    target = host.box.root / PATH.lstrip("/")
    cmd = c["command"].replace(PATH, str(target)).replace("-o root -g root ", "")
    out = subprocess.run(["sh", "-c", cmd], capture_output=True, text=True, check=True).stdout
    assert target.read_text() == SCRIPT and out.startswith(SHA)
    c2 = api.post(f"{host.url}/checks/{c['id']}/recheck").json()["check"]
    host.work()
    assert api.get(f"{host.url}/checks/{c2}").json()["state"] == "ready"


def test_script_never_in_jobs_audit_or_for_viewers(api, app, web, host):
    from test_users import login, make_user
    host.config = ALLOW
    c = _check(api, host, FULL)
    assert c["state"] == "ready" and "+echo" in c["result"]["script"]["diff"] and c["spec"]["script"] == SCRIPT
    api.post(host.url, json={"check": c["id"]})
    sent = host.work()
    assert sent[0][0]["params"]["spec"]["script"] == SCRIPT and (host.box.root / PATH.lstrip("/")).read_text() == SCRIPT
    db = app.state.db
    jobs = json.dumps([db.get_job(j["id"]) for j in db.list_jobs(host.id, 50)])
    audit = json.dumps(db.list_audit(100))
    assert "erlaubt" not in jobs and "erlaubt" not in audit and SHA in audit and SHA in jobs
    after = api.get(f"{host.url}/checks/{c['id']}").json()
    assert after["state"] == "applied" and "script" not in after["spec"] and after["result"]["script"]["diff"] == ""
    # alte Prüfungen verschwinden
    _check(api, host, FULL)
    cleanup.cleanup(db, int(time.time()) + 2 * 86400)
    assert db.query("SELECT id FROM service_access_checks") == []
    make_user(web, "vera", "viewer")
    make_user(web, "otto", "operator")
    for name in ("vera", "otto"):
        u = login(app, name, "langes-passwort-1")
        assert u.get(host.url).status_code == 200
        for r in (u.post(host.url + "/check", json=FULL), u.post(host.url, json=FULL), u.delete(host.url + "/zertdienst"),
                  u.get(f"{host.url}/checks/{c['id']}"), u.post("/api/v1/service-access/template", json=TEMPLATE),
                  u.post(f"{host.url}/checks/{c['id']}/recheck"),
                  u.post(f"/api/v1/hosts/{host.id}/apply/service_access")):
            assert r.status_code == 403


def test_generic_jobs_cannot_be_used(api, app, web, host):
    from syschecker_server import scheduling
    job = {"type": "service_access", "params": {"action": "apply", "spec": SPEC}}
    assert api.post(f"/api/v1/hosts/{host.id}/jobs", json=job).status_code == 400
    assert api.post("/api/v1/jobs/bulk", json=dict(job, host_ids=[host.id])).status_code == 400
    with pytest.raises(ValueError):
        scheduling.clean_schedule({"name": "x", "job_type": "service_access", "target": "all", "days": ["1"], "time": "02:00"},
                                  app.state.db)
    assert app.state.db.list_jobs(host.id, 50) == []


def test_retry_needs_admin_and_keeps_script(api, app, web, host):
    from test_users import login, make_user
    host.config = ALLOW
    host.box.sshd = "authorizedkeysfile /etc/ssh/keys/%u\n"
    job = api.post(host.url, json=FULL).json()["job_id"]
    host.work()
    assert app.state.db.get_job(job)["status"] == "failed"
    make_user(web, "otto", "operator")
    assert login(app, "otto", "langes-passwort-1").post(f"/api/v1/jobs/{job}/retry").status_code == 403
    host.box.sshd = ""
    assert api.post(f"/api/v1/jobs/{job}/retry").status_code == 200
    host.work()
    assert host.box.keys.exists() and (host.box.root / PATH.lstrip("/")).read_text() == SCRIPT


def test_not_on_proxmox_old_agents_or_windows(api, app, tmp_path):
    old = Host(app, tmp_path / "old", "alt01", version="0.11.39")
    r = api.post(old.url + "/check", json=SPEC)
    assert r.status_code == 409 and sa.MIN_AGENT in r.json()["detail"]
    assert sa.MIN_AGENT in api.get(old.url).json()["supported"]
    pve = Host(app, tmp_path / "pve", "pve1")
    app.state.db.execute("UPDATE hosts SET pve_node = 1 WHERE id = ?", (pve.id,))
    for call in (api.post(pve.url + "/check", json=SPEC), api.post(pve.url, json=SPEC), api.delete(pve.url + "/x")):
        assert call.status_code == 409 and "Proxmox" in call.json()["detail"]
    db = app.state.db                                  # auch an der Datenbank vorbei: nie ausgeliefert
    jid = db.create_job(pve.id, "service_access", {"action": "check", "spec": SPEC}, explicit=True)
    assert db.get_job(jid)["status"] == "failed" and pve.work() == []
    win = Host(app, tmp_path / "win", "win1")
    db.execute("UPDATE hosts SET os_id = 'windows' WHERE id = ?", (win.id,))
    assert api.post(win.url + "/check", json=SPEC).status_code == 409


def test_packages_first(api, app, host):
    host.box.script()
    c = _check(api, host, dict(SPEC, packages=["sudo", "curl"]))
    assert c["missing_packages"] == ["sudo"]                     # curl meldet der Host schon
    r = api.post(f"{host.url}/checks/{c['id']}/recheck", json={"install": True}).json()
    assert r["install_job_id"] < r["job_id"]
    assert app.state.db.get_job(r["install_job_id"])["params"]["packages"] == ["sudo"]


def test_odd_agent_answers(api, app, host):
    """Ein Host kann beliebigen Text melden – er darf weder Seiten noch die Prüfung unbrauchbar machen."""
    for line in ("{", "[]", '{"name": 1}', '{"name": "x", "script": 3, "blockers": [1, {"a": 2}], "remove_keys": "x"}',
                 '{"name":"x","key_lines":["' + "A" * 50000 + '"]}', "[" * 50000):
        cid = api.post(host.url + "/check", json=SPEC).json()["check"]
        job = host.http.get("/api/v1/agent/jobs").json()["jobs"][0]
        r = host.http.post(f"/api/v1/agent/jobs/{job['id']}", json={"status": "success", "output": "x\n" + sa.HEAD + line})
        assert r.status_code == 200
        assert api.get(f"{host.url}/checks/{cid}").json()["state"] in ("failed", "ready")
        assert sa.HEAD not in app.state.db.get_job(job["id"])["output"]
    bad = dict(make_report("web01"), agent_version=sa.MIN_AGENT, service_access=[
        1, {"name": "a"}, {"name": "b", "path": "/x", "problems": [3, {"code": 1}], "ssh_keys": "x", "from": {}}])
    assert host.http.post("/api/v1/agent/report", json=bad).status_code == 200
    items = api.get(host.url).json()["items"]
    assert [i["name"] for i in items] == ["b"] and items[0]["problems"] == [{"code": "", "text": ""}]


def test_other_host_cannot_answer(api, app, host, tmp_path):
    other = Host(app, tmp_path / "other", "web02")
    cid = api.post(host.url + "/check", json=SPEC).json()["check"]
    job = app.state.db.get_job(api.get(f"{host.url}/checks/{cid}").json()["job_id"])
    other.http.post(f"/api/v1/agent/jobs/{job['id']}", json={"status": "success", "output": sa.HEAD + '{"name":"x"}'})
    assert api.get(f"{host.url}/checks/{cid}").json()["result"] is None
    assert api.get(f"{other.url}/checks/{cid}").status_code == 404


def test_deviations_become_issues(api, app, host):
    f = host.box.script()
    api.post(host.url, json=SPEC)
    host.work()
    f.chmod(0o777)
    host.report()
    db = app.state.db
    issue = next(i for i in drift.host_issues(db, db.get_host(host.id), 9999999, int(time.time()))
                 if i["kind"] == "service_access")
    assert issue["severity"] == "critical" and "zertdienst" in issue["message"]


# -- Profil und Bauplan ------------------------------------------------------------------------------------------

def _profile(api, **entry):
    p = api.get("/api/v1/profiles/ubuntu-24.04").json()
    p["install"]["service_access"] = [dict(FULL, packages=["sudo"], **entry)]
    r = api.put("/api/v1/profiles/p1", json=p)
    assert r.status_code == 200, r.text


def test_profile_desired_state(api, app, web, host):
    from test_users import login, make_user
    _profile(api)
    host.config = DENY
    api.patch(f"/api/v1/hosts/{host.id}", json={"profile": "p1"})
    want = api.get(f"/api/v1/hosts/{host.id}/desired").json()["comparison"]
    assert want["service_access"][0]["problems"] == ["fehlt"] and not want["ok"]
    assert {"name": "sudo", "ok": False} in want["packages"]
    r = api.post(f"/api/v1/hosts/{host.id}/apply/service_access")
    assert r.status_code == 200 and "script" not in json.dumps(app.state.db.get_job(r.json()["job_ids"][0])["params"]["spec"])
    sent = host.work()                                  # Skripte nicht freigegeben: wartet, ohne Fehler
    assert sent[0][0]["params"]["spec"]["script"] == SCRIPT
    assert app.state.db.get_job(r.json()["job_ids"][0])["status"] == "success" and not host.box.keys.exists()
    want = api.get(f"/api/v1/hosts/{host.id}/desired").json()["comparison"]["service_access"][0]
    assert want["waiting"] and want["command"].startswith("base64") and not want["ok"]
    host.box.script()
    api.post(f"/api/v1/hosts/{host.id}/apply/service_access")
    host.work()
    assert host.box.keys.exists()
    want = api.get(f"/api/v1/hosts/{host.id}/desired").json()["comparison"]["service_access"][0]
    assert want["ok"], want
    assert api.post(f"/api/v1/hosts/{host.id}/apply/service_access").json()["job_ids"] == []
    _profile(api, comment="neu", sudo=False, **{"from": ["192.0.2.1"]})
    want = api.get(f"/api/v1/hosts/{host.id}/desired").json()["comparison"]["service_access"][0]
    assert want["problems"] == ["sudo weicht ab", "andere Absender"]
    # Nicht-Admins sehen den Inhalt nicht; maskiert zurückgeschickt bleibt er erhalten
    make_user(web, "vera", "viewer")
    masked = login(app, "vera", "langes-passwort-1").get("/api/v1/profiles/p1").json()
    assert masked["install"]["service_access"][0]["script"] == "***"
    assert api.put("/api/v1/profiles/p1", json=masked).status_code == 200
    assert app.state.db.get_profile("p1")["install"]["service_access"][0]["script"] == SCRIPT


def test_profile_rejects_bad_entries(api):
    base = api.get("/api/v1/profiles/ubuntu-24.04").json()
    user = {"name": "zertdienst", "password": "opspasswort1"}
    for install, text in (({"service_access": [dict(FULL, path="/bin/sh")]}, "Befehl"), ({"service_access": {"a": 1}}, "Liste"),
                          ({"service_access": [FULL, FULL]}, "nur einmal"), ({"service_access": ["x"]}, "Angaben"),
                          ({"service_access": [dict(FULL, sudoers="ALL")]}, "unbekannte"),
                          ({"service_access": [FULL], "users": [user]}, "Benutzer")):
        r = api.put("/api/v1/profiles/p1", json=dict(base, install=dict(base["install"], **install)))
        assert r.status_code == 400 and text in r.json()["detail"], r.text
    r = api.put("/api/v1/profiles/p1", json=dict(base, forbidden_users="zertdienst",
                                                 install=dict(base["install"], service_access=[FULL])))
    assert r.status_code == 400 and "verboten" in r.json()["detail"]


PLAN = {"hostname": "web05", "method": "iso", "profile": "ubuntu-24.04",
        "network": {"ipv4": {"mode": "dhcp"}, "ipv6": {"mode": "auto"}},
        "users": [{"name": "ops", "password": "opspasswort1"}]}


def test_plan_new_machine_and_rights(api, app, web, tmp_path):
    from test_users import login, make_user
    make_user(web, "otto", "operator")
    otto = login(app, "otto", "langes-passwort-1")
    plan = dict(PLAN, service_access=[dict(FULL, packages=["sudo"])])
    assert otto.post("/api/v1/plans", json=plan).status_code == 403
    r = api.post("/api/v1/plans", json=plan)
    assert r.status_code == 200, r.text
    pid, token = r.json()["plan_id"], r.json()["enroll_token"]
    # Operator: sieht das Skript nicht, darf alles andere ändern, den Zugang nicht
    seen = otto.get(f"/api/v1/plans/{pid}").json()["plan"]
    assert seen["service_access"][0]["script"] == "***"
    assert otto.put(f"/api/v1/plans/{pid}", json=dict(seen, packages=["htop"])).status_code == 200
    stored = app.state.db.get_plan(pid)["plan"]
    assert stored["packages"] == ["htop"] and stored["service_access"][0]["script"] == SCRIPT
    for changed in ([], [dict(seen["service_access"][0], sudo=False)]):
        assert otto.put(f"/api/v1/plans/{pid}", json=dict(seen, service_access=changed)).status_code == 403
    assert api.put(f"/api/v1/plans/{pid}", json=seen).status_code == 200           # Admin schickt Maskiertes zurück
    assert app.state.db.get_plan(pid)["plan"]["service_access"][0]["script"] == SCRIPT
    both = dict(plan, users=[{"name": "zertdienst", "password": "opspasswort1"}])
    assert api.put(f"/api/v1/plans/{pid}", json=both).status_code == 400
    # neue Maschine meldet sich: Pakete und Benutzer zuerst, dann der Zugang
    c = TestClient(app)
    r = c.post("/api/v1/agent/enroll", json={"enroll_token": token, "machine_id": "m5", "hostname": "web05"})
    assert r.status_code == 200, r.text
    jobs = [(j["type"], j["params"]) for j in reversed(app.state.db.list_jobs(r.json()["host_id"], 50))]
    kinds = [t for t, _ in jobs]
    assert kinds.index("install") < kinds.index("user_ensure") < kinds.index("service_access")
    p = dict(jobs)["service_access"]
    assert p["wait"] and p["min_agent"] == sa.MIN_AGENT and "script" not in p["spec"] and p["script_from"] == "desired"
    assert "sudo" in dict(jobs)["install"]["packages"]


def test_user_changes_leave_service_access_alone(api, app, host):
    host.box.script()
    api.post(host.url, json=SPEC)
    host.work()
    r = api.post("/api/v1/changes", json={"host_ids": [host.id], "users": [
        {"name": "zertdienst", "action": "edit", "sudo": "1"}, {"name": "ops", "action": "lock"}]})
    assert r.status_code == 200, r.text
    jobs = [j["params"].get("name") for j in app.state.db.list_jobs(host.id, 50) if j["type"].startswith("user_")]
    assert jobs == ["ops"]
    c = api.get(f"/api/v1/changes/{r.json().get('change_id') or r.json().get('id')}").json()
    assert "Dienstzugang" in json.dumps(c, ensure_ascii=False)


def test_script_hash_is_checked():
    assert hashlib.sha256(SCRIPT.encode()).hexdigest() == SHA
    with pytest.raises(PlanError):
        sa.normalize(dict(FULL, script=SCRIPT + " "))


# -- Oberfläche --------------------------------------------------------------------------------------------------

def _form(i=0, **over):
    f = {"name": "zertdienst", "comment": "Zertifikate", "keys": key(), "from": "", "path": PATH, "sudo": "1", "pass": "1",
         "script": "", "sha256": "", "packages": ""}
    f.update(over)
    return {f"a{i}_{k}": v for k, v in f.items()}


def test_web_check_apply_remove(app, web, host):
    host.config = DENY
    page = web.get(f"/hosts/{host.id}?tab=accounts").text
    assert "Dienstzugang anlegen" in page and "Vorlage einfügen" in page and "Noch keine Dienstzugänge" in page
    r = web.post(f"/hosts/{host.id}/service-access", data=_form(script=SCRIPT.replace("\n", "\r\n")), follow_redirects=False)
    url = r.headers["location"]
    assert "wird geprüft" in web.get(url).text
    host.work()
    page = web.get(url).text                            # Skript fehlt: Befehl für root, kein „Anwenden“
    assert "base64 -d" in page and SHA in page and url + "/apply" not in page and "allow_service_scripts" in page
    host.box.script()
    url = web.post(url + "/recheck", follow_redirects=False).headers["location"]
    host.work()
    page = web.get(url).text
    assert "restrict" in page and "NOPASSWD" in page and url + "/apply" in page
    assert web.post(url + "/apply").status_code == 200
    host.work()
    assert host.box.keys.exists() and "Eingerichtet." in web.get(url).text
    page = web.get(f"/hosts/{host.id}?tab=accounts").text
    assert f"/hosts/{host.id}/service-access/remove" in page and "sudo " + PATH in page
    r = web.post(f"/hosts/{host.id}/service-access/remove", data={"name": "zertdienst"}, follow_redirects=False)
    assert "/jobs/" in r.headers["location"]
    host.work()
    assert not host.box.keys.exists()
    r = web.post(f"/hosts/{host.id}/service-access", data=_form(path="/bin/sh"), follow_redirects=False)
    assert "err=" in r.headers["location"]
    assert web.get(f"/hosts/{host.id}/service-access/99999", follow_redirects=False).status_code == 303


def test_web_admin_only(app, web, host):
    from test_users import login, make_user
    host.config = ALLOW
    url = web.post(f"/hosts/{host.id}/service-access", data=_form(script=SCRIPT), follow_redirects=False).headers["location"]
    host.work()
    web.post(url + "/apply")
    host.work()
    for name, role in (("vera", "viewer"), ("otto", "operator")):
        make_user(web, name, role)
        c = login(app, name, "langes-passwort-1")
        page = c.get(f"/hosts/{host.id}?tab=accounts").text
        assert PATH in page and "Dienstzugang anlegen" not in page and "service-access/remove" not in page
        assert c.get(url).status_code == 403
        for path in ("", "/remove", "/1/apply", "/1/recheck"):
            assert c.post(f"/hosts/{host.id}/service-access{path}", data=_form()).status_code == 403
        assert c.post("/service-access/template", data={"template": "{}"}).status_code == 403


def test_web_template(web):
    r = web.post("/service-access/template", data={"template": json.dumps(TEMPLATE)})
    assert r.status_code == 200 and r.json()["spec"]["path"] == PATH and r.json()["packages"] == ["sudo"]
    r = web.post("/service-access/template", data={"template": json.dumps(dict(TEMPLATE, version=2))})
    assert r.status_code == 400 and r.json()["detail"]


def test_web_old_agent_is_explained(app, web, tmp_path):
    old = Host(app, tmp_path / "alt", "alt01", "0.11.39")
    page = web.get(f"/hosts/{old.id}?tab=accounts").text
    assert sa.MIN_AGENT in page and "Dienstzugang anlegen" not in page


def test_web_profile_and_plan(api, app, web, host):
    from test_users import login, make_user
    _profile(api)
    page = web.get("/profiles/p1").text
    assert 'name="a0_path"' in page and "a__I___name" in page
    api.patch(f"/api/v1/hosts/{host.id}", json={"profile": "p1"})
    page = web.get(f"/hosts/{host.id}?tab=desired").text
    assert "/apply/service_access" in page and PATH in page
    pid = api.post("/api/v1/plans", json=dict(PLAN, service_access=[FULL])).json()["plan_id"]
    assert "a0_script" in web.get(f"/plans/{pid}/edit").text
    make_user(web, "otto", "operator")
    otto = login(app, "otto", "langes-passwort-1")
    page = otto.get(f"/plans/{pid}/edit").text
    assert PATH in page and "a0_script" not in page and SCRIPT.splitlines()[1] not in page
    assert "/apply/service_access" not in otto.get(f"/hosts/{host.id}?tab=desired").text
    page = otto.get("/profiles/p1").text
    assert SCRIPT.splitlines()[1] not in page
    for p in ("/plans/%d" % pid, "/plans", "/jobs", "/schedules"):
        assert web.get(p).status_code == 200


def test_form_fields_become_entries():
    from syschecker_server.web_plans import access_from_form
    got = access_from_form({**_form(3, script="#!/bin/sh\r\nid\r\n", packages="sudo\ncurl"), **_form(1, name="b", sudo=None),
                            **{f"a7_{k}": "" for k in ("name", "path", "keys")}})
    assert [e["name"] for e in got] == ["b", "zertdienst"] and not got[0]["sudo"]
    assert got[1]["sha256"] == hashlib.sha256(b"#!/bin/sh\nid\n").hexdigest() and got[1]["packages"] == ["sudo", "curl"]


# -- Anzeige und Grundschutz -------------------------------------------------------------------------------------

def _accounts(host):
    """Der Host meldet auch seine Konten, wie es der echte Agent tut."""
    host.extra["users"] = agent.get_users(str(host.box.root))
    host.report()


def test_accounts_show_the_command_and_no_admin(api, app, web, host):
    from syschecker_server import baseline
    host.box.script()
    api.post(host.url, json=SPEC)
    host.work()
    _accounts(host)
    row = app.state.db.one("SELECT * FROM host_users WHERE host_id = ? AND name = 'zertdienst'", (host.id,))
    assert row and not row["admin"] and row["key_count"] == 1
    for page in (f"/hosts/{host.id}?tab=accounts", "/accounts?filter=all"):
        assert f"Dienstzugang, nur {PATH}" in web.get(page).text
    from syschecker_server.web_inventory import accounts_data
    risky = accounts_data(app.state.db, "risky")
    assert not [n for n, _ in risky["by_name"] if n == "zertdienst"] and risky["counts"]["risky"] == len(risky["by_name"])
    data = api.get("/api/v1/accounts?filter=all").json()
    assert PATH in json.dumps(data)

    def check(cid):
        h = app.state.db.get_host(host.id)
        return {c["id"]: c for c in baseline.evaluate(app.state.db, h)["checks"]}[cid]
    assert check("service_access")["status"] == "pass"
    # Skript für andere beschreibbar: Zugang ist nicht mehr dicht
    (host.box.root / PATH.lstrip("/")).chmod(0o777)
    host.report()
    c = check("service_access")
    assert c["status"] == "fail" and "zertdienst" in c["detail"]


def test_narrow_sudo_rule_is_not_nopasswd_all(api, app, host):
    from syschecker_server import baseline
    host.box.script()
    api.post(host.url, json=SPEC)
    host.work()
    host.extra["files"] = [{"path": "/etc/sudoers.d/" + host.box.sudo.name, "sha256": "a" * 64, "size": 1, "mode": "0440",
                            "owner": "root:root", "content": host.box.sudo.read_text()}]
    host.report()
    checks = {c["id"]: c for c in baseline.evaluate(app.state.db, app.state.db.get_host(host.id))["checks"]}
    assert "NOPASSWD" in host.box.sudo.read_text() and checks["sudo_nopasswd"]["status"] == "pass"


def test_baseline_without_service_access(app, host):
    from syschecker_server import baseline
    checks = {c["id"]: c for c in baseline.evaluate(app.state.db, app.state.db.get_host(host.id))["checks"]}
    assert checks["service_access"]["status"] == "na"


def test_english_pages_never_translate_the_script(api, app, web, host):
    """Die Vorschau zeigt auch auf Englisch genau das, was installiert wird; Formular und API geben es unverändert zurück."""
    import html
    import re
    script = "#!/bin/bash\n# Zertifikate\n# keine Pakete\necho \"Skript fehlt\"   # Einstellungen\n"
    sha = hashlib.sha256(script.encode()).hexdigest()
    web.post("/account/language", data={"language": "en"})
    host.config = ALLOW
    for old in ("", "#!/bin/sh\n# Benutzer\n"):                     # neu anlegen, fremdes Skript ersetzen
        if old:
            host.box.script(old)
        r = web.post(f"/hosts/{host.id}/service-access", data=_form(script=script, comment="Zertifikate"),
                     follow_redirects=False)
        host.work()
        page = web.get(r.headers["location"]).text
        pres = [html.unescape(p) for p in re.findall(r'<pre class="cmd"[^>]*>(.*?)</pre>', page, re.S)]
        assert "Key line" in page and sha in page
        if old:
            assert any("-# Benutzer" in p and "+# Zertifikate" in p for p in pres), pres
        else:
            assert script in pres
        field = re.search(r'name="a0_script"[^>]*>\n?(.*?)</textarea>', page, re.S).group(1)
        assert html.unescape(field) == script and 'value="Zertifikate"' in page and 'page-sub">Zertifikate<' in page
        cid = r.headers["location"].rsplit("/", 1)[1]
        data = api.get(f"{host.url}/checks/{cid}", headers={"Accept-Language": "en"}).json()
        assert data["spec"]["script"] == script and data["spec"]["comment"] == "Zertifikate"
        assert "# Zertifikate" in data["result"]["script"]["diff"]


def test_script_is_installed_from_the_server_by_default(api, app, web, host):
    """Ohne Schritt am Host: einzeln mit Vorschau und aus dem Profil."""
    target = host.box.root / PATH.lstrip("/")
    assert api.get(host.url).json()["scripts_allowed"] is True
    url = web.post(f"/hosts/{host.id}/service-access", data=_form(script=SCRIPT), follow_redirects=False).headers["location"]
    host.work()
    page = web.get(url).text
    assert "wird angelegt" in page and url + "/apply" in page and not target.exists()
    web.post(url + "/apply")
    host.work()
    assert target.read_text() == SCRIPT and host.box.keys.exists() and "Eingerichtet." in web.get(url).text
    api.delete(f"{host.url}/zertdienst?remove_script=true")
    host.work()
    assert not target.exists()
    _profile(api)
    api.patch(f"/api/v1/hosts/{host.id}", json={"profile": "p1"})
    api.post(f"/api/v1/hosts/{host.id}/apply/service_access")
    host.work()
    assert target.read_text() == SCRIPT
    assert api.get(f"/api/v1/hosts/{host.id}/desired").json()["comparison"]["service_access"][0]["ok"]


def test_missing_script_without_contents_offers_to_add_it(api, web, host):
    url = web.post(f"/hosts/{host.id}/service-access", data=_form(), follow_redirects=False).headers["location"]
    host.work()
    page = web.get(url).text
    assert "den Inhalt des Skripts eintragen" in page and "install -o root" in page
