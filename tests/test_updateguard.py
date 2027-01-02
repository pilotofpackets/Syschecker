"""Geprüftes Update (Docker-Compose, Git): Snapshot → Update → Funktionsprüfung → Snapshot löschen bzw. zurückspielen."""

import json
import time

import syschecker_agent as agent
from conftest import enroll, make_report
from fastapi.testclient import TestClient
from syschecker_server import gitprojects, safety, updateguard, verify
from test_safety import poll, snap_names, vm_host
from test_vms import pve  # noqa: F401,F811  (Fixture)


def container(db, hid, name, project, state="running"):
    db.execute("INSERT OR REPLACE INTO containers(host_id, name, state, compose_project) VALUES(?, ?, ?, ?)",
               (hid, name, state, project))


def answer(a, job_id, ok=True, output=""):
    r = a.post(f"/api/v1/agent/jobs/{job_id}", json={"status": "success" if ok else "failed",
                                                      "exit_code": 0 if ok else 1, "output": output})
    assert r.status_code == 200, r.text


def wait(db, gid, states, tries=200):
    for _ in range(tries):
        g = updateguard.get(db, gid)
        if g["state"] in states and not updateguard._working.has(db, g["id"]):
            return g
        time.sleep(0.05)
    return updateguard.get(db, gid)


def start_update(db, a, hid, jtype="compose_update", params=None):
    jid = db.create_job(hid, jtype, params or {"project": "shop"}, "admin")
    assert a.get("/api/v1/agent/jobs").json()["jobs"] == []             # erst Snapshot
    jobs = poll(a)
    assert [j["id"] for j in jobs] == [jid]
    return jid, updateguard.for_job(db, jid)


def test_compose_update_checked_and_snapshot_removed(app, client, web, pve):
    db = app.state.db
    hid, a = vm_host(app, client)
    container(db, hid, "shop-web-1", "shop")
    container(db, hid, "shop-db-1", "shop")
    container(db, hid, "other-1", "other")
    jid, g = start_update(db, a, hid)
    snap = db.get_job(jid)["pre_snapshot"]
    assert snap.startswith("guard:sc-guard-") and snap[6:] in snap_names(pve)
    assert g["state"] == "update" and g["checks"]["containers"] == ["shop-db-1", "shop-web-1"]
    assert "Compose-Projekt shop" == g["label"]
    answer(a, jid)                                                         # Update fertig -> Prüfung
    g = updateguard.get(db, g["id"])
    assert g["state"] == "verify"
    vjob = db.get_job(g["verify_job_id"])
    assert vjob["type"] == "verify" and vjob["params"]["containers"] == ["shop-db-1", "shop-web-1"]
    assert [j["id"] for j in a.get("/api/v1/agent/jobs").json()["jobs"]] == [vjob["id"]]
    answer(a, vjob["id"], output="Alle 2 Prüfungen bestanden.\n")
    g = wait(db, g["id"], ("ok",))
    assert g["state"] == "ok" and snap[6:] not in snap_names(pve) and not pve.rolled_back
    page = web.get(f"/jobs/{jid}").text
    assert "Geprüftes Update" in page and "Update geprüft – in Ordnung" in page
    assert "shop" in web.get("/settings/proxmox/safety").text
    assert app.state.db and updateguard.recent(db, hid)[0]["state"] == "ok"


class Events:
    def __init__(self):
        self.items = []

    def emit(self, kind, title, body="", host=None, **kw):
        self.items.append((kind, title, body))


def test_failed_check_rolls_back_and_reports(app, client, web, api, pve, monkeypatch):
    db = app.state.db
    ev = Events()
    monkeypatch.setattr(updateguard, "notifier", ev)
    hid, a = vm_host(app, client)
    container(db, hid, "shop-web-1", "shop")
    jid, g = start_update(db, a, hid)
    name = db.get_job(jid)["pre_snapshot"][6:]
    answer(a, jid)
    g = updateguard.get(db, g["id"])
    poll(a)
    answer(a, g["verify_job_id"], ok=False, output="1 von 1 Prüfungen fehlgeschlagen.\nFEHLER Container shop-web-1: exited\n")
    g = wait(db, g["id"], ("recheck", "failed"))
    assert g["state"] == "recheck", g["log"]
    assert pve.rolled_back[-1][:2] == (100, name)                           # Snapshot zurückgespielt
    assert "Container shop-web-1: exited" in g["message"]
    poll(a)
    answer(a, g["recheck_job_id"], output="Alle 1 Prüfungen bestanden.\n")
    g = updateguard.get(db, g["id"])
    assert g["state"] == "rolled_back" and "Nach dem Zurückspielen läuft wieder alles" in g["message"]
    assert name in snap_names(pve)                                        # bleibt für den Fall der Fälle
    assert [(k, t) for k, t, _ in ev.items] == [("update_rolled_back", "fremd01: Update zurückgespielt – "
                                                                        "Compose-Projekt shop")]
    assert api.get(f"/api/v1/update-guards?host_id={hid}").json()[0]["state"] == "rolled_back"


def test_without_rollback_only_reports(app, client, api, pve):
    db = app.state.db
    cfg = dict(safety.config(db), guard_rollback=False)
    safety.save_config(db, {k: v for k, v in cfg.items() if v} | {"guard_wait": "30"})
    hid, a = vm_host(app, client)
    jid, g = start_update(db, a, hid)
    answer(a, jid, ok=False, output="pull access denied")                 # Update schlägt fehl -> trotzdem prüfen
    g = updateguard.get(db, g["id"])
    assert g["state"] == "verify" and g["checks"]["wait_seconds"] == 30
    poll(a)
    answer(a, g["verify_job_id"], ok=False, output="FEHLER Dienst nginx: failed\n")
    g = updateguard.get(db, g["id"])
    assert g["state"] == "failed" and "automatisches Zurückspielen ist abgeschaltet" in g["message"]
    assert not pve.rolled_back


def test_host_without_vm_checks_only(app, client):
    db = app.state.db
    creds = enroll(client, "blech01")
    a = TestClient(app)
    a.headers["Authorization"] = f"Bearer {creds['agent_token']}"
    a.post("/api/v1/agent/report", json=make_report("blech01"))
    hid = creds["host_id"]
    jid = db.create_job(hid, "compose_update", {"project": "shop"}, "admin")
    assert [j["id"] for j in a.get("/api/v1/agent/jobs").json()["jobs"]] == [jid]   # sofort, kein Snapshot
    g = updateguard.for_job(db, jid)
    assert g["snapshot"] == "" and "nur geprüft" in g["log"]
    answer(a, jid)
    g = updateguard.get(db, g["id"])
    a.get("/api/v1/agent/jobs")
    answer(a, g["verify_job_id"], ok=False, output="FEHLER Port 443: nicht erreichbar\n")
    g = updateguard.get(db, g["id"])
    assert g["state"] == "failed" and "keine Proxmox-VM" in g["message"]


def test_git_pull_rollback_blocks_auto_pull(app, client, pve):
    db = app.state.db
    hid, a = vm_host(app, client)
    db.execute("INSERT INTO git_projects(host_id, name, path, action, checks, created_at) "
               "VALUES(?, 'api', '/srv/api', 'pull', 'url https://localhost/health', ?)", (hid, int(time.time())))
    p = db.one("SELECT * FROM git_projects")
    jid, g = start_update(db, a, hid, "git_pull", gitprojects.job_params(p, "git_pull"))
    assert g["label"] == "Git-Projekt api" and g["checks"]["urls"] == ["https://localhost/health"]
    out = gitprojects.MARK + json.dumps({"head": {"sha": "b" * 40}, "pulled": True})
    answer(a, jid, output=out)
    g = updateguard.get(db, g["id"])
    poll(a)
    answer(a, g["verify_job_id"], ok=False, output="FEHLER https://localhost/health: HTTP 502\n")
    g = wait(db, g["id"], ("recheck", "failed"))
    assert g["state"] == "recheck", g["log"]
    assert db.one("SELECT guard_block_sha FROM git_projects")["guard_block_sha"] == "b" * 40
    # Abgleich findet denselben Stand wieder -> nicht automatisch ziehen
    status = {"behind": 1, "remote_head": {"sha": "b" * 40}, "head": {"sha": "a" * 40}}
    db.execute("UPDATE git_projects SET status_json = ?", (json.dumps(status),))
    before = db.one("SELECT COUNT(*) AS n FROM jobs WHERE type = 'git_pull'")["n"]
    gitprojects._after_check(db, None, db.get_host(hid), gitprojects.get(db, p["id"]))
    assert db.one("SELECT COUNT(*) AS n FROM jobs WHERE type = 'git_pull'")["n"] == before
    # neuerer Stand -> wieder automatisch
    status["remote_head"]["sha"] = "c" * 40
    db.execute("UPDATE git_projects SET status_json = ?", (json.dumps(status),))
    gitprojects._after_check(db, None, db.get_host(hid), gitprojects.get(db, p["id"]))
    assert db.one("SELECT COUNT(*) AS n FROM jobs WHERE type = 'git_pull'")["n"] == before + 1


def test_git_project_checks_validated(app, client):
    assert gitprojects.clean({"path": "/srv/x", "checks": "URL https://x/h\n\nservice nginx"})["checks"] == \
        "service nginx\nurl https://x/h"
    try:
        gitprojects.clean({"path": "/srv/x", "checks": "ping 1.2.3.4"})
        raise AssertionError("ungültige Prüfung angenommen")
    except ValueError as e:
        assert "container NAME" in str(e)
    assert verify.parse("container shop-web-1")["containers"] == ["shop-web-1"]


def test_agent_verify_containers(monkeypatch):
    states = {"shop-web-1": ("running", "healthy"), "shop-db-1": ("running", "unhealthy")}
    monkeypatch.setattr(agent, "_container_states", lambda names, config: states)
    rc, out, _ = agent.verify({"containers": ["shop-web-1", "shop-db-1", "weg-1"], "wait_seconds": 0})
    assert rc == 1
    assert "OK   Container shop-web-1: läuft (healthy)" in out
    assert "FEHLER Container shop-db-1: läuft (unhealthy)" in out and "FEHLER Container weg-1: nicht gefunden" in out
    states["shop-db-1"] = ("running", "")
    rc, out, _ = agent.verify({"containers": ["shop-web-1", "shop-db-1"], "wait_seconds": 0})
    assert rc == 0 and "Alle 2 Prüfungen bestanden" in out


def test_interrupted_snapshot_and_rollback_recover(app, client, pve):
    db = app.state.db
    hid, a = vm_host(app, client)
    jid = db.create_job(hid, "compose_update", {"project": "shop"}, "admin")
    # wie nach einem Server-Neustart mitten im Snapshot: Eintrag „snapshot“, Job „pending“, kein Thread mehr
    db.execute("INSERT INTO update_guards(job_id, host_id, job_type, state, created_at) "
               "VALUES(?, ?, 'compose_update', 'snapshot', 0)", (jid, hid))
    db.execute("UPDATE jobs SET pre_snapshot = 'pending' WHERE id = ?", (jid,))
    jobs = poll(a)
    assert [j["id"] for j in jobs] == [jid] and db.get_job(jid)["pre_snapshot"].startswith("guard:sc-guard-")
    g = updateguard.for_job(db, jid)
    assert g["state"] == "update"
    # Zurückspielen unterbrochen -> gemeldet statt ewig „läuft“
    db.execute("UPDATE update_guards SET state = 'rollback' WHERE id = ?", (g["id"],))
    updateguard.advance_all(db)
    g = updateguard.get(db, g["id"])
    assert g["state"] == "failed" and "unterbrochen" in g["message"]


def test_own_server_is_never_rolled_back(app, client, pve, monkeypatch):
    """syschecker aktualisiert sich selbst (Git-Projekt auf seiner eigenen VM): kein Snapshot, kein Zurückspielen."""
    db = app.state.db
    hid, a = vm_host(app, client)
    db.execute("INSERT INTO ip_addresses(host_id, iface, family, address) VALUES(?, 'ens18', 'inet', '10.0.0.10')",
               (hid,))
    monkeypatch.setattr(updateguard, "server_url", "http://10.0.0.10:8000")
    jid = db.create_job(hid, "compose_update", {"project": "shop"}, "admin")
    assert [j["id"] for j in a.get("/api/v1/agent/jobs").json()["jobs"]] == [jid]     # sofort, ohne Snapshot
    g = updateguard.for_job(db, jid)
    assert g["snapshot"] == "" and g["detail"]["own_server"] and "Server von syschecker selbst" in g["log"]
    assert not [n for n in snap_names(pve) if n.startswith("sc-guard-")]
    answer(a, jid)
    g = updateguard.get(db, g["id"])
    a.get("/api/v1/agent/jobs")
    answer(a, g["verify_job_id"], ok=False, output="FEHLER Dienst docker: failed\n")
    g = updateguard.get(db, g["id"])
    assert g["state"] == "failed" and "Server von syschecker selbst" in g["message"] and not pve.rolled_back
    # über den Namen in der Adresse
    monkeypatch.setattr(updateguard, "server_url", "https://fremd01.lan")
    assert updateguard.is_server_host(db, db.get_host(hid))
    monkeypatch.setattr(updateguard, "server_url", "https://anderer.lan")
    assert not updateguard.is_server_host(db, db.get_host(hid))
