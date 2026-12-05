"""Fehlgeschlagene Jobs und Server-Aufgaben abschließen: „als erledigt markieren“ (bleibt sichtbar, zählt nicht mehr
als Fehlschlag) oder löschen (admin) – einzeln und alle auf einmal, in Web und API."""

from conftest import enroll
from syschecker_server import tasks
from test_users import login, make_user


def failed_job(db, host_id, jtype="refresh"):
    jid = db.create_job(host_id, jtype, {}, created_by="admin")
    db.execute("UPDATE jobs SET status = 'failed', finished_at = 1, output = 'kaputt' WHERE id = ?", (jid,))
    return jid


def test_resolve_and_delete_jobs(app, client, web, api):
    db = app.state.db
    hid = enroll(client, "web01")["host_id"]
    a, b, c = failed_job(db, hid), failed_job(db, hid), failed_job(db, hid)
    page = web.get("/jobs?status=failed").text
    assert "Alle als erledigt markieren" in page and f'action="/jobs/{a}/resolve"' in page
    # einzeln im Web: bleibt unter „alle“, nicht mehr unter „fehlgeschlagen“
    r = web.post(f"/jobs/{a}/resolve", data={"back": "/jobs?status=failed"}, follow_redirects=False)
    assert r.headers["location"].startswith("/jobs?status=failed")
    job = db.get_job(a)
    assert job["resolved_by"] == a and job["resolved_note"] == "admin" and job["resolved_at"]
    assert f'href="/jobs/{a}"' not in web.get("/jobs?status=failed").text
    assert f'href="/jobs/{a}"' in web.get("/jobs").text
    assert "als erledigt markiert" in web.get(f"/jobs/{a}").text
    assert "err=" in web.post(f"/jobs/{a}/resolve", follow_redirects=False).headers["location"]   # schon erledigt
    # API: einzeln, dann löschen
    assert api.post(f"/api/v1/jobs/{b}/resolve").json() == {"ok": True}
    assert api.post(f"/api/v1/jobs/{b}/resolve").status_code == 409
    assert api.delete(f"/api/v1/jobs/{b}").json() == {"ok": True}
    assert db.get_job(b) is None and api.get(f"/api/v1/jobs/{b}").status_code == 404
    # erfolgreiche Jobs nicht löschbar; Job eines Rollouts bleibt (nur erledigen)
    ok = db.create_job(hid, "refresh", {}, created_by="admin")
    db.execute("UPDATE jobs SET status = 'success' WHERE id = ?", (ok,))
    assert api.delete(f"/api/v1/jobs/{ok}").status_code == 409
    db.execute("INSERT INTO update_guards(job_id, host_id, job_type, state, created_at) VALUES(?, ?, 'git_pull', "
               "'failed', 1)", (c, hid))
    r = api.delete(f"/api/v1/jobs/{c}")
    assert r.status_code == 409 and "geprüften Update" in r.json()["detail"]
    # alle auf einmal (Web)
    d = failed_job(db, hid)
    r = web.post("/jobs/resolve-failed", data={"back": "/jobs?status=failed"}, follow_redirects=False)
    assert "msg=" in r.headers["location"]
    assert db.get_job(c)["resolved_by"] == c and db.get_job(d)["resolved_by"] == d
    assert "Alle als erledigt markieren" not in web.get("/jobs?status=failed").text
    assert {"job.resolve", "job.delete", "job.resolve_all"} <= {x["action"] for x in db.list_audit(50)}


def test_resolve_and_delete_tasks(app, web, api):
    db = app.state.db
    tid = tasks.start(db, "vm_backup", "VM 100 sichern", "admin")
    tasks.finish(db, tid, False, "kein Platz")
    running = tasks.start(db, "vm_backup", "VM 101 sichern", "admin")
    assert "Als erledigt markieren" in web.get(f"/tasks/{tid}").text
    assert api.post(f"/api/v1/tasks/{tid}/resolve").json() == {"ok": True}
    t = tasks.get(db, tid)
    assert t["resolved_by"] == "api" and "von api als erledigt markiert" in web.get(f"/tasks/{tid}").text
    assert f'href="/tasks/{tid}"' not in web.get("/jobs?status=failed").text
    assert api.delete(f"/api/v1/tasks/{running}").status_code == 409            # läuft noch
    # noch etwas aufzuräumen (Test-VM): erst danach löschbar
    db.execute("INSERT INTO cleanup_items(task_id, kind, created_at) VALUES(?, 'test_vm', 1)", (tid,))
    r = api.delete(f"/api/v1/tasks/{tid}")
    assert r.status_code == 409 and "aufzuräumen" in r.json()["detail"]
    db.execute("DELETE FROM cleanup_items WHERE task_id = ?", (tid,))
    r = web.post(f"/tasks/{tid}/delete", data={"back": f"/tasks/{tid}"}, follow_redirects=False)
    assert r.headers["location"].startswith("/jobs") and tasks.get(db, tid) is None
    tasks.finish(db, running, False, "x")
    assert api.post("/api/v1/jobs/resolve-failed").json() == {"ok": True, "jobs": 0, "tasks": 1}


def test_roles(app, client, web, api):
    db = app.state.db
    hid = enroll(client, "web02")["host_id"]
    jid = failed_job(db, hid)
    make_user(web, "otto", "operator")
    make_user(web, "vera", "viewer")
    op, viewer = login(app, "otto", "langes-passwort-1"), login(app, "vera", "langes-passwort-1")
    assert viewer.post(f"/jobs/{jid}/resolve").status_code == 403
    assert op.post(f"/jobs/{jid}/delete").status_code == 403                   # löschen nur admin
    page = op.get("/jobs?status=failed").text
    assert f'action="/jobs/{jid}/resolve"' in page and f'action="/jobs/{jid}/delete"' not in page
    assert op.post(f"/jobs/{jid}/resolve", follow_redirects=False).status_code == 303
    assert db.get_job(jid)["resolved_note"] == "otto"
