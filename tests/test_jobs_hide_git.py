"""Job-Liste: Git-Abgleiche (git_status) je Benutzer ausblenden – nur die Anzeige, die Jobs laufen weiter. Was
wartet oder läuft, bleibt immer sichtbar (sonst blockiert ein unsichtbarer Job)."""

import time

from conftest import enroll


def test_hide_git_sync_jobs(app, client, web):
    db = app.state.db
    hid = enroll(client, "web01")["host_id"]
    g = db.create_job(hid, "git_status", {}, created_by="automatisch")
    db.execute("UPDATE jobs SET status = 'success', finished_at = ? WHERE id = ?", (int(time.time()), g))
    waiting = db.create_job(hid, "git_status", {}, created_by="automatisch")
    r = db.create_job(hid, "refresh", {}, created_by="admin")
    page = web.get("/jobs?area=hosts").text
    assert f'href="/jobs/{g}"' in page and f'href="/jobs/{r}"' in page and "Git-Abgleiche ausblenden" in page
    resp = web.post("/jobs/hide-git", data={"hide": "1", "back": "/jobs?area=hosts"}, follow_redirects=True)
    assert "ausgeblendet" in resp.text
    page = web.get("/jobs?area=hosts").text
    assert f'href="/jobs/{g}"' not in page and f'href="/jobs/{r}"' in page
    assert f'href="/jobs/{waiting}"' in page                              # wartet noch: bleibt sichtbar
    assert "1 Git-Abgleich ausgeblendet" in page and "Git-Abgleiche anzeigen" in page
    assert db.get_job(waiting)["status"] == "pending"                    # der Job selbst bleibt unberührt
    web.post("/jobs/hide-git", data={"hide": "", "back": "https://example.org/"})  # fremdes Ziel wird ignoriert
    assert f'href="/jobs/{g}"' in web.get("/jobs?area=hosts").text


def test_old_waiting_job_still_listed(app, client, web):
    """Ein wartender Job, der älter ist als die neuesten 300, steht trotzdem in der Liste."""
    db = app.state.db
    hid = enroll(client, "web02")["host_id"]
    old = db.create_job(hid, "git_pull", {"path": "/srv/app"}, created_by="admin")
    for _ in range(305):
        j = db.create_job(hid, "refresh", {}, created_by="admin")
        db.execute("UPDATE jobs SET status = 'success', finished_at = ? WHERE id = ?", (int(time.time()), j))
    assert old in [x["id"] for x in db.list_jobs(limit=300, include_active=True)]
    assert old not in [x["id"] for x in db.list_jobs(limit=300)]
    assert f'href="/jobs/{old}"' in web.get("/jobs?area=hosts").text
