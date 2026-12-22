"""Job-Liste: Git-Abgleiche (git_status) je Benutzer ausblenden – nur die Anzeige, die Jobs laufen weiter. Sichtbar
bleibt, was von Hand gestartet noch läuft, und was hängt (sonst blockiert ein unsichtbarer Job)."""

import time

from conftest import enroll


def _shown(web, *ids, path="/jobs?area=hosts"):
    page = web.get(path).text
    return [f'href="/jobs/{i}"' in page for i in ids]


def test_hide_git_sync_jobs(app, client, web):
    db, now = app.state.db, int(time.time())
    hid = enroll(client, "web01")["host_id"]

    def job(status, by="automatisch", age=30, jtype="git_status"):
        i = db.create_job(hid, jtype, {}, created_by=by)
        db.execute("UPDATE jobs SET status = ?, created_at = ?, started_at = ? WHERE id = ?",
                   (status, now - age, None if status == "pending" else now - age, i))
        return i
    hidden = [job("success"), job("retry"), job("failed"), job("running"), job("pending"), job("pending", age=7200),
              job("success", by="admin")]
    visible = [job("pending", by="admin"), job("running", by="admin"), job("running", age=1200),
               job("success", jtype="git_pull"), job("running", jtype="refresh")]
    assert all(_shown(web, *hidden, *visible)) and "Git-Abgleiche ausblenden" in web.get("/jobs").text
    resp = web.post("/jobs/hide-git", data={"hide": "1", "back": "/jobs?area=hosts"}, follow_redirects=True)
    assert "sie laufen weiter" in resp.text and "· Git-Abgleiche ausgeblendet" in resp.text
    assert not any(_shown(web, *hidden)) and all(_shown(web, *visible))
    assert "Git-Abgleiche" not in web.get("/jobs?area=server").text      # dort gibt es keine
    assert db.get_job(hidden[4])["status"] == "pending"                  # der Job selbst bleibt unberührt
    web.post("/jobs/hide-git", data={"hide": "", "back": "https://example.org/"})  # fremdes Ziel wird ignoriert
    assert all(_shown(web, *hidden))


def test_hidden_syncs_do_not_displace_other_jobs(app, client, web):
    db = app.state.db
    hid = enroll(client, "web03")["host_id"]
    waiting, done = db.create_job(hid, "git_pull", {}), db.create_job(hid, "refresh", {}, created_by="admin")
    db.execute("UPDATE jobs SET status = 'success' WHERE id = ?", (done,))
    for _ in range(305):
        db.execute("UPDATE jobs SET status = 'success' WHERE id = ?",
                   (db.create_job(hid, "git_status", {}, created_by="automatisch"),))
    assert _shown(web, waiting, done) == [True, False]
    web.post("/jobs/hide-git", data={"hide": "1"})
    assert _shown(web, waiting, done) == [True, True]
    assert [j["id"] for j in db.list_jobs(hid, 1, include_active=True, hide_git=True)] == [done, waiting]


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
