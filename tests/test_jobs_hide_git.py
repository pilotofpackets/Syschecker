"""Job-Liste: Git-Abgleiche (git_status) je Benutzer ausblenden – nur die Anzeige, die Jobs laufen weiter."""

from conftest import enroll


def test_hide_git_sync_jobs(app, client, web):
    db = app.state.db
    hid = enroll(client, "web01")["host_id"]
    g = db.create_job(hid, "git_status", {}, created_by="automatisch")
    r = db.create_job(hid, "refresh", {}, created_by="admin")
    page = web.get("/jobs?area=hosts").text
    assert f'href="/jobs/{g}"' in page and f'href="/jobs/{r}"' in page and "Git-Abgleiche ausblenden" in page
    resp = web.post("/jobs/hide-git", data={"hide": "1", "back": "/jobs?area=hosts"}, follow_redirects=True)
    assert "ausgeblendet" in resp.text
    page = web.get("/jobs?area=hosts").text
    assert f'href="/jobs/{g}"' not in page and f'href="/jobs/{r}"' in page
    assert "1 Git-Abgleich(e) ausgeblendet" in page and "Git-Abgleiche anzeigen" in page
    assert db.get_job(g)["status"] == "pending"                          # der Job selbst bleibt unberührt
    web.post("/jobs/hide-git", data={"hide": "", "back": "https://example.org/"})  # fremdes Ziel wird ignoriert
    assert f'href="/jobs/{g}"' in web.get("/jobs?area=hosts").text
