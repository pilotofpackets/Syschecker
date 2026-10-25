"""Bestimmte Pakete (z. B. nodejs, php*) auf allen Hosts mit passendem Update aktualisieren."""

from conftest import make_report


def enroll(client, hostname, updates, os_id="ubuntu"):
    r = client.post("/api/v1/agent/enroll", json={"enroll_token": "enroll-123", "machine_id": hostname + "-mid",
                                                  "hostname": hostname})
    tok = r.json()["agent_token"]
    rep = make_report(hostname, updates=updates)
    if os_id != "ubuntu":
        rep["os"] = {"id": os_id, "version_id": "11", "pretty_name": os_id}
    client.post("/api/v1/agent/report", json=rep, headers={"Authorization": f"Bearer {tok}"})
    return r.json()["host_id"]


def upd(name, new="2.0", security=False):
    return {"name": name, "arch": "amd64", "current_version": "1.0", "new_version": new, "security": security}


def test_preview_and_jobs(api, client, app):
    web1 = enroll(client, "web01", [upd("nodejs", "20.18.1", True), upd("php8.3-fpm"), upd("php8.3-cli"),
                                    upd("openssl")])
    enroll(client, "web02", [upd("php8.3-cli")])
    enroll(client, "db01", [upd("postgresql-16")])
    r = api.get("/api/v1/updates/packages", params={"packages": "nodejs, php8.3-*"})
    assert r.status_code == 200, r.text
    p = r.json()
    assert p["host_count"] == 2 and p["package_count"] == 4
    web = next(h for h in p["hosts"] if h["hostname"] == "web01")
    assert [x["name"] for x in web["packages"]] == ["nodejs", "php8.3-cli", "php8.3-fpm"]
    p = api.get("/api/v1/updates/packages", params={"packages": "nodejs php*", "security_only": True}).json()
    assert p["host_count"] == 1
    r = api.post("/api/v1/updates/packages", json={"packages": ["nodejs", "php*"], "dry_run": True})
    assert "job_ids" not in r.json() and app.state.db.list_jobs(web1, 10) == []
    r = api.post("/api/v1/updates/packages", json={"packages": ["nodejs", "php*"], "immediate": True})
    assert r.status_code == 200, r.text
    assert sorted(r.json()["job_hosts"]) == ["web01", "web02"] and len(r.json()["job_ids"]) == 2
    job = app.state.db.list_jobs(web1, 10)[0]
    assert job["type"] == "upgrade" and job["params"]["packages"] == ["nodejs", "php8.3-cli", "php8.3-fpm"]
    assert "openssl" not in job["params"]["packages"]


def test_patterns_validated_and_windows_skipped(api, client):
    enroll(client, "win01", [upd("nodejs")], os_id="windows")
    assert api.get("/api/v1/updates/packages", params={"packages": "nodejs"}).json()["host_count"] == 0
    for bad in ("*", "", "rm -rf /", "a|b", "../etc", "$(id)"):
        assert api.get("/api/v1/updates/packages", params={"packages": bad}).status_code == 400


def test_locked_hosts_skipped(api, client, app):
    hid = enroll(client, "web01", [upd("nodejs")])
    app.state.db.execute("UPDATE hosts SET update_lock = 1 WHERE id = ?", (hid,))
    r = api.post("/api/v1/updates/packages", json={"packages": "nodejs"}).json()
    assert r["skipped_locked"] == ["web01"] and r["job_ids"] == [] and r["job_hosts"] == []


def test_web_page(web, client, app):
    enroll(client, "web01", [upd("nodejs", "20.18.1", True)])
    page = web.get("/jobs/package-update", params={"packages": "nodejs"}).text
    assert "web01" in page and "20.18.1" in page and "Jobs anlegen" in page
    r = web.post("/jobs/package-update", data={"packages": "nodejs"}, follow_redirects=False)
    assert "msg=" in r.headers["location"]
    assert "Pakete gezielt aktualisieren" in web.get("/jobs").text
