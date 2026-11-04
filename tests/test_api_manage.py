"""REST-API für Kataloge, Sicherungsziele/-pläne, Änderungen, Baupläne, Job-Entwürfe und Update-Sperre."""

from fastapi.testclient import TestClient

from conftest import enroll, make_report
from test_vmpolicy import pve  # noqa: F401 – Fixture


def test_package_catalog_api(api):
    assert api.get("/api/v1/package-catalog").json()["entries"] == []
    r = api.put("/api/v1/package-catalog/htop", json={"label": "Prozessmonitor", "category": "Werkzeuge"})
    assert r.status_code == 200 and r.json()["name"] == "htop"
    assert api.put("/api/v1/package-catalog/b%20ad", json={}).status_code == 400
    body = api.get("/api/v1/package-catalog").json()
    assert [e["name"] for e in body["entries"]] == ["htop"] and body["enforced"]
    assert api.post("/api/v1/package-catalog-settings", json={"only": False}).json()["only"] is False
    assert not api.get("/api/v1/package-catalog").json()["enforced"]
    assert api.delete("/api/v1/package-catalog/htop").status_code == 200


def test_windows_programs_api(api):
    r = api.post("/api/v1/windows/programs", json={"manager": "winget", "package_id": "Mozilla.Firefox",
                                                   "label": "Firefox"})
    assert r.json() == {"key": "winget:Mozilla.Firefox"}
    assert api.post("/api/v1/windows/programs", json={"manager": "msi", "package_id": "x"}).status_code == 400
    assert api.get("/api/v1/windows/programs").json()[0]["key"] == "winget:Mozilla.Firefox"
    api.delete("/api/v1/windows/programs/winget/Mozilla.Firefox")
    assert api.get("/api/v1/windows/programs").json() == []


def test_backup_targets_and_policies_api(app, api, pve):  # noqa: F811
    from syschecker_server import vms
    vms.sync_all(app.state.db, details=True)
    t1 = api.post("/api/v1/vm-backup-targets", json={"name": "PBS", "type": "pve", "storage": "pbs"}).json()
    r = api.post("/api/v1/vm-backup-targets", json={"name": "S3", "type": "s3", "via_storage": "nas-b", "keep": 5,
                                                     "s3_bucket": "bk", "s3_access_key": "AK", "s3_secret_key": "geheim"})
    assert r.status_code == 200 and r.json()["config"]["s3_secret_key"] is True        # maskiert
    s3 = r.json()
    assert "geheim" in api.get(f"/api/v1/vm-backup-targets/{s3['id']}/setup").json()["install"]
    r = api.put(f"/api/v1/vm-backup-targets/{s3['id']}", json={"name": "S3", "type": "s3", "via_storage": "nas-b",
                                                                 "keep": 9, "s3_bucket": "bk", "s3_access_key": "AK"})
    assert r.status_code == 200 and r.json()["config"]["keep"] == 9                    # Secret bleibt
    assert api.post("/api/v1/vm-policies", json={"name": "x", "target1_id": s3["id"]}).status_code == 400
    r = api.post("/api/v1/vm-policies", json={"name": "Nachts", "target1_id": t1["id"], "target2_id": s3["id"],
                                              "keep": 3, "days": ["1", "3"], "time": "02:15"})
    assert r.status_code == 200, r.text
    p = r.json()
    assert p["days"] == "13" and p["vm_count"] == 1 and p["enabled"] == 1
    assert api.delete(f"/api/v1/vm-backup-targets/{t1['id']}").status_code == 409     # in Benutzung
    pve.upload_hook.add("nas-b")
    assert api.post(f"/api/v1/vm-policies/{p['id']}/run").json()["started"]
    import time
    for _ in range(100):
        runs = api.get(f"/api/v1/vm-policies/{p['id']}/runs").json()
        if runs:
            break
        time.sleep(0.05)
    assert runs and runs[0]["ok"] == 1, runs
    assert api.get("/api/v1/vm-policies").json()[0]["name"] == "Nachts"
    api.delete(f"/api/v1/vm-policies/{p['id']}")
    assert api.delete(f"/api/v1/vm-backup-targets/{t1['id']}").status_code == 200


def test_changes_api(app, api, client):
    creds = enroll(client, "web01")
    a = TestClient(app)
    a.headers["Authorization"] = f"Bearer {creds['agent_token']}"
    a.post("/api/v1/agent/report", json=make_report("web01"))
    assert api.post("/api/v1/changes", json={"host_ids": [creds["host_id"]]}).status_code == 400   # keine Aktion
    r = api.post("/api/v1/changes", json={"host_ids": [creds["host_id"]], "note": "Ticket 4711",
                                          "time": {"ntp_servers": "ntp1.firma.lan", "timezone": "Europe/Berlin"},
                                          "users": [{"name": "ops", "action": "lock"}]})
    assert r.status_code == 200, r.text
    cid = r.json()["change_id"]
    c = api.get(f"/api/v1/changes/{cid}").json()
    assert "Ticket 4711" in c["report_markdown"] and api.get("/api/v1/changes").json()[0]["id"] == cid
    jobs = [j["type"] for j in a.get("/api/v1/agent/jobs").json()["jobs"]]
    assert "time_set" in jobs and "user_remove" in jobs


def test_plans_api_and_redaction(app, api, client):
    from test_plans import DEBIAN
    api.put("/api/v1/profiles/debian-13", json=DEBIAN)
    r = api.post("/api/v1/plans", json={"hostname": "db01", "method": "iso", "profile": "debian-13",
                                        "network": {"ipv4": {"mode": "dhcp"}},
                                        "users": [{"name": "ops", "password": "Sehr-geheim-1", "sudo": True}]})
    # „ops“ kommt schon aus dem Profil (Vorrang) – der Bauplan darf nur weitere Benutzer ergänzen
    assert r.status_code == 400 and "kommt schon aus dem Profil" in r.text
    r = api.post("/api/v1/plans", json={"hostname": "db01", "method": "iso", "profile": "debian-13",
                                        "network": {"ipv4": {"mode": "dhcp"}},
                                        "users": [{"name": "dba", "password": "Sehr-geheim-1", "sudo": True}]})
    assert r.status_code == 200, r.text
    pid = r.json()["plan_id"]
    assert r.json()["enroll_token"].startswith("pl_")
    plan = api.get(f"/api/v1/plans/{pid}").json()
    assert plan["hostname"] == "db01" and plan["plan"]["users"][0]["password_hash"].startswith("$")
    assert api.post("/api/v1/plans", json={"hostname": "x", "method": "pxe",
                                           "network": {"ipv4": {"mode": "dhcp"}}}).status_code == 400
    assert any(p["id"] == pid for p in api.get("/api/v1/plans").json())
    assert api.delete(f"/api/v1/plans/{pid}").status_code == 200
    assert api.get(f"/api/v1/plans/{pid}").status_code == 404


def test_draft_jobs_update_lock_and_bulk_os_filter(app, api, client):
    creds = enroll(client, "web01")
    a = TestClient(app)
    a.headers["Authorization"] = f"Bearer {creds['agent_token']}"
    a.post("/api/v1/agent/report", json=make_report("web01"))
    hid = creds["host_id"]
    r = api.post(f"/api/v1/hosts/{hid}/jobs", json={"type": "refresh", "draft": True})
    assert r.json()["status"] == "draft"
    assert a.get("/api/v1/agent/jobs").json()["jobs"] == []                       # Entwurf wird nicht ausgeliefert
    assert api.post(f"/api/v1/jobs/{r.json()['job_id']}/run").status_code == 200
    assert api.post(f"/api/v1/jobs/{r.json()['job_id']}/run").status_code == 409
    assert [j["type"] for j in a.get("/api/v1/agent/jobs").json()["jobs"]] == ["refresh"]
    assert api.patch(f"/api/v1/hosts/{hid}", json={"update_lock": True, "update_lock_reason": "Abschluss"}).status_code == 200
    r = api.post(f"/api/v1/hosts/{hid}/jobs", json={"type": "upgrade"})
    assert r.status_code == 409 and "Abschluss" in r.json()["detail"]
    api.patch(f"/api/v1/hosts/{hid}", json={"update_lock": False})
    from test_windows_agent import win_report
    w = enroll(client, "win01")
    b = TestClient(app)
    b.headers["Authorization"] = f"Bearer {w['agent_token']}"
    b.post("/api/v1/agent/report", json=win_report("win01"))
    r = api.post("/api/v1/jobs/bulk", json={"type": "autoremove", "target": "all"}).json()
    assert r["hosts"] == ["web01"] and r["skipped_other_os"] == ["win01"]
    audit = [x["action"] for x in app.state.db.query("SELECT action FROM audit_log")]
    assert "job.run_draft" in audit and "host.patch" in audit and "job.bulk" in audit


def test_proxmox_plan_reinstall_from_web(app, web, pve):  # noqa: F811
    """Regression: „Neu installieren“ eines Proxmox-Bauplans gab einen Serverfehler (Parameter vertauscht)."""
    from test_plans import plan_form
    r = web.post("/plans", data=plan_form(method="proxmox", px_node="pve1", px_template="9000", ipv6_mode="auto"),
                 follow_redirects=False)
    pid = int(r.headers["location"].split("/")[2].split("?")[0])
    import time
    for _ in range(100):
        if app.state.db.get_plan(pid)["status"] != "wird erstellt":
            break
        time.sleep(0.05)
    r = web.post(f"/plans/{pid}/reinstall", follow_redirects=False)
    assert r.status_code == 303, r.text
