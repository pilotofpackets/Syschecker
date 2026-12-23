"""Warum ein Update-Job nichts tut: Phasing/zurückgehaltene Updates erkennen und erklären, alte Kernel gezielt
entfernen; Widersprüche zwischen Profil und Bauplan werden beim Speichern abgelehnt (Profil hat Vorrang)."""

import pytest
from fastapi.testclient import TestClient

import syschecker_agent as agent
from conftest import enroll, make_report
from syschecker_server import hostplan, jobhints

APT_OUT = """Reading package lists...
Building dependency tree...
Reading state information...
Calculating upgrade...
The following upgrades have been deferred due to phasing:
  base-files motd-news-config vim vim-common vim-runtime vim-tiny xxd
The following packages have been kept back:
  linux-generic
0 upgraded, 0 newly installed, 0 to remove and 8 not upgraded.
"""


def test_agent_parses_held_back_updates():
    held = agent.parse_apt_held_back(APT_OUT)
    assert held["vim"] == "phased" and held["xxd"] == "phased" and held["linux-generic"] == "kept_back"
    assert "Reading" not in " ".join(held)


def test_agent_never_removes_running_kernel(monkeypatch):
    monkeypatch.setattr(agent.platform, "release", lambda: "7.0.0-42-generic")
    assert agent.running_kernel_packages(["linux-image-7.0.0-42-generic", "linux-headers-7.0.0-38",
                                          "linux-modules-7.0.0-42-generic", "vim"]) == \
        ["linux-image-7.0.0-42-generic", "linux-modules-7.0.0-42-generic"]

    class B:
        name = "apt"
    st, rc, out, _ = agent.execute_job({"type": "remove", "params": {"packages": ["linux-image-7.0.0-42-generic"]}}, B())
    assert st == "failed" and "laufenden Kernels" in out


def test_job_hints_explain_nothing_happened():
    hints = jobhints.explain({"type": "upgrade", "status": "success", "output": APT_OUT})
    text = " ".join(h["text"] for h in hints)
    assert "nichts geändert" in text and "Phasing" in text and "vim" in text and "kept" not in text
    assert {h["action"]["type"] for h in hints if h["action"]} == {"upgrade", "full_upgrade"}
    assert next(h for h in hints if h["action"] and h["action"]["type"] == "upgrade")["action"]["params"] == \
        {"include_phased": True}
    auto = jobhints.explain({"type": "autoremove", "status": "success",
                             "output": "0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n"})
    assert any("Vorgänger-Kernel" in h["text"] for h in auto)
    assert jobhints.explain({"type": "reboot", "status": "success", "output": "x"}) == []
    assert any("Uhrzeit" in h["text"] for h in jobhints.explain(
        {"type": "update_cache", "status": "failed", "output": "Release file for x is not valid yet (invalid for another 2h)"}))


def _host(app, client, name="lx01", updates=None, packages=None, kernel="7.0.0-42-generic"):
    creds = enroll(client, name)
    a = TestClient(app)
    a.headers["Authorization"] = f"Bearer {creds['agent_token']}"
    rep = make_report(name, kernel=kernel, updates=updates, packages=packages)
    assert a.post("/api/v1/agent/report", json=rep).status_code == 200
    return creds["host_id"]


def test_held_back_updates_shown_with_button(app, client, web):
    hid = _host(app, client, updates=[
        {"name": "vim", "current_version": "2:9.1-4.9", "new_version": "2:9.1-4.10", "arch": "amd64",
         "source": "resolute-updates", "security": False, "held_back": "phased"},
        {"name": "linux-generic", "current_version": "7.0.0.38.38", "new_version": "7.0.0.42.42", "arch": "amd64",
         "source": "resolute-updates", "security": False, "held_back": "kept_back"}])
    page = web.get(f"/hosts/{hid}?tab=updates").text
    assert "hält Ubuntu noch zurück" in page and 'name="include_phased" value="1"' in page
    assert ">gestaffelt<" in page and ">zurückgehalten<" in page and 'value="full_upgrade"' in page
    r = web.post(f"/hosts/{hid}/jobs", data={"type": "upgrade", "include_phased": "1", "back": "updates"},
                 follow_redirects=False)
    assert r.status_code in (302, 303)
    job = app.state.db.list_jobs(hid, 5)[0]
    assert job["type"] == "upgrade" and job["params"] == {"include_phased": True}


def test_job_page_explains(app, client, web):
    db = app.state.db
    hid = _host(app, client, name="lx02")
    jid = db.create_job(hid, "upgrade", {})
    db.execute("UPDATE jobs SET status = 'success', output = ? WHERE id = ?", (APT_OUT, jid))
    page = web.get(f"/jobs/{jid}").text
    assert "Was ist passiert?" in page and "Zurückgehaltene trotzdem installieren" in page


def test_old_kernel_cleanup_removes_exact_packages(app, client):
    from syschecker_server import fixes, vulns
    db = app.state.db
    pkgs = [{"name": n, "version": "7.0.0-38.38", "arch": "amd64"} for n in
            ("linux-headers-7.0.0-38", "linux-modules-7.0.0-38-generic", "linux-image-7.0.0-38-generic")] + \
        [{"name": n, "version": "7.0.0-42.42", "arch": "amd64"} for n in
         ("linux-image-7.0.0-42-generic", "linux-modules-7.0.0-42-generic")]
    hid = _host(app, client, name="lx03", packages=pkgs, updates=[])
    host = db.get_host(hid)
    groups = [{"id": "USN-1", "packages": [{"name": "linux-headers-7.0.0-38", "fixed": "7.0.0-42.42", "fix": "cleanup"}]}]
    got = vulns.cleanup_packages(db, host, groups)
    assert got == ["linux-headers-7.0.0-38", "linux-image-7.0.0-38-generic", "linux-modules-7.0.0-38-generic"]
    with pytest.raises(ValueError):
        fixes.build(db, host, "kernel_cleanup")        # keine Lücken-Treffer gespeichert -> nichts zu tun


def test_conflicts_rejected_on_save(app, web):
    db = app.state.db
    prof = {"name": "p1", "forbidden_packages": "telnetd", "required_packages": "telnetd", "forbidden_users": "ops",
            "install": {"username": "ops", "ssh_keys": ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGq0 a@b"]},
            "required_services": "ssh", "forbidden_services": "ssh"}
    msgs = hostplan.profile_conflicts(prof)
    assert len(msgs) == 3 and "telnetd" in msgs[0] and "ops" in msgs[1] and "ssh" in msgs[2]
    ok = {"name": "p2", "forbidden_packages": "telnetd", "forbidden_users": "guest",
          "install": {"username": "ops", "ssh_keys": ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGq0 a@b"]}}
    assert hostplan.profile_conflicts(ok) == []
    plan = {"packages": ["telnetd", "htop"], "users": [{"name": "guest"}, {"name": "ops"}, {"name": "anna"}]}
    out = " | ".join(hostplan.plan_conflicts(ok, plan))
    assert "telnetd ist im Profil" in out and "guest ist im Profil" in out and "ops kommt schon aus dem Profil" in out
    assert "anna" not in out and "htop" not in out
    # Profil, das einem wartenden Bauplan widerspricht, lässt sich nicht speichern
    db.save_profile(ok)
    db.save_plan({"hostname": "x1", "profile": "p2", "method": "proxmox", "packages": ["htop"], "users": []}, "admin")
    with pytest.raises(hostplan.PlanError, match="Bauplan x1"):
        hostplan.check_profile(db, dict(ok, forbidden_packages="telnetd\nhtop"))


def test_plan_form_shows_profile_values_locked(web):
    page = web.get("/plans/new").text
    assert 'class="from-profile" data-kind="users"' in page and "PROFILES[" in page and 'class="plan-root"' in page
    assert "Weitere NTP-Server" in page and "ausschließlich" in page


def test_template_change_on_existing_vm_is_kept(app, web):
    """Template eines Bauplans mit vorhandener VM ändern: wird gespeichert (gilt beim Neu-Aufsetzen), VMID/Node
    bleiben; die Bauplan-Seite zeigt den Unterschied."""
    from syschecker_server.web_plans import keep_vm_location
    db = app.state.db
    pid = db.save_plan({"hostname": "lxws01", "method": "proxmox", "proxmox": {"vmid": 120, "cluster": 1,
                        "node": "pve1", "template": 9000, "built_template": 9000}}, "admin")
    old = db.get_plan(pid)
    new = {"hostname": "lxws01", "method": "proxmox", "proxmox": {"vmid": None, "cluster": 2, "node": "pve2",
                                                                   "template": 9001}}
    msg = keep_vm_location(db, old, new)
    assert new["proxmox"]["template"] == 9001 and new["proxmox"]["vmid"] == 120 and new["proxmox"]["node"] == "pve1"
    assert new["proxmox"]["built_template"] == 9000 and "Neu aufsetzen" in msg
    assert "Template geändert: 9000 → 9001" in db.get_plan(pid)["log"]


def test_phased_updates_do_not_count_as_open(app, client, web):
    """Gestaffelt zurückgehaltene Updates sind kein Handlungsbedarf – außer Sicherheitsupdates oder mit CVE."""
    db = app.state.db
    phased = {"name": "vim", "current_version": "2:9.1-4.9", "new_version": "2:9.1-4.10", "arch": "amd64",
              "source": "resolute-updates", "security": False, "held_back": "phased"}
    hid = _host(app, client, updates=[phased, dict(phased, name="xxd")])
    host = db.get_host(hid)
    assert host["update_count"] == 0 and db.one("SELECT COUNT(*) AS n FROM updates WHERE host_id = ?", (hid,))["n"] == 2
    assert "gestaffelt" in web.get(f"/hosts/{hid}?tab=updates").text          # weiter sichtbar, nur nicht „offen“
    assert host["held_count"] == 2
    hid2 = _host(app, client, name="web02", updates=[phased, dict(phased, name="openssl", security=True),
                                                       dict(phased, name="curl", held_back="kept_back")])
    assert db.get_host(hid2)["update_count"] == 1                              # nur das Sicherheitsupdate zählt
    assert db.get_host(hid2)["held_count"] == 2


def test_kept_back_kernel_meta_is_calm(app, client, web, api):
    """Zurückgehaltene Kernel-Metapakete (z. B. linux-headers-generic) sind kein ungepatchtes System: Übersicht zeigt
    „aktuell“ und ruhig „zurückgestellt“; mit Sicherheitsbezug zählen sie weiter als offen."""
    db = app.state.db
    kept = {"name": "linux-headers-generic", "current_version": "7.0.0-43.43", "new_version": "7.0.0-44.44",
            "arch": "amd64", "source": "resolute-updates", "security": False, "held_back": "kept_back"}
    hid = _host(app, client, updates=[kept, dict(kept, name="linux-generic")])
    h = db.get_host(hid)
    assert h["update_count"] == 0 and h["held_count"] == 2
    dash = web.get("/").text
    row = dash[dash.index(f'href="/hosts/{hid}"'):][:3000]
    assert "aktuell" in row and " 2 zurückgestellt" in row and "2 Updates" not in row
    page = web.get(f"/hosts/{hid}?tab=updates").text
    assert "Kernel-Metapakete" in page and 'class="badge warn" title="Braucht neue' not in page
    detail = api.get(f"/api/v1/hosts/{hid}").json()
    assert detail["held_count"] == 2 and {u["held_back"] for u in detail["updates"]} == {"kept_back"}
    # Sicherheitsupdate bleibt offen, auch wenn apt es zurückhält
    hid2 = _host(app, client, name="web03", updates=[dict(kept, security=True)])
    assert db.get_host(hid2)["update_count"] == 1 and db.get_host(hid2)["held_count"] == 0


def test_deferred_updates_stay_deferred_after_vuln_match_and_restart(app, client, web):
    """Abgleich der Sicherheitsmeldungen und Serverstart zählen nach derselben Regel wie der Bericht – ein alter oder
    anders gerechneter Zähler darf zurückgehaltene Kernel-Metapakete nicht wieder als offen zeigen."""
    from syschecker_server import vulns
    db = app.state.db
    kept = {"name": "linux-virtual", "current_version": "7.0.0-43.43", "new_version": "7.0.0-44.44",
            "arch": "amd64", "source": "resolute-updates", "security": False, "held_back": "kept_back"}
    hid = _host(app, client, name="lxproxy01", updates=[kept, dict(kept, name="linux-image-virtual")])
    vulns.match_host(db, db.get_host(hid))
    h = db.get_host(hid)
    assert (h["update_count"], h["held_count"]) == (0, 2)
    db.execute("UPDATE hosts SET update_count = 2, held_count = 0 WHERE id = ?", (hid,))   # Stand vor dem Update
    assert db.recount_all_updates() >= 1
    h = db.get_host(hid)
    assert (h["update_count"], h["held_count"]) == (0, 2)
    page = web.get(f"/hosts/{hid}?tab=updates").text
    assert f'<a href="/hosts/{hid}?tab=updates" class="active">Updates' in page               # Reiter nicht orange
    assert '<div class="note" style="margin:10px 0"><strong>2 Updates zurückgehalten' in page


def test_bulk_install_held_updates(app, client, web, api):
    """Massenaktion „Zurückgestellte Updates installieren“: nur Maschinen mit zurückgestellten Updates, als
    vollständiges Upgrade mit gestaffelten Updates (Web, API, Zeitplan)."""
    db = app.state.db
    held = _host(app, client, name="lxheld", updates=[
        {"name": "vim", "current_version": "1", "new_version": "2", "arch": "amd64", "source": "x", "security": False,
         "held_back": "phased"}])
    _host(app, client, name="lxplain", updates=[
        {"name": "curl", "current_version": "1", "new_version": "2", "arch": "amd64", "source": "x", "security": False}])
    assert [h["id"] for h in db.list_hosts() if h["held_count"]] == [held]
    page = web.get("/jobs").text
    assert "Zurückgestellte Updates installieren" in page and 'value="held"' in page
    prev = web.get("/bulk/preview", params={"target": "held", "type": "held_upgrade", "role": "server"}).json()
    assert prev["count"] == 1 and "lxheld" in prev["text"] and "lxplain" not in prev["text"]
    r = web.post("/bulk", data={"target": "held", "type": "held_upgrade", "role": "server", "immediate": "1"},
                 follow_redirects=False)
    assert r.status_code == 303 and "Zur%C3%BCckgestellte" in r.headers["location"]
    job = db.list_jobs(held, 5)[0]
    assert job["type"] == "full_upgrade" and job["params"] == {"include_phased": True}
    r = api.post("/api/v1/jobs/bulk", json={"type": "full_upgrade", "params": {"include_phased": True},
                                            "target": "held"})
    assert r.status_code == 200 and r.json()["hosts"] == ["lxheld"]
    # Zeitplan: geführte Aktion nimmt die gestaffelten Updates mit
    from syschecker_server import scheduling
    s = scheduling.clean_schedule({"name": "z", "job_type": "full_upgrade", "target": "held", "days": [0],
                                   "time": "03:00"}, db)
    assert s["target"] == "held" and '"include_phased": true' in s["params_json"]
    r = web.post("/schedules", data={"action": "held_updates", "target": "held", "time": "03:00", "days": ["0"]},
                 follow_redirects=False)
    assert r.status_code == 303
    row = db.one("SELECT * FROM schedules WHERE target = 'held' ORDER BY id DESC LIMIT 1")
    assert row and row["job_type"] == "full_upgrade" and '"include_phased": true' in row["params_json"]
    assert "Maschinen mit zurückgestellten Updates" in web.get("/schedules").text


def test_missing_package_with_failed_lists_is_explained():
    out = "E: Unable to locate package qemu-guest-agent\n\nPaketlisten nicht vollständig aktualisiert:\nW: Failed to fetch x"
    hints = " ".join(h["text"] for h in jobhints.explain({"type": "install", "status": "failed", "output": out}))
    assert "die Paketlisten ließen sich vorher nicht laden" in hints and "Name prüfen" not in hints
    out = "E: Unable to locate package gibtsnicht"
    assert "Name prüfen" in " ".join(h["text"] for h in jobhints.explain({"type": "install", "status": "failed", "output": out}))
    out = "Ergebnis nicht angekommen"
    hints = " ".join(h["text"] for h in jobhints.explain({"type": "full_upgrade", "status": "failed", "output": out}))
    assert "needrestart" in hints and "erneut ausführen" in hints
