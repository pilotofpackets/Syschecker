"""Verläufe: Messung alle 5 Minuten, stündliche Verdichtung, Abfrage je Zeitraum, API, Seiten und Agent."""

import json
import time

from conftest import enroll, make_report

from syschecker_server import trends

H = 3600
T0 = 1_780_000_000 // H * H


def _host(client, name="web01", **res):
    tok = enroll(client, name)["agent_token"]
    rep = make_report(name)
    rep["resources"] = {"load": [2.0, 1.0, 0.5], "cores": 4, "mem_total_kb": 8_000_000, "mem_available_kb": 2_000_000,
                        **res}
    rep["disks"] = [{"device": "/dev/sda1", "mount": "/", "fstype": "ext4", "total": 100, "used": 30, "free": 70},
                    {"device": "/dev/sdb1", "mount": "/var", "fstype": "ext4", "total": 100, "used": 85, "free": 15}]
    r = client.post("/api/v1/agent/report", json=rep, headers={"Authorization": f"Bearer {tok}"})
    assert r.status_code == 200, r.text
    return client.app.state.db.one("SELECT id FROM hosts WHERE hostname = ?", (name,))["id"], tok, rep


def test_host_values():
    facts = {"resources": {"load": [2.0], "cores": 4, "mem_total_kb": 1000, "mem_available_kb": 250, "cpu_pct": 37.25},
             "disks": [{"used": 10, "free": 90}, {"used": 80, "free": 20}, {"used": 0, "free": 0}]}
    assert trends.host_values(facts) == {"cpu": 37.2, "load": 0.5, "mem": 75.0, "disk": 80.0}
    # Windows: Last = LoadPercentage × Kerne / 100 -> CPU-Auslastung, keine Systemlast
    win = trends.host_values({"resources": {"load": [1.0], "cores": 4}}, "windows")
    assert win["cpu"] == 25.0 and win["load"] is None
    # älterer Linux-Agent ohne cpu_pct: nur Systemlast
    assert trends.host_values({"resources": {"load": [6.0], "cores": 4}})["cpu"] is None
    assert trends.vm_values({"cpu": 0.42, "mem": 3, "maxmem": 4, "kind": "qemu", "disk": 0, "maxdisk": 10}) == \
        {"cpu": 42.0, "load": None, "mem": 75.0, "disk": None}
    assert trends.vm_values({"cpu": 0.1, "mem": 1, "maxmem": 4, "kind": "lxc", "disk": 5, "maxdisk": 10})["disk"] == 50.0


def test_sample_only_new_reports_and_ping(client):
    host_id, tok, rep = _host(client, cpu_pct=12.5)
    db = client.app.state.db
    now = int(time.time())
    db.execute("UPDATE hosts SET ping_ms = 0.8, ping_checked_at = ? WHERE id = ?", (now, host_id))
    seen = {}
    assert trends.sample(db, now, seen) == 1
    row = db.one("SELECT * FROM metric_samples WHERE subject = ?", (host_id,))
    assert (row["cpu"], row["load"], row["mem"], row["disk"], row["ping"], row["up"]) == (12.5, 0.5, 75.0, 85.0, 0.8, 1)
    # kein neuer Bericht: nur der Ping, keine wiederholten Agent-Werte
    db.execute("UPDATE hosts SET ping_ms = NULL, ping_checked_at = ? WHERE id = ?", (now + 300, host_id))
    trends.sample(db, now + 300, seen)
    row = db.one("SELECT * FROM metric_samples WHERE subject = ? AND ts = ?", (host_id, now + 300))
    assert row["cpu"] is None and row["mem"] is None and row["up"] == 0
    # Host ganz still (kein Bericht, Ping veraltet): keine Zeile -> Lücke im Diagramm
    assert trends.sample(db, now + 900, seen) == 0


def test_cpu_pct_is_stored_from_report(client):
    host_id, _, _ = _host(client, cpu_pct=55.55)
    facts = client.app.state.db.get_host(host_id)["facts"]
    assert facts["resources"]["cpu_pct"] == 55.5 or facts["resources"]["cpu_pct"] == 55.6
    _host(client, "web02", cpu_pct=250)                     # unsinnige Werte werden verworfen
    assert "cpu_pct" not in client.app.state.db.get_host(
        client.app.state.db.one("SELECT id FROM hosts WHERE hostname = 'web02'")["id"])["facts"]["resources"]


def test_foreign_vm_from_proxmox(app):
    db = app.state.db
    now = int(time.time())
    db.execute("INSERT OR IGNORE INTO proxmox_clusters(id, name, config_json, created_at) VALUES(1, 'RZ1', '{}', 0)")
    db.execute("INSERT INTO proxmox_vms(cluster_id, vmid, name, node, status, template, kind, cpu, maxcpu, mem, maxmem, "
               "disk, maxdisk, ping_ms, ping_checked_at, updated_at) VALUES(1, 105, 'fremd', 'pve1', 'running', 0, "
               "'qemu', 0.25, 2, 1024, 4096, 0, 1000, 3.5, ?, ?)", (now, now))
    db.execute("INSERT INTO proxmox_vms(cluster_id, vmid, name, node, status, template, kind, cpu, mem, maxmem, "
               "updated_at) VALUES(1, 106, 'aus', 'pve1', 'stopped', 0, 'qemu', 0, 0, 4096, ?)", (now,))
    assert trends.sample(db, now) == 1
    row = db.one("SELECT * FROM metric_samples WHERE subject = 'vm:1:105'")
    assert (row["cpu"], row["mem"], row["disk"], row["ping"]) == (25.0, 25.0, None, 3.5)


def test_rollup_series_and_prune(app):
    db = app.state.db
    now = T0 + 3 * 86400
    for i in range(0, 3 * 86400, 300):                       # 3 Tage alle 5 min
        ts = T0 + i
        db.execute("INSERT INTO metric_samples(subject, ts, cpu, mem, disk, ping, up) VALUES('vm:1:1', ?, ?, 50, 40, "
                   "?, ?)", (ts, 10 + (i // 300) % 2 * 20, 1.0, 0 if i == 600 else 1))
    db.execute("INSERT OR IGNORE INTO proxmox_clusters(id, name, config_json, created_at) VALUES(1, 'RZ1', '{}', 0)")
    db.execute("INSERT INTO proxmox_vms(cluster_id, vmid, name, node, status, template, updated_at) "
               "VALUES(1, 1, 'x', 'pve1', 'running', 0, 0)")
    trends.rollup(db, now + 60)
    assert db.one("SELECT COUNT(*) AS n FROM metric_hourly WHERE subject = 'vm:1:1'")["n"] == 72
    h0 = db.one("SELECT * FROM metric_hourly WHERE subject = 'vm:1:1' AND hour = ?", (T0,))
    assert (h0["cpu"], h0["cpu_max"], h0["n"]) == (20.0, 30.0, 12) and abs(h0["up"] - 11 / 12) < 1e-9
    assert trends.rollup(db, now + 120) == 0                 # nichts doppelt

    day = trends.series(db, "vm:1:1", "1d", now)
    assert day["bucket"] == 300 and len(day["points"]) == 288
    assert day["summary"]["cpu"] == {"avg": 20.0, "max": 30.0, "last": 30.0}
    assert day["summary"]["availability"] == 100.0 and day["has"] == {"cpu": True, "load": False, "mem": True,
                                                                     "disk": True, "ping": True}
    month = trends.series(db, "vm:1:1", "30d", now)
    assert month["bucket"] == 7200 and len(month["points"]) == 36
    assert month["points"][0]["cpu_max"] == 30.0 and month["points"][0]["up"] < 100
    assert month["summary"]["availability"] < 100

    db.execute("INSERT INTO metric_samples(subject, ts, cpu) VALUES('weg', ?, 1)", (now,))
    trends.prune(db, now + 20 * 86400)
    assert db.one("SELECT COUNT(*) AS n FROM metric_samples")["n"] == 0
    assert db.one("SELECT COUNT(*) AS n FROM metric_hourly")["n"] == 72      # 400 Tage
    db.execute("DELETE FROM proxmox_vms WHERE vmid = 1")
    trends.prune(db, now)
    assert db.one("SELECT COUNT(*) AS n FROM metric_hourly")["n"] == 0


def test_api_web_and_pages(client, api, web):
    host_id, _, _ = _host(client, cpu_pct=40.0)
    db = client.app.state.db
    trends.sample(db, int(time.time()))
    r = api.get(f"/api/v1/hosts/{host_id}/trends", params={"range": "7d"})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["range"] == "7d" and body["ranges"] == ["6h", "1d", "7d", "30d", "90d", "1y"]
    assert body["summary"]["cpu"]["last"] == 40.0 and body["summary"]["mem"]["last"] == 75.0
    assert api.get(f"/api/v1/hosts/{host_id}/trends", params={"range": "2w"}).status_code == 422
    assert api.get("/api/v1/hosts/nope/trends").status_code == 404

    page = web.get(f"/hosts/{host_id}?tab=perf")
    assert page.status_code == 200 and 'data-trends="/hosts/' in page.text and "CPU-Auslastung" in page.text
    j = web.get(f"/hosts/{host_id}/trends.json?range=1d").json()
    assert j["points"] and j["points"][-1]["cpu"] == 40.0
    en = web.get(f"/hosts/{host_id}?tab=perf&lang=en").text
    assert "Performance" in en and "Response time" in en

    # VM mit Agent: Verlauf des Hosts; fremde VM: eigener
    db.execute("INSERT OR IGNORE INTO proxmox_clusters(id, name, config_json, created_at) VALUES(1, 'RZ1', '{}', 0)")
    db.execute("INSERT INTO proxmox_vms(cluster_id, vmid, name, node, status, template, host_id, updated_at) "
               "VALUES(1, 200, 'web01', 'pve1', 'running', 0, ?, 0)", (host_id,))
    vm = api.get("/api/v1/proxmox/vms/1/200/trends").json()
    assert vm["subject"] == host_id and vm["summary"]["cpu"]["last"] == 40.0
    vpage = web.get("/vms/1/200")
    assert vpage.status_code == 200 and 'data-trends="/vms/1/200/trends.json"' in vpage.text
    assert web.get("/vms/1/200/trends.json").json()["subject"] == host_id


def test_windows_and_macos_have_tab(client, web):
    tok = enroll(client, "win01")["agent_token"]
    rep = make_report("win01")
    rep["os"] = {"id": "windows", "version_id": "10.0", "pretty_name": "Windows 11"}
    rep["package_manager"] = "winget"
    client.post("/api/v1/agent/report", json=rep, headers={"Authorization": f"Bearer {tok}"})
    hid = client.app.state.db.one("SELECT id FROM hosts WHERE hostname = 'win01'")["id"]
    page = web.get(f"/hosts/{hid}?tab=perf").text
    assert "data-trends" in page


def test_agent_cpu_percent(tmp_path, monkeypatch):
    import syschecker_agent as agent
    stats = iter(["cpu  100 0 100 800 0 0 0 0 0 0\n", "cpu  150 0 150 900 0 0 0 0 0 0\n"])
    monkeypatch.setattr(agent, "read_file", lambda path: next(stats) if path == "/proc/stat" else "")
    state = {}
    assert agent.cpu_percent(state) is None                  # erster Bericht: noch kein Vergleich
    assert agent.cpu_percent(state) == 50.0                  # 100 von 200 Ticks beschäftigt
    assert json.dumps(state)                                 # Zustand bleibt speicherbar
