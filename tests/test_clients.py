"""Server und Clients: Rolle automatisch/von Hand, Client-Regeln (kein Offline, kein Ping, verwaist, Jobs ohne
Wartungsfenster und mit Ablauf, Neustart mit Vorwarnung), eigene Seite, Dashboard-Trennung, API."""

import time

from fastapi.testclient import TestClient

from conftest import enroll, make_report
from syschecker_server import clients, scheduling
from test_windows_agent import win_report


def agent(app, client, name):
    creds = enroll(client, name)
    a = TestClient(app)
    a.headers["Authorization"] = f"Bearer {creds['agent_token']}"
    return creds["host_id"], a


def win11(name="pc-0815"):
    r = win_report(name, updates=[])
    r["os"]["pretty_name"] = "Microsoft Windows 11 Pro (24H2, Build 26100.4061)"
    r["windows"]["edition"] = "Microsoft Windows 11 Pro"
    return r


def test_auto_roles_and_manual_override(app, client, api, web):
    db = app.state.db
    srv, a = agent(app, client, "win-srv")
    a.post("/api/v1/agent/report", json=win_report("win-srv", updates=[]))       # Windows Server 2022
    pc, b = agent(app, client, "pc-0815")
    b.post("/api/v1/agent/report", json=win11())
    lin, c = agent(app, client, "nb-anna")
    rep = make_report("nb-anna")
    c.post("/api/v1/agent/report", json=rep)
    role = lambda hid: db.get_host(hid)["role"]                          # noqa: E731
    assert role(srv) == "server" and role(pc) == "client" and role(lin) == "server"
    # Client-Netz macht den Linux-Laptop zum Client
    ip = db.get_host(lin)["primary_ip"]
    assert api.put("/api/v1/settings/clients", json={"networks": "kaputt"}).status_code == 400
    r = api.put("/api/v1/settings/clients", json={"networks": ip.rsplit(".", 1)[0] + ".0/24", "orphan_days": 30})
    assert r.status_code == 200 and r.json()["orphan_days"] == 30
    assert role(lin) == "client"
    # von Hand: gewinnt gegen die Automatik, „auto“ setzt zurück
    assert api.post(f"/api/v1/hosts/{pc}/role", json={"role": "server"}).json() == \
        {"host_id": pc, "role": "server", "manual": True}
    b.post("/api/v1/agent/report", json=win11())
    assert role(pc) == "server"
    assert api.post(f"/api/v1/hosts/{pc}/role", json={"role": "auto"}).json()["role"] == "client"
    assert api.post(f"/api/v1/hosts/{pc}/role", json={"role": "chef"}).status_code == 400
    r = web.post(f"/hosts/{srv}/role", data={"role": "client"})
    assert "Rolle: Client" in r.text and db.get_host(srv)["role_manual"] == 1


def test_client_rules(app, client, api, web):
    db = app.state.db
    pc, b = agent(app, client, "pc-0815")
    b.post("/api/v1/agent/report", json=win11())
    srv, a = agent(app, client, "web01")
    a.post("/api/v1/agent/report", json=make_report("web01"))
    long_ago = int(time.time()) - 3 * 86400
    db.execute("UPDATE hosts SET last_seen = ? WHERE id IN (?, ?)", (long_ago, pc, srv))
    # Client: nicht verbunden statt offline, Server: offline
    clist = api.get("/api/v1/clients").json()
    assert [(c["hostname"], c["status"], c["orphaned"]) for c in clist] == [("pc-0815", "away", False)]
    assert api.get("/api/v1/clients?filter=away").json() and not api.get("/api/v1/clients?filter=orphaned").json()
    assert api.get("/api/v1/clients?filter=bla").status_code == 400
    app.state.notifier.check_offline()
    assert db.get_host(pc)["offline_notified"] == 0 and db.get_host(srv)["offline_notified"] == 1
    # Wartungsfenster gelten nicht für Clients
    scheduling.save_window(db, scheduling.clean_window({"name": "Nachts", "days": ["0", "1", "2", "3", "4", "5", "6"],
                                                        "start": "03:00", "duration_hours": "1",
                                                        "job_types": ["reboot", "upgrade"]}), "admin")
    host = db.get_host(pc)
    job = {"type": "upgrade", "immediate": 0, "id": 1, "pre_snapshot": None}
    noon = time.mktime(time.strptime("2026-10-14 12:00", "%Y-%m-%d %H:%M"))
    assert scheduling.deliver_filter(db, host, noon)(job) is True
    assert scheduling.deliver_filter(db, db.get_host(srv), noon)(job) is False
    # Neustart mit Vorwarnung – der Client ist wieder da, bevor der Auftrag entsteht (sonst gilt die Wartezeit nach dem
    # Wiederkommen, sobald zwischen Anlegen und Abholen die Sekunde umspringt)
    assert b.get("/api/v1/agent/jobs").json()["jobs"] == []
    api.post(f"/api/v1/hosts/{pc}/jobs", json={"type": "reboot", "params": {"delay_minutes": 1}})
    jobs = b.get("/api/v1/agent/jobs").json()["jobs"]
    assert jobs[0]["type"] == "reboot" and jobs[0]["params"]["delay_minutes"] == 10
    # verwaist nach 30 Tagen: einmal melden, Jobs verfallen
    sent = []
    clients.notifier = type("N", (), {"emit": lambda self, *a, **k: sent.append(a[0])})()
    try:
        api.post(f"/api/v1/hosts/{pc}/jobs", json={"type": "refresh"})
        db.execute("UPDATE jobs SET created_at = ? WHERE status = 'pending'", (int(time.time()) - 20 * 86400,))
        db.execute("UPDATE hosts SET last_seen = ? WHERE id = ?", (int(time.time()) - 31 * 86400, pc))
        res = clients.check(db)
        assert res == {"orphans": 1, "expired_jobs": 1} and sent == ["client_orphaned"]
        clients.check(db)
        assert sent == ["client_orphaned"]                                    # nur einmal
        assert "abgelaufen" in db.one("SELECT output FROM jobs WHERE type = 'refresh'")["output"]
        b.post("/api/v1/agent/report", json=win11())
        clients.check(db)
        assert db.get_host(pc)["orphan_notified"] == 0
    finally:
        clients.notifier = None


def test_pages_and_dashboard_separated(app, client, web, api):
    pc, b = agent(app, client, "pc-0815")
    b.post("/api/v1/agent/report", json=win11())
    srv, a = agent(app, client, "web01")
    a.post("/api/v1/agent/report", json=make_report("web01"))
    dash = web.get("/").text
    assert "web01" in dash and "pc-0815" not in dash and "Clients gesamt" in dash
    page = web.get("/clients").text
    assert "pc-0815" in page and "web01" not in page and 'href="/settings/clients"' in page
    assert "Client-Netze" in web.get("/settings/clients").text
    host = web.get(f"/hosts/{pc}").text
    assert "Rolle" in host and "automatisch" in host
    stats = api.get("/api/v1/clients/stats").json()
    assert stats["total"] == 1 and stats["windows"] == 1
    s = api.get("/api/v1/summary").json()
    assert s["clients"] == 1
    r = web.post("/clients/settings", data={"networks": "10.0.0.0/33"})
    assert "Ungültiges Netz" in r.text
    r = web.post("/clients/settings", data={"networks": "10.99.0.0/16", "orphan_days": "45", "auto_agent_update": "1"})
    assert "Gespeichert" in r.text
    cfg = clients.config(app.state.db)
    assert cfg["orphan_days"] == 45 and cfg["ad_auto_approve"] is False and cfg["auto_agent_update"] is True


def test_client_not_pinged(app, client):
    from syschecker_server import pinger
    pc, b = agent(app, client, "pc-0815")
    b.post("/api/v1/agent/report", json=win11())
    srv, a = agent(app, client, "web01")
    a.post("/api/v1/agent/report", json=make_report("web01"))
    p = pinger.Pinger(app.state.db)
    assert {t["id"] for t in p.targets()} == {srv}


def test_client_agent_auto_update(app, client, api):
    from syschecker_server import signing
    db = app.state.db
    rel = signing.windows_release(app.state.settings)
    pc, b = agent(app, client, "pc-0815")
    rep = win11()
    rep["agent_version"] = "0.8.0-win"
    rep["agent_update_key"] = signing.key_fingerprint(rel["pubkey"])
    b.post("/api/v1/agent/report", json=rep)
    b.post("/api/v1/agent/report", json=rep)
    jobs = db.query("SELECT type, created_by FROM jobs WHERE host_id = ?", (pc,))
    assert jobs == [{"type": "agent_update", "created_by": "automatisch (Client)"}]         # nur einmal
    db.execute("UPDATE jobs SET status = 'failed', created_at = ? WHERE host_id = ?", (int(time.time()), pc))
    b.post("/api/v1/agent/report", json=rep)
    assert len(db.query("SELECT id FROM jobs WHERE host_id = ?", (pc,))) == 1           # max. ein Versuch am Tag
    # Server bekommen kein automatisches Update, abschaltbar für Clients
    srv, a = agent(app, client, "win-srv")
    srep = win_report("win-srv", updates=[])
    srep["agent_version"] = "0.8.0-win"
    srep["agent_update_key"] = rep["agent_update_key"]
    a.post("/api/v1/agent/report", json=srep)
    assert not db.query("SELECT id FROM jobs WHERE host_id = ?", (srv,))
    api.put("/api/v1/settings/clients", json={"auto_agent_update": False})
    db.execute("DELETE FROM jobs")
    b.post("/api/v1/agent/report", json=rep)
    assert not db.query("SELECT id FROM jobs")


def test_scheduled_job_waits_after_reconnect(app, client, api, web):
    """Client war offline, als ein Zeitplan-Job fällig wurde: nach dem Wiederkommen erst N Minuten warten."""
    db = app.state.db
    hid, a = agent(app, client, "pc-4711")
    a.post("/api/v1/agent/report", json=win11("pc-4711"))
    assert db.get_host(hid)["role"] == "client"
    now = int(time.time())
    # vor 2 Stunden zuletzt gesehen (zugeklappt), in der Pause wurde der Zeitplan fällig
    db.execute("UPDATE hosts SET last_seen = ?, online_since = ? WHERE id = ?", (now - 7200, now - 9000, hid))
    jid = db.create_job(hid, "refresh", {}, created_by="Zeitplan: Inventar")
    db.execute("UPDATE jobs SET created_at = ? WHERE id = ?", (now - 3600, jid))
    sofort = db.create_job(hid, "refresh", {}, created_by="admin", immediate=True)
    db.execute("UPDATE jobs SET created_at = ? WHERE id = ?", (now - 3600, sofort))
    page = web.get("/jobs").text
    assert "Client offline, läuft nach dem Wiederkommen" in page
    # wieder da: der Sofort-Auftrag geht raus, der Zeitplan-Job wartet 5 Minuten
    got = [j["id"] for j in a.get("/api/v1/agent/jobs").json()["jobs"]]
    assert got == [sofort]
    host = db.get_host(hid)
    assert host["online_since"] >= now
    assert "Client wieder online, startet um" in web.get("/jobs").text
    # 5 Minuten später: raus
    db.execute("UPDATE hosts SET online_since = ? WHERE id = ?", (now - 301, hid))
    assert [j["id"] for j in a.get("/api/v1/agent/jobs").json()["jobs"]] == [jid]
    # Job, der angelegt wurde, während der Client online war: sofort
    j2 = db.create_job(hid, "refresh", {}, created_by="Zeitplan: Inventar")
    assert [j["id"] for j in a.get("/api/v1/agent/jobs").json()["jobs"]] == [j2]
    # Einstellung 0 = sofort; ungültige Werte abgelehnt
    assert api.put("/api/v1/settings/clients", json={"reconnect_delay": 0}).json()["reconnect_delay"] == 0
    assert api.put("/api/v1/settings/clients", json={"reconnect_delay": 500}).status_code == 400
    assert "Nach dem Wiederkommen" in web.get("/settings/clients").text
    # kurze Pause (< 5 min) beginnt keine neue Verbindung
    db.execute("UPDATE hosts SET last_seen = ?, online_since = ? WHERE id = ?", (now - 60, now - 4000, hid))
    db.touch_host(hid)
    assert db.get_host(hid)["online_since"] == now - 4000
