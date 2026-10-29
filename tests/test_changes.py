"""Änderungsaufträge: NTP/DNS/Benutzer nachträglich auf mehreren Hosts, mit Protokoll."""

from fastapi.testclient import TestClient

from conftest import enroll, make_report


def agent_for(app, client, name, ip):
    creds = enroll(client, name)
    a = TestClient(app)
    a.headers["Authorization"] = f"Bearer {creds['agent_token']}"
    rep = make_report(name)
    rep["net"] = {"interfaces": [{"name": "eth0", "mac": "52:54:00:aa:bb:0" + ip[-1], "addresses": [
        {"family": "inet", "address": ip, "prefix": 24, "scope": "global", "dynamic": True}]}],
        "routes": [], "listening": [], "dns": {"servers": ["10.0.0.1"], "search": []}}
    assert a.post("/api/v1/agent/report", json=rep).status_code == 200
    return creds["host_id"], a


def jobs_of(db, hid):
    return [j["type"] for j in db.query("SELECT type FROM jobs WHERE host_id = ? ORDER BY id", (hid,))]


def test_change_task_with_protocol(app, client, web):
    db = app.state.db
    a_id, a = agent_for(app, client, "app01", "10.0.0.5")
    b_id, _ = agent_for(app, client, "app02", "10.0.0.6")
    # app01 hat einen Soll-Zustand (DHCP), app02 nicht
    r = web.post("/plans", data={"hostname": "app01", "profile": "ubuntu-24.04", "method": "agent", "host_id": a_id,
                                 "net_mode": "direct", "ipv4_mode": "dhcp", "ipv6_mode": "auto"},
                 follow_redirects=False)
    assert r.status_code == 303
    assert "app01" in web.get(f"/changes/new?host_id={a_id}").text
    assert "Änderung mit Protokoll" in web.get(f"/hosts/{a_id}").text
    assert "Neue Änderung" in web.get(f"/hosts/{a_id}?tab=accounts").text

    # Fehler: nichts ausgewählt / keine Hosts
    assert "Mindestens eine Änderung" in web.post("/changes", data={"target": "hosts", "host_ids": [a_id]}).text
    assert "Keine Hosts" in web.post("/changes", data={"target": "hosts", "do_time": "1",
                                                       "ntp_servers": "10.0.0.1"}).text

    r = web.post("/changes", data={
        "title": "Interner Zeitserver + Admin", "note": "CHG-1: öffentliches NTP gesperrt", "target": "hosts",
        "host_ids": [a_id, b_id], "do_time": "1", "ntp_servers": "10.0.0.1", "timezone": "Europe/Berlin",
        "do_dns": "1", "dns": "10.0.0.53", "search": "intern", "do_users": "1", "e0_name": "anna",
        "e0_password": "geheim123", "e0_sudo": "1", "e0_sshpw": "on", "save_desired": "1"}, follow_redirects=False)
    assert r.status_code == 303, r.text
    cid = int(r.headers["location"].rsplit("/", 1)[1])
    # alter Agent: vor der Netzwerkänderung zuerst signiert aktualisieren (MAC-Bindung ab 0.11.7)
    assert jobs_of(db, a_id) == ["time_set", "agent_update", "network_apply", "user_edit", "ssh_password"]
    assert jobs_of(db, b_id) == ["time_set", "user_edit", "ssh_password"]           # DNS übersprungen
    plan = db.plan_for_host(a_id)["plan"]
    assert plan["ntp_servers"] == ["10.0.0.1"] and plan["network"]["dns"] == ["10.0.0.53"]
    assert [u["name"] for u in plan["users"]] == ["anna"]
    assert "$6$" not in db.one("SELECT actions_json FROM changes WHERE id = ?", (cid,))["actions_json"]

    page = web.get(f"/changes/{cid}").text
    assert "Interner Zeitserver + Admin" in page and "übersprungen" in page and "CHG-1" in page
    assert "Benutzer anna anlegen/bearbeiten (Passwort neu gesetzt; sudo an; SSH mit Passwort an)" in page
    assert "läuft" in page

    # Agent arbeitet die Jobs von app01 ab
    for j in a.get("/api/v1/agent/jobs").json()["jobs"]:
        out = "chrony: NTP-Server 10.0.0.1\nsynchronisiert: ja\n" if j["type"] == "time_set" else "ok\n"
        a.post(f"/api/v1/agent/jobs/{j['id']}", json={"status": "success", "exit_code": 0, "output": out})
    md = web.get(f"/changes/{cid}/protokoll.md")
    assert md.status_code == 200 and "attachment" in md.headers["content-disposition"]
    text = md.text
    assert text.startswith("# Änderung #%d: Interner Zeitserver + Admin" % cid)
    assert "## Anlass" in text and "CHG-1" in text and "### app01" in text and "### app02" in text
    assert "**erledigt**" in text and "synchronisiert: ja" in text
    assert "**übersprungen** – kein Soll-Zustand mit Netzwerk" in text and "$6$" not in text
    listing = web.get("/changes").text
    assert "Interner Zeitserver + Admin" in listing and "läuft" in listing         # app02 noch offen


def test_change_by_profile_keeps_existing_ssh_password_users(app, client, web):
    db = app.state.db
    a_id, _ = agent_for(app, client, "web01", "10.0.0.7")
    db.update_host_meta(a_id, profile="ubuntu-24.04", tags="")
    web.post("/plans", data={"hostname": "web01", "profile": "ubuntu-24.04", "method": "agent", "host_id": a_id,
                             "net_mode": "direct", "ipv4_mode": "dhcp", "ipv6_mode": "auto",
                             "u0_name": "bob", "u0_password": "geheim123", "u0_sshpw": "1"})
    r = web.post("/changes", data={"target": "profile", "profile": "ubuntu-24.04", "do_users": "1",
                                   "e0_name": "anna", "e0_password": "geheim123", "e0_sshpw": "on"},
                 follow_redirects=False)
    assert r.status_code == 303, r.text
    job = db.query("SELECT params_json FROM jobs WHERE host_id = ? AND type = 'ssh_password'", (a_id,))[-1]
    assert '"users": ["bob", "anna"]' in job["params_json"]                  # bob bleibt freigeschaltet
    assert "Benutzer ändern" in web.get(r.headers["location"]).text          # Titel automatisch


def test_existing_host_static_ip_takes_profile_dns(app, client, web):
    # Soll-Zustand einer bestehenden Maschine mit statischer IP, DNS-Feld leer: DNS-Server kommen aus dem Profil
    db = app.state.db
    hid, _ = agent_for(app, client, "web09", "10.0.0.9")
    prof = db.get_profile("ubuntu-24.04")
    db.save_profile(dict(prof, install=dict(prof["install"], dns=["10.0.0.53"])))
    form = {"hostname": "web09", "profile": "ubuntu-24.04", "method": "agent", "host_id": hid, "net_mode": "direct",
            "iface": "eth0", "ipv4_mode": "static", "ipv4_address": "10.0.0.9/24", "ipv4_gateway": "10.0.0.1",
            "ipv6_mode": "auto"}
    r = web.post("/plans", data=form, follow_redirects=False)
    assert r.status_code == 303, r.text
    assert db.plan_for_host(hid)["plan"]["network"]["dns"] == ["10.0.0.53"]
    # bei DHCP bleibt der Soll-Zustand ohne DNS (kommt vom DHCP)
    r = web.post("/plans", data=dict(form, ipv4_mode="dhcp", ipv4_address="", ipv4_gateway="",
                                     plan_id=db.plan_for_host(hid)["id"]), follow_redirects=False)
    assert r.status_code == 303 and db.plan_for_host(hid)["plan"]["network"]["dns"] == []
