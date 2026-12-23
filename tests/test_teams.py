"""Teams: Verantwortliche, Zuordnung direkt/über Gruppen, gezielte Meldungen."""

from conftest import enroll
from syschecker_server import notify, teams


def setup_notify(app, mode="both", slack=True):
    db = app.state.db
    cfg = notify.load_config(db)
    cfg["email"].update(enabled=True, host="smtp.invalid", recipients=["ops@firma.lan"])
    cfg["slack"].update(enabled=slack, webhook_url="https://hooks.example/global")
    cfg["route_mode"] = mode
    notify.save_config(db, cfg)
    mails, slacks, fail = [], [], set()

    def email(c, rcpts, subject, body, **kw):
        if "team" in fail and "netz@firma.lan" in rcpts:
            raise OSError("Team-Mailserver weg")
        mails.append((tuple(rcpts), subject))

    def slack_t(url, text):
        slacks.append((url, text))
    app.state.notifier.email_transport = email
    app.state.notifier.slack_transport = slack_t
    return mails, slacks, fail


def test_teams_assignment_and_routing(app, client, web, api):
    db = app.state.db
    rp = enroll(client, "rp-01")["host_id"]
    web01 = enroll(client, "web01")["host_id"]
    other = enroll(client, "db01")["host_id"]
    r = web.post("/teams", data={"name": "Netzwerk", "emails": "netz@firma.lan, noc@firma.lan",
                                 "slack_webhook": "https://hooks.example/netz"})
    assert "gespeichert" in r.text
    assert "Ungültige E-Mail" in web.post("/teams", data={"name": "X", "emails": "kaputt"}).text
    web.post("/teams", data={"name": "Web", "emails": "web@firma.lan"})
    net = teams.get_team(db, "Netzwerk")
    webteam = teams.get_team(db, "Web")
    # Gruppe -> Team, Host direkt -> Team (direkt gewinnt)
    web.post("/groups", data={"name": "Proxys", "hostnames": "rp-*"})
    gid = db.one("SELECT id FROM host_groups WHERE name = 'Proxys'")["id"]
    web.post(f"/groups/{gid}/team", data={"team": str(net["id"])})
    web.post(f"/hosts/{web01}/owner", data={"team": str(webteam["id"]), "contact": "Anna", "location": "RZ1 Rack 4"})
    tmap = teams.team_map(db)
    assert tmap[rp]["name"] == "Netzwerk" and tmap[rp]["via"] == "Gruppe Proxys"
    assert tmap[web01]["name"] == "Web" and tmap[web01]["via"] == "direkt" and other not in tmap
    assert db.get_host(web01)["location"] == "RZ1 Rack 4"
    page = web.get("/teams").text
    assert "rp-01" in page and "web01" in page and "db01" in page            # db01 unter „ohne Team“
    assert "Netzwerk (über Gruppe Proxys)" in web.get(f"/hosts/{rp}").text
    # Routing „beide“: global + Team
    mails, slacks, fail = setup_notify(app)
    n = app.state.notifier
    n.emit("job_failed", "rp-01: Job fehlgeschlagen", "", {"id": rp, "hostname": "rp-01"})
    n.emit("job_failed", "db01: Job fehlgeschlagen", "", {"id": other, "hostname": "db01"})
    assert n.deliver_pending() == 2
    rcpts = {m[0] for m in mails}
    assert ("ops@firma.lan",) in rcpts and ("netz@firma.lan", "noc@firma.lan") in rcpts
    team_mail = next(m for m in mails if m[0] == ("netz@firma.lan", "noc@firma.lan"))
    assert "rp-01" in team_mail[1] and "db01" not in team_mail[1]
    assert {u for u, _ in slacks} == {"https://hooks.example/global", "https://hooks.example/netz"}
    # nur Team: global bekommt rp-01 nicht mehr, Host ohne Team weiterhin global
    mails.clear()
    slacks.clear()
    cfg = notify.load_config(db)
    cfg["route_mode"] = "team"
    notify.save_config(db, cfg)
    n.emit("job_failed", "rp-01: wieder", "", {"id": rp, "hostname": "rp-01"})
    n.emit("job_failed", "db01: wieder", "", {"id": other, "hostname": "db01"})
    n.deliver_pending()
    glob = next(m for m in mails if m[0] == ("ops@firma.lan",))
    assert "db01" in glob[1] and "rp-01" not in glob[1]
    assert any("rp-01" in m[1] for m in mails if m[0][0] == "netz@firma.lan")
    # Team-Ziel fällt aus: nur dieses wird wiederholt
    mails.clear()
    fail.add("team")
    n.emit("job_failed", "rp-01: drittes", "", {"id": rp, "hostname": "rp-01"})
    n.deliver_pending()
    row = db.one("SELECT * FROM notifications ORDER BY id DESC LIMIT 1")
    assert row["status"] == "pending" and f"team:{net['id']}:slack" in row["done_channels"]
    fail.clear()
    n.deliver_pending()
    assert db.one("SELECT status FROM notifications WHERE id = ?", (row["id"],))["status"] == "sent"
    assert sum(1 for m in mails if m[0][0] == "netz@firma.lan") == 1
    # Einstellungsseite
    assert "nur an das zuständige Team" in web.get("/settings/notifications").text
    # API
    assert api.patch(f"/api/v1/hosts/{other}", json={"team": "Web", "location": "RZ2"}).status_code == 200
    assert teams.team_for_host(db, other)["name"] == "Web" and db.get_host(other)["location"] == "RZ2"
    assert api.patch(f"/api/v1/hosts/{other}", json={"team": "gibtsnicht"}).status_code == 400
    csv = web.get("/export/hosts.csv").content.decode("utf-8-sig")
    assert "Team;Ansprechpartner;Standort" in csv and "Anna" in csv
    # Team löschen entfernt Zuordnungen
    web.post(f"/teams/{net['id']}/delete")
    assert rp not in teams.team_map(db)


def test_team_members_extra_addresses_and_webhooks(app, client, web, api):
    db = app.state.db
    rp = enroll(client, "rp-01")["host_id"]
    from syschecker_server.security import hash_password
    db.create_user("anna", hash_password("anna-passwort-1"), "operator")
    db.create_user("bernd", hash_password("bernd-passwort-1"), "viewer")
    db.execute("UPDATE users SET email = 'anna@firma.lan' WHERE username = 'anna'")
    page = web.get("/teams?edit=new").text
    assert 'name="member_users" value="anna"' in page and "anna · anna@firma.lan" in page
    assert "bernd · keine E-Mail hinterlegt" in page and "+ Adresse hinzufügen" in page
    assert "+ Webhook hinzufügen" in page and 'id="tpl_hook"' in page and "Microsoft Teams" in page
    r = web.post("/teams", data={"name": "Netzwerk", "member_users": ["anna", "bernd"],
                                 "emails": ["noc@firma.lan", ""],
                                 "webhook_type": ["slack", "teams", "slack"],
                                 "webhook_url": ["https://hooks.example/netz", "https://teams.example/wf", ""]},
                 follow_redirects=False)
    assert "msg=" in r.headers["location"], r.headers["location"]
    t = teams.get_team(db, "Netzwerk")
    assert t["member_users"] == "anna,bernd" and t["emails"] == "noc@firma.lan"
    assert teams.webhooks(t) == [{"type": "slack", "url": "https://hooks.example/netz"},
                                 {"type": "teams", "url": "https://teams.example/wf"}]
    assert teams.recipients(db, t) == ["anna@firma.lan", "noc@firma.lan"]        # bernd: keine Adresse
    page = web.get(f"/teams?edit={t['id']}").text
    assert 'value="anna" checked' in page and 'value="noc@firma.lan"' in page and "https://teams.example/wf" in page
    # Adresse des Mitglieds ändert sich -> Team zieht mit; deaktiviert -> bekommt nichts
    db.execute("UPDATE users SET email = 'anna.neu@firma.lan' WHERE username = 'anna'")
    assert teams.recipients(db, t) == ["anna.neu@firma.lan", "noc@firma.lan"]
    db.execute("UPDATE users SET disabled = 1 WHERE username = 'anna'")
    assert teams.recipients(db, t) == ["noc@firma.lan"]
    db.execute("UPDATE users SET disabled = 0 WHERE username = 'anna'")
    assert "Benutzer gibt es nicht" in web.post("/teams", data={"name": "X", "member_users": ["gibtsnicht"]}).text
    assert "https://" in web.post("/teams", data={"name": "X", "webhook_type": ["teams"],
                                                  "webhook_url": ["http://unsicher"]}).text
    # Versand: Mitglieder + weitere Adressen per Mail, Slack und Microsoft Teams des Teams
    db.execute("UPDATE hosts SET team_id = ? WHERE id = ?", (t["id"], rp))
    mails, slacks, _ = setup_notify(app)
    sent = []
    app.state.notifier.transports["teams"] = lambda conf, subject, body, items: sent.append(conf["webhook_url"])
    n = app.state.notifier
    n.emit("job_failed", "rp-01: Job fehlgeschlagen", "", {"id": rp, "hostname": "rp-01"})
    n.deliver_pending()
    assert ("anna.neu@firma.lan", "noc@firma.lan") in {m[0] for m in mails}
    assert sent == ["https://teams.example/wf"]                  # Microsoft Teams des Teams (Standard-Ereignisse)
    assert "https://hooks.example/netz" in {u for u, _ in slacks}
    # API
    body = api.get("/api/v1/teams/Netzwerk").json()
    assert body["member_users"] == ["anna", "bernd"] and body["recipients"] == ["anna.neu@firma.lan", "noc@firma.lan"]
    assert {h["type"] for h in body["webhooks"]} == {"slack", "teams"}
    r = api.post("/api/v1/teams", json={"name": "API", "member_users": ["anna"], "webhooks": [
        {"type": "webhook", "url": "https://hook.example/x"}]})
    assert r.status_code in (200, 201), r.text
    assert api.post("/api/v1/teams", json={"name": "Y", "member_users": ["nein"]}).status_code == 400


def test_default_contact(app, client, web, api):
    """Ansprechpartner des Teams gilt für Hosts ohne eigenen – auch über Gruppen, ohne in den Host kopiert zu werden."""
    db = app.state.db
    a, b, c = (enroll(client, n)["host_id"] for n in ("web01", "rp-01", "db01"))
    web.post("/teams", data={"name": "Web", "contact": "Anna Muster, Tel. 42"})
    t = teams.get_team(db, "Web")
    assert t["contact"] == "Anna Muster, Tel. 42" and "Anna Muster" in web.get("/teams").text
    api.put(f"/api/v1/hosts/{a}/owner", json={"team": "Web"})
    gid = api.post("/api/v1/groups", json={"name": "Proxys", "rules": {"hostnames": ["rp-*"]}}).json()["id"]
    api.put(f"/api/v1/groups/{gid}/team", json={"team": "Web"})
    for hid in (a, b):
        o = api.get(f"/api/v1/hosts/{hid}/owner").json()
        assert (o["contact"], o["effective_contact"]) == ("", "Anna Muster, Tel. 42")
        page = web.get(f"/hosts/{hid}").text
        assert "Anna Muster, Tel. 42 <span" in page and "(vom Team)" in page
    assert api.get(f"/api/v1/hosts/{c}/owner").json()["effective_contact"] == ""
    # eigener gewinnt
    api.put(f"/api/v1/hosts/{b}/owner", json={"contact": "Ben Beispiel"})
    assert api.get(f"/api/v1/hosts/{b}/owner").json()["effective_contact"] == "Ben Beispiel"
    assert "(vom Team)" not in web.get(f"/hosts/{b}").text
    # Inventar: wirksamer Wert in Liste und CSV; der wieder eingelesene Export schreibt die Vorgabe nicht fest
    db.execute("UPDATE hosts SET last_report = last_seen")
    listing = web.get("/inventory.csv").content.decode("utf-8-sig")
    assert "Anna Muster, Tel. 42" in listing and "Ben Beispiel" in listing
    from syschecker_server import export, inventory
    inventory.import_csv(db, listing, "admin")
    assert db.get_host(a)["contact"] == "" and db.get_host(b)["contact"] == "Ben Beispiel"
    header, rows = export.dataset(db, "hosts")
    assert {r[0]: r[header.index("Ansprechpartner")] for r in rows}["web01"] == "Anna Muster, Tel. 42"
    # Wechsel gilt sofort; PUT ohne contact (ältere App) lässt ihn stehen, leer entfernt ihn
    assert api.put(f"/api/v1/teams/{t['id']}", json={"name": "Web", "contact": "Cem Neu"}).json()["contact"] == "Cem Neu"
    assert api.get(f"/api/v1/hosts/{a}/owner").json()["effective_contact"] == "Cem Neu"
    assert api.put(f"/api/v1/teams/{t['id']}", json={"name": "Web"}).json()["contact"] == "Cem Neu"
    web.post("/teams", data={"id": str(t["id"]), "name": "Web", "contact": ""})
    assert api.get(f"/api/v1/hosts/{a}/owner").json()["effective_contact"] == ""
