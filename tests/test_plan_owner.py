"""Verantwortlich im Bauplan: Team, Ansprechpartner, Standort, Notiz für jede Maschine des Bauplans."""

from conftest import enroll
from syschecker_server.api import queue_initial_plan_jobs
from test_plans import create_plan, plan_form


def team(api, name="Web"):
    r = api.post("/api/v1/teams", json={"name": name, "emails": ["web@example.org"]})
    assert r.status_code in (200, 201), r.text
    return r.json()["id"]


def test_owner_from_plan_form_goes_to_new_machine(app, web, api, client):
    db = app.state.db
    tid = team(api)
    assert 'id="verantwortlich"' in web.get("/plans/new").text and ">Web<" in web.get("/plans/new").text
    pid = create_plan(web, hostname="web07", owner_team=str(tid), owner_contact="Anna Muster, Tel. 42",
                      owner_location="RZ1, Rack 4", owner_notes="Shop-Frontend")
    plan = db.get_plan(pid)["plan"]
    assert plan["owner"] == {"team": tid, "contact": "Anna Muster, Tel. 42", "location": "RZ1, Rack 4",
                             "notes": "Shop-Frontend"}
    page = web.get(f"/plans/{pid}").text
    assert "Verantwortlich" in page and "Anna Muster, Tel. 42" in page and "Web" in page
    # Maschine meldet sich -> Werte am Host
    hid = enroll(client, "web07")["host_id"]
    queue_initial_plan_jobs(db, pid, hid)
    host = db.get_host(hid)
    assert (host["team_id"], host["contact"], host["location"], host["notes"]) == \
        (tid, "Anna Muster, Tel. 42", "RZ1, Rack 4", "Shop-Frontend")
    assert "Verantwortlich aus dem Bauplan übernommen: Team Web, Ansprechpartner, Standort, Notiz" in db.get_plan(pid)["log"]
    assert "Anna Muster" in web.get(f"/hosts/{hid}").text
    # Bearbeiten des Bauplans eines verbundenen Hosts: nur gesetzte Felder ändern sich
    db.execute("UPDATE host_plans SET host_id = ? WHERE id = ?", (hid, pid))
    r = web.post("/plans", data=plan_form(plan_id=str(pid), hostname="web07", owner_location="RZ2"),
                 follow_redirects=False)
    assert r.status_code == 303
    host = db.get_host(hid)
    assert host["location"] == "RZ2" and host["contact"] == "Anna Muster, Tel. 42" and host["team_id"] == tid


def test_owner_via_api_and_series(app, api):
    db = app.state.db
    tid = team(api, "Datenbank")
    body = {"method": "iso", "profile": "ubuntu-24.04", "network": {"ipv4": {"mode": "dhcp"}},
            "series": {"name": "db", "count": 2}, "owner": {"team": "Datenbank", "contact": "DB-Team"}}
    r = api.post("/api/v1/plans", json=body)
    assert r.status_code == 200, r.text
    for p in r.json()["plans"]:                                   # jede Maschine der Serie
        assert db.get_plan(p["plan_id"])["plan"]["owner"] == {"team": tid, "contact": "DB-Team"}
    assert api.get(f"/api/v1/plans/{r.json()['plan_id']}").json()["owner_team"] == "Datenbank"
    body["owner"] = {"team": "gibtsnicht"}
    r = api.post("/api/v1/plans", json=body)
    assert r.status_code == 400 and "Team „gibtsnicht“ gibt es nicht" in r.json()["detail"]
    assert api.post("/api/v1/plans", json=dict(body, owner="falsch")).status_code == 400
