"""Teams automatisch zuordnen (teamrules.py) und Verantwortung auf allen Maschinen-Seiten."""

import json

import pytest

from conftest import enroll
from syschecker_server import teamrules, teams


def _hosts(app, client):
    db = app.state.db
    ids = {n: enroll(client, n)["host_id"] for n in ("nb-ber-01", "nb-ber-02", "mac-07", "srv01", "pve1")}
    for n in ("nb-ber-01", "nb-ber-02", "mac-07"):
        db.execute("UPDATE hosts SET role = 'client' WHERE id = ?", (ids[n],))
    db.execute("UPDATE hosts SET os_id = 'windows', primary_ip = '192.0.2.10' WHERE id = ?", (ids["nb-ber-01"],))
    db.execute("UPDATE hosts SET os_id = 'windows', tags = 'Technik' WHERE id = ?", (ids["nb-ber-02"],))
    db.execute("UPDATE hosts SET os_id = 'macos' WHERE id = ?", (ids["mac-07"],))
    db.execute("UPDATE hosts SET pve_node = 1 WHERE id = ?", (ids["pve1"],))
    return db, ids


def _team(db, name):
    return teams.save(db, teams.clean({"name": name, "contact": f"Kontakt {name}"}))


def test_rules_order_and_precedence(app, client):
    db, ids = _hosts(app, client)
    it, berlin, own = _team(db, "IT-Support"), _team(db, "Berlin"), _team(db, "Eigen")
    def names():
        return {h: t["name"] for h, i in ids.items() if (t := teams.team_map(db).get(i))}
    default = teamrules.save(db, it, teamrules.clean({"roles": ["client"]}))
    assert names() == {"nb-ber-01": "IT-Support", "nb-ber-02": "IT-Support", "mac-07": "IT-Support"}
    ber = teamrules.save(db, berlin, teamrules.clean({"roles": ["client"], "names": [r"^NB-ber-\d{2}$"]}))
    assert names()["nb-ber-01"] == "IT-Support"                     # die erste passende gilt
    teamrules.move(db, ber, -1)
    assert [r["id"] for r in teamrules.list_rules(db)] == [ber, default]
    assert names() == {"nb-ber-01": "Berlin", "nb-ber-02": "Berlin", "mac-07": "IT-Support"}
    assert teams.team_map(db)[ids["mac-07"]]["via"] == "Regel Clients"
    # neue Maschine: sofort dabei, nichts wird in die Maschine geschrieben
    new = enroll(client, "nb-ber-03")["host_id"]
    db.execute("UPDATE hosts SET role = 'client' WHERE id = ?", (new,))
    assert teams.team_for_host(db, new)["name"] == "Berlin" and db.get_host(new)["team_id"] is None
    # direkt eingetragen und Gruppe gehen vor
    db.execute("UPDATE hosts SET team_id = ? WHERE id = ?", (own, ids["mac-07"]))
    assert names()["mac-07"] == "Eigen"
    teams.delete(db, it)
    assert [r["team"] for r in teamrules.list_rules(db)] == ["Berlin"]


@pytest.mark.parametrize("rules, hit", [
    ({"systems": ["macos"]}, {"mac-07"}), ({"tags": ["technik"]}, {"nb-ber-02"}),
    ({"networks": ["192.0.2.0/24"]}, {"nb-ber-01"}), ({"names": ["^mac-", "^srv"]}, {"mac-07", "srv01"}),
    ({"systems": ["windows"], "tags": ["technik"]}, {"nb-ber-02"}), ({"roles": ["server"]}, {"srv01", "pve1"})])
def test_rule_criteria(app, client, rules, hit):
    db, _ = _hosts(app, client)
    db.execute("UPDATE hosts SET primary_ip = '198.51.100.1' WHERE hostname != 'nb-ber-01'")
    r = teamrules.clean(rules)
    assert {h["hostname"] for h in db.list_hosts() if teamrules.matches(h, r)} == hit


@pytest.mark.parametrize("bad", [
    {}, {"roles": ["x"]}, {"systems": ["beos"]}, {"names": ["("]}, {"names": ["(a+)+$"]}, {"names": ["(a|aa)*$"]},
    {"names": [".*.*.*.*.*x"]}, {"names": ["a?a?a?a?a?a"]}, {"names": ["a" * 201]}, {"networks": ["intern"]}])
def test_rule_validation(bad):
    with pytest.raises(ValueError):
        teamrules.clean(bad)


def test_rules_in_web_and_api(app, client, web, api):
    db, ids = _hosts(app, client)
    _team(db, "IT-Support")
    assert "Neue Regel" in web.get("/teams?rule=new").text
    d = web.post("/teams/rules/preview", data={"roles": "client", "names": ["^nb-", ""]}).json()
    assert d["count"] == 2 and "nb-ber-01" in d["hosts"]
    assert "gültiger" in web.post("/teams/rules/preview", data={"names": "("}).json()["error"]
    t = teams.get_team(db, "IT-Support")
    assert "Regel gespeichert" in web.post("/teams/rules", data={"team": t["id"], "roles": "client"}).text
    page = web.get("/teams").text
    assert "Automatische Zuordnung" in page and "gilt gerade für 3 Maschinen" in page
    assert "Team auswählen" in web.post("/teams/rules", data={"roles": "client"}).text
    r = api.post("/api/v1/team-rules", json={"team": "IT-Support", "names": ["^srv"]})
    assert r.status_code == 200 and r.json()["text"] == "Name ^srv", r.text
    first, second = [x["id"] for x in api.get("/api/v1/team-rules").json()]
    assert [x["id"] for x in api.put("/api/v1/team-rules/order", json={"ids": [second]}).json()] == [second, first]
    assert api.put(f"/api/v1/team-rules/{first}", json={"team": "IT-Support", "names": ["("]}).status_code == 400
    assert api.get(f"/api/v1/hosts/{ids['srv01']}/owner").json()["effective_team"]["via"] == "Regel Name ^srv"
    assert api.delete(f"/api/v1/team-rules/{second}").json() == {"ok": True}
    assert api.delete(f"/api/v1/team-rules/{second}").status_code == 404
    web.post(f"/teams/rules/{first}/delete")
    assert teamrules.list_rules(db) == []


@pytest.mark.parametrize("name, os_id", [("mac-07", "macos"), ("nb-ber-01", "windows"), ("pve1", ""), ("mac-07", "ios")])
def test_owner_and_tags_on_every_host_page(app, client, web, name, os_id):
    db, ids = _hosts(app, client)
    hid = ids[name]
    if os_id:
        facts = json.dumps({"mobile": {"battery_level": 0.5}}) if os_id == "ios" else "{}"
        db.execute("UPDATE hosts SET os_id = ?, facts_json = ? WHERE id = ?", (os_id, facts, hid))
    t = _team(db, "Haustechnik")
    page = web.get(f"/hosts/{hid}").text
    for part in ("Verantwortlich", 'id="dlg-owner"', 'id="dlg-assign"', "Haustechnik"):
        assert part in page, part
    web.post(f"/hosts/{hid}/owner", data={"team": t, "contact": "", "location": "Raum 2", "notes": ""})
    r = web.post(f"/hosts/{hid}/meta", data={"profile": "", "tags": ["leihgeraet"]})
    assert r.status_code == 200
    page = web.get(f"/hosts/{hid}").text
    assert "Kontakt Haustechnik" in page and "Raum 2" in page and "leihgeraet" in page
    assert db.get_host(hid)["team_id"] == t


def test_team_in_inventory(app, client, web, api):
    db, ids = _hosts(app, client)
    t = _team(db, "Haustechnik")
    assert api.patch(f"/api/v1/hosts/{ids['mac-07']}/asset", json={"team": "Haustechnik"}).json()["team"] == "Haustechnik"
    assert api.patch(f"/api/v1/hosts/{ids['mac-07']}/asset", json={"location": "R1"}).status_code == 200
    assert db.get_host(ids["mac-07"])["team_id"] == t               # weggelassen = unverändert
    assert api.patch(f"/api/v1/hosts/{ids['mac-07']}/asset", json={"team": "gibtsnicht"}).status_code == 400
    web.post(f"/inventory/{ids['mac-07']}/asset", data={"team": ""})
    assert db.get_host(ids["mac-07"])["team_id"] is None


def test_inventory_distribution(app, client, web):
    from syschecker_server.web_inventory_list import _dist
    row = {"os": "Ubuntu", "kind": "VM", "vendor": "QEMU", "model": "Standard PC"}
    macs = [dict(row, os=f"System {i}", kind="Notebook", vendor="Beispiel", model=f"M{i}") for i in range(8)]
    systems, models = _dist([row, dict(row, model="anderes")] + macs)
    assert models["rows"][0]["label"] == "Virtuelle Maschinen" and models["rows"][0]["n"] == 2
    assert len(systems["rows"]) == 6 and systems["rows"][-1]["label"] == "4 weitere" and systems["distinct"] == 9
    db, _ = _hosts(app, client)
    db.execute("UPDATE hosts SET last_report = 1, os_pretty = 'Ubuntu 24.04'")
    page = web.get("/inventory").text
    assert page.index("Betriebssysteme") < page.index("filterbar")
