"""Hostgruppen nach Regeln."""

import re
from fastapi.testclient import TestClient

from conftest import enroll, make_report
from syschecker_server import groups


def host(app, client, name, packages=(), tags="", services=()):
    creds = enroll(client, name)
    a = TestClient(app)
    a.headers["Authorization"] = f"Bearer {creds['agent_token']}"
    rep = make_report(name)
    rep["packages"] = rep["packages"] + [{"name": p, "version": "1.0", "arch": "amd64"} for p in packages]
    rep["services"] = [{"name": s, "enabled": "enabled", "active": "active", "sub": "running"} for s in services]
    a.post("/api/v1/agent/report", json=rep)
    if tags:
        app.state.db.update_host_meta(creds["host_id"], tags=tags)
    return creds["host_id"]


def test_group_rules_and_pages(app, client, web, api):
    h1 = host(app, client, "rp-01", packages=["haproxy"], tags="prod")
    h2 = host(app, client, "rp-02", packages=["haproxy"], tags="test")
    h3 = host(app, client, "web01", services=["nginx.service"], tags="prod")
    host(app, client, "db01", packages=["postgresql-16"])
    r = web.post("/groups", data={"name": "Reverse-Proxys", "packages": "haproxy\nnginx", "only_tags": "prod"},
                 follow_redirects=False)
    assert "msg=" in r.headers["location"]
    g = groups.get_group(app.state.db, "Reverse-Proxys")
    assert {h["id"] for h in groups.members(app.state.db, g)} == {h1, h3}       # h2: kein Tag prod
    web.post("/groups", data={"name": "Proxys per Name", "hostnames": "rp-*", "exclude_hosts": "rp-02"})
    assert [h["hostname"] for h in groups.members(app.state.db, groups.get_group(app.state.db, "Proxys per Name"))] \
        == ["rp-01"]
    assert "rp-01" in web.get("/groups").text and "Reverse-Proxys" in web.get(f"/hosts/{h1}").text
    data = api.get("/api/v1/groups").json()
    assert {d["name"] for d in data} == {"Reverse-Proxys", "Proxys per Name"}
    r = web.post("/groups", data={"name": "leer"}, follow_redirects=False)
    assert "err=" in r.headers["location"]
    assert h2


def test_group_form_choices_preview_and_team(app, client, web):
    h1 = host(app, client, "rp-01", packages=["haproxy"], tags="prod,proxy")
    host(app, client, "web01", tags="prod")
    db = app.state.db
    team = web.post("/teams", data={"name": "Netzwerk", "emails": "netz@example.org"}, follow_redirects=False)
    assert team.status_code == 303
    page = web.get("/groups?edit=new").text
    # Mehrfachauswahl als Chips/Häkchenliste statt Strg-Klick-Listen
    assert 'name="tags" value="proxy"' in page and 'class="chip"' in page
    assert not re.search(r"<select[^>]*\bmultiple\b", page)                    # Chips statt Mehrfachauswahl
    assert 'name="os" value="ubuntu"' in page and "Ubuntu (alle Versionen)" in page
    assert 'class="picklist"' in page and 'name="hosts" value="rp-01"' in page
    assert "Wer gehört dazu?" in page and "Einschränken (optional)" in page
    # Vorschau: noch nicht gespeicherte Regeln
    r = web.post("/groups/preview", data={"tags": "proxy"})
    assert r.json() == {"count": 1, "hosts": ["rp-01"]}
    r = web.post("/groups/preview", data={"tags": ["prod"], "exclude_hosts": ["web01"]})
    assert r.json()["hosts"] == ["rp-01"]
    assert web.post("/groups/preview", data={}).json()["count"] == 0
    # Speichern: Chips + Zusatz-Tag + Häkchenliste + Team
    tid = db.one("SELECT id FROM teams WHERE name = 'Netzwerk'")["id"]
    r = web.post("/groups", data={"name": "Proxys", "tags": ["proxy"], "tags_extra": "lb, edge",
                                  "hosts": ["web01"], "os": ["ubuntu 24.04"], "team": str(tid)},
                 follow_redirects=False)
    assert "msg=" in r.headers["location"], r.headers["location"]
    g = groups.get_group(db, "Proxys")
    assert g["rules"]["tags"] == ["proxy", "lb", "edge"] and g["rules"]["hosts"] == ["web01"]
    assert g["rules"]["os"] == ["ubuntu 24.04"] and g["team_id"] == tid
    page = web.get(f"/groups?edit={g['id']}").text
    assert 'value="proxy" checked' in page and 'value="web01" checked' in page and 'value="lb" checked' in page
    assert h1
