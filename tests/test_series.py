"""Serien-Baupläne: Präfix + Name + laufende Nummer (lxws01, lxws02 …), IPs aus einem Bereich, weitere Hosts."""

import json
import shutil
import time
from urllib.parse import unquote

import pytest

from conftest import enroll
from fake_pve import FakePve
from syschecker_server import hostplan, series
from test_plans import configure_pve, plan_form


@pytest.fixture
def pve(tmp_path):
    if not shutil.which("openssl"):
        pytest.skip("openssl fehlt")
    f = FakePve(tmp_path)
    yield f
    f.close()


SERIES = {"name_mode": "series", "s_prefix": "lx", "s_name": "ws", "s_digits": "2", "ipv4_address": "10.0.10.20",
          "ipv4_netmask": "/24", "ipv4_range_end": "10.0.10.29", "ipv4_gateway": "10.0.10.1"}


def _wait(db, ids):
    for _ in range(200):
        if all(db.get_plan(i)["status"] not in ("geplant", "wird erstellt") for i in ids):
            return
        time.sleep(0.05)


def test_normalize():
    assert series.normalize({"name": "WS"}) == {"prefix": "lx", "name": "ws", "digits": 2, "count": 1, "start": 0, "ip_end": ""}
    assert series.normalize({"name": "dc"}, os_name="windows")["prefix"] == "win"
    assert series.normalize({"name": ""}) is None
    for bad, msg in (({"name": "ws", "prefix": "L X"}, "Präfix"), ({"name": "-ws"}, "Name"),
                     ({"name": "ws", "digits": 9}, "Stellen"), ({"name": "ws", "count": 99}, "50"),
                     ({"name": "ws", "start": 100}, "1 bis 99"), ({"name": "ws", "start": -1}, "1 bis 99"),
                     ({"name": "ws", "ip_end": "kaputt"}, "IPv4")):
        with pytest.raises(hostplan.PlanError, match=msg):
            series.normalize(bad)
    with pytest.raises(hostplan.PlanError, match="eigene MAC"):
        series.normalize({"name": "ws"}, method="pxe")
    assert series.hostname({"prefix": "lx", "name": "ws", "digits": 2}, 3) == "lxws03"


def test_series_from_form_with_ip_range(app, web, pve):
    db = app.state.db
    configure_pve(web, pve)
    r = web.post("/plans", data=plan_form(hostname="belegt01", ipv4_address="10.0.10.21"), follow_redirects=False)
    assert r.status_code == 303                                          # .21 ist schon vergeben
    page = web.get("/plans/new").text
    assert 'name="name_mode"' in page and 'name="s_prefix"' in page and 'name="ipv4_range_end"' in page
    prev = web.get("/plans/series-preview?prefix=lx&name=ws&count=2&ip_start=10.0.10.20&ip_end=10.0.10.29").json()
    assert [i["hostname"] for i in prev["items"]] == ["lxws01", "lxws02"]
    r = web.post("/plans", data=plan_form(method="proxmox", px_node="pve1", px_template="9000", hostname="",
                                          s_count="3", **SERIES), follow_redirects=False)
    assert r.status_code == 303 and "3 Hosts der Serie angelegt" in unquote(r.headers["location"]), r.text[:3000]
    rows = sorted((r for r in db.list_plans() if r["plan"].get("series")), key=lambda r: r["hostname"])
    assert [r["hostname"] for r in rows] == ["lxws01", "lxws02", "lxws03"]
    ips = [r["plan"]["network"]["ipv4"]["address"] for r in rows]
    assert ips == ["10.0.10.20/24", "10.0.10.22/24", "10.0.10.23/24"]
    assert rows[0]["plan"]["series"] == {"prefix": "lx", "name": "ws", "digits": 2, "number": 1,
                                         "ip_start": "10.0.10.20", "ip_end": "10.0.10.29"}
    _wait(db, [r["id"] for r in rows])
    vmids = [db.get_plan(r["id"])["plan"]["proxmox"].get("vmid") for r in rows]
    assert all(vmids) and len(set(vmids)) == 3, vmids                    # parallel gebaut, keine VMID doppelt
    # Bauplan-Seite: Serie und „Weitere Hosts“
    page = web.get(f"/plans/{rows[0]['id']}").text
    assert "Serie <strong>lxws</strong>" in page and 'id="dlg-more"' in page
    r = web.post(f"/plans/{rows[0]['id']}/more", data={"count": "2"}, follow_redirects=False)
    assert r.status_code == 303 and "lxws04, lxws05" in unquote(r.headers["location"])
    more = {r["hostname"]: r for r in db.list_plans() if r["hostname"] in ("lxws04", "lxws05")}
    assert more["lxws04"]["plan"]["series"]["number"] == 4 and not more["lxws04"]["plan"]["proxmox"].get("vmid") \
        or more["lxws04"]["plan"]["proxmox"]["vmid"] not in vmids
    taken = set(ips)
    assert {m["plan"]["network"]["ipv4"]["address"] for m in more.values()}.isdisjoint(taken)
    _wait(db, [m["id"] for m in more.values()])
    # Bereich zu klein: nichts wird angelegt, Eingaben bleiben
    n = len(db.list_plans())
    r = web.post("/plans", data=plan_form(method="proxmox", px_node="pve1", px_template="9000", hostname="",
                                          s_count="9", **SERIES))
    assert "IP-Bereich 10.0.10.20–10.0.10.29 reicht nicht – nur noch 4 Adressen frei" in r.text and 'value="ws"' in r.text
    assert len(db.list_plans()) == n
    # Bearbeiten behält die Serie
    pid = rows[1]["id"]
    assert "Teil der Serie" in web.get(f"/plans/{pid}/edit").text


def test_series_api_iso(app, api):
    db = app.state.db
    body = {"method": "iso", "profile": "ubuntu-24.04", "network": {"ipv4": {"mode": "dhcp"}},
            "series": {"name": "db", "count": 2}}
    r = api.post("/api/v1/plans", json=body)
    assert r.status_code == 200, r.text
    d = r.json()
    assert [p["hostname"] for p in d["plans"]] == ["lxdb01", "lxdb02"] and d["plan_id"] == d["plans"][0]["plan_id"]
    assert all(p["enroll_token"] for p in d["plans"])
    assert api.get("/api/v1/plans/series/preview?name=db").json()[0]["hostname"] == "lxdb03"
    r = api.post(f"/api/v1/plans/{d['plan_id']}/more", json={"count": 1})
    assert r.status_code == 200 and r.json()["hostname"] == "lxdb03"
    assert db.get_plan(r.json()["plan_id"])["plan"]["series"]["number"] == 3
    # feste IPv4 ohne Bereich bei mehreren: abgelehnt
    body = {"method": "iso", "profile": "ubuntu-24.04", "series": {"name": "app", "count": 2},
            "network": {"ipv4": {"mode": "static", "address": "10.0.10.40/24", "gateway": "10.0.10.1"}}}
    r = api.post("/api/v1/plans", json=body)
    assert r.status_code == 400 and "IP-Bereich angeben" in r.json()["detail"]
    single = api.post("/api/v1/plans", json={"hostname": "einzeln01", "method": "iso", "profile": "ubuntu-24.04",
                                             "network": {"ipv4": {"mode": "dhcp"}}})
    assert single.status_code == 200 and "plans" not in single.json()
    assert api.post(f"/api/v1/plans/{single.json()['plan_id']}/more", json={}).status_code == 400


def test_edit_series_plan_and_linked_plan_keeps_method(app, web, client):
    db = app.state.db
    form = dict(SERIES, ipv4_range_end="10.0.10.49")
    r = web.post("/plans", data=plan_form(method="iso", hostname="", s_count="2", **form), follow_redirects=False)
    assert r.status_code == 303, r.text[:2000]
    rows = {r["hostname"]: r for r in db.list_plans()}
    pid = rows["lxws01"]["id"]
    page = web.get(f"/plans/{pid}/edit").text
    assert 'name="name_mode"' in page and 'name="s_number"' in page and 'value="ws"' in page
    assert 'name="s_ip_start" value="10.0.10.20"' in page and 'name="s_ip_end" value="10.0.10.49"' in page
    base = plan_form(plan_id=str(pid), method="iso", hostname="", name_mode="series", s_prefix="lx", s_name="ws",
                     s_digits="2", s_ip_start="10.0.10.20", s_ip_end="10.0.10.49", ipv4_address="10.0.10.20",
                     ipv4_netmask="/24", ipv4_gateway="10.0.10.1")
    # Nummer ändern -> neuer Hostname, Serie bleibt
    r = web.post("/plans", data=dict(base, s_number="7"), follow_redirects=False)
    assert r.status_code == 303, r.text[:2000]
    row = db.get_plan(pid)
    assert row["hostname"] == "lxws07" and row["plan"]["series"]["number"] == 7
    # schon vergebener Name (lxws02) -> abgelehnt, Eingaben bleiben
    r = web.post("/plans", data=dict(base, s_number="2"))
    assert "lxws02 ist schon vergeben" in r.text and 'value="ws"' in r.text
    # leere Nummer -> bisherige bleibt
    web.post("/plans", data=dict(base, s_number=""), follow_redirects=False)
    assert db.get_plan(pid)["hostname"] == "lxws07"
    # IP-Bereich halb angegeben -> abgelehnt
    assert "Anfang und Ende" in web.post("/plans", data=dict(base, s_ip_end="")).text
    # „Einzelner Host“: nicht mehr Teil der Serie
    r = web.post("/plans", data=dict(base, name_mode="single", hostname="einzel01"), follow_redirects=False)
    row = db.get_plan(pid)
    assert row["hostname"] == "einzel01" and "series" not in row["plan"]
    # verbundener Bauplan (neue Maschine hat sich gemeldet): bleibt Bauplan mit Installationsweg
    hid = enroll(client, "einzel01")["host_id"]
    db.execute("UPDATE host_plans SET host_id = ? WHERE id = ?", (hid, pid))
    page = web.get(f"/plans/{pid}/edit").text
    assert 'type="radio" name="method" value="iso"' in page and 'name="s_name"' in page and "Verbunden mit" in page
    web.post("/plans", data=dict(base, name_mode="single", hostname="einzel01"), follow_redirects=False)
    assert db.get_plan(pid)["plan"]["method"] == "iso" and db.get_plan(pid)["host_id"] == hid


def test_repair_plan_converted_by_old_edit(app, web):
    """Früher stellte „Bearbeiten“ einen verbundenen Bauplan auf „bestehende Maschine“ um – Reparatur beim Start."""
    from syschecker_server.web_plans import repair_converted_plans
    db = app.state.db
    r = web.post("/plans", data=plan_form(method="iso", hostname="", s_count="1", **dict(SERIES, ipv4_range_end="10.0.10.49")),
                 follow_redirects=False)
    assert r.status_code == 303
    row = next(r for r in db.list_plans() if r["hostname"] == "lxws01")
    plan = dict(row["plan"], method="agent")
    plan.pop("proxmox", None)
    db.execute("UPDATE host_plans SET method = 'agent', plan_json = ? WHERE id = ?", (json.dumps(plan), row["id"]))
    db.plan_log(row["id"], "Klone Template 9001 auf pve als VM 101 (lxws01)")
    db.execute("INSERT INTO proxmox_clusters(name, config_json, created_at) VALUES('A', '{}', 0)")
    cid = db.one("SELECT id FROM proxmox_clusters")["id"]
    db.execute("INSERT INTO proxmox_vms(cluster_id, vmid, node, name, status, maxcpu, maxmem, maxdisk, updated_at) "
               "VALUES(?, 101, 'pve', 'lxws01', 'running', 4, ?, ?, 0)", (cid, 4096 * 1048576, 40 * 1024 ** 3))
    assert repair_converted_plans(db) == 1 and repair_converted_plans(db) == 0
    fixed = db.get_plan(row["id"])
    px = fixed["plan"]["proxmox"]
    assert fixed["method"] == "proxmox" and fixed["plan"]["method"] == "proxmox"
    assert (px["template"], px["vmid"], px["node"], px["cluster"], px["cores"], px["memory"], px["disk"]) == \
        (9001, 101, "pve", cid, 4, 4096, "40G")
    assert "Repariert" in fixed["log"]
    assert series.from_plan(fixed["plan"])["name"] == "ws"                  # „Weitere Hosts“ geht wieder


def test_start_number(app, web, api, client):
    """„Ab Nummer“: eigener Anfang, vergebene Nummern werden übersprungen; leer = nach der höchsten."""
    db = app.state.db
    enroll(client, "lxws12")
    enroll(client, "lxws30")

    def names(start, count=3):
        r = web.get(f"/plans/series-preview?prefix=lx&name=ws&count={count}&start={start}").json()
        return [i["hostname"] for i in r["items"]] or r["error"]
    assert names("") == ["lxws31", "lxws32", "lxws33"]
    assert names("11") == ["lxws11", "lxws13", "lxws14"]
    assert "1 bis 99" in names("100") and "Zahl" in names("abc")
    assert "keine" in names("98")                                            # 98, 99 – die dritte passt nicht mehr
    assert 'name="s_start"' in web.get("/plans/new").text
    form = dict(SERIES, ipv4_range_end="10.0.10.49")
    r = web.post("/plans", data=plan_form(method="iso", hostname="", s_count="2", s_start="11", **form),
                 follow_redirects=False)
    assert r.status_code == 303
    assert {p["hostname"] for p in db.query("SELECT hostname FROM host_plans")} == {"lxws11", "lxws13"}
    # Fehler: Eingabe bleibt stehen
    page = web.post("/plans", data=plan_form(method="iso", hostname="", s_count="2", s_start="500", **form)).text
    assert "Ab Nummer“ von 1 bis 99" in page and 'name="s_start" type="number" min="1" max="9999" value="500"' in page
    r = api.get("/api/v1/plans/series/preview?name=ws&start=5&count=1")
    assert [i["hostname"] for i in r.json()] == ["lxws05"]
