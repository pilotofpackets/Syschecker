"""Serien-Baupläne: Präfix + Name + laufende Nummer (lxws01, lxws02 …), IPs aus einem Bereich, weitere Hosts."""

import shutil
import time
from urllib.parse import unquote

import pytest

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
    assert series.normalize({"name": "WS"}) == {"prefix": "lx", "name": "ws", "digits": 2, "count": 1, "ip_end": ""}
    assert series.normalize({"name": "dc"}, os_name="windows")["prefix"] == "win"
    assert series.normalize({"name": ""}) is None
    for bad, msg in (({"name": "ws", "prefix": "L X"}, "Präfix"), ({"name": "-ws"}, "Name"),
                     ({"name": "ws", "digits": 9}, "Stellen"), ({"name": "ws", "count": 99}, "50"),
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
    assert "IP-Bereich 10.0.10.20–10.0.10.29 reicht nicht – nur noch 4 Adresse(n) frei" in r.text and 'value="ws"' in r.text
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
