"""Inventar-Aufstellung: Hardware, Seriennummer, OS, Support-Ende, von Hand gepflegte Felder, Export und Import."""

import datetime

from fastapi.testclient import TestClient

from conftest import enroll, make_report
from test_clients import win11


def setup(app, client):
    ids = {}
    lin = make_report("srv01")
    lin["hardware"].update(vendor="Dell Inc.", product="PowerEdge R650", serial="ABC1234")
    win = win11("pc-0815")
    win["hardware"].update(vendor="LENOVO", product="20XW00A1GE", serial="PF3K9X2")
    win["console_user"] = "FIRMA\\anna"
    win["hardware"]["virtualization"] = ""
    for name, rep in (("srv01", lin), ("pc-0815", win)):
        creds = enroll(client, name)
        a = TestClient(app)
        a.headers["Authorization"] = f"Bearer {creds['agent_token']}"
        assert a.post("/api/v1/agent/report", json=rep).status_code == 200
        ids[name] = creds["host_id"]
    return ids


def test_inventory_rows_and_export(app, client, api, web):
    ids = setup(app, client)
    data = api.get("/api/v1/inventory").json()
    rows = {r["hostname"]: r for r in data["items"]}
    assert rows["srv01"]["serial"] == "ABC1234" and rows["srv01"]["model"] == "PowerEdge R650"
    pc = rows["pc-0815"]
    assert pc["role"] == "Client" and pc["kind"] == "physisch" and pc["vendor"] == "LENOVO" and pc["serial"] == "PF3K9X2"
    assert pc["console_user"] == "FIRMA\\anna" and pc["domain"] == "firma.local" and pc["ram_gb"] == 8.0
    assert data["summary"]["total"] == 2 and data["summary"]["no_inventory_no"] == 2
    assert [r["hostname"] for r in api.get("/api/v1/inventory?role=client").json()["items"]] == ["pc-0815"]
    assert [r["hostname"] for r in api.get("/api/v1/inventory?os=windows").json()["items"]] == ["pc-0815"]
    assert [r["hostname"] for r in api.get("/api/v1/inventory?q=poweredge").json()["items"]] == ["srv01"]
    assert api.get("/api/v1/inventory?os=bsd").status_code == 400
    # von Hand gepflegt
    soon = (datetime.date.today() + datetime.timedelta(days=30)).isoformat()
    r = api.patch(f"/api/v1/hosts/{ids['pc-0815']}/asset", json={"inventory_no": "INV-17", "warranty_until": soon,
                                                                  "purchase_date": "01.03.2024", "location": "Raum 2"})
    assert r.status_code == 200 and r.json()["purchase_date"] == "2024-03-01"
    assert api.patch(f"/api/v1/hosts/{ids['pc-0815']}/asset", json={"warranty_until": "31.02.2027"}).status_code == 400
    s = api.get("/api/v1/inventory").json()["summary"]
    assert [r["hostname"] for r in s["warranty_soon"]] == ["pc-0815"] and s["no_inventory_no"] == 1
    web.post(f"/inventory/{ids['srv01']}/asset", data={"inventory_no": "INV-1", "location": "RZ Berlin"})
    assert app.state.db.get_host(ids["srv01"])["location"] == "RZ Berlin"
    # CSV (Excel)
    csv = web.get("/inventory.csv").content.decode("utf-8-sig").splitlines()
    assert csv[0].startswith("Name;Rolle;Art;Hersteller;Modell;Seriennummer")
    assert any(line.startswith("pc-0815;Client;physisch;LENOVO;20XW00A1GE;PF3K9X2") and "INV-17" in line for line in csv)
    page = web.get("/inventory").text
    assert "PowerEdge R650" in page and "Garantie endet" in page and "INV-17" in page
    # Rollenfilter zeigt Server/Clients – nicht die Benutzerrollen (globales ROLES im Template)
    assert 'href="?role=server&amp;os="' in page and "Betrachter" not in page
    assert "srv01" not in web.get("/inventory?role=client").text


def test_inventory_import(app, client, api, web):
    ids = setup(app, client)
    text = ("Seriennummer;Inventarnummer;Anschaffung;Garantie bis;Standort\n"
            "pf3k9x2;INV-99;15.01.2023;2026-01-15;Hamburg\n"
            "GIBTSNICHT;INV-0;;;\n")
    r = api.post("/api/v1/inventory/import", json={"csv": text})
    assert r.status_code == 200 and r.json() == {"updated": 1, "not_found": ["GIBTSNICHT"], "errors": []}
    h = app.state.db.get_host(ids["pc-0815"])
    assert (h["inventory_no"], h["purchase_date"], h["location"]) == ("INV-99", "2023-01-15", "Hamburg")
    r = api.post("/api/v1/inventory/import", json={"csv": "Name,Garantie bis\nsrv01,kaputt\n"})
    assert r.json()["errors"] and "Zeile 2" in r.json()["errors"][0]
    assert api.post("/api/v1/inventory/import", json={"csv": "Foo;Bar\n1;2"}).status_code == 400
    r = web.post("/inventory/import", files={"file": ("i.csv", "Name;Inventarnummer\nsrv01;INV-5\n".encode())},
                 follow_redirects=False)
    assert r.status_code == 303 and app.state.db.get_host(ids["srv01"])["inventory_no"] == "INV-5"


def test_mac_disk_counts_container_once():
    """Mehrere APFS-Volumes teilen sich einen Container und melden alle dessen Größe; Angestecktes zählt nicht mit."""
    from syschecker_server.inventory import mac_disk
    gb = 10 ** 9
    disks = [{"device": "/dev/disk3s5", "mount": "/", "total": 494 * gb, "used": 180 * gb, "free": 290 * gb},
             {"device": "/dev/disk3s7", "mount": "/Volumes/Arbeit", "total": 494 * gb, "used": 10 * gb, "free": 290 * gb},
             {"device": "/dev/disk6s1", "mount": "/Volumes/USB", "total": 2000 * gb, "used": gb, "free": 1999 * gb}]
    assert mac_disk(disks) == (494 * gb, 204 * gb)
    assert mac_disk(disks[1:]) == (0, 0)


def test_mac_inventory_disk_size(app, client, api):
    creds = enroll(client, "mac01")
    a = TestClient(app)
    a.headers["Authorization"] = f"Bearer {creds['agent_token']}"
    rep = make_report("mac01")
    rep["os"] = {"id": "macos", "version_id": "27.3", "pretty_name": "macOS 27.3"}
    vol = {"fstype": "apfs", "total": 494 * 10 ** 9, "used": 100 * 10 ** 9, "free": 247 * 10 ** 9}
    rep["disks"] = [dict(vol, device="/dev/disk3s5", mount="/"), dict(vol, device="/dev/disk3s7", mount="/Volumes/Arbeit")]
    assert a.post("/api/v1/agent/report", json=rep).status_code == 200
    row = api.get("/api/v1/inventory").json()["items"][0]
    assert row["os_family"] == "macos" and (row["disk_gb"], row["disk_used_pct"]) == (494, 50)
