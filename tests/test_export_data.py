"""Daten-Export: Host-Übersicht (mit Filter), Host-Details, Kennzahlen – CSV und JSON, Weboberfläche und API."""

import json

from fastapi.testclient import TestClient

from conftest import enroll, make_report


def _host(app, client, name):
    creds = enroll(client, name)
    a = TestClient(app)
    a.headers["Authorization"] = f"Bearer {creds['agent_token']}"
    a.post("/api/v1/agent/report", json=make_report(name))
    return creds["host_id"]


def test_overview_export_with_filter(app, web, client):
    _host(app, client, "web01")
    _host(app, client, "db01")
    page = web.get("/").text
    assert 'data-modal="export-server"' in page and 'id="export-server"' in page and "runExport" in page
    assert "Excel / CSV" in page and "Kennzahlen" in page and "wie angezeigt" in page
    rows = json.loads(web.get("/export/hosts.json").content)
    assert {r["Host"] for r in rows} == {"web01", "db01"}
    rows = json.loads(web.get("/export/hosts.json?q=db0").content)
    assert [r["Host"] for r in rows] == ["db01"]
    csv = web.get("/export/hosts.csv?q=web").content.decode("utf-8-sig")
    assert "web01" in csv and "db01" not in csv and csv.startswith("Host;")
    assert web.get("/export/hosts.xml").status_code == 404
    kpi = json.loads(web.get("/export/summary.json").content)
    assert kpi["hosts"] == 2
    assert "Kennzahl;Schlüssel;Wert" in web.get("/export/summary.csv").content.decode("utf-8-sig")
    assert "Kennzahlen CSV" in web.get("/dashboard").text
    reports = web.get("/reports").text
    assert 'formaction="/export/services.json"' in reports and "/export/summary.csv" in reports


def test_clients_export_like_servers(app, web, api, client):
    _host(app, client, "web01")
    pc = _host(app, client, "pc-0815")
    app.state.db.execute("UPDATE hosts SET role = 'client' WHERE id = ?", (pc,))
    page = web.get("/clients").text
    # gleiche Export-Knöpfe und Filterfeld wie auf der Server-Seite
    assert 'data-modal="export-client"' in page and "filterClients" in page and "/api/v1/clients" not in page
    assert [r["Host"] for r in json.loads(web.get("/export/hosts.json?role=client").content)] == ["pc-0815"]
    assert [r["Host"] for r in json.loads(web.get("/export/hosts.json?role=server").content)] == ["web01"]
    rows = json.loads(web.get("/export/hosts.json").content)
    assert {r["Rolle"] for r in rows} == {"Client", "Server"}
    # Filterknopf der Clients-Seite wird mitgenommen
    assert """runExport(this, "client", "clientfilter", "away")""" in web.get("/clients?filter=away").text
    assert json.loads(web.get("/export/hosts.json?role=client&filter=away").content) == []
    assert web.get("/export/hosts.json?role=quatsch").status_code in (303, 307, 200)
    r = api.get("/api/v1/exports/hosts?role=client").json()
    assert [row[0] for row in r["rows"]] == ["pc-0815"]


def test_host_detail_export(app, web, api, client):
    hid = _host(app, client, "web01")
    assert f"/hosts/{hid}/export.json" in web.get(f"/hosts/{hid}").text
    data = json.loads(web.get(f"/hosts/{hid}/export.json").content)
    assert data["host"]["hostname"] == "web01" and "token_hash" not in data["host"]
    assert data["packages"] and isinstance(data["services"], list) and "jobs" in data
    part = web.get(f"/hosts/{hid}/export/packages.csv").content.decode("utf-8-sig")
    assert part.startswith("Host;Paket") and "web01" in part
    assert json.loads(web.get(f"/hosts/{hid}/export/updates.json").content) is not None
    assert web.get(f"/hosts/{hid}/export/gibtsnicht.csv").status_code == 404
    full = api.get(f"/api/v1/hosts/{hid}/export").json()
    assert full["host"]["hostname"] == "web01"
    only = api.get(f"/api/v1/exports/packages?host_id={hid}").json()
    assert only["rows"] and all(r[0] == "web01" for r in only["rows"])
    audit = [r["action"] for r in app.state.db.query("SELECT action FROM audit_log")]
    assert "export.host" in audit and "export.csv" in audit
