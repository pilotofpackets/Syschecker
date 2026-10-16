"""REST-API: Exporte, Patch-Bericht, Audit-Log, Suche, Kennzahlen, Paket-Import in den Katalog."""

from fastapi.testclient import TestClient

from conftest import enroll, make_report


def _host(app, client, name="web01"):
    creds = enroll(client, name)
    a = TestClient(app)
    a.headers["Authorization"] = f"Bearer {creds['agent_token']}"
    a.post("/api/v1/agent/report", json=make_report(name))
    return creds


def test_exports_and_patch_report(app, api, client):
    _host(app, client)
    kinds = api.get("/api/v1/exports").json()
    assert "hosts" in kinds
    data = api.get("/api/v1/exports/hosts").json()
    assert data["columns"] and any("web01" in map(str, row) for row in data["rows"])
    r = api.get("/api/v1/exports/hosts?format=csv")
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/csv") and b"web01" in r.content
    assert api.get("/api/v1/exports/gibtsnicht").status_code == 404
    rep = api.get("/api/v1/reports/patch?month=2026-09")
    assert rep.status_code == 200, rep.text
    assert api.get("/api/v1/reports/patch?month=2026-09&format=pdf").content.startswith(b"%PDF")
    assert api.get("/api/v1/reports/patch?month=kaputt").status_code == 400


def test_audit_search_summary(app, api, client):
    _host(app, client)
    api.put("/api/v1/package-catalog/htop", json={})
    audit = api.get("/api/v1/audit?action=pkgcatalog.").json()
    assert audit and audit[0]["action"] == "pkgcatalog.save"
    res = api.get("/api/v1/search?q=web0").json()
    assert res["hosts"][0]["hostname"] == "web01"
    assert api.get("/api/v1/search?q=x").status_code == 400
    s = api.get("/api/v1/summary").json()
    assert s["hosts"] == 1 and "security_hosts" in s


def test_catalog_suggestions_and_import(app, api, client):
    _host(app, client)
    sugg = api.get("/api/v1/package-catalog-suggestions").json()
    names = [x["name"] for x in sugg]
    assert names
    r = api.post("/api/v1/package-catalog-import", json={"names": names[:2] + ["un gültig"], "category": "Basis"})
    assert r.json()["added"] == names[:2] and r.json()["skipped"] == ["un gültig"]
    assert {e["name"] for e in api.get("/api/v1/package-catalog").json()["entries"]} == set(names[:2])


def test_api_doc_is_current():
    """docs/api.md wird aus der OpenAPI-Beschreibung erzeugt – nach API-Änderungen: python tools/gen_api_doc.py"""
    import os
    import subprocess
    import sys
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    r = subprocess.run([sys.executable, os.path.join(root, "tools", "gen_api_doc.py"), "--check"], capture_output=True,
                       text=True, timeout=120)
    assert r.returncode == 0, "docs/api.md ist veraltet – python tools/gen_api_doc.py ausführen\n" + r.stderr[-2000:]
