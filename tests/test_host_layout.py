"""Host-Seite: Eigenschaften mit Seitenpanels, Zeit & DNS als Listen, Entfernen mit Bestätigung, Netzwerkkarten
im Netzwerk-Reiter, Abweichungen bestätigen, neuere OS-Version nur als Hinweis, hervorgehobene Reiter."""

from fastapi.testclient import TestClient

from conftest import enroll, make_report

from syschecker_server import drift


def report_host(app, client, name="web01", os_version="24.04", profile="ubuntu-24.04", **kw):
    creds = enroll(client, name, profile)
    a = TestClient(app)
    a.headers["Authorization"] = f"Bearer {creds['agent_token']}"
    rep = make_report(name, os_version=os_version, **kw)
    rep["net"] = {"interfaces": [
        {"name": "docker0", "kind": "virtual", "physical": False, "state": "down", "mac": "02:00:00:00:00:01",
         "addresses": [], "mtu": 1500},
        {"name": "ens18", "kind": "physical", "physical": True, "state": "up", "mac": "bc:24:11:00:00:01",
         "addresses": [{"family": "inet", "address": "10.0.0.5", "prefix": 24, "scope": "global", "dynamic": False}],
         "mtu": 1500}],
        "routes": [], "listening": [], "dns": {"servers": ["10.0.0.53", "10.0.0.54"], "search": ["intern"]}}
    assert a.post("/api/v1/agent/report", json=rep).status_code == 200
    return creds["host_id"]


def test_overview_uses_drawers(app, client, web):
    hid = report_host(app, client)
    page = web.get(f"/hosts/{hid}").text
    # kompakte Eigenschaften-Karte, Bearbeiten in Seitenpanels statt Formularen unter der Maschine
    assert 'id="eigenschaften"' in page
    for dlg in ("dlg-assign", "dlg-owner", "dlg-time", "dlg-dns", "dlg-delete"):
        assert f'<dialog class="drawer" id="{dlg}"' in page and f'data-open="{dlg}"' in page
    assert 'id="entfernen"' not in page and "Weitere Netzwerkkarten" not in page
    assert "Netzwerk festlegen" in page                                   # ohne Soll-Zustand kein DNS-Schreiben
    web.post("/plans", data={"hostname": "web01", "profile": "ubuntu-24.04", "method": "agent", "host_id": hid,
                             "net_mode": "direct", "ipv4_mode": "dhcp", "ipv6_mode": "auto"})
    page = web.get(f"/hosts/{hid}").text
    # DNS-Panel: Ist-Stand vorbelegt, je Eintrag ein Feld mit ✕ und „+“
    dns = page[page.index('id="dlg-dns"'):page.index('id="dlg-delete"')]
    assert 'name="dns" value="10.0.0.53"' in dns and 'name="dns" value="10.0.0.54"' in dns
    assert 'name="search" value="intern"' in dns
    assert "+ Server hinzufügen" in page and "data-remove" in page


def test_lists_are_joined_and_meta_saves_tags_and_groups(app, client, web):
    db = app.state.db
    hid = report_host(app, client)
    # Tags als einzelne Felder
    r = web.post(f"/hosts/{hid}/meta", data={"profile": "ubuntu-24.04", "tags": ["web", " produktion ", ""]},
                 follow_redirects=False)
    assert r.status_code == 303 and db.get_host(hid)["tags"] == "web, produktion"
    # NTP: mehrere Felder -> ein Job mit allen Servern
    r = web.post(f"/hosts/{hid}/time", data={"servers": ["10.0.0.1", "ntp.intern", ""], "timezone": ""},
                 follow_redirects=False)
    assert r.status_code == 303
    job = db.one("SELECT params_json FROM jobs WHERE host_id = ? AND type = 'time_set'", (hid,))
    assert '"10.0.0.1"' in job["params_json"] and '"ntp.intern"' in job["params_json"]
    # Fehler im Panel: zurück mit Anker, damit das Panel wieder aufgeht
    r = web.post(f"/hosts/{hid}/time", data={"servers": ["ntp$(id)"]}, follow_redirects=False)
    assert "#dlg-time" in r.headers["location"]


def test_delete_needs_hostname(app, client, web):
    db = app.state.db
    hid = report_host(app, client)
    r = web.post(f"/hosts/{hid}/delete", data={"delete_vm": ""}, follow_redirects=False)
    assert "#dlg-delete" in r.headers["location"] and db.get_host(hid)
    web.post(f"/hosts/{hid}/delete", data={"delete_vm": "", "confirm_name": "web01"})
    assert db.get_host(hid) is None


def test_network_tab_has_nics_and_up_first(app, client, web):
    hid = report_host(app, client)
    page = web.get(f"/hosts/{hid}?tab=network").text
    assert "Weitere Netzwerkkarten" in page and 'id="nic-add"' in page
    assert page.index(">ens18<") < page.index(">docker0<")                # aktive Karte zuerst
    assert 'class="nic-up"' in page and 'class="nic-down"' in page


def test_newer_os_is_only_a_hint(app, client, web):
    db = app.state.db
    hid = report_host(app, client, os_version="26.04")
    issues = drift.host_issues(db, db.get_host(hid), 300, 0)
    os_issue = next(i for i in issues if i["kind"] == "os")
    assert os_issue["severity"] == "info" and "neuer als 24.04" in os_issue["message"]
    assert drift.drift_count([os_issue]) == 0
    older = report_host(app, client, "alt01", os_version="22.04")
    assert any(i["kind"] == "os" and i["severity"] == "warning"
               for i in drift.host_issues(db, db.get_host(older), 300, 0))


def test_acknowledge_issue(app, client, web, api):
    db = app.state.db
    hid = report_host(app, client, os_version="22.04")
    page = web.get(f"/hosts/{hid}?tab=drift").text
    key = "os:OS-Version 22.04 statt 24.04"
    assert f'value="{key}"' in page and "bestätigen" in page
    assert 'class="tab-warn"' in page or "tab-warn" in page                  # Reiter hervorgehoben
    r = web.post(f"/hosts/{hid}/issues/ack", data={"key": key, "note": "bewusst älter"}, follow_redirects=False)
    assert r.status_code == 303
    open_issues = drift.host_issues(db, db.get_host(hid), 10 ** 9, 0)
    assert not any(i["kind"] == "os" for i in open_issues)                     # zählt nicht mehr
    assert any(i["kind"] == "os" and i["acked"]
               for i in drift.host_issues(db, db.get_host(hid), 10 ** 9, 0, include_acked=True))
    page = web.get(f"/hosts/{hid}?tab=drift").text
    assert "Bestätigt" in page and "bewusst älter" in page and "wieder öffnen" in page
    # API: Liste mit key/acked, zurücknehmen
    items = api.get(f"/api/v1/hosts/{hid}/issues").json()["issues"]
    assert any(i["key"] == key and i.get("acked") for i in items)
    assert api.delete(f"/api/v1/hosts/{hid}/issues/ack", params={"key": key}).json() == {"ok": True}
    assert api.post(f"/api/v1/hosts/{hid}/issues/ack", json={"key": key, "note": "x"}).json() == {"ok": True}
    assert api.post(f"/api/v1/hosts/{hid}/issues/ack", json={}).status_code == 400
    # neue Meldung (andere Version): wieder offen
    db.execute("UPDATE hosts SET os_version = '20.04' WHERE id = ?", (hid,))
    assert any(i["kind"] == "os" for i in drift.host_issues(db, db.get_host(hid), 10 ** 9, 0))
