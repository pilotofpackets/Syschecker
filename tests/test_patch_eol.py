"""Alter offener Sicherheitsupdates und Support-Ende der Betriebssysteme."""

import json
import time

from fastapi.testclient import TestClient

from conftest import enroll, make_report
from syschecker_server import eol, health


def agent(app, client, name, os_id="ubuntu", ver="24.04"):
    creds = enroll(client, name)
    a = TestClient(app)
    a.headers["Authorization"] = f"Bearer {creds['agent_token']}"
    rep = make_report(name)
    rep["os"] = {"id": os_id, "version_id": ver, "pretty_name": f"{os_id} {ver}"}
    return creds["host_id"], a, rep


def kinds(db, hid):
    return {r["key"]: (r["severity"], r["message"]) for r in db.query(
        "SELECT key, severity, message FROM host_health WHERE host_id = ?", (hid,))}


def test_security_update_age(app, client, web):
    db = app.state.db
    hid, a, rep = agent(app, client, "web01")
    rep["updates"] = [{"name": "openssl", "arch": "amd64", "current_version": "1", "new_version": "2",
                       "security": True}]
    a.post("/api/v1/agent/report", json=rep)
    assert "patch" not in kinds(db, hid)
    db.execute("UPDATE updates SET first_seen = ? WHERE host_id = ?", (int(time.time()) - 8 * 86400, hid))
    a.post("/api/v1/agent/report", json=rep)                       # first_seen bleibt erhalten
    assert kinds(db, hid)["patch"][0] == "warning" and "seit 8 Tagen" in kinds(db, hid)["patch"][1]
    db.execute("UPDATE updates SET first_seen = ? WHERE host_id = ?", (int(time.time()) - 15 * 86400, hid))
    a.post("/api/v1/agent/report", json=rep)
    assert kinds(db, hid)["patch"][0] == "critical"
    assert "Sicherheitsupdates zu lange offen" in web.get("/").text
    rep["updates"] = []
    a.post("/api/v1/agent/report", json=rep)
    assert "patch" not in kinds(db, hid)


def test_os_end_of_life(app, client, web):
    db = app.state.db
    old, a1, r1 = agent(app, client, "alt", "ubuntu", "20.04")
    soon, a2, r2 = agent(app, client, "bald", "debian", "11")
    ok, a3, r3 = agent(app, client, "neu", "rocky", "9.4")
    db.set_setting("eol_overrides", json.dumps({"debian 11": time.strftime("%Y-%m-%d",
                                                                           time.localtime(time.time() + 90 * 86400))}))
    for a, r in ((a1, r1), (a2, r2), (a3, r3)):
        a.post("/api/v1/agent/report", json=r)
    assert kinds(db, old)["eol"][0] == "critical"
    assert kinds(db, soon)["eol"][0] == "warning" and "Tagen)" in kinds(db, soon)["eol"][1]
    assert "eol" not in kinds(db, ok)
    assert eol.eol_for(db, "rocky", "9.4") == ("2032-05-31", "eingebaut")
    page = web.get("/settings/health").text
    assert "Support-Ende" in page and "eigener Eintrag" in page
    r = web.post("/settings/eol", data={"overrides": "quatsch"}, follow_redirects=False)
    assert "err=" in r.headers["location"]


def test_eol_sync_from_endoflife_date(app):
    db = app.state.db
    data = {"ubuntu": [{"cycle": "24.04", "eol": "2029-04-25", "extendedSupport": "2034-04-25"}],
            "debian": [{"cycle": "12", "eol": "2026-06-10", "extendedSupport": "2028-06-30"}],
            "rocky-linux": [{"cycle": "9", "eol": "2032-05-31"}], "almalinux": [{"cycle": "9", "eol": "2032-05-31"}]}
    n = eol.sync(db, fetch=lambda url: json.dumps(data[url.rsplit("/", 1)[1][:-5]]).encode())
    assert n == 4
    assert eol.eol_for(db, "ubuntu", "24.04") == ("2029-04-25", "endoflife.date")
    assert eol.eol_for(db, "debian", "12") == ("2028-06-30", "endoflife.date")     # Debian-LTS
    assert health.DEFAULTS["eol_days"] == 180
