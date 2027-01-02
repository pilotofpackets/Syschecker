"""Proxmox Backup Server: Anbindung (nur lesend), Belegung, Prüf-Status, Aufträge, letzte Sicherung je VM, Meldungen."""

import shutil

import pytest

from fake_pbs import GIB, FakePbs
from syschecker_server import pbs, pvemon

SECRET = "1b9a6c3e-0c1d-4a5b-9e8f-112233445566"


@pytest.fixture
def fake(tmp_path):
    if not shutil.which("openssl"):
        pytest.skip("openssl fehlt")
    f = FakePbs(tmp_path)
    yield f
    f.close()


def add(web, fake, **kw):
    data = {"name": "PBS A", "url": fake.url, "token_id": "root@pam!syschecker", "token_secret": SECRET,
            "stale_days": "2", **kw}
    return web.post("/pbs-servers", data=data, follow_redirects=False)


def test_connect_and_evaluate(app, web, fake):
    db = app.state.db
    r = add(web, fake)                                  # ohne Fingerprint: wird übernommen (zum Vergleichen angezeigt)
    assert r.status_code == 303 and "Fingerprint%20%C3%BCbernommen" in r.headers["location"]
    s = pbs.list_servers(db)[0]
    assert s["fingerprint"] == fake.fingerprint and s["url"] == fake.url
    data = pbs.overview(db)[0]["data"]
    st = data["datastores"][0]
    assert (st["snapshots"], st["verified_ok"], st["verify_failed"], st["unverified"]) == (5, 2, 1, 2)
    assert st["pct"] == 87.0 and 9 <= st["full_days"] <= 10 and st["gc"]["state"] == "ok"
    groups = {g["group"]: g for g in st["groups"]}
    assert groups["vm/100"]["last_state"] == "ok" and groups["vm/100"]["count"] == 2 and groups["vm/100"]["failed"] == 1
    assert "standort-b/host/fileserver" in groups                         # Namensräume werden mitgelesen
    issues = {i["key"]: i for i in pbs.overview(db)[0]["issues"]}
    assert issues["ds:main:full"]["severity"] == "warning"               # 87 % ≥ 85 %
    assert issues["ds:main:forecast"]["severity"] == "warning"           # voll in ~10 Tagen ≤ 14
    assert issues["ds:main:verify"]["severity"] == "critical" and "vm/100" in issues["ds:main:verify"]["message"]
    assert issues["grp:main:vm/101"]["severity"] == "warning"            # seit 5 Tagen keine Sicherung
    assert "grp:main:ct/200" not in issues                               # 60 Tage: stillgelegt, keine Warnung
    assert issues["sync_jobs:s-offsite"]["severity"] == "warning"
    page = web.get("/proxmox-health").text
    assert "PBS A" in page and "Prüfung fehlgeschlagen" in page and "Sync: s-offsite" in page and "vm/101" in page
    assert SECRET not in page and SECRET not in str(web.get("/api/v1/pbs").json())
    assert pbs.vm_backup_state(db, 100)[0]["last_state"] == "ok"


def test_wrong_fingerprint_and_token(app, web, fake):
    db = app.state.db
    bad_fp = ":".join(["AA"] * 32)
    r = add(web, fake, fingerprint=bad_fp)
    assert "err=" in r.headers["location"]                               # gespeichert, aber Verbindung abgelehnt
    assert "Fingerprint" in pbs.overview(db)[0]["error"]
    r = add(web, fake, name="PBS B", token_secret="00000000-0000-0000-0000-000000000000")
    assert "err=" in r.headers["location"] and "401" in pbs.overview(db)[1]["error"]
    assert "Token-ID" in web.post("/pbs-servers", data={"name": "X", "url": fake.url, "token_id": "kaputt",
                                                         "token_secret": SECRET}).text


def test_notifications_and_api(app, web, api, fake):
    db = app.state.db
    events = []

    class N:
        def emit(self, kind, title, body="", host=None, **kw):
            events.append((kind, title))
    old = pvemon.notifier
    pvemon.notifier = N()
    try:
        r = api.post("/api/v1/pbs", json={"name": "PBS A", "url": fake.url, "token_id": "root@pam!syschecker",
                                         "token_secret": SECRET, "fingerprint": fake.fingerprint})
        assert r.status_code == 200 and r.json()["data"]["datastores"][0]["store"] == "main"
        sid = r.json()["id"]
        assert not events                                                 # erster Lauf: keine Altlasten melden
        fake.snapshots[("main", "")][1]["verification"] = {"state": "ok"}  # neu geprüft: Problem behoben
        fake.usage[0]["used"] = 960 * GIB                                  # jetzt kritisch voll
        assert api.post(f"/api/v1/pbs/{sid}/check").status_code == 200
        kinds = {(k, t.split(": ", 1)[1].split(" – ")[0]) for k, t in events}
        assert ("proxmox_ok", "behoben") in kinds and any(k == "proxmox_problem" and "96 %" in t for k, t in events)
        assert api.put(f"/api/v1/pbs/{sid}", json={"name": "PBS A", "url": fake.url, "token_id": "root@pam!syschecker",
                                                  "token_secret": "", "stale_days": 7}).json()["stale_days"] == 7
        assert pbs.get_server(db, sid)["token_secret"] == SECRET          # leer = unverändert
        assert pvemon.problem_count(db) >= 2
        assert api.delete(f"/api/v1/pbs/{sid}").json()["ok"] and not pbs.list_servers(db)
    finally:
        pvemon.notifier = old


def test_vm_page_shows_pbs_state(app, web, fake, tmp_path):
    from fake_pve import FakePve
    from syschecker_server import vms
    from test_plans import configure_pve
    pve = FakePve(tmp_path / "pve") if (tmp_path / "pve").mkdir() is None else None
    try:
        configure_pve(web, pve)
        vms.sync_all(app.state.db, details=True)
        add(web, fake)
        page = web.get("/vms/1/100").text
        assert "Backup Server" in page and "PBS A / main" in page and "davon 1 mit fehlgeschlagener Prüfung" in page
    finally:
        pve.close()
