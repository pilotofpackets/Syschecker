"""Hetzner Storage Box: gebuchte Größe, Belegung und Snapshots über die Hetzner-API – und nur korrekte Werte zeigen."""

import io
import json
import time
import urllib.error
from datetime import datetime, timezone

import pytest

from syschecker_server import backuptargets, pvenodes, storagebox, targetspace, vms
from test_vmpolicy import add_target, pve  # noqa: F401 – Fixture

GB = 1024 ** 3
TOKEN = "hzTokenAbcdefghijklmnopqrstuvwxyz0123456789"
KH = "ssh-ed25519 AAAAC3box"
BOX = {"id": 42, "username": "u123456", "name": "pve-backup",
       "storage_box_type": {"name": "bx21", "size": 5 * 1024 * GB},
       "stats": {"size": 1500 * GB, "size_data": 1100 * GB, "size_snapshots": 400 * GB},
       "snapshot_plan": {"max_snapshots": 10, "minute": 0, "hour": 3}}
SNAPS = [{"id": 2, "name": "2026-12-20T03-00-00", "description": "", "is_automatic": True,
          "created": "2026-12-20T03:00:00+00:00", "stats": {"size": 250 * GB, "size_filesystem": 1300 * GB}},
         {"id": 1, "name": "vor-umbau", "description": "von Hand", "is_automatic": False,
          "created": "2026-12-01T10:00:00Z", "stats": {"size": 150 * GB, "size_filesystem": 1200 * GB}}]


@pytest.fixture
def hetzner(monkeypatch):
    """Hetzner-API als Attrappe: Antworten je Pfad, Aufrufe werden mitgeschrieben."""
    calls, state = [], {"boxes": [dict(BOX, id=7, username="u999"), BOX], "error": None}

    def fake_get(token, path, timeout=20):
        calls.append((token, path))
        if state["error"]:
            raise ValueError(state["error"])
        if path.startswith("/storage_boxes?"):
            page = int(path.split("page=")[1].split("&")[0])
            boxes = state["boxes"][page - 1:page]                        # eine Box je Seite: Blättern prüfen
            nxt = page + 1 if page < len(state["boxes"]) else None
            return {"storage_boxes": boxes, "meta": {"pagination": {"page": page, "next_page": nxt}}}
        if path == "/storage_boxes/42/snapshots":
            return {"snapshots": SNAPS}
        raise AssertionError(path)
    monkeypatch.setattr(storagebox, "_get", fake_get)
    return {"calls": calls, "state": state}


def box_target(web, **extra):
    data = dict(name="Storage Box", type="restic", via_storage="stage-sb", keep="7",
                restic_repo="sftp://u123456-sub1@u123456.your-storagebox.de:23//home/restic", restic_known_host=KH,
                restic_sftp_pass="BoxPW-geheim", encrypt_pass="ein-langes-passwort")
    data.update(extra)
    return add_target(web, **data)


def wait_box(db, tid, ok=True):
    for _ in range(100):
        st = storagebox.state(db, tid)
        if st and (bool(st.get("ok_ts")) == ok or st.get("error")):
            return st
        time.sleep(0.05)
    raise AssertionError("keine Abfrage")


def test_login_and_user():
    t = {"type": "restic", "cfg": {"restic_repo": "sftp://u1-sub2@u1.your-storagebox.de:23//home/r"}}
    assert storagebox.login(t) == ("u1-sub2", "u1.your-storagebox.de") and storagebox.main_user("u1-sub2") == "u1"
    assert storagebox.login({"type": "restic", "cfg": {"restic_repo": "sftp:u1@u1.your-storagebox.de:/r"}})
    assert storagebox.login({"type": "borg", "cfg": {"borg_user": "u2", "borg_host": "U2.Your-StorageBox.de"}}) == \
        ("u2", "u2.your-storagebox.de")
    assert not storagebox.is_box({"type": "restic", "cfg": {"restic_repo": "sftp://u1@nas.example.org//r"}})
    assert not storagebox.is_box({"type": "s3", "cfg": {"s3_bucket": "x"}})
    assert not storagebox.is_box({"type": "sftp", "cfg": {"sftp_user": "", "sftp_host": "u1.your-storagebox.de"}})


def test_fetch_values_and_pagination(hetzner):
    st = storagebox.fetch(TOKEN, "u123456-sub1")
    assert st["box_id"] == 42 and st["username"] == "u123456" and st["type"] == "bx21"
    assert st["total"] == 5120 * GB and st["size"] == 1500 * GB and st["free"] == 3620 * GB
    assert st["size_data"] == 1100 * GB and st["size_snapshots"] == 400 * GB and st["plan_max"] == 10
    assert [s["name"] for s in st["snapshots"]] == ["vor-umbau", "2026-12-20T03-00-00"]          # nach Datum
    assert st["snapshots"][1]["created"] == int(datetime(2026, 12, 20, 3, tzinfo=timezone.utc).timestamp()) and st["snapshots"][1]["automatic"] is True
    assert st["snapshots"][0]["size"] == 150 * GB and st["snapshots"][0]["description"] == "von Hand"
    assert [p for _, p in hetzner["calls"]] == ["/storage_boxes?page=1&per_page=50", "/storage_boxes?page=2&per_page=50",
                                               "/storage_boxes/42/snapshots"]
    assert all(t == TOKEN for t, _ in hetzner["calls"])
    with pytest.raises(ValueError, match="keine Storage Box „u1“"):
        storagebox.fetch(TOKEN, "u1")
    hetzner["state"]["boxes"] = [dict(BOX, stats={})]
    with pytest.raises(ValueError, match="fehlt in der Antwort"):
        storagebox.fetch(TOKEN, "u123456")


def test_http_errors_are_readable(monkeypatch):
    def raiser(code):
        def urlopen(req, timeout=0):
            assert req.full_url.startswith("https://api.hetzner.com/v1/") and req.get_header("Authorization") == \
                f"Bearer {TOKEN}"
            raise urllib.error.HTTPError(req.full_url, code, "x", {}, io.BytesIO(b""))
        return urlopen
    for code, text in ((401, "ungültig oder abgelaufen"), (403, "ohne Zugriff"), (429, "zu viele Anfragen"),
                       (500, "HTTP 500")):
        monkeypatch.setattr(storagebox.urllib.request, "urlopen", raiser(code))
        with pytest.raises(ValueError, match=text):
            storagebox._get(TOKEN, "/storage_boxes")

    def down(req, timeout=0):
        raise urllib.error.URLError("Name or service not known")
    monkeypatch.setattr(storagebox.urllib.request, "urlopen", down)
    with pytest.raises(ValueError, match="nicht erreichbar"):
        storagebox._get(TOKEN, "/storage_boxes")


def test_token_field_validation_and_secret(app, web, api, hetzner, pve):  # noqa: F811
    db = app.state.db
    vms.sync_all(db, details=True)
    page = web.get("/vm-policies?target=new").text
    assert 'name="hetzner_token"' in page and "Hetzner-API-Token (nur Hetzner Storage Box, optional)" in page
    # nur für Storage-Box-Ziele, nur im Format der Hetzner Console
    r = web.post("/vm-backup-targets", data=dict(name="NAS", type="restic", via_storage="nas-x", keep="7",
                                                 restic_repo="sftp://u1@nas.example.org//r", restic_sftp_pass="pw", restic_known_host=KH,
                                                 encrypt_pass="ein-langes-passwort", hetzner_token=TOKEN))
    assert "nur für Ziele auf einer Hetzner Storage Box" in r.text and not backuptargets.by_name(db, "NAS")
    r = web.post("/vm-backup-targets", data=dict(name="Storage Box", type="restic", via_storage="stage-sb", keep="7",
                                                 restic_repo="sftp://u123456@u123456.your-storagebox.de:23//home/r",
                                                 restic_sftp_pass="pw", restic_known_host=KH, encrypt_pass="ein-langes-passwort",
                                                 hetzner_token="kurz $(id)"))
    assert "so einfügen, wie die Hetzner Console es anzeigt" in r.text and not backuptargets.by_name(db, "Storage Box")
    tid = box_target(web, hetzner_token=TOKEN)
    t = backuptargets.get(db, tid)
    assert t["cfg"]["hetzner_token"] == TOKEN
    # nie in der API, nie im Formular, nie auf den Proxmox-Nodes
    assert TOKEN not in json.dumps(api.get("/api/v1/vm-backup-targets").json())
    assert TOKEN not in web.get(f"/vm-policies?target={tid}").text
    assert "Hetzner-API-Token entfernen" in web.get(f"/vm-policies?target={tid}").text
    assert TOKEN not in json.dumps(pvenodes.params(t))
    fp = pvenodes.fingerprint(t)
    assert pvenodes.fingerprint(dict(t, cfg=dict(t["cfg"], hetzner_token=""))) == fp     # Token: Nodes nicht veraltet
    # gleich nach dem Speichern abgefragt – als Aufgabe unter Jobs
    wait_box(db, tid)
    task = db.one("SELECT * FROM tasks WHERE kind = 'storagebox' ORDER BY id DESC LIMIT 1")
    assert task["status"] == "success" and "u123456" in task["title"] and "Snapshots 400.0 GB" in task["message"]
    assert "Storage Box abfragen" in web.get("/jobs").text
    # leer lassen = unverändert, „entfernen“ löscht Token und Stand
    web.post("/vm-backup-targets", data=dict(id=tid, name="Storage Box", type="restic", via_storage="stage-sb", keep="7",
                                             restic_repo="sftp://u123456-sub1@u123456.your-storagebox.de:23//home/restic", restic_known_host=KH))
    assert backuptargets.get(db, tid)["cfg"]["hetzner_token"] == TOKEN
    web.post("/vm-backup-targets", data=dict(id=tid, name="Storage Box", type="restic", via_storage="stage-sb", keep="7",
                                             restic_repo="sftp://u123456-sub1@u123456.your-storagebox.de:23//home/restic", restic_known_host=KH,
                                             hetzner_token_clear="1"))
    assert backuptargets.get(db, tid)["cfg"]["hetzner_token"] == ""
    for _ in range(100):
        if storagebox.state(db, tid) is None:
            break
        time.sleep(0.05)
    assert storagebox.state(db, tid) is None


def test_api_values_are_shown_with_snapshots(app, web, api, hetzner, pve):  # noqa: F811
    db = app.state.db
    vms.sync_all(db, details=True)
    tid = box_target(web, hetzner_token=TOKEN)
    wait_box(db, tid)
    t = backuptargets.get(db, tid)
    # der Hook meldet nach dem Lauf: belegt von den Sicherungen; Größe aus der SFTP-Abfrage (falsch) – wird ersetzt
    st = targetspace.record(db, t, {"used": 900 * GB, "total": 381 * GB, "free": 63 * GB, "source": "about"})
    assert st["source"] == "api" and st["total"] == 5120 * GB and st["free"] == 3620 * GB and st["used"] == 900 * GB
    assert st["pct"] == 29.3 and st["other"] is None and st["box"]["size_snapshots"] == 400 * GB
    row = db.one("SELECT total, free, source FROM backup_target_space WHERE target_id = ?", (tid,))
    assert row == {"total": 5120 * GB, "free": 3620 * GB, "source": "api"}
    card = web.get("/vm-policies").text
    assert "29 % belegt" in card and "Storage Box: Dateien 1.1 TB · Snapshots 400.0 GB (2)" in card
    assert "Quelle: Hetzner-API" in card and "381" not in card
    page = web.get(f"/vm-backup-targets/{tid}/restore").text
    assert "Hetzner-API (gebuchte Größe, wie Hetzner abrechnet)" in page and "davon Snapshots" in page
    assert "vor-umbau" in page and "2026-12-20T03-00-00" in page and "automatisch höchstens 10" in page
    assert "Storage Box jetzt abfragen" in page and "syschecker ändert an der Box nichts" in page
    data = api.get(f"/api/v1/vm-backup-targets/{tid}/space").json()
    assert data["state"]["source"] == "api" and data["state"]["box"]["snapshots"][0]["name"] == "vor-umbau"
    assert TOKEN not in json.dumps(data)
    # von Hand abfragen: Aufgabe unter Jobs; Fehler der API werden angezeigt, alte Zahlen bleiben gespeichert
    n = db.one("SELECT COUNT(*) AS n FROM tasks WHERE kind = 'storagebox'")["n"]
    r = web.post(f"/vm-backup-targets/{tid}/storagebox", follow_redirects=True)
    assert "Storage Box abgefragt" in r.text
    hetzner["state"]["error"] = "Hetzner-API: Token ungültig oder abgelaufen (Hetzner Console → Sicherheit → API-Tokens)"
    r = web.post(f"/vm-backup-targets/{tid}/storagebox", follow_redirects=True)
    assert "Token ungültig oder abgelaufen" in r.text
    tasks_ = db.query("SELECT status FROM tasks WHERE kind = 'storagebox' ORDER BY id")
    assert [x["status"] for x in tasks_[n:]] == ["success", "failed"]
    st = targetspace.state(db, tid)
    assert st["total"] == 5120 * GB and st["box"]["error"]                     # Stand noch frisch, Fehler sichtbar
    # Stand zu alt: keine Größe mehr – lieber nichts als eine veraltete Zahl
    raw = json.loads(db.get_setting(f"storagebox:{tid}"))
    raw["ok_ts"] -= storagebox.FRESH + 60
    db.set_setting(f"storagebox:{tid}", json.dumps(raw))
    st = targetspace.state(db, tid)
    assert st["total"] is None and st["free"] is None and st["pct"] is None and st["used"] == 900 * GB
    assert "nicht bekannt – Hetzner-API:" in web.get(f"/vm-backup-targets/{tid}/restore").text
    # ohne Token kein Zugriff auf die Route
    t2 = add_target(web, name="S3", type="s3", via_storage="s3-up", keep="7", s3_bucket="firma-backup",
                    s3_access_key="a", s3_secret_key="s", encrypt="off")
    assert web.post(f"/vm-backup-targets/{t2}/storagebox").status_code == 404
    # Ziel löschen räumt den gespeicherten Stand ab
    backuptargets.delete(db, tid)
    assert not db.get_setting(f"storagebox:{tid}")


def test_sftp_size_of_box_never_shown(app, web, pve):  # noqa: F811
    """Ohne Token und ohne df: die Größe aus der SFTP-Abfrage ist falsch – nicht anzeigen, auch alte Stände nicht."""
    db = app.state.db
    vms.sync_all(db, details=True)
    tid = box_target(web)
    t = backuptargets.get(db, tid)
    day = int(time.time()) - 86400
    db.execute("INSERT INTO backup_target_space(target_id, day, ts, used, total, free, source) "
               "VALUES(?, ?, ?, ?, ?, ?, '')", (tid, day // 86400, day, 300 * GB, 381 * GB, 63 * GB))
    st = targetspace.state(db, tid)
    assert st["total"] is None and st["pct"] is None and st["used"] == 300 * GB and st["is_box"]
    assert all(r["total"] is None for r in targetspace.history(db, tid))
    st = targetspace.record(db, t, {"used": 301 * GB, "total": 381 * GB, "free": 63 * GB, "source": "about"})
    assert st["total"] is None and st["level"] == "ok"
    assert db.one("SELECT total, source FROM backup_target_space WHERE target_id = ? ORDER BY ts DESC LIMIT 1",
                  (tid,)) == {"total": None, "source": ""}
    page = web.get(f"/vm-backup-targets/{tid}/restore").text
    assert "381" not in page and "meldet die Storage Box ihre gebuchte Größe nicht" in page
    assert "Größe der Storage Box noch unbekannt" in web.get("/vm-policies").text and "Hetzner-API-Token hinterlegen" in page
    # df über SSH auf der Box ist genau – wird angezeigt
    st = targetspace.record(db, t, {"used": 301 * GB, "total": 1024 * GB, "free": 600 * GB, "source": "df"})
    assert st["total"] == 1024 * GB and st["source"] == "df" and st["other"] == 123 * GB
    assert "df auf der Storage Box" in web.get(f"/vm-backup-targets/{tid}/restore").text
    # andere Ziele: rclone about bleibt gültig
    t3 = backuptargets.get(db, add_target(web, name="NAS", type="restic", via_storage="nas-x", keep="7",
                                          restic_repo="sftp://u1@nas.example.org//r", restic_sftp_pass="pw", restic_known_host=KH,
                                          encrypt_pass="ein-langes-passwort"))
    st = targetspace.record(db, t3, {"used": 5 * GB, "total": 100 * GB, "free": 50 * GB, "source": "about"})
    assert st["total"] == 100 * GB and st["source"] == "about"


def test_scheduled_refresh_without_task(app, web, hetzner, pve, monkeypatch):  # noqa: F811
    db = app.state.db
    vms.sync_all(db, details=True)
    tid = box_target(web, hetzner_token=TOKEN)
    wait_box(db, tid)
    n = db.one("SELECT COUNT(*) AS n FROM tasks")["n"]
    db.set_setting(f"storagebox:{tid}", "")
    storagebox.refresh_all(db)
    assert storagebox.state(db, tid)["fresh"]
    assert db.one("SELECT COUNT(*) AS n FROM tasks")["n"] == n                  # alle 30 Minuten: keine Aufgabe


def test_token_has_its_own_button_and_dialog(app, web, api, hetzner, pve):  # noqa: F811
    """Token hinterlegen: Knopf mit eigenem Fenster auf der Zielkarte und der Seite „Zurückholen“."""
    db = app.state.db
    vms.sync_all(db, details=True)
    tid = box_target(web)
    for url in ("/vm-policies", f"/vm-backup-targets/{tid}/restore"):        # auch bevor der erste Lauf Platz meldet
        page = web.get(url).text
        assert page.count(f'data-open="dlg-hetzner-{tid}">Hetzner-API-Token hinterlegen</button>') == 1
    targetspace.record(db, backuptargets.get(db, tid), {"used": 300 * GB, "total": None, "free": None, "source": ""})
    for url in ("/vm-policies", f"/vm-backup-targets/{tid}/restore"):
        page = web.get(url).text
        assert f'data-open="dlg-hetzner-{tid}">Hetzner-API-Token hinterlegen</button>' in page
        assert f'action="/vm-backup-targets/{tid}/hetzner-token"' in page
    assert "ohne Leerzeichen" in web.post(f"/vm-backup-targets/{tid}/hetzner-token", data={"hetzner_token": "zu kurz"}).text
    before = backuptargets.get(db, tid)["cfg"]
    r = web.post(f"/vm-backup-targets/{tid}/hetzner-token", data={"hetzner_token": TOKEN, "next": "/restore"})
    assert "Token gespeichert, Storage Box abgefragt" in r.text and TOKEN not in r.text
    assert "Hetzner-API-Token ändern" in r.text and r.url.path.endswith("/restore")
    after = backuptargets.get(db, tid)["cfg"]
    assert after == dict(before, hetzner_token=TOKEN)                         # sonst nichts verändert
    hetzner["state"]["error"] = "Hetzner-API: Token ungültig"
    r = api.put(f"/api/v1/vm-backup-targets/{tid}/hetzner-token", json={"token": TOKEN}).json()
    assert r == {"ok": False, "error": "Hetzner-API: Token ungültig"}
    assert api.put(f"/api/v1/vm-backup-targets/{tid}/hetzner-token", json={"token": "x"}).status_code == 400
    t2 = add_target(web, name="S3", type="s3", via_storage="s3-up", keep="7", s3_bucket="firma-backup",
                    s3_access_key="a", s3_secret_key="s", encrypt="off")
    assert web.post(f"/vm-backup-targets/{t2}/hetzner-token", data={"hetzner_token": TOKEN}).status_code == 404
