"""Platz am Sicherungsziel: Stand je Tag, Prognose, Warnung bei Verschlechterung, Bedarf je VM, Seite und API."""

import time

from syschecker_server import backuptargets, targetspace, vms
from test_vmpolicy import add_target, pve  # noqa: F401 – Fixture

DAY = 86400


class Notes:
    def __init__(self):
        self.sent = []

    def emit(self, kind, title, body="", host=None, **kw):
        self.sent.append((kind, title, body))
        return True


def test_space_history_forecast_and_warning(app, web, api, pve):  # noqa: F811
    db = app.state.db
    vms.sync_all(db, details=True)
    tid = add_target(web, name="Box", type="restic", via_storage="box-up", keep="7",
                     restic_repo="s3:https://s3.example/b", encrypt_pass="ein-langes-passwort")
    t = backuptargets.get(db, tid)
    notes = Notes()
    tb = 1000 * 1024 ** 3
    start = int(time.time()) - 12 * DAY
    # 10 Tage: jeden Tag 20 GiB mehr belegt -> voll in ~ (frei / 20 GiB) Tagen
    for d in range(10):
        used = (500 + 20 * d) * 1024 ** 3
        st = targetspace.record(db, t, {"used": used // 2, "total": tb, "free": tb - used}, notes, at=start + d * DAY)
    assert db.one("SELECT COUNT(*) AS n FROM backup_target_space")["n"] == 10
    targetspace.record(db, t, {"used": 1, "total": tb, "free": tb - 680 * 1024 ** 3}, notes, at=start + 9 * DAY + 60)
    assert db.one("SELECT COUNT(*) AS n FROM backup_target_space")["n"] == 10          # je Tag nur der letzte
    st = targetspace.state(db, tid)
    assert st["pct"] == 68.0 and st["level"] == "ok" and 14 < st["forecast_days"] < 18
    assert not notes.sent
    # Belegung über die Warnschwelle (85 %) -> eine Meldung, beim gleichen Stand keine zweite
    st = targetspace.record(db, t, {"used": 5, "total": tb, "free": tb - 900 * 1024 ** 3}, notes, at=start + 10 * DAY)
    assert st["level"] == "warn" and "90 %" in st["reason"]
    targetspace.record(db, t, {"used": 5, "total": tb, "free": tb - 900 * 1024 ** 3}, notes, at=start + 10 * DAY + 5)
    assert [k for k, _, _ in notes.sent] == ["target_space"] and "Box" in notes.sent[0][1]
    st = targetspace.record(db, t, {"used": 5, "total": tb, "free": tb - 960 * 1024 ** 3}, notes, at=start + 11 * DAY)
    assert st["level"] == "crit" and len(notes.sent) == 2                               # Verschlechterung: erneut
    # Bedarf je VM aus der Liste am Ziel
    backuptargets.save_inventory(db, tid, [
        {"vmid": 100, "id": "a", "ts": 3, "size": 10 * 1024 ** 3}, {"vmid": 100, "id": "b", "ts": 2, "size": 9 * 1024 ** 3},
        {"vmid": 101, "id": "c", "ts": 3, "size": 2 * 1024 ** 3}])
    per = targetspace.per_vm(db, tid)
    assert [(v["vmid"], v["count"], v["last_size"], v["sum"]) for v in per] == [
        (100, 2, 10 * 1024 ** 3, 19 * 1024 ** 3), (101, 1, 2 * 1024 ** 3, 2 * 1024 ** 3)]
    # Anzeige und API
    page = web.get("/vm-policies").text
    assert "Platz am Ziel" in page and "96 % belegt" in page
    restore = web.get(f"/vm-backup-targets/{tid}/restore").text
    assert 'id="platz"' in restore and "Bedarf je VM" in restore and "dedupliziert" in restore
    # belegt, aber nicht von den Sicherungen (z. B. Snapshots der Storage Box): eigens ausgewiesen
    assert targetspace.state(db, tid)["other"] == 960 * 1024 ** 3 - 5
    assert "Sonst noch belegt: 960.0 GB" in page and "<dt>Sonst noch belegt</dt>" in restore and "Snapshots der Storage Box" in restore
    data = api.get(f"/api/v1/vm-backup-targets/{tid}/space?days=400").json()
    assert data["state"]["level"] == "crit" and len(data["history"]) == 12 and data["per_vm"][0]["vmid"] == 100
    assert next(x for x in api.get("/api/v1/vm-backup-targets").json() if x["id"] == tid)["space"]["level"] == "crit"
    # S3 ohne Gesamtgröße: nur belegt, keine Prozent, keine Warnung
    t2 = backuptargets.get(db, add_target(web, name="S3", type="s3", via_storage="s3-up", keep="7",
                                          s3_bucket="firma-backup", s3_access_key="a", s3_secret_key="s", encrypt="off"))
    st = targetspace.record(db, t2, {"used": 123, "total": None, "free": None}, notes)
    assert st["pct"] is None and st["level"] == "ok" and st["forecast_days"] is None
    # Ziel löschen räumt den Verlauf ab
    backuptargets.delete(db, t2["id"])
    assert not db.one("SELECT 1 AS x FROM backup_target_space WHERE target_id = ?", (t2["id"],))


def test_space_from_plan_run_log(app, web, pve):  # noqa: F811
    """Die Zeile aus dem Proxmox-Protokoll wird beim Lauf übernommen."""
    from syschecker_server import vmpolicy
    db = app.state.db
    vms.sync_all(db, details=True)
    tid = add_target(web, name="Box", type="restic", via_storage="nas-b", keep="7",
                     restic_repo="s3:https://s3.example/b", encrypt_pass="ein-langes-passwort")
    pve.upload_hook.add("nas-b")
    pve.target_listing["nas-b"] = ["syschecker-space: used=4096 total=- free=-"]
    web.post("/vm-policies", data={"name": "P", "kind": "backup", "target": "all", "target1_id": tid, "keep": "3",
                                   "time": "01:30", "days": ["1"], "enabled": "1"})
    p = db.one("SELECT * FROM vm_policies")
    vmpolicy.run(db, p)
    assert (targetspace.state(db, tid) or {}).get("used") == 4096
