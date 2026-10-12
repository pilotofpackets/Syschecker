"""Backups: online sichern, Aufbewahrung, Zeitplan, Download, Wiederherstellung."""

import os
import sqlite3
import tarfile
import time
from datetime import datetime
from zoneinfo import ZoneInfo

import pytest

from conftest import enroll
from syschecker_server import backup, signing
from syschecker_server.config import Settings
from syschecker_server.db import Database


def test_backup_contains_db_and_key(app, client, tmp_path):
    enroll(client, "web01")
    settings = app.state.settings
    signing.agent_release(settings)                      # Signaturschlüssel anlegen
    info = backup.create_backup(app.state.db, settings)
    path = tmp_path / "backups" / info["name"]
    assert os.stat(path).st_mode & 0o777 == 0o600
    with tarfile.open(path) as tar:
        assert set(tar.getnames()) == {"syschecker.db", "agent-signing.key", "BACKUP-INFO.txt"}
        tar.extract("syschecker.db", tmp_path / "x", filter="data")
    conn = sqlite3.connect(tmp_path / "x" / "syschecker.db")
    assert conn.execute("SELECT hostname FROM hosts").fetchone()[0] == "web01"
    conn.close()


def test_prune_keeps_minimum(app, tmp_path):
    settings = app.state.settings
    d = tmp_path / "backups"
    d.mkdir()
    old = time.time() - 30 * 86400
    for i in range(5):
        p = d / f"syschecker-2026010{i + 1}-000000.tar.gz"
        p.write_bytes(b"x")
        os.utime(p, (old, old))
    (d / "fremde-datei.txt").write_text("bleibt")
    removed = backup.prune(settings, keep_days=14)
    assert len(removed) == 2 and len(backup.list_backups(settings)) == 3
    assert (d / "fremde-datei.txt").exists()


def test_backup_due_daily(app):
    db = app.state.db
    tz = ZoneInfo("Europe/Berlin")
    t = lambda *a: datetime(*a, tzinfo=tz).timestamp()  # noqa: E731
    assert not backup.due(db, t(2026, 10, 12, 2, 0))
    assert backup.due(db, t(2026, 10, 12, 2, 31))
    db.set_setting("backup_last", str(int(t(2026, 10, 12, 2, 31))))
    assert not backup.due(db, t(2026, 10, 12, 3, 0))
    assert not backup.due(db, t(2026, 10, 13, 10, 0))        # zu spät zum Nachholen
    assert backup.due(db, t(2026, 10, 13, 5, 0))
    db.set_setting("backup_enabled", "0")
    assert not backup.due(db, t(2026, 10, 13, 5, 0))


def test_scheduler_runs_backup(app):
    db = app.state.db
    tz = ZoneInfo(db.get_setting("timezone") or "Europe/Berlin")
    now = datetime.now(tz)
    db.set_setting("backup_time", f"{now.hour:02d}:{now.minute:02d}")
    app.state.scheduler.run_once()
    assert len(backup.list_backups(app.state.settings)) == 1
    assert db.get_setting("backup_last_result").startswith("ok")


def test_backup_page_download_and_permissions(app, web):
    page = web.get("/settings/backup").text
    assert "Noch keine Backups" in page
    web.post("/settings/backup/now")
    name = backup.list_backups(app.state.settings)[0]["name"]
    assert name in web.get("/settings/backup").text
    r = web.get(f"/settings/backup/file/{name}")
    assert r.status_code == 200 and r.content[:2] == b"\x1f\x8b"
    assert web.get("/settings/backup/file/..%2Fsyschecker.db").status_code == 404
    assert web.get("/settings/backup/file/etc-passwd").status_code == 404
    web.post("/settings/backup", data={"enabled": "1", "time": "04:15", "keep_days": "30"})
    assert backup.config(app.state.db) == {"enabled": "1", "time": "04:15", "keep_days": "30", "encrypt": "off"}
    from test_users import login, make_user
    make_user(web, "otto", "operator")
    o = login(app, "otto", "langes-passwort-1")
    assert o.get("/settings/backup").status_code == 403
    assert o.get(f"/settings/backup/file/{name}").status_code == 403
    web.post(f"/settings/backup/file/{name}/delete")
    assert backup.list_backups(app.state.settings) == []


def test_restore(tmp_path):
    src = Settings(db_path=str(tmp_path / "a" / "s.db"), background_tasks=False)
    os.makedirs(tmp_path / "a")
    db = Database(src.db_path)
    db.set_setting("marker", "vorher")
    seed = signing.load_or_create_key(src.agent_signing_key)
    archive = backup.create_backup(db, src)["name"]
    target = Settings(db_path=str(tmp_path / "b" / "s.db"), background_tasks=False)
    msg = backup.restore(str(tmp_path / "a" / "backups" / archive), target)
    assert "Integrität: ok" in msg
    assert Database(target.db_path).get_setting("marker") == "vorher"
    assert signing.load_or_create_key(target.agent_signing_key) == seed
    with pytest.raises(RuntimeError, match="--force"):
        backup.restore(str(tmp_path / "a" / "backups" / archive), target)
    backup.restore(str(tmp_path / "a" / "backups" / archive), target, force=True)
    assert any(p.name.startswith("s.db.vor-restore-") for p in (tmp_path / "b").iterdir())
