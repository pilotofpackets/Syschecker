"""Verschlüsselte Backups (AES-256-GCM, Passphrase per scrypt) – lokal und für die Kopie am zweiten Ort."""

import os

import pytest

from syschecker_server import backup, signing
from syschecker_server.config import Settings
from syschecker_server.db import Database

PHRASE = "korrekt-pferd-batterie-heftklammer"


def test_roundtrip_wrong_phrase_and_tamper():
    blob = backup.encrypt_bytes(b"geheime daten", PHRASE)
    assert blob.startswith(backup.ENC_MAGIC) and b"geheime" not in blob
    assert backup.decrypt_bytes(blob, PHRASE) == b"geheime daten"
    with pytest.raises(RuntimeError, match="falsche Passphrase"):
        backup.decrypt_bytes(blob, "falsche-passphrase-123")
    tampered = blob[:-1] + bytes([blob[-1] ^ 1])
    with pytest.raises(RuntimeError, match="verändert"):
        backup.decrypt_bytes(tampered, PHRASE)
    with pytest.raises(RuntimeError, match="zu kurz"):
        backup.encrypt_bytes(b"x", "kurz")


def test_settings_validation(app, web):
    r = web.post("/settings/backup", data={"enabled": "1", "time": "02:30", "keep_days": "14", "encrypt": "all"})
    assert "zuerst eine Passphrase" in r.text
    r = web.post("/settings/backup", data={"enabled": "1", "time": "02:30", "keep_days": "14", "encrypt": "all",
                                           "passphrase": PHRASE, "passphrase2": "anders-anders-anders"})
    assert "stimmen nicht überein" in r.text
    r = web.post("/settings/backup", data={"enabled": "1", "time": "02:30", "keep_days": "14", "encrypt": "all",
                                           "passphrase": PHRASE, "passphrase2": PHRASE})
    assert "Gespeichert" in r.text and backup.config(app.state.db)["encrypt"] == "all"
    page = web.get("/settings/backup").text
    assert "gesetzt" in page and PHRASE not in page


def test_encrypted_local_backup_and_restore(tmp_path, monkeypatch):
    src = Settings(db_path=str(tmp_path / "a" / "s.db"), background_tasks=False)
    os.makedirs(tmp_path / "a")
    db = Database(src.db_path)
    db.set_setting("marker", "vorher")
    db.set_setting("backup_encrypt", "all")
    db.set_setting("backup_passphrase", PHRASE)
    seed = signing.load_or_create_key(src.agent_signing_key)
    name = backup.create_backup(db, src)["name"]
    path = tmp_path / "a" / "backups" / name
    assert name.endswith(".tar.gz.enc") and path.read_bytes().startswith(backup.ENC_MAGIC)
    assert path.stat().st_mode & 0o077 == 0
    assert [b["name"] for b in backup.list_backups(src)] == [name]
    target = Settings(db_path=str(tmp_path / "b" / "s.db"), background_tasks=False)
    monkeypatch.delenv("SYSCHECKER_BACKUP_PASSPHRASE", raising=False)
    with pytest.raises(RuntimeError, match="SYSCHECKER_BACKUP_PASSPHRASE"):
        backup.restore(str(path), target)
    monkeypatch.setenv("SYSCHECKER_BACKUP_PASSPHRASE", PHRASE)
    assert "Integrität: ok" in backup.restore(str(path), target)
    assert Database(target.db_path).get_setting("marker") == "vorher"
    assert signing.load_or_create_key(target.agent_signing_key) == seed


def test_only_offsite_copy_encrypted(app, web, tmp_path):
    nas = tmp_path / "nas"
    nas.mkdir()
    web.post("/settings/backup", data={"enabled": "1", "time": "02:30", "keep_days": "14", "encrypt": "offsite",
                                       "passphrase": PHRASE, "passphrase2": PHRASE})
    web.post("/settings/backup/offsite", data={"enabled": "1", "type": "dir", "keep_days": "30",
                                               "dir_path": str(nas)})
    r = web.post("/settings/backup/now", follow_redirects=False)
    assert "msg=" in r.headers["location"], r.headers["location"]
    local = backup.list_backups(app.state.settings)[0]["name"]
    remote = [p.name for p in nas.iterdir()]
    assert local.endswith(".tar.gz") and remote == [local + ".enc"]
    assert backup.decrypt_bytes((nas / remote[0]).read_bytes(), PHRASE)[:2] == b"\x1f\x8b"     # gzip
