"""Backup-Kopie an einen zweiten Ort (Verzeichnis-Ziel; S3-Signatur gegen die AWS-Testvektoren)."""

import datetime as dt

from syschecker_server import offsite


def test_s3_signature_matches_aws_examples():
    t = dt.datetime(2013, 5, 24, tzinfo=dt.timezone.utc)
    key = ("AKIAIOSFODNN7EXAMPLE", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "us-east-1")
    h, _ = offsite.sign_v4("GET", "examplebucket.s3.amazonaws.com", "/test.txt", {}, b"", *key,
                           {"Range": "bytes=0-9"}, t)
    assert h["authorization"].endswith("f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41")
    h, url = offsite.sign_v4("GET", "examplebucket.s3.amazonaws.com", "/", {"max-keys": "2", "prefix": "J"}, b"",
                             *key, {}, t)
    assert h["authorization"].endswith("34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7")
    assert url == "/?max-keys=2&prefix=J"


def test_backup_is_copied_to_directory(app, web, tmp_path):
    target = tmp_path / "nas"
    target.mkdir()
    r = web.post("/settings/backup/offsite", data={"enabled": "1", "type": "dir", "keep_days": "30",
                                                   "dir_path": str(target), "action": "test"}, follow_redirects=False)
    assert "msg=" in r.headers["location"], r.headers["location"]
    assert list(target.iterdir()) == []                                # Testdatei wieder gelöscht
    r = web.post("/settings/backup/now", follow_redirects=False)
    assert "msg=" in r.headers["location"]
    copies = [p.name for p in target.iterdir()]
    assert len(copies) == 1 and copies[0].startswith("syschecker-")
    assert (target / copies[0]).stat().st_mode & 0o077 == 0
    page = web.get("/settings/backup").text
    assert "Kopie an einen zweiten Ort" in page and "ok:" in page
    # Ziel weg -> Fehler wird gemeldet, lokales Backup bleibt
    target.rename(tmp_path / "weg")
    r = web.post("/settings/backup/now", follow_redirects=False)
    assert "err=" in r.headers["location"] and "Kopie" in r.headers["location"]


def test_secrets_stay_hidden_and_unchanged(app, web):
    db = app.state.db
    web.post("/settings/backup/offsite", data={"type": "s3", "keep_days": "30", "s3_endpoint": "https://s3.example",
                                               "s3_bucket": "b", "s3_access_key": "AK", "s3_secret_key": "GEHEIM"})
    assert "GEHEIM" not in web.get("/settings/backup").text
    web.post("/settings/backup/offsite", data={"type": "s3", "keep_days": "30", "s3_endpoint": "https://s3.example",
                                               "s3_bucket": "b", "s3_access_key": "AK", "s3_secret_key": ""})
    assert offsite.config(db)["s3_secret_key"] == "GEHEIM"
    r = web.post("/settings/backup/offsite", data={"type": "s3", "keep_days": "30", "s3_endpoint": "http://x"},
                 follow_redirects=False)
    assert "err=" in r.headers["location"]
