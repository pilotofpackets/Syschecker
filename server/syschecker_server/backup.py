"""Backups der Datenbank (online, konsistent über die SQLite-Backup-API) samt Signaturschlüssel.

Ein Backup ist ein .tar.gz mit `syschecker.db` und – falls vorhanden – `agent-signing.key` (ohne den Schlüssel
würden die Hosts nach einer Wiederherstellung keine Agent-Updates mehr annehmen). Dateien sind 0600, denn sie
enthalten alle Geheimnisse der Datenbank.

Wiederherstellen (Server vorher stoppen):  syschecker-server restore <backup.tar.gz>

Verschlüsselt (Einstellung „Backups verschlüsseln“): Datei `…tar.gz.enc` = AES-256-GCM, Schlüssel per scrypt aus
der Passphrase (SYSCHECKER_BACKUP_PASSPHRASE oder Weboberfläche). Format: Kopfzeile ENC_MAGIC, 16 Byte Salz,
12 Byte Nonce, Chiffrat mit Tag (Kopf, Salz und Nonce sind als AAD authentifiziert).
Entschlüsseln: syschecker-server decrypt-backup <datei.enc> <ziel.tar.gz>; restore erkennt .enc selbst.
"""

from __future__ import annotations

import io
import logging
import os
import re
import shutil
import sqlite3
import tarfile
import tempfile
import time
from datetime import datetime
from pathlib import Path

from . import pgsql
from .db import Database

log = logging.getLogger("syschecker.backup")
NAME_RE = re.compile(r"^syschecker-\d{8}-\d{6}\.tar\.gz(\.enc)?$")
DEFAULTS = {"enabled": "1", "time": "02:30", "keep_days": "14", "encrypt": "off"}   # off | offsite | all
ENCRYPT_MODES = {"off": "nicht verschlüsseln", "offsite": "nur die Kopie am zweiten Ort verschlüsseln",
                 "all": "alle Backups verschlüsseln (lokal und Kopie)"}
ENC_MAGIC = b"SYSCHECKER-BACKUP-ENC1\n"
SCRYPT = {"n": 2 ** 15, "r": 8, "p": 1}
KEEP_MIN = 3   # die letzten drei Backups bleiben immer erhalten
notifier = None   # wird in main.py gesetzt


def passphrase(db: Database | None) -> str:
    """Passphrase: Umgebungsvariable hat Vorrang (liegt dann nicht in der Datenbank/im Backup selbst)."""
    return os.environ.get("SYSCHECKER_BACKUP_PASSPHRASE", "") or ((db.get_setting("backup_passphrase") or "")
                                                                   if db else "")


def _key(phrase: str, salt: bytes) -> bytes:
    import hashlib
    return hashlib.scrypt(phrase.encode("utf-8"), salt=salt, dklen=32, maxmem=64 * 1024 * 1024, **SCRYPT)


def encrypt_bytes(data: bytes, phrase: str) -> bytes:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    if len(phrase) < 12:
        raise RuntimeError("Backup-Passphrase fehlt oder ist zu kurz (mind. 12 Zeichen)")
    salt, nonce = os.urandom(16), os.urandom(12)
    head = ENC_MAGIC + salt + nonce
    return head + AESGCM(_key(phrase, salt)).encrypt(nonce, data, head)


def decrypt_bytes(blob: bytes, phrase: str) -> bytes:
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    if not blob.startswith(ENC_MAGIC):
        raise RuntimeError("Keine verschlüsselte syschecker-Backup-Datei")
    n = len(ENC_MAGIC)
    salt, nonce = blob[n:n + 16], blob[n + 16:n + 28]
    try:
        return AESGCM(_key(phrase, salt)).decrypt(nonce, blob[n + 28:], blob[:n + 28])
    except InvalidTag:
        raise RuntimeError("Entschlüsseln fehlgeschlagen – falsche Passphrase oder Datei beschädigt/verändert")


def encrypt_file(src: Path, dst: Path, phrase: str) -> None:
    data = encrypt_bytes(src.read_bytes(), phrase)
    fd = os.open(str(dst), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)


def decrypt_file(src: str, dst: str, phrase: str) -> None:
    data = decrypt_bytes(Path(src).read_bytes(), phrase)
    fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)


def backup_dir(settings) -> Path:
    return Path(settings.backup_dir)


def config(db: Database) -> dict:
    return {k: db.get_setting(f"backup_{k}") or v for k, v in DEFAULTS.items()}


def list_backups(settings) -> list[dict]:
    d = backup_dir(settings)
    if not d.is_dir():
        return []
    out = []
    for p in sorted(d.iterdir(), reverse=True):
        if NAME_RE.match(p.name):
            st = p.stat()
            out.append({"name": p.name, "size": st.st_size, "mtime": int(st.st_mtime)})
    return out


def create_backup(db: Database, settings, reason: str = "manuell", by: str = "") -> dict:
    """Konsistente Kopie der laufenden Datenbank, Integritätsprüfung, dann packen – als Server-Aufgabe unter Jobs."""
    from . import tasks
    with tasks.track(db, "server_backup", f"Backup von syschecker ({reason})", by or "Zeitplan",
                     "Datenbank", "/settings/backup") as tid:
        result = _create_backup(db, settings, reason)
        tasks.log_line(db, tid, f"Backup {result['name']} ({result['size']} Bytes)")
        tasks.log_line(db, tid, f"Kopie am zweiten Ort: {result['offsite'] or 'nicht eingerichtet'}")
        if str(result.get("offsite") or "").startswith("Fehler"):
            tasks.finish(db, tid, False, result["offsite"])
        return result


def _create_backup(db: Database, settings, reason: str = "manuell") -> dict:
    d = backup_dir(settings)
    d.mkdir(parents=True, exist_ok=True)
    os.chmod(d, 0o700)
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    target = d / f"syschecker-{stamp}.tar.gz"
    with tempfile.TemporaryDirectory(dir=d) as tmp:
        copy = Path(tmp) / "syschecker.db"
        if db.pg:                       # PostgreSQL: Stand als SQLite-Datei (gleiches Format, auf beiden wiederherstellbar)
            from . import dbcopy
            dbcopy.to_sqlite(db, str(copy))
            dst = sqlite3.connect(str(copy))
        else:
            dst = sqlite3.connect(str(copy))
            with db.lock:
                db.conn.backup(dst)
        try:
            check = dst.execute("PRAGMA integrity_check").fetchone()[0]
        finally:
            dst.close()
        if check != "ok":
            raise RuntimeError(f"Integritätsprüfung der Kopie fehlgeschlagen: {check}")
        partial = target.with_suffix(".partial")
        fd = os.open(str(partial), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as fh, tarfile.open(fileobj=fh, mode="w:gz") as tar:
            tar.add(str(copy), arcname="syschecker.db")
            key = Path(settings.agent_signing_key)
            if key.is_file():
                tar.add(str(key), arcname="agent-signing.key")
            info = tarfile.TarInfo("BACKUP-INFO.txt")
            text = (f"syschecker-Backup {stamp} ({reason})\nDatenbank: {db.version()}, "
                    f"{pgsql.redact(settings.database)}\n"
                    f"Wiederherstellen: syschecker-server restore {target.name}\n").encode()
            info.size, info.mtime, info.mode = len(text), int(time.time()), 0o600
            tar.addfile(info, io.BytesIO(text))
        if config(db)["encrypt"] == "all":
            encrypted = target.with_name(target.name + ".enc")
            tmp_enc = encrypted.with_name(encrypted.name + ".partial")
            encrypt_file(partial, tmp_enc, passphrase(db))
            os.replace(tmp_enc, encrypted)
            partial.unlink()
            target = encrypted
        else:
            os.replace(partial, target)
    db.set_setting("backup_last", str(int(time.time())))
    db.set_setting("backup_last_result", f"ok: {target.name}")
    prune(settings, int(config(db)["keep_days"]))
    log.info("Backup erstellt: %s", target)
    from . import offsite
    remote = offsite.copy_backup(db, settings, target.name)
    if remote.startswith("Fehler") and notifier:
        notifier.emit("backup_failed", "Backup-Kopie an zweiten Ort fehlgeschlagen", remote)
    return {"name": target.name, "size": target.stat().st_size, "offsite": remote}


def prune(settings, keep_days: int) -> list[str]:
    backups = list_backups(settings)
    cutoff = time.time() - keep_days * 86400
    removed = []
    for p in backup_dir(settings).glob("tmp*"):       # Kopie eines abgebrochenen Backups (Absturz, Stromausfall)
        if p.is_dir() and p.stat().st_mtime < time.time() - 86400:
            shutil.rmtree(p, ignore_errors=True)
    for p in backup_dir(settings).glob("*.partial"):
        if p.stat().st_mtime < time.time() - 86400:
            p.unlink(missing_ok=True)
    for b in backups[KEEP_MIN:]:
        if b["mtime"] < cutoff:
            (backup_dir(settings) / b["name"]).unlink(missing_ok=True)
            removed.append(b["name"])
    return removed


def path_for(settings, name: str) -> Path | None:
    if not NAME_RE.match(name or ""):
        return None
    p = backup_dir(settings) / name
    return p if p.is_file() else None


def due(db: Database, now: float) -> bool:
    """Täglich zur eingestellten Uhrzeit (Zeitzone der Zeitpläne), einmal pro Tag, bis 6 h nachholen."""
    from .scheduling import CATCH_UP, parse_time, timezone
    cfg = config(db)
    if cfg["enabled"] != "1":
        return False
    h, m = parse_time(cfg["time"])
    local = datetime.fromtimestamp(now, timezone(db))
    slot = local.replace(hour=h, minute=m, second=0, microsecond=0)
    if slot.timestamp() > now:          # Zeitstempel statt Uhrzeit vergleichen (Sommerzeit-Umstellung!)
        return False
    last = int(db.get_setting("backup_last") or 0)
    return last < slot.timestamp() and now - slot.timestamp() <= CATCH_UP


def scheduled_task(db: Database, settings):
    def backup_if_due(now: float) -> None:
        if not due(db, now):
            return
        try:
            create_backup(db, settings, "geplant")
        except (OSError, RuntimeError, sqlite3.Error) as e:
            db.set_setting("backup_last", str(int(now)))     # nicht im 30-s-Takt wiederholen
            db.set_setting("backup_last_result", f"Fehler: {e}")
            log.error("Backup fehlgeschlagen: %s", e)
            if notifier:
                notifier.emit("backup_failed", "Nächtliches Backup fehlgeschlagen", str(e))
    return backup_if_due


def restore(archive: str, settings, force: bool = False) -> str:
    """Stellt Datenbank und Signaturschlüssel aus einem Backup wieder her (Server muss gestoppt sein).

    Mit PostgreSQL (``SYSCHECKER_DATABASE_URL``) werden die Tabellen dort ersetzt; sonst die SQLite-Datei."""
    db_path = Path(settings.db_path)
    key_path = Path(settings.agent_signing_key)
    if open(archive, "rb").read(len(ENC_MAGIC)) == ENC_MAGIC:
        phrase = passphrase(None)
        if not phrase:
            raise RuntimeError("Backup ist verschlüsselt – Passphrase in SYSCHECKER_BACKUP_PASSPHRASE setzen")
        with tempfile.TemporaryDirectory() as tmp:
            plain = str(Path(tmp) / "backup.tar.gz")
            decrypt_file(archive, plain, phrase)
            return restore(plain, settings, force)
    with tarfile.open(archive, "r:gz") as tar:
        names = tar.getnames()
        if "syschecker.db" not in names:
            raise RuntimeError("Kein syschecker-Backup (syschecker.db fehlt)")
        if settings.database_url:
            return _restore_pg(tar, names, settings, force, key_path)
        if db_path.exists() and not force:
            raise RuntimeError(f"{db_path} existiert – mit --force überschreiben (die alte Datei wird umbenannt)")
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
        for p in (db_path, Path(str(db_path) + "-wal"), Path(str(db_path) + "-shm"), key_path):
            if p.exists():
                p.rename(p.with_name(p.name + f".vor-restore-{stamp}"))
        db_path.parent.mkdir(parents=True, exist_ok=True)
        with tar.extractfile("syschecker.db") as src, open(db_path, "wb") as dst:
            shutil.copyfileobj(src, dst)
        os.chmod(db_path, 0o600)
        if "agent-signing.key" in names:
            key_path.parent.mkdir(parents=True, exist_ok=True)
            with tar.extractfile("agent-signing.key") as src:
                data = src.read()
            fd = os.open(str(key_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
    conn = sqlite3.connect(str(db_path))
    try:
        check = conn.execute("PRAGMA integrity_check").fetchone()[0]
    finally:
        conn.close()
    return f"Wiederhergestellt nach {db_path} (Integrität: {check})"


def _restore_key(tar, names, key_path: Path) -> None:
    if "agent-signing.key" in names:
        key_path.parent.mkdir(parents=True, exist_ok=True)
        with tar.extractfile("agent-signing.key") as src:
            data = src.read()
        fd = os.open(str(key_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)


def _restore_pg(tar, names, settings, force: bool, key_path: Path) -> str:
    from . import dbcopy
    target = Database(settings.database_url)
    if not dbcopy.is_empty(target) and not force:
        raise RuntimeError(f"{pgsql.redact(settings.database_url)} enthält Daten – mit --force ersetzen")
    with tempfile.TemporaryDirectory() as tmp:
        plain = Path(tmp) / "syschecker.db"
        with tar.extractfile("syschecker.db") as src, open(plain, "wb") as dst:
            shutil.copyfileobj(src, dst)
        counts = dbcopy.from_sqlite(str(plain), target, replace=True)
    if key_path.exists():
        key_path.rename(key_path.with_name(key_path.name + f".vor-restore-{datetime.now():%Y%m%d-%H%M%S}"))
    _restore_key(tar, names, key_path)
    rows = sum(v for k, v in counts.items() if not k.startswith("_"))
    return f"Wiederhergestellt nach {pgsql.redact(settings.database_url)} ({rows} Zeilen)"
