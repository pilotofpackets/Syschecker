"""Backups zusätzlich an einen zweiten Ort kopieren – damit Datenbank, Signaturschlüssel und Backups nicht gemeinsam
mit der Platte des Servers verloren gehen.

Ziele:
- ``dir``  – Verzeichnis, z. B. eine eingehängte NFS-/SMB-Freigabe oder ein Docker-Volume auf anderem Speicher
- ``sftp`` – per ``sftp`` (OpenSSH), Anmeldung mit SSH-Schlüssel, Server-Schlüssel wird gepinnt
- ``smb``  – per ``smbclient`` (Windows-Freigabe, NAS)
- ``s3``   – S3-kompatibel (AWS, MinIO, Wasabi, Ceph, Hetzner …), Signatur v4 ohne Zusatzpakete

Nach jedem Backup wird die neue Datei kopiert und am Ziel nach ``keep_days`` aufgeräumt (die letzten drei bleiben).
Die Dateien enthalten alle Geheimnisse der Datenbank – das Ziel muss entsprechend geschützt sein.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import http.client
import json
import os
import re
import shutil
import subprocess
import tempfile
import time
import xml.etree.ElementTree as ET
from pathlib import Path
from urllib.parse import quote, urlsplit

from . import tlsctx
from .backup import KEEP_MIN, NAME_RE
from .db import Database

TYPES = {"dir": "Verzeichnis (eingehängte Freigabe)", "sftp": "SFTP", "smb": "SMB / Windows-Freigabe",
         "s3": "S3-kompatibel"}
SECRETS = ("sftp_key", "smb_password", "s3_secret_key")
DEFAULTS = {"enabled": False, "type": "dir", "keep_days": 30,
            "dir_path": "",
            "sftp_host": "", "sftp_port": 22, "sftp_user": "", "sftp_path": "", "sftp_key": "", "sftp_known_host": "",
            "smb_server": "", "smb_share": "", "smb_path": "", "smb_user": "", "smb_password": "", "smb_domain": "",
            "s3_endpoint": "", "s3_region": "us-east-1", "s3_bucket": "", "s3_prefix": "syschecker/",
            "s3_access_key": "", "s3_secret_key": "", "s3_sse": False}
PATH_RE = re.compile(r"^[A-Za-z0-9._/ -]*$")


class OffsiteError(Exception):
    pass


def config(db: Database) -> dict:
    cfg = dict(DEFAULTS)
    try:
        cfg.update(json.loads(db.get_setting("offsite") or "{}"))
    except ValueError:
        pass
    return cfg


def save_config(db: Database, form: dict) -> dict:
    old = config(db)
    cfg = dict(old)
    for key, default in DEFAULTS.items():
        if key in SECRETS:
            if str(form.get(key) or "").strip():
                cfg[key] = str(form[key]).strip().replace("\r\n", "\n") + ("\n" if key == "sftp_key" else "")
            continue
        if isinstance(default, bool):
            cfg[key] = bool(form.get(key))
        elif isinstance(default, int):
            try:
                cfg[key] = int(str(form.get(key) or default))
            except ValueError:
                raise ValueError(f"{key}: Zahl erwartet")
        elif key in form:
            cfg[key] = str(form.get(key) or "").strip()
    if cfg["type"] not in TYPES:
        raise ValueError("Unbekanntes Ziel")
    cfg["keep_days"] = max(1, min(cfg["keep_days"], 3650))
    for key in ("dir_path", "sftp_path", "smb_path", "s3_prefix"):
        if not PATH_RE.match(cfg[key]) or ".." in cfg[key]:
            raise ValueError(f"{key}: nur Buchstaben, Ziffern, . _ - / und Leerzeichen")
    for key in ("sftp_host", "smb_server", "sftp_user", "smb_share", "smb_user", "smb_domain", "s3_bucket"):
        if cfg[key] and not re.match(r"^[A-Za-z0-9._@$-]+$", cfg[key]):
            raise ValueError(f"{key}: ungültige Zeichen")
    if cfg["s3_endpoint"] and not cfg["s3_endpoint"].startswith("https://") and \
            not cfg["s3_endpoint"].startswith("http://127.0.0.1"):
        raise ValueError("S3-Endpunkt muss mit https:// beginnen")
    db.set_setting("offsite", json.dumps(cfg))
    return cfg


def masked(cfg: dict) -> dict:
    return {k: (bool(v) if k in SECRETS else v) for k, v in cfg.items()}


# --------------------------------------------------------------------------
# Ziele: put / list / delete
# --------------------------------------------------------------------------

class DirTarget:
    def __init__(self, cfg: dict):
        if not cfg["dir_path"]:
            raise OffsiteError("Zielverzeichnis fehlt")
        self.root = Path(cfg["dir_path"])

    def put(self, local: Path, name: str) -> None:
        if not self.root.is_dir():
            raise OffsiteError(f"{self.root} existiert nicht (Freigabe eingehängt?)")
        tmp = self.root / (name + ".partial")
        shutil.copyfile(local, tmp)
        os.chmod(tmp, 0o600)
        os.replace(tmp, self.root / name)

    def list(self) -> list[tuple[str, float]]:
        return [(p.name, p.stat().st_mtime) for p in self.root.iterdir() if NAME_RE.match(p.name)] \
            if self.root.is_dir() else []

    def delete(self, name: str) -> None:
        (self.root / name).unlink(missing_ok=True)


def _run(cmd: list[str], stdin: str | None = None, timeout: int = 600) -> str:
    try:
        p = subprocess.run(cmd, input=stdin, capture_output=True, text=True, timeout=timeout)
    except FileNotFoundError:
        raise OffsiteError(f"Programm {cmd[0]} ist nicht installiert")
    except subprocess.TimeoutExpired:
        raise OffsiteError(f"{cmd[0]}: Zeitüberschreitung")
    if p.returncode != 0:
        raise OffsiteError(f"{cmd[0]}: {(p.stderr or p.stdout).strip()[-400:]}")
    return p.stdout


class SftpTarget:
    def __init__(self, cfg: dict):
        for k in ("sftp_host", "sftp_user", "sftp_key", "sftp_known_host"):
            if not cfg[k]:
                raise OffsiteError(f"SFTP: {k} fehlt")
        self.cfg = cfg
        self.dir = cfg["sftp_path"].rstrip("/") or "."

    def _batch(self, commands: list[str]) -> str:
        with tempfile.TemporaryDirectory() as tmp:
            key = Path(tmp) / "key"
            fd = os.open(key, os.O_WRONLY | os.O_CREAT, 0o600)
            with os.fdopen(fd, "w") as fh:
                fh.write(self.cfg["sftp_key"])
            known = Path(tmp) / "known_hosts"
            host = self.cfg["sftp_host"] if int(self.cfg["sftp_port"]) == 22 else \
                f"[{self.cfg['sftp_host']}]:{self.cfg['sftp_port']}"
            line = self.cfg["sftp_known_host"].strip()
            # gespeicherte Zeile kann „typ schlüssel“ oder „host typ schlüssel“ sein
            parts = line.split()
            known.write_text(f"{host} {' '.join(parts[-2:])}\n")
            return _run(["sftp", "-b", "-", "-i", str(key), "-P", str(int(self.cfg["sftp_port"])),
                         "-o", f"UserKnownHostsFile={known}", "-o", "StrictHostKeyChecking=yes",
                         "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "ConnectTimeout=20",
                         f"{self.cfg['sftp_user']}@{self.cfg['sftp_host']}"], "\n".join(commands) + "\n")

    def put(self, local: Path, name: str) -> None:
        self._batch([f'put "{local}" "{self.dir}/{name}.partial"',
                     f'rename "{self.dir}/{name}.partial" "{self.dir}/{name}"'])

    def list(self) -> list[tuple[str, float]]:
        out = self._batch([f'ls -1 "{self.dir}"'])
        names = [os.path.basename(line.strip()) for line in out.splitlines()]
        return [(n, _stamp(n)) for n in names if NAME_RE.match(n)]

    def delete(self, name: str) -> None:
        self._batch([f'rm "{self.dir}/{name}"'])


class SmbTarget:
    def __init__(self, cfg: dict):
        for k in ("smb_server", "smb_share", "smb_user", "smb_password"):
            if not cfg[k]:
                raise OffsiteError(f"SMB: {k} fehlt")
        self.cfg = cfg

    def _cmd(self, commands: str) -> str:
        with tempfile.TemporaryDirectory() as tmp:
            auth = Path(tmp) / "auth"
            fd = os.open(auth, os.O_WRONLY | os.O_CREAT, 0o600)
            with os.fdopen(fd, "w") as fh:     # Passwort nicht auf der Kommandozeile (wäre in ps sichtbar)
                fh.write(f"username = {self.cfg['smb_user']}\npassword = {self.cfg['smb_password']}\n"
                         + (f"domain = {self.cfg['smb_domain']}\n" if self.cfg["smb_domain"] else ""))
            path = self.cfg["smb_path"].strip("/").replace("/", "\\")
            return _run(["smbclient", f"//{self.cfg['smb_server']}/{self.cfg['smb_share']}", "-A", str(auth),
                         "-m", "SMB3", "-c", (f'cd "{path}"; ' if path else "") + commands])

    def put(self, local: Path, name: str) -> None:
        self._cmd(f'put "{local}" "{name}.partial"; rename "{name}.partial" "{name}"')

    def list(self) -> list[tuple[str, float]]:
        out = self._cmd("ls syschecker-*.tar.gz*")
        names = re.findall(r"(syschecker-\d{8}-\d{6}\.tar\.gz(?:\.enc)?)(?![.\w])", out)
        return [(n, _stamp(n)) for n in sorted(set(names))]

    def delete(self, name: str) -> None:
        self._cmd(f'del "{name}"')


class S3Target:
    """S3-kompatibler Speicher, Pfad-Stil (https://endpunkt/bucket/schlüssel), AWS-Signatur v4."""

    def __init__(self, cfg: dict):
        for k in ("s3_endpoint", "s3_bucket", "s3_access_key", "s3_secret_key"):
            if not cfg[k]:
                raise OffsiteError(f"S3: {k} fehlt")
        self.cfg = cfg
        u = urlsplit(cfg["s3_endpoint"])
        self.https = u.scheme == "https"
        self.host = u.hostname
        self.port = u.port
        self.netloc = u.netloc
        self.prefix = cfg["s3_prefix"].lstrip("/")

    def request(self, method: str, key: str = "", query: dict | None = None, body: bytes = b"",
                extra: dict | None = None, now: dt.datetime | None = None) -> tuple[int, bytes]:
        path = "/" + self.cfg["s3_bucket"] + ("/" + key if key else "")
        headers, url = sign_v4(method, self.netloc, path, query or {}, body, self.cfg["s3_access_key"],
                               self.cfg["s3_secret_key"], self.cfg["s3_region"] or "us-east-1", extra or {}, now)
        conn = (http.client.HTTPSConnection(self.host, self.port, timeout=120, context=tlsctx.context())
                if self.https else http.client.HTTPConnection(self.host, self.port, timeout=120))
        try:
            conn.request(method, url, body=body or None, headers=headers)
            resp = conn.getresponse()
            data = resp.read()
        except (OSError, http.client.HTTPException) as e:
            raise OffsiteError(f"S3 nicht erreichbar: {e}")
        finally:
            conn.close()
        if resp.status >= 300:
            msg = re.search(rb"<Message>(.*?)</Message>", data)
            raise OffsiteError(f"S3 {method}: HTTP {resp.status} "
                               f"{(msg.group(1) if msg else data[:200]).decode('utf-8', 'replace')}")
        return resp.status, data

    def put(self, local: Path, name: str) -> None:
        extra = {"x-amz-server-side-encryption": "AES256"} if self.cfg.get("s3_sse") else {}
        self.request("PUT", self.prefix + name, body=local.read_bytes(), extra=extra)

    def list(self) -> list[tuple[str, float]]:
        _, data = self.request("GET", query={"list-type": "2", "prefix": self.prefix})
        root = ET.fromstring(data)
        out = []
        for el in root.iter():
            if el.tag.endswith("Contents"):
                key = next((c.text for c in el if c.tag.endswith("Key")), "") or ""
                name = key[len(self.prefix):]
                if NAME_RE.match(name):
                    out.append((name, _stamp(name)))
        return out

    def delete(self, name: str) -> None:
        self.request("DELETE", self.prefix + name)


def sign_v4(method: str, host: str, path: str, query: dict, body: bytes, access: str, secret: str, region: str,
            extra: dict, now: dt.datetime | None = None, service: str = "s3") -> tuple[dict, str]:
    """AWS Signature Version 4 – liefert (Header, Pfad mit Query)."""
    now = now or dt.datetime.now(dt.timezone.utc)
    amz_date = now.strftime("%Y%m%dT%H%M%SZ")
    day = now.strftime("%Y%m%d")
    payload = hashlib.sha256(body).hexdigest()
    headers = {"host": host, "x-amz-content-sha256": payload, "x-amz-date": amz_date}
    headers.update({k.lower(): v for k, v in extra.items()})
    canonical_uri = quote(path, safe="/-_.~")
    canonical_query = "&".join(f"{quote(k, safe='-_.~')}={quote(str(v), safe='-_.~')}"
                               for k, v in sorted(query.items()))
    signed = ";".join(sorted(headers))
    canonical_headers = "".join(f"{k}:{str(headers[k]).strip()}\n" for k in sorted(headers))
    request = "\n".join([method, canonical_uri, canonical_query, canonical_headers, signed, payload])
    scope = f"{day}/{region}/{service}/aws4_request"
    to_sign = "\n".join(["AWS4-HMAC-SHA256", amz_date, scope, hashlib.sha256(request.encode()).hexdigest()])

    def h(key: bytes, msg: str) -> bytes:
        return hmac.new(key, msg.encode(), hashlib.sha256).digest()
    key = h(h(h(h(("AWS4" + secret).encode(), day), region), service), "aws4_request")
    signature = hmac.new(key, to_sign.encode(), hashlib.sha256).hexdigest()
    headers["authorization"] = (f"AWS4-HMAC-SHA256 Credential={access}/{scope}, SignedHeaders={signed}, "
                                f"Signature={signature}")
    return headers, canonical_uri + ("?" + canonical_query if canonical_query else "")


def _stamp(name: str) -> float:
    m = re.search(r"(\d{8}-\d{6})", name)
    return time.mktime(time.strptime(m.group(1), "%Y%m%d-%H%M%S")) if m else 0.0


def target(cfg: dict):
    return {"dir": DirTarget, "sftp": SftpTarget, "smb": SmbTarget, "s3": S3Target}[cfg["type"]](cfg)


# --------------------------------------------------------------------------
# Ablauf
# --------------------------------------------------------------------------

def copy_backup(db: Database, settings, name: str) -> str:
    """Backup hochladen und am Ziel aufräumen; Ergebnis wird gemerkt und zurückgegeben."""
    cfg = config(db)
    if not cfg["enabled"]:
        return ""
    from .backup import path_for
    local = path_for(settings, name)
    try:
        if not local:
            raise OffsiteError(f"Backup {name} nicht gefunden")
        t = target(cfg)
        from .backup import config as backup_config
        from .backup import encrypt_file, passphrase
        if backup_config(db)["encrypt"] == "offsite" and not name.endswith(".enc"):
            with tempfile.TemporaryDirectory() as tmp:          # Kopie verschlüsselt, lokal bleibt sie lesbar
                enc = Path(tmp) / (name + ".enc")
                try:
                    encrypt_file(local, enc, passphrase(db))
                except RuntimeError as e:
                    raise OffsiteError(str(e))
                name += ".enc"
                t.put(enc, name)
        else:
            t.put(local, name)
        removed = prune(t, cfg["keep_days"])
        result = f"ok: {name} → {TYPES[cfg['type']]}" + (f", {len(removed)} alte entfernt" if removed else "")
    except (OffsiteError, OSError, ET.ParseError) as e:
        result = f"Fehler: {e}"
    db.set_setting("offsite_last", str(int(time.time())))
    db.set_setting("offsite_last_result", result[:500])
    return result


def prune(t, keep_days: int) -> list[str]:
    files = sorted(t.list(), key=lambda x: x[0], reverse=True)
    cutoff = time.time() - keep_days * 86400
    removed = []
    for name, stamp in files[KEEP_MIN:]:
        if stamp and stamp < cutoff:
            t.delete(name)
            removed.append(name)
    return removed


def test(db: Database) -> str:
    """Testdatei schreiben, auflisten, löschen."""
    cfg = config(db)
    t = target(cfg)
    name = time.strftime("syschecker-%Y%m%d-%H%M%S.tar.gz")
    with tempfile.TemporaryDirectory() as tmp:
        p = Path(tmp) / name
        p.write_bytes(b"syschecker Verbindungstest - kann geloescht werden\n")
        t.put(p, name)
    found = any(n == name for n, _ in t.list())
    t.delete(name)
    if not found:
        raise OffsiteError("Testdatei hochgeladen, aber beim Auflisten nicht gefunden (Pfad/Rechte prüfen)")
    return f"Verbindung ok – Testdatei geschrieben, gelesen und gelöscht ({TYPES[cfg['type']]})"


def sftp_host_keys(host: str, port: int = 22) -> str:
    """Alle Server-Schlüssel (ed25519, ECDSA, RSA) als Zeilen „typ schlüssel“. Alle zu hinterlegen ist nötig, weil
    rclone (Go) einen anderen Schlüsseltyp aushandelt als OpenSSH – mit nur einem Typ meldet es „key mismatch“."""
    hint = (f"{host} antwortet nicht mit SSH auf Port {int(port)} – Server und Port prüfen (Hetzner Storage Box: "
            "Port 23, „SSH-Support“ und „Externe Erreichbarkeit“ einschalten), sonst Firewall")
    try:
        out = _run(["ssh-keyscan", "-T", "10", "-p", str(int(port)), "-t", "ed25519,ecdsa,rsa", host], timeout=30)
    except OffsiteError as e:
        if not str(e).startswith("ssh-keyscan:"):
            raise
        raise OffsiteError(hint) from None
    keys = []
    for line in out.splitlines():
        parts = line.split()
        if line.startswith("#") or len(parts) < 3:
            continue
        k = f"{parts[-2]} {parts[-1]}"
        if parts[-2].startswith(("ssh-", "ecdsa-")) and k not in keys:
            keys.append(k)
    if not keys:
        raise OffsiteError(hint)
    order = {"ssh-ed25519": 0, "ecdsa": 1, "ssh-rsa": 2}
    keys.sort(key=lambda k: next((v for p, v in order.items() if k.startswith(p)), 3))
    return "\n".join(keys)


def fingerprint(key_line: str) -> str:
    """„ED25519 SHA256:…“ wie ``ssh-keygen -lf`` – zum Vergleichen mit den Angaben des Anbieters."""
    import base64
    import hashlib
    parts = key_line.split()
    try:
        typ, blob = parts[-2], base64.b64decode(parts[-1])
    except (IndexError, ValueError):
        return ""
    name = {"ssh-ed25519": "ED25519", "ssh-rsa": "RSA"}.get(typ, "ECDSA" if typ.startswith("ecdsa") else typ)
    return f"{name} SHA256:{base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip('=')}"


def sftp_host_key(host: str, port: int = 22) -> str:
    """Server-Schlüssel per ssh-keyscan holen (zum Vergleichen/Pinnen)."""
    hint = (f"{host} antwortet nicht mit SSH auf Port {int(port)} – Server und Port prüfen (Hetzner Storage Box: "
            "Port 23, „SSH-Support“ und „Externe Erreichbarkeit“ einschalten), sonst Firewall")
    try:
        out = _run(["ssh-keyscan", "-T", "10", "-p", str(int(port)), "-t", "ed25519,ecdsa,rsa", host], timeout=30)
    except OffsiteError as e:
        if not str(e).startswith("ssh-keyscan:"):          # Programm fehlt oder Zeitüberschreitung: so melden
            raise
        raise OffsiteError(hint) from None
    lines = [line for line in out.splitlines() if line and not line.startswith("#")]
    if not lines:
        raise OffsiteError(hint)
    return lines[0]
