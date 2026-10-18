"""SSH-Push: Linux-Agent per SSH auf einen Client bringen (aus „Gefundene Geräte“ oder mit Adresse).

Ablauf (OpenSSH, wie bei der SFTP-Sicherung):
1. Server-Schlüssel des Ziels holen (ssh-keyscan) und anzeigen – ein Operator bestätigt den Fingerprint.
2. Anmelden mit dem syschecker-Schlüssel (öffentlicher Teil steht auf der Seite, in authorized_keys eintragen) oder
   mit einem Passwort, das nur für diesen Vorgang benutzt und **nicht gespeichert** wird.
3. Mit ``sudo`` (Passwort wie bei der Anmeldung bzw. NOPASSWD) install.sh mit einem **Einmal-Token** ausführen –
   der Host kommt als Client herein und gilt als freigegeben (ein Operator hat ihn bewusst aufgenommen).

Nie bei Geräten, die unter „Gefundene Geräte“ als fremd markiert sind. Jeder Vorgang steht im Audit-Log und mit
Ausgabe unter Clients → SSH-Push.
"""

from __future__ import annotations

import ipaddress
import logging
import os
import re
import shlex
import subprocess
import tempfile
import threading
from pathlib import Path

from . import enrollment
from .db import Database, now

log = logging.getLogger("syschecker.push")
USER_RE = re.compile(r"^[a-z_][a-z0-9_.-]{0,31}$")
HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$")
KEY_RE = re.compile(r"^(ssh-ed25519|ecdsa-sha2-nistp256|ecdsa-sha2-nistp384|ecdsa-sha2-nistp521|ssh-rsa) "
                    r"[A-Za-z0-9+/=]{40,}$")


class PushError(Exception):
    pass


def check_target(address: str, port: int) -> tuple[str, int]:
    address = str(address or "").strip()
    try:
        ipaddress.ip_address(address)
    except ValueError:
        if not HOST_RE.match(address):
            raise PushError("Ungültige Adresse") from None
    try:
        port = int(port or 22)
    except (TypeError, ValueError):
        raise PushError("Ungültiger Port") from None
    if not 1 <= port <= 65535:
        raise PushError("Ungültiger Port")
    return address, port


def foreign(db: Database, address: str) -> bool:
    return bool(db.one("SELECT 1 AS x FROM discovered_devices WHERE status = 'foreign' AND (ip = ? OR hostname = ? "
                       "OR fqdn = ?)", (address, address.lower().split(".")[0], address.lower())))


# --------------------------------------------------------------------------
# syschecker-Schlüssel
# --------------------------------------------------------------------------

def keypair(db: Database) -> tuple[str, str]:
    """(privat, öffentlich) – beim ersten Aufruf erzeugt (ed25519)."""
    priv, pub = db.get_setting("push_ssh_key") or "", db.get_setting("push_ssh_pub") or ""
    if priv and pub:
        return priv, pub
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "id"
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "syschecker-push", "-f", str(path)],
                       check=True, capture_output=True, timeout=30)
        priv, pub = path.read_text(), (Path(tmp) / "id.pub").read_text().strip()
    db.set_setting("push_ssh_key", priv)
    db.set_setting("push_ssh_pub", pub)
    return priv, pub


def rotate_key(db: Database, user: str) -> str:
    db.set_setting("push_ssh_key", "")
    db.set_setting("push_ssh_pub", "")
    db.audit(user, "push.key_rotate", "neuer SSH-Schlüssel für den SSH-Push")
    return keypair(db)[1]


# --------------------------------------------------------------------------
# Server-Schlüssel
# --------------------------------------------------------------------------

def host_keys(address: str, port: int, timeout: int = 10) -> list[dict]:
    """Server-Schlüssel per ssh-keyscan: [{key, fingerprint}] (SHA256 wie bei ssh)."""
    address, port = check_target(address, port)
    p = subprocess.run(["ssh-keyscan", "-T", str(timeout), "-p", str(port), "-t", "ed25519,ecdsa,rsa", address],
                       capture_output=True, text=True, timeout=timeout + 10)
    out = []
    for line in p.stdout.splitlines():
        if line.startswith("#") or not line.strip():
            continue
        parts = line.split()
        if len(parts) >= 3:
            key = f"{parts[1]} {parts[2]}"
            if KEY_RE.match(key):
                out.append({"key": key, "fingerprint": fingerprint(key)})
    if not out:
        raise PushError(f"{address}:{port}: kein SSH-Server erreichbar")
    return out


def fingerprint(key: str) -> str:
    with tempfile.NamedTemporaryFile("w", suffix=".pub", delete=False) as fh:
        fh.write(key + "\n")
        name = fh.name
    try:
        p = subprocess.run(["ssh-keygen", "-l", "-f", name], capture_output=True, text=True, timeout=10)
    finally:
        os.unlink(name)
    return p.stdout.split()[1] if p.returncode == 0 and len(p.stdout.split()) > 1 else ""


# --------------------------------------------------------------------------
# Push
# --------------------------------------------------------------------------

def install_command(url: str, token: str, ca_pem: str = "", sudo: bool = True, with_password: bool = False) -> str:
    """Befehl auf dem Ziel: install.sh mit Einmal-Token laden und ausführen (curl oder wget)."""
    target = f"{url}/install.sh?token={token}"
    lines = ["set -e", "f=$(mktemp)", "trap 'rm -f \"$f\" \"$f.ca\"' EXIT"]
    curl_ca = wget_ca = ""
    if ca_pem.strip():
        lines.append(f"printf '%s\\n' {shlex.quote(ca_pem.strip())} > \"$f.ca\"")
        curl_ca, wget_ca = ' --cacert "$f.ca"', ' --ca-certificate="$f.ca"'
    lines.append(f"if command -v curl >/dev/null; then curl -fsSL{curl_ca} {shlex.quote(target)} -o \"$f\"; "
                 f"else wget -q{wget_ca} -O \"$f\" {shlex.quote(target)}; fi")
    if not sudo:
        lines.append('sh "$f"')
    elif with_password:
        lines.append('sudo -S -p "" sh "$f"')
    else:
        lines.append('sudo -n sh "$f"')
    return "\n".join(lines)


def run_push(address: str, port: int, user: str, host_key: str, command: str, key: str = "", password: str = "",
             timeout: int = 900) -> tuple[int, str]:
    """Ein SSH-Aufruf mit gepinntem Server-Schlüssel. Passwort (falls angegeben) nur über SSH_ASKPASS und für sudo
    über stdin – nie auf der Befehlszeile oder auf Platte außerhalb eines privaten Temp-Verzeichnisses."""
    address, port = check_target(address, port)
    if not USER_RE.match(user or ""):
        raise PushError("Ungültiger Benutzername")
    if not KEY_RE.match(host_key or ""):
        raise PushError("Server-Schlüssel fehlt oder ist ungültig – erst abrufen und bestätigen")
    with tempfile.TemporaryDirectory() as tmp:
        known = Path(tmp) / "known_hosts"
        known.write_text(f"{address if port == 22 else f'[{address}]:{port}'} {host_key}\n")
        cmd = ["ssh", "-p", str(port), "-o", f"UserKnownHostsFile={known}", "-o", "StrictHostKeyChecking=yes",
               "-o", "GlobalKnownHostsFile=/dev/null", "-o", "ConnectTimeout=15", "-o", "ServerAliveInterval=30",
               "-o", "LogLevel=ERROR"]
        env = dict(os.environ)
        if key:
            kf = Path(tmp) / "id"
            kf.write_text(key if key.endswith("\n") else key + "\n")
            kf.chmod(0o600)
            cmd += ["-i", str(kf), "-o", "IdentitiesOnly=yes", "-o", "PasswordAuthentication=no",
                    "-o", "KbdInteractiveAuthentication=no"]
        if password:
            ask = Path(tmp) / "askpass"
            ask.write_text("#!/bin/sh\nprintf '%s\\n' \"$SYSCHECKER_PUSH_PW\"\n")
            ask.chmod(0o700)
            env.update(SSH_ASKPASS=str(ask), SSH_ASKPASS_REQUIRE="force", DISPLAY=env.get("DISPLAY", ":0"),
                       SYSCHECKER_PUSH_PW=password)
            if not key:
                cmd += ["-o", "PubkeyAuthentication=no", "-o", "PreferredAuthentications=password,keyboard-interactive"]
        else:
            cmd += ["-o", "BatchMode=yes"]
        cmd += [f"{user}@{address}", "sh", "-c", shlex.quote(command)]
        kwargs = {"capture_output": True, "text": True, "timeout": timeout, "env": env}
        try:
            if password:                     # sudo -S liest das Passwort von stdin
                p = subprocess.run(cmd, input=password + "\n", **kwargs)
            else:
                p = subprocess.run(cmd, stdin=subprocess.DEVNULL, **kwargs)
        except subprocess.TimeoutExpired:
            return 124, "Zeitüberschreitung"
    out = (p.stdout + ("\n" + p.stderr if p.stderr.strip() else "")).strip()
    if password:
        out = out.replace(password, "***")
    return p.returncode, out[-20000:]


def start(db: Database, settings_url: str, ca_pem: str, address: str, port: int, user: str, host_key: str,
          password: str, use_key: bool, actor: str, device_id: int | None = None) -> int:
    """Push im Hintergrund starten; liefert die ID des Vorgangs (Ergebnis unter list_pushes)."""
    address, port = check_target(address, port)
    if foreign(db, address) or (device_id and db.one(
            "SELECT 1 AS x FROM discovered_devices WHERE id = ? AND status = 'foreign'", (device_id,))):
        raise PushError("Als fremd markiertes Gerät – syschecker installiert dort nichts")
    if not USER_RE.match(user or ""):
        raise PushError("Ungültiger Benutzername")
    if not KEY_RE.match(host_key or ""):
        raise PushError("Server-Schlüssel fehlt – erst abrufen und bestätigen")
    if not use_key and not password:
        raise PushError("syschecker-Schlüssel oder Passwort angeben")
    key = keypair(db)[0] if use_key else ""
    token = enrollment.create(db, f"SSH-Push {address}", None, 1, 2, actor, role="client")
    command = install_command(settings_url, token, ca_pem, sudo=user != "root", with_password=bool(password))
    pid = db.execute("INSERT INTO client_pushes(address, port, username, host_key, device_id, status, output, "
                     "created_by, created_at) VALUES(?, ?, ?, ?, ?, 'running', '', ?, ?)",
                     (address, port, user, host_key, device_id, actor, now())).lastrowid
    db.audit(actor, "push.start", f"{user}@{address}:{port} ({fingerprint(host_key)})")

    def go():
        try:
            rc, out = run_push(address, port, user, host_key, command, key, password)
        except (PushError, OSError) as e:
            rc, out = 1, str(e)
        out = out.replace(token, "ot_***")
        db.execute("UPDATE client_pushes SET status = ?, exit_code = ?, output = ?, finished_at = ? WHERE id = ?",
                   ("success" if rc == 0 else "failed", rc, out, now(), pid))
        if rc != 0:
            db.execute("UPDATE enroll_tokens SET uses_left = 0 WHERE label = ? AND uses_left > 0",
                       (f"SSH-Push {address}",))
    threading.Thread(target=go, name=f"push-{pid}", daemon=True).start()
    return pid


def list_pushes(db: Database, limit: int = 50) -> list[dict]:
    return db.query("SELECT id, address, port, username, device_id, status, exit_code, output, created_by, "
                    "created_at, finished_at FROM client_pushes ORDER BY id DESC LIMIT ?", (limit,))
