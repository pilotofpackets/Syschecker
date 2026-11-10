"""Sicherungsziele für VM-Sicherungspläne – einmal definieren, in Plänen nur noch auswählen.

Typen:
- ``pve``  – ein Proxmox-Backup-Storage (Proxmox Backup Server, NFS, SMB/CIFS, Verzeichnis …): vzdump schreibt direkt
  dorthin, Proxmox räumt mit prune-backups keep-last=N auf.
- ``s3``, ``sftp``, ``ftp`` – externe Ziele. Proxmox kann dorthin nicht selbst sichern; vzdump schreibt deshalb in einen
  Proxmox-Storage als Zwischenablage (``via_storage``, Verzeichnis-Typ, nicht PBS), und ein Hook-Skript auf den
  Proxmox-Nodes lädt die fertige Datei per rclone hoch (optional mit openssl verschlüsselt) und behält am Ziel je VM
  die letzten ``keep`` Sicherungen. Das Hook-Skript schreibt eine Zeile ins Aufgabenprotokoll; syschecker prüft sie
  und meldet einen Fehler, wenn der Upload fehlt (z. B. Hook auf einem Node nicht eingerichtet).

syschecker selbst braucht keinen Zugang zum externen Ziel – nur die Proxmox-Nodes.
"""

from __future__ import annotations

import json
import re
import shlex

from .db import Database, now

TYPES = {"pve": "Proxmox-Storage (PBS, NFS, SMB …)", "s3": "S3-kompatibel", "sftp": "SFTP", "ftp": "FTP / FTPS"}
REMOTE = ("s3", "sftp", "ftp")
SECRETS = ("s3_secret_key", "sftp_key", "ftp_pass", "encrypt_pass")
FIELDS = {
    "pve": ("storage",),
    "s3": ("s3_endpoint", "s3_region", "s3_bucket", "s3_prefix", "s3_access_key", "s3_secret_key"),
    "sftp": ("sftp_host", "sftp_port", "sftp_user", "sftp_path", "sftp_key", "sftp_known_host"),
    "ftp": ("ftp_host", "ftp_port", "ftp_user", "ftp_pass", "ftp_path", "ftp_tls"),
}
STORAGE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_.-]{0,63}$")
HOST_RE = re.compile(r"^[A-Za-z0-9.-]{1,253}$|^\[?[0-9A-Fa-f:]{2,45}\]?$")
USER_RE = re.compile(r"^[A-Za-z0-9._@\\-]{1,128}$")
PATH_RE = re.compile(r"^[A-Za-z0-9._/ -]{0,200}$")
HOOK_PATH = "/usr/local/lib/syschecker/vzdump-upload.sh"
CONF_DIR = "/etc/syschecker/vzdump-upload.d"
RCLONE_CONF = "/etc/syschecker/rclone.conf"
OK_MARK = "syschecker-upload: OK"
FAIL_MARK = "syschecker-upload: FEHLER"

HOOK_SCRIPT = r"""#!/bin/bash
# syschecker: vzdump-Hook (von syschecker erzeugt – nicht von Hand ändern).
# Lädt Sicherungen der Storages, für die es /etc/syschecker/vzdump-upload.d/<Storage>.conf gibt, per rclone an ein
# externes Ziel (S3, SFTP, FTP) hoch – optional mit openssl verschlüsselt – und behält dort je VM die letzten KEEP.
phase="${1:-}"; vmid="${3:-}"
[ "$phase" = "backup-end" ] || exit 0
conf="/etc/syschecker/vzdump-upload.d/${STOREID:-none}.conf"
[ -f "$conf" ] || exit 0
REMOTE=""; KEEP=7; PASSFILE=""
# shellcheck source=/dev/null
. "$conf"
file="${TARGET:-${TARFILE:-}}"
if [ -z "$file" ] || [ ! -f "$file" ]; then echo "syschecker-upload: FEHLER Sicherungsdatei nicht gefunden"; exit 1; fi
rc="rclone --config /etc/syschecker/rclone.conf --retries 3 --low-level-retries 10"
name="$(basename "$file")"; src="$file"; tmp=""
trap '[ -n "$tmp" ] && rm -f "$tmp"' EXIT
if [ -n "$PASSFILE" ]; then
  tmp="$(mktemp "$(dirname "$file")/.syschecker-upload.XXXXXX")"
  if ! openssl enc -aes-256-cbc -pbkdf2 -iter 200000 -salt -pass "file:$PASSFILE" -in "$file" -out "$tmp"; then
    echo "syschecker-upload: FEHLER Verschlüsselung"; exit 1
  fi
  src="$tmp"; name="$name.enc"
fi
dir="$REMOTE"; case "$dir" in *:) ;; *) dir="$dir/" ;; esac
if ! $rc copyto "$src" "$dir$name"; then echo "syschecker-upload: FEHLER Upload nach $REMOTE"; exit 1; fi
old="$($rc lsf --files-only --include "vzdump-{qemu,lxc}-$vmid-*" "$REMOTE" | sort | head -n -"$KEEP")"
for f in $old; do $rc deletefile "$dir$f" || true; done
echo "syschecker-upload: OK $name -> $REMOTE ($(printf '%s' "$old" | grep -c .) alte entfernt)"
"""


def targets(db: Database) -> list[dict]:
    rows = db.query("SELECT * FROM vm_backup_targets ORDER BY name")
    for r in rows:
        r["cfg"] = json.loads(r["config"] or "{}")
    return rows


def get(db: Database, tid) -> dict | None:
    if not tid:
        return None
    r = db.one("SELECT * FROM vm_backup_targets WHERE id = ?", (int(tid),))
    if r:
        r["cfg"] = json.loads(r["config"] or "{}")
    return r


def by_name(db: Database, name: str) -> dict | None:
    r = db.one("SELECT * FROM vm_backup_targets WHERE name = ?", (name,))
    return get(db, r["id"]) if r else None


def remote_name(t: dict) -> str:
    return f"syschecker{t['id']}"


def remote_path(t: dict) -> str:
    c = t["cfg"]
    if t["type"] == "s3":
        return f"{remote_name(t)}:{c['s3_bucket']}/{c.get('s3_prefix', '').strip('/')}".rstrip("/")
    return f"{remote_name(t)}:{c.get(t['type'] + '_path', '').rstrip('/')}"


def describe(t: dict) -> str:
    c = t["cfg"]
    if t["type"] == "pve":
        return f"Proxmox-Storage {c['storage']}"
    where = {"s3": lambda: f"s3://{c['s3_bucket']}/{c.get('s3_prefix', '')}",
             "sftp": lambda: f"sftp://{c['sftp_user']}@{c['sftp_host']}/{c.get('sftp_path', '')}",
             "ftp": lambda: f"ftp{'s' if c.get('ftp_tls') else ''}://{c['ftp_user']}@{c['ftp_host']}/"
                            f"{c.get('ftp_path', '')}"}[t["type"]]()
    return f"{where} über {c['via_storage']}, letzte {c['keep']} je VM" + (", verschlüsselt" if c.get("encrypt_pass") else "")


def masked(t: dict | None) -> dict:
    if not t:
        return {}
    return {k: (bool(v) if k in SECRETS else v) for k, v in t["cfg"].items()}


def clean(db: Database, form, tid: int | None = None) -> dict:
    """Formular prüfen -> {name, type, cfg}. Leere Geheimnisse behalten beim Bearbeiten den alten Wert."""
    old = get(db, tid) if tid else None
    name = str(form.get("name") or "").strip()[:60]
    if not re.match(r"^[\w .()-]{1,60}$", name):
        raise ValueError("Name: Buchstaben, Ziffern, Leerzeichen, . _ - ( )")
    other = db.one("SELECT id FROM vm_backup_targets WHERE name = ?", (name,))
    if other and other["id"] != tid:
        raise ValueError(f"Ein Ziel „{name}“ gibt es schon")
    typ = str(form.get("type") or "")
    if typ not in TYPES:
        raise ValueError("Typ wählen")
    if old and old["type"] != typ:
        raise ValueError("Der Typ eines Ziels lässt sich nicht ändern – neues Ziel anlegen")
    prev = old["cfg"] if old else {}
    cfg: dict = {}
    for key in FIELDS[typ] + (("via_storage", "keep", "encrypt_pass") if typ in REMOTE else ()):
        val = str(form.get(key) or "").strip()
        if key in SECRETS and not val:
            val = prev.get(key, "")
        if "\n" in val and key != "sftp_key":
            raise ValueError(f"{key}: keine Zeilenumbrüche")
        cfg[key] = val
    if typ == "pve":
        if not STORAGE_RE.match(cfg["storage"]):
            raise ValueError("Proxmox-Storage: Name wie in Proxmox (z. B. pbs, nas-backup)")
    else:
        if not STORAGE_RE.match(cfg["via_storage"]):
            raise ValueError("Zwischenablage: Proxmox-Storage (Verzeichnis/NFS/SMB) angeben, auf den vzdump schreibt")
        for t in targets(db):
            if t["id"] != tid and t["type"] in REMOTE and t["cfg"].get("via_storage") == cfg["via_storage"]:
                raise ValueError(f"Storage {cfg['via_storage']} ist schon Zwischenablage für „{t['name']}“")
        try:
            cfg["keep"] = int(cfg["keep"] or 7)
        except ValueError:
            raise ValueError("Aufbewahrung: Zahl")
        if not 1 <= cfg["keep"] <= 365:
            raise ValueError("Aufbewahrung: 1–365")
        if "encrypt" in form:                # Formular mit Schalter „Verschlüsseln / Unverschlüsselt“
            if form.get("encrypt") == "off":
                cfg["encrypt_pass"] = ""
            else:
                new_pass = str(form.get("encrypt_pass") or "")
                if new_pass and new_pass != str(form.get("encrypt_pass2") or ""):
                    raise ValueError("Die beiden Passphrasen stimmen nicht überein")
                if not cfg["encrypt_pass"]:
                    raise ValueError("Verschlüsselung: Passphrase angeben (mindestens 12 Zeichen) – oder „Unverschlüsselt“ "
                                     "wählen")
        if cfg["encrypt_pass"] and len(cfg["encrypt_pass"]) < 12:
            raise ValueError("Passphrase zum Verschlüsseln: mindestens 12 Zeichen")
    if typ == "s3":
        if cfg["s3_endpoint"] and not cfg["s3_endpoint"].startswith("https://"):
            raise ValueError("S3-Endpunkt muss mit https:// beginnen (leer = AWS)")
        if not re.match(r"^[a-z0-9][a-z0-9.-]{1,62}$", cfg["s3_bucket"]):
            raise ValueError("S3-Bucket: Kleinbuchstaben, Ziffern, . und -")
        cfg["s3_region"] = cfg["s3_region"] or "us-east-1"
        if not re.match(r"^[a-z0-9-]{1,40}$", cfg["s3_region"]):
            raise ValueError("S3-Region ungültig")
        if not PATH_RE.match(cfg["s3_prefix"]) or ".." in cfg["s3_prefix"]:
            raise ValueError("Präfix: nur Buchstaben, Ziffern, . _ - /")
        if not cfg["s3_access_key"] or not cfg["s3_secret_key"]:
            raise ValueError("S3: Access-Key und Secret-Key angeben")
    if typ in ("sftp", "ftp"):
        p = typ + "_"
        if not HOST_RE.match(cfg[p + "host"]):
            raise ValueError("Server: Hostname oder IP")
        if not USER_RE.match(cfg[p + "user"]):
            raise ValueError("Benutzer ungültig")
        try:
            cfg[p + "port"] = int(cfg[p + "port"] or (22 if typ == "sftp" else 21))
        except ValueError:
            raise ValueError("Port: Zahl")
        if not 1 <= cfg[p + "port"] <= 65535:
            raise ValueError("Port: 1–65535")
        if not PATH_RE.match(cfg[p + "path"]) or ".." in cfg[p + "path"]:
            raise ValueError("Pfad: nur Buchstaben, Ziffern, . _ - / und Leerzeichen")
    if typ == "sftp":
        cfg["sftp_key"] = cfg["sftp_key"].replace("\r\n", "\n").strip() + "\n" if cfg["sftp_key"].strip() else ""
        if "PRIVATE KEY" not in cfg["sftp_key"]:
            raise ValueError("SFTP: privaten SSH-Schlüssel (ohne Passphrase) einfügen")
        line = cfg["sftp_known_host"].split()
        if len(line) < 2 or not line[-2].startswith(("ssh-", "ecdsa-")):
            raise ValueError("SFTP: Server-Schlüssel fehlt – „Server-Schlüssel abrufen“ klicken und Fingerabdruck prüfen")
        cfg["sftp_known_host"] = " ".join(line[-2:])
    if typ == "ftp":
        cfg["ftp_tls"] = bool(form.get("ftp_tls"))
        if not cfg["ftp_pass"]:
            raise ValueError("FTP: Passwort angeben")
    return {"name": name, "type": typ, "cfg": cfg}


def save(db: Database, data: dict, tid: int | None = None) -> int:
    if tid:
        db.execute("UPDATE vm_backup_targets SET name = ?, config = ? WHERE id = ?",
                   (data["name"], json.dumps(data["cfg"]), tid))
        return tid
    return int(db.execute("INSERT INTO vm_backup_targets(name, type, config, created_at) VALUES(?, ?, ?, ?)",
                          (data["name"], data["type"], json.dumps(data["cfg"]), now())).lastrowid)


def used_by(db: Database, tid: int) -> list[str]:
    return [r["name"] for r in db.query("SELECT name FROM vm_policies WHERE target1_id = ? OR target2_id = ?",
                                        (tid, tid))]


def delete(db: Database, tid: int) -> None:
    users = used_by(db, tid)
    if users:
        raise ValueError("Ziel wird noch verwendet von: " + ", ".join(users))
    db.execute("DELETE FROM vm_backup_targets WHERE id = ?", (tid,))


def ensure_pve(db: Database, storage: str) -> int:
    """Proxmox-Storage-Ziel finden oder anlegen (Übernahme alter Pläne mit frei eingetragenem Storage)."""
    for t in targets(db):
        if t["type"] == "pve" and t["cfg"].get("storage") == storage:
            return t["id"]
    name, n = storage, 1
    while db.one("SELECT 1 FROM vm_backup_targets WHERE name = ?", (name,)):
        n += 1
        name = f"{storage} ({n})"
    return save(db, {"name": name, "type": "pve", "cfg": {"storage": storage}})


def migrate(db: Database) -> None:
    for p in db.query("SELECT id, storage, storage2 FROM vm_policies WHERE kind = 'backup' AND target1_id IS NULL "
                      "AND storage != ''"):
        t1 = ensure_pve(db, p["storage"])
        t2 = ensure_pve(db, p["storage2"]) if p["storage2"] else None
        db.execute("UPDATE vm_policies SET target1_id = ?, target2_id = ?, storage = '', storage2 = '' WHERE id = ?",
                   (t1, t2, p["id"]))


# --------------------------------------------------------------------------
# Einrichtung auf den Proxmox-Nodes
# --------------------------------------------------------------------------

def _heredoc(path: str, content: str, mode: str) -> str:
    marker = "SYSCHECKER_EOF"
    assert marker not in content
    return f"cat > {path} <<'{marker}'\n{content.rstrip(chr(10))}\n{marker}\nchmod {mode} {path}\n"


def install_script(t: dict) -> str:
    """Shell-Befehle für jeden Proxmox-Node (als root). Enthält Zugangsdaten – nur Admins zeigen."""
    if t["type"] not in REMOTE:
        return ""
    c, rn, q = t["cfg"], remote_name(t), shlex.quote
    conf = f"{CONF_DIR}/{c['via_storage']}"
    rcl = f"rclone config create --config {RCLONE_CONF} --non-interactive {rn}"
    if t["type"] == "s3":
        create = (f"{rcl} s3 provider={'Other' if c['s3_endpoint'] else 'AWS'} env_auth=false "
                  f"access_key_id={q(c['s3_access_key'])} secret_access_key={q(c['s3_secret_key'])} "
                  f"region={q(c['s3_region'])} no_check_bucket=true"
                  + (f" endpoint={q(c['s3_endpoint'])}" if c["s3_endpoint"] else "") + " >/dev/null\n")
        files = ""
    elif t["type"] == "sftp":
        files = (_heredoc(f"{conf}.key", c["sftp_key"], "600")
                 + _heredoc(f"{conf}.known_hosts", f"{_known_host_name(c)} {c['sftp_known_host']}", "600"))
        create = (f"{rcl} sftp host={q(c['sftp_host'])} port={c['sftp_port']} user={q(c['sftp_user'])} "
                  f"key_file={conf}.key known_hosts_file={conf}.known_hosts >/dev/null\n")
    else:
        files = ""
        create = (f"{rcl} ftp host={q(c['ftp_host'])} port={c['ftp_port']} user={q(c['ftp_user'])} "
                  f"pass={q(c['ftp_pass'])} explicit_tls={'true' if c['ftp_tls'] else 'false'} --obscure >/dev/null\n")
    if c.get("encrypt_pass"):
        files += _heredoc(f"{conf}.pass", c["encrypt_pass"], "600")
    settings = (f"REMOTE={q(remote_path(t))}\nKEEP={int(c['keep'])}\n"
                + (f"PASSFILE={conf}.pass\n" if c.get("encrypt_pass") else ""))
    return (
        f"# syschecker: Upload-Hook für Ziel „{t['name']}“ – auf JEDEM Proxmox-Node als root ausführen\n"
        "set -e\n"
        "command -v rclone >/dev/null || apt-get install -y rclone\n"
        f"install -d -m 700 /etc/syschecker {CONF_DIR}\n"
        "install -d -m 755 /usr/local/lib/syschecker\n"
        + _heredoc(HOOK_PATH, HOOK_SCRIPT, "755")
        + files
        + f"touch {RCLONE_CONF} && chmod 600 {RCLONE_CONF}\n"
        + f"rclone config delete --config {RCLONE_CONF} {rn} 2>/dev/null || true\n"
        + create
        + _heredoc(f"{conf}.conf", settings, "600")
        + "if grep -q '^script:' /etc/vzdump.conf 2>/dev/null; then\n"
        f"  grep -q '^script: {HOOK_PATH}$' /etc/vzdump.conf || "
        "echo 'ACHTUNG: /etc/vzdump.conf hat schon ein anderes Hook-Skript (script:) – bitte zusammenführen'\n"
        f"else\n  echo 'script: {HOOK_PATH}' >> /etc/vzdump.conf\nfi\n"
        f"rclone --config {RCLONE_CONF} lsf --max-depth 1 {q(remote_path(t))} >/dev/null "
        f"&& echo 'syschecker: Verbindung zu „{t['name']}“ ok' || echo 'syschecker: Ziel nicht erreichbar – Angaben prüfen'\n")


def _known_host_name(c: dict) -> str:
    return c["sftp_host"] if int(c["sftp_port"]) == 22 else f"[{c['sftp_host']}]:{c['sftp_port']}"


def uninstall_script(t: dict) -> str:
    if t["type"] not in REMOTE:
        return ""
    conf = f"{CONF_DIR}/{t['cfg']['via_storage']}"
    return (f"rm -f {conf}.conf {conf}.key {conf}.known_hosts {conf}.pass\n"
            f"rclone config delete --config {RCLONE_CONF} {remote_name(t)} 2>/dev/null || true\n")


def check_upload(log_lines: list[str]) -> str:
    """Aufgabenprotokoll von vzdump prüfen -> '' bei Erfolg, sonst Fehlertext."""
    text = "\n".join(log_lines)
    if OK_MARK in text:
        return ""
    for line in log_lines:
        if FAIL_MARK in line:
            return line.split(FAIL_MARK, 1)[1].strip() or "Upload fehlgeschlagen"
    return ("kein Upload – Hook-Skript auf diesem Proxmox-Node nicht eingerichtet? "
            "(Proxmox → Sicherung → Ziel → Einrichtung)")
