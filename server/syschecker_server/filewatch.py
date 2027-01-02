"""Überwachung wichtiger Konfigurationsdateien (sshd_config, sudoers, passwd, cron, Paketquellen …).

Der Agent meldet Prüfsumme, Rechte und Besitzer; den Inhalt nur bei Änderungen und nie für Geheimnisse (shadow,
Schlüssel – dort nur die Prüfsumme). Der Server hält den letzten Stand, erzeugt bei Änderungen einen Diff und
meldet sie („Konfigurationsdatei geändert“). Beim ersten Bericht eines Hosts wird nur der Ausgangsstand gemerkt.
"""

from __future__ import annotations

import difflib
import json
import re

from .db import Database, now

DEFAULT_PATTERNS = [
    "/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d/*", "/etc/sudoers", "/etc/sudoers.d/*", "/etc/passwd",
    "/etc/group", "/etc/shadow", "/etc/gshadow", "/etc/hosts", "/etc/resolv.conf", "/etc/fstab", "/etc/crontab",
    "/etc/cron.d/*", "/etc/pam.d/sshd", "/etc/pam.d/sudo", "/etc/pam.d/common-auth", "/etc/pam.d/system-auth",
    "/etc/login.defs", "/etc/security/access.conf", "/etc/ssh/ssh_config", "/etc/ld.so.preload",
    "/etc/apt/sources.list", "/etc/apt/sources.list.d/*", "/etc/yum.repos.d/*",
]
PATH_RE = re.compile(r"^/[^\0\n]{1,500}$")
SHA_RE = re.compile(r"^[0-9a-f]{64}$")
MAX_CONTENT = 128 * 1024
MAX_DIFF = 20000
# Jobs, die solche Dateien bewusst ändern – Änderung kurz danach wird ihnen zugeordnet
CAUSING_JOBS = ("user_ensure", "service_access", "cron_set", "network_apply", "upgrade", "full_upgrade", "install", "remove",
                "autoremove", "autoupdate_set", "agent_update")


def patterns(db: Database) -> list[str] | None:
    """Eigene Liste aus den Einstellungen; None = Standardliste des Agents."""
    raw = db.get_setting("watch_files")
    return json.loads(raw) if raw else None


def save_patterns(db: Database, text: str) -> list[str] | None:
    lines = [ln.strip() for ln in (text or "").splitlines() if ln.strip() and not ln.strip().startswith("#")]
    for ln in lines:
        if not ln.startswith("/etc/") or ".." in ln or len(ln) > 300:
            raise ValueError(f"„{ln}“: nur Pfade unter /etc/ (eigene andere Pfade in agent.conf: watch_files)")
    if len(lines) > 200:
        raise ValueError("Höchstens 200 Muster")
    if not lines or lines == DEFAULT_PATTERNS:
        db.set_setting("watch_files", "")
        return None
    db.set_setting("watch_files", json.dumps(lines))
    return lines


def _clean(f) -> dict | None:
    if not isinstance(f, dict) or not PATH_RE.match(str(f.get("path") or "")) or not SHA_RE.match(str(f.get("sha256"))):
        return None
    content = f.get("content")
    return {"path": f["path"], "sha256": f["sha256"], "size": int(f.get("size") or 0),
            "mode": str(f.get("mode") or "")[:8], "owner": str(f.get("owner") or "")[:100],
            "mtime": int(f.get("mtime") or 0), "hash_only": bool(f.get("hash_only")),
            "content": content[:MAX_CONTENT] if isinstance(content, str) else None}


def diff(old: str | None, new: str | None, path: str) -> str:
    if old is None or new is None:
        return ""
    lines = list(difflib.unified_diff(old.splitlines(), new.splitlines(), f"{path} (vorher)", f"{path} (jetzt)",
                                      lineterm="", n=2))
    text = "\n".join(lines)
    return text[:MAX_DIFF] + ("\n… (gekürzt)" if len(text) > MAX_DIFF else "")


def _cause(db: Database, host_id: str, ts: int) -> str:
    marks = ",".join("?" * len(CAUSING_JOBS))
    job = db.one(f"SELECT id, type, created_by FROM jobs WHERE host_id = ? AND type IN ({marks}) "
                 "AND finished_at >= ? ORDER BY finished_at DESC LIMIT 1", (host_id, *CAUSING_JOBS, ts - 900))
    return f"vermutlich Job #{job['id']} ({job['type']}, {job['created_by'] or '?'})" if job else ""


def process(db: Database, host: dict, files) -> list[dict]:
    """Bericht des Agents abgleichen; liefert die Änderungen (beim ersten Bericht keine)."""
    if not isinstance(files, list):
        return []
    reported = {}
    for f in files[:500]:
        c = _clean(f)
        if c:
            reported[c["path"]] = c
    old = {r["path"]: r for r in db.query("SELECT * FROM host_files WHERE host_id = ?", (host["id"],))}
    baseline = not old
    ts = now()
    changes = []
    cause = None
    for path, f in reported.items():
        prev = old.get(path)
        kind = None
        if prev is None:
            kind = None if baseline else "added"
        elif prev["sha256"] != f["sha256"]:
            kind = "changed"
        elif (prev["mode"], prev["owner"]) != (f["mode"], f["owner"]):
            kind = "permissions"
        content = f["content"]
        if prev is not None and prev["sha256"] == f["sha256"] and content is None:
            content = prev["content"]                     # unverändert: Agent schickt den Inhalt nicht erneut
        if kind:
            if cause is None:
                cause = _cause(db, host["id"], ts)
            text = ""
            if kind == "changed":
                text = "(nur Prüfsumme überwacht – Inhalt wird nicht übertragen)" if f["hash_only"] else \
                    diff(prev["content"], content, path) or "(Inhalt vorher/nachher nicht bekannt)"
            elif kind == "permissions":
                text = f"Rechte {prev['mode']} → {f['mode']}, Besitzer {prev['owner']} → {f['owner']}"
            elif kind == "added":
                text = "" if f["hash_only"] or content is None else "\n".join(
                    "+" + ln for ln in content.splitlines()[:200])
            changes.append({"path": path, "kind": kind, "diff": text, "cause": cause})
        db.execute("INSERT INTO host_files(host_id, path, sha256, size, mode, owner, mtime, hash_only, content, "
                   "updated_at) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(host_id, path) DO UPDATE SET "
                   "sha256 = excluded.sha256, size = excluded.size, mode = excluded.mode, owner = excluded.owner, "
                   "mtime = excluded.mtime, hash_only = excluded.hash_only, content = excluded.content, "
                   "updated_at = excluded.updated_at",
                   (host["id"], path, f["sha256"], f["size"], f["mode"], f["owner"], f["mtime"], int(f["hash_only"]),
                    None if f["hash_only"] else content, ts))
    for path, prev in old.items():
        if path not in reported:
            db.execute("DELETE FROM host_files WHERE host_id = ? AND path = ?", (host["id"], path))
            if cause is None:
                cause = _cause(db, host["id"], ts)
            changes.append({"path": path, "kind": "removed", "diff": "", "cause": cause})
    for c in changes:
        db.execute("INSERT INTO file_changes(host_id, path, ts, kind, diff, cause) VALUES(?, ?, ?, ?, ?, ?)",
                   (host["id"], c["path"], ts, c["kind"], c["diff"], c["cause"] or ""))
    return changes


KIND_TEXT = {"changed": "geändert", "added": "neu", "removed": "entfernt", "permissions": "Rechte/Besitzer geändert"}


def notify(notifier, host: dict, changes: list[dict]) -> None:
    if not notifier or not changes:
        return
    name = host.get("hostname") or host["id"]
    paths = ", ".join(f"{c['path']} ({KIND_TEXT[c['kind']]})" for c in changes[:5])
    more = f" und {len(changes) - 5} weitere" if len(changes) > 5 else ""
    body = []
    for c in changes[:5]:
        if c["cause"]:
            body.append(f"{c['path']}: {c['cause']}")
        if c["diff"]:
            body += [ln for ln in c["diff"].splitlines() if not ln.startswith(("---", "+++"))][:15]
    notifier.emit("config_changed", f"{name}: {paths}{more}", "\n    ".join(body)[:3000], host)


# Wofür ist die Datei da? (verständliche Beschreibung auf der Seite „Dateiänderungen“)
DESCRIPTIONS = (
    ("/etc/ssh/sshd_config", "Einstellungen der Fernanmeldung (SSH)"),
    ("/etc/ssh/", "Fernanmeldung (SSH)"),
    ("/etc/sudoers", "Wer Admin-Rechte bekommt (sudo)"),
    ("/etc/passwd", "Liste der Benutzerkonten"), ("/etc/shadow", "Passwörter der Benutzerkonten (verschlüsselt)"),
    ("/etc/group", "Benutzergruppen"), ("/etc/gshadow", "Benutzergruppen (geschützt)"),
    ("/etc/hosts", "Feste Namen für Adressen im Netz"), ("/etc/resolv.conf", "DNS-Server (Namensauflösung)"),
    ("/etc/fstab", "Welche Laufwerke beim Start eingebunden werden"),
    ("/etc/crontab", "Geplante Aufgaben"), ("/etc/cron", "Geplante Aufgaben"),
    ("/etc/apt/", "Paketquellen (woher Updates kommen)"), ("/etc/yum.repos.d/", "Paketquellen (woher Updates kommen)"),
    ("/etc/zypp/", "Paketquellen (woher Updates kommen)"),
    ("/etc/pam.d/", "Regeln für die Anmeldung"), ("/etc/security/", "Regeln für Anmeldung und Grenzen"),
    ("/etc/systemd/", "Systemdienste"), ("/etc/netplan/", "Netzwerk-Einstellungen"),
    ("/etc/network/", "Netzwerk-Einstellungen"), ("/etc/NetworkManager/", "Netzwerk-Einstellungen"),
    ("/etc/ufw/", "Firewall"), ("/etc/firewalld/", "Firewall"), ("/etc/nftables", "Firewall"),
    ("/etc/nginx/", "Webserver (nginx)"), ("/etc/apache2/", "Webserver (Apache)"), ("/etc/httpd/", "Webserver (Apache)"),
    ("/etc/docker/", "Docker"), ("/etc/syschecker/", "syschecker-Agent"),
    ("/etc/chrony", "Zeit-Synchronisierung"), ("/etc/systemd/timesyncd", "Zeit-Synchronisierung"),
)


def describe(path: str) -> str:
    """Verständliche Beschreibung einer überwachten Datei ('' wenn unbekannt)."""
    best = ""
    for prefix, text in DESCRIPTIONS:
        if path.startswith(prefix) and len(prefix) > len(best.split("\0")[0]):
            best = prefix + "\0" + text
    return best.split("\0", 1)[1] if best else ""
